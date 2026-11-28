fn emit_ready_queue_batch_progress(
    metrics: &ReadyStageBatchMetrics,
    ready_batch_size: usize,
    ready_batch_wall_time_budget_ms: u64,
    ready_queue_len_after_batch: usize,
    ready_count_budget_exhausted: bool,
    ready_time_budget_exhausted: bool,
    ca_queue_len_after_batch: usize,
    pending_roa_dispatch_len_after_batch: usize,
    inflight_publication_points_after_batch: usize,
    pending_finalization_len_after_batch: usize,
    finalize_inflight_after_batch: usize,
) {
    crate::logging::progress::emit!(
        "phase2_ready_queue_batch",
        serde_json::json!({
            "ready_count": metrics.ready_count,
            "fallback_count": metrics.fallback_count,
            "complete_count": metrics.complete_count,
            "staged_count": metrics.staged_count,
            "zero_task_count": metrics.zero_task_count,
            "error_count": metrics.error_count,
            "discovered_children": metrics.discovered_children,
            "locked_files": metrics.locked_files,
            "roa_tasks": metrics.roa_tasks,
            "aspa_objects": metrics.aspa_objects,
            "stage_fresh_ms_total": metrics.stage_fresh_ms_total,
            "stage_fresh_ms_max": metrics.stage_fresh_ms_max,
            "stage_fresh_ms_max_manifest_rsync_uri": metrics.stage_fresh_ms_max_manifest_rsync_uri,
            "stage_fresh_ms_max_publication_point_rsync_uri": metrics.stage_fresh_ms_max_publication_point_rsync_uri,
            "prepare_ms_total": metrics.prepare_ms_total,
            "prepare_ms_max": metrics.prepare_ms_max,
            "build_roa_tasks_ms_total": metrics.build_roa_tasks_ms_total,
            "build_roa_tasks_ms_max": metrics.build_roa_tasks_ms_max,
            "batch_duration_ms": metrics.total_ms,
            "ready_batch_size": ready_batch_size,
            "ready_batch_wall_time_budget_ms": ready_batch_wall_time_budget_ms,
            "ready_queue_len_after_batch": ready_queue_len_after_batch,
            "ready_queue_budget_exhausted": ready_queue_len_after_batch > 0,
            "ready_count_budget_exhausted": ready_count_budget_exhausted,
            "ready_time_budget_exhausted": ready_time_budget_exhausted,
            "ca_queue_len_after_batch": ca_queue_len_after_batch,
            "pending_roa_dispatch_len_after_batch": pending_roa_dispatch_len_after_batch,
            "inflight_publication_points_after_batch": inflight_publication_points_after_batch,
            "pending_finalization_len_after_batch": pending_finalization_len_after_batch,
            "finalize_inflight_after_batch": finalize_inflight_after_batch,
        }),
    );
    crate::logging::progress::emit!(
        "phase2_ready_queue_control_breakdown",
        serde_json::json!({
            "ready_count": metrics.ready_count,
            "ready_queue_wait_ms_total": metrics.ready_queue_wait_ms_total,
            "ready_queue_wait_ms_max": metrics.ready_queue_wait_ms_max,
            "child_enqueue_ms_total": metrics.child_enqueue_ms_total,
            "child_enqueue_ms_max": metrics.child_enqueue_ms_max,
            "roa_presence_scan_ms_total": metrics.roa_presence_scan_ms_total,
            "roa_presence_scan_ms_max": metrics.roa_presence_scan_ms_max,
            "direct_finalize_ms_total": metrics.direct_finalize_ms_total,
            "direct_finalize_ms_max": metrics.direct_finalize_ms_max,
            "fallback_full_run_ms_total": metrics.fallback_full_run_ms_total,
            "fallback_full_run_ms_max": metrics.fallback_full_run_ms_max,
            "batch_duration_ms": metrics.total_ms,
        }),
    );
}

fn can_start_more(instances_started: usize, config: &TreeRunConfig) -> bool {
    config
        .max_instances
        .map(|max| instances_started < max)
        .unwrap_or(true)
}

fn start_queued_ca_instances(
    repo_runtime: &dyn crate::scheduler::repo_runtime::RepoSyncRuntime,
    ca_queue: &mut VecDeque<QueuedCaInstance>,
    ready_queue: &mut VecDeque<ReadyCaInstance>,
    ca_waiting_repo_by_identity: &mut HashMap<RepoIdentity, Vec<QueuedCaInstance>>,
    finished: &mut Vec<FinishedPublicationPoint>,
    traversal_guard: &mut TraversalGuard,
    traversal_warnings: &mut Vec<(u64, Warning)>,
    instances_started: &mut usize,
    config: &TreeRunConfig,
) {
    while can_start_more(*instances_started, config) {
        let Some(node) = ca_queue.pop_front() else {
            break;
        };
        if !ca_depth_is_allowed(config, node.handle.depth) {
            continue;
        }
        let decision = traversal_guard.admit_start(node.id, &node.handle);
        if decision != AdmitDecision::Admit {
            traversal_warnings.extend(
                decision
                    .warning(&node.handle.manifest_rsync_uri)
                    .map(|warning| (node.id, warning)),
            );
            continue;
        }
        *instances_started += 1;
        if node.handle.is_cache_only() {
            ready_queue.push_back(ReadyCaInstance {
                node,
                ready_enqueued_at: Instant::now(),
                repo_outcome: RepoSyncRuntimeOutcome {
                    repo_sync_ok: false,
                    repo_sync_err: None,
                    repo_sync_source: Some("cache".into()),
                    repo_sync_phase: Some("cache_only".into()),
                    repo_sync_duration_ms: 0,
                    warnings: Vec::new(),
                },
            });
            continue;
        }
        match repo_runtime.request_publication_point_repo(&node.handle, 0) {
            Ok(RepoSyncRequestStatus::Ready { mut outcome, .. }) => {
                // Ready here means this CA is reusing repo work that has already completed
                // (often due to child request scheduling). Do not add the transport duration
                // again.
                outcome.repo_sync_duration_ms = 0;
                ready_queue.push_back(ReadyCaInstance {
                    node,
                    repo_outcome: outcome,
                    ready_enqueued_at: Instant::now(),
                });
            }
            Ok(RepoSyncRequestStatus::Pending { identity, .. }) => {
                ca_waiting_repo_by_identity
                    .entry(identity)
                    .or_default()
                    .push(node);
            }
            Err(err) => {
                finished.push(FinishedPublicationPoint {
                    node: FinishedPublicationPointNode::from_queued(node),
                    result: FinishedPublicationPointResult::Err(err),
                });
            }
        }
    }
}

fn compute_ready_publication_point_stage(
    runner: &Rpkiv1PublicationPointRunner<'_>,
    ready: ReadyCaInstance,
    ready_queue_len_after_pop: usize,
) -> (StageOutcome, ReadyStageMetrics) {
    let publication_point_started = Instant::now();
    let ready_queue_wait_ms = publication_point_started
        .saturating_duration_since(ready.ready_enqueued_at)
        .as_millis() as u64;
    let mut metrics = ReadyStageMetrics {
        ready_count: 1,
        manifest_rsync_uri: Some(ready.node.handle.manifest_rsync_uri.clone()),
        publication_point_rsync_uri: Some(ready.node.handle.publication_point_rsync_uri.clone()),
        ready_queue_wait_ms,
        ready_queue_len_after_pop,
        ..ReadyStageMetrics::default()
    };
    if ready.node.handle.is_cache_only() {
        return (
            StageOutcome::FreshError(Box::new(FreshErrorOutcome {
                ready,
                publication_point_started,
            })),
            metrics,
        );
    }
    let mut warnings = ready.repo_outcome.warnings.clone();
    let repo_outcome = ready.repo_outcome.clone();
    let stage_fresh_started = Instant::now();
    let stage = runner.stage_fresh_publication_point_after_repo_ready(
        &ready.node.handle,
        repo_outcome.repo_sync_ok,
        repo_outcome.repo_sync_err.as_deref(),
    );
    metrics.stage_fresh_ms = elapsed_ms(stage_fresh_started);

    let fresh_stage = match stage {
        Ok(stage) => stage,
        Err(err) => {
            if metrics.stage_fresh_ms >= crate::logging::progress::stage_fresh_slow_threshold_ms() {
                crate::logging::progress::emit!(
                    "phase2_stage_fresh_slow",
                    serde_json::json!({
                        "manifest_rsync_uri": ready.node.handle.manifest_rsync_uri.as_str(),
                        "publication_point_rsync_uri": ready.node.handle.publication_point_rsync_uri.as_str(),
                        "status": "error",
                        "error": err.error.to_string(),
                        "stage_fresh_ms": metrics.stage_fresh_ms,
                        "snapshot_prepare_ms": err.snapshot_prepare_ms,
                        "repo_sync_source": repo_outcome.repo_sync_source.as_deref(),
                        "repo_sync_phase": repo_outcome.repo_sync_phase.as_deref(),
                        "repo_sync_duration_ms": repo_outcome.repo_sync_duration_ms,
                    }),
                );
            }
            // The blocking `run_publication_point` fallback stays on the control
            // thread; it is executed by the apply phase for this outcome.
            return (
                StageOutcome::FreshError(Box::new(FreshErrorOutcome {
                    ready,
                    publication_point_started,
                })),
                metrics,
            );
        }
    };
    metrics.snapshot_prepare_ms = fresh_stage.snapshot_prepare_ms;
    metrics.snapshot_current_index_lock_ms =
        fresh_stage.snapshot_prepare_timing.current_index_lock_ms;
    metrics.snapshot_manifest_load_ms = fresh_stage.snapshot_prepare_timing.manifest_load_ms;
    metrics.snapshot_manifest_index_lookup_ms =
        fresh_stage.snapshot_prepare_timing.manifest_index_lookup_ms;
    metrics.snapshot_manifest_blob_load_ms =
        fresh_stage.snapshot_prepare_timing.manifest_blob_load_ms;
    metrics.snapshot_manifest_decode_ms = fresh_stage.snapshot_prepare_timing.manifest_decode_ms;
    metrics.snapshot_anti_rollback_ms = fresh_stage.snapshot_prepare_timing.anti_rollback_guard_ms;
    metrics.anti_rollback_meta_hit_count =
        fresh_stage.snapshot_prepare_timing.anti_rollback_meta_hit as usize;
    metrics.anti_rollback_meta_miss_count =
        fresh_stage.snapshot_prepare_timing.anti_rollback_meta_miss as usize;
    metrics.snapshot_manifest_entries_ms = fresh_stage.snapshot_prepare_timing.manifest_entries_ms;
    metrics.snapshot_pack_files_ms = fresh_stage.snapshot_prepare_timing.pack_files_ms;
    metrics.snapshot_pack_files_index_lookup_ms = fresh_stage
        .snapshot_prepare_timing
        .pack_files_index_lookup_ms;
    metrics.snapshot_pack_files_blob_load_ms =
        fresh_stage.snapshot_prepare_timing.pack_files_blob_load_ms;
    metrics.snapshot_ee_path_validate_ms = fresh_stage.snapshot_prepare_timing.ee_path_validate_ms;
    metrics.snapshot_manifest_file_count = fresh_stage.snapshot_prepare_timing.manifest_file_count;
    metrics.child_discovery_ms = fresh_stage.child_discovery_ms;
    if metrics.stage_fresh_ms >= crate::logging::progress::stage_fresh_slow_threshold_ms() {
        crate::logging::progress::emit!(
            "phase2_stage_fresh_slow",
            serde_json::json!({
                "manifest_rsync_uri": ready.node.handle.manifest_rsync_uri.as_str(),
                "publication_point_rsync_uri": ready.node.handle.publication_point_rsync_uri.as_str(),
                "status": "ok",
                "stage_fresh_ms": metrics.stage_fresh_ms,
                "snapshot_prepare_ms": fresh_stage.snapshot_prepare_ms,
                "snapshot_current_index_lock_ms": fresh_stage.snapshot_prepare_timing.current_index_lock_ms,
                "snapshot_manifest_load_ms": fresh_stage.snapshot_prepare_timing.manifest_load_ms,
                "snapshot_manifest_index_lookup_ms": fresh_stage.snapshot_prepare_timing.manifest_index_lookup_ms,
                "snapshot_manifest_blob_load_ms": fresh_stage.snapshot_prepare_timing.manifest_blob_load_ms,
                "snapshot_manifest_decode_ms": fresh_stage.snapshot_prepare_timing.manifest_decode_ms,
                "snapshot_anti_rollback_ms": fresh_stage.snapshot_prepare_timing.anti_rollback_guard_ms,
                "anti_rollback_meta_hit": fresh_stage.snapshot_prepare_timing.anti_rollback_meta_hit,
                "anti_rollback_meta_miss": fresh_stage.snapshot_prepare_timing.anti_rollback_meta_miss,
                "snapshot_manifest_entries_ms": fresh_stage.snapshot_prepare_timing.manifest_entries_ms,
                "snapshot_pack_files_ms": fresh_stage.snapshot_prepare_timing.pack_files_ms,
                "snapshot_pack_files_index_lookup_ms": fresh_stage.snapshot_prepare_timing.pack_files_index_lookup_ms,
                "snapshot_pack_files_blob_load_ms": fresh_stage.snapshot_prepare_timing.pack_files_blob_load_ms,
                "snapshot_ee_path_validate_ms": fresh_stage.snapshot_prepare_timing.ee_path_validate_ms,
                "snapshot_manifest_file_count": fresh_stage.snapshot_prepare_timing.manifest_file_count,
                "child_discovery_ms": fresh_stage.child_discovery_ms,
                "child_count": fresh_stage.discovered_children.len(),
                "repo_sync_source": repo_outcome.repo_sync_source.as_deref(),
                "repo_sync_phase": repo_outcome.repo_sync_phase.as_deref(),
                "repo_sync_duration_ms": repo_outcome.repo_sync_duration_ms,
            }),
        );
    }
    warnings.extend(fresh_stage.warnings.clone());

    metrics.discovered_children = fresh_stage.discovered_children.len();

    let prepare_started = Instant::now();
    let ta_constraints = runner
        .policy
        .ta_constraints
        .shared_for_tal(&ready.node.handle.tal_id);
    if ta_constraints.is_some()
        && let Some(timing) = runner.timing.as_ref()
    {
        timing.record_count("ta_constraints_parallel_publication_points", 1);
    }
    match prepare_publication_point_for_parallel_roa_and_ta_constraints(
        ready.node.id,
        &fresh_stage.fresh_point,
        runner.policy,
        fresh_stage.issuer_ca_der.as_ref(),
        ready.node.handle.ca_certificate_rsync_uri.as_deref(),
        ready.node.handle.effective_ip_resources.as_ref(),
        ready.node.handle.effective_as_resources.as_ref(),
        runner.validation_time,
        ta_constraints,
    ) {
        ParallelObjectsPrepare::Complete(mut objects) => {
            metrics.prepare_ms = elapsed_ms(prepare_started);
            runner.record_publication_point_step_ms(
                &ready.node.handle.manifest_rsync_uri,
                "fresh_objects_prepare",
                metrics.prepare_ms,
            );
            metrics.complete_count = 1;
            metrics.roa_tasks = objects.stats.roa_total;
            metrics.aspa_objects = objects.stats.aspa_total;
            if objects.stats.publication_point_dropped {
                metrics.discovered_children = 0;
            } else {
                objects
                    .router_keys
                    .extend(fresh_stage.discovered_router_keys.clone());
            }
            (
                StageOutcome::Complete(Box::new(CompleteOutcome {
                    ready,
                    publication_point_started,
                    fresh_stage,
                    warnings,
                    objects,
                })),
                metrics,
            )
        }
        ParallelObjectsPrepare::Staged(objects_stage) => {
            metrics.prepare_ms = elapsed_ms(prepare_started);
            runner.record_publication_point_step_ms(
                &ready.node.handle.manifest_rsync_uri,
                "fresh_objects_prepare",
                metrics.prepare_ms,
            );
            metrics.staged_count = 1;
            metrics.locked_files = objects_stage.locked_file_count();
            metrics.aspa_objects = objects_stage.aspa_task_count();
            let task_count = objects_stage.roa_task_count();
            metrics.roa_tasks = task_count;
            let outcome = StagedOutcome {
                ready,
                publication_point_started,
                fresh_stage,
                warnings,
                objects_stage,
            };
            if task_count == 0 {
                metrics.zero_task_count = 1;
                (StageOutcome::ZeroTask(Box::new(outcome)), metrics)
            } else {
                (StageOutcome::Fresh(Box::new(outcome)), metrics)
            }
        }
    }
}

fn apply_ready_publication_point_stage(
    runner: &Rpkiv1PublicationPointRunner<'_>,
    next_id: &mut u64,
    ca_queue: &mut VecDeque<QueuedCaInstance>,
    pending_roa_dispatch: &mut VecDeque<OwnedRoaTask>,
    inflight_publication_points: &mut HashMap<u64, InflightPublicationPoint>,
    pending_finalization: &mut VecDeque<FinalizeTask>,
    finished: &mut Vec<FinishedPublicationPoint>,
    traversal_guard: &mut TraversalGuard,
    traversal_warnings: &mut Vec<(u64, Warning)>,
    outcome: StageOutcome,
    mut metrics: ReadyStageMetrics,
    config: &TreeRunConfig,
    compact_audit: bool,
) -> ReadyStageMetrics {
    match outcome {
        StageOutcome::FreshError(outcome) => {
            let FreshErrorOutcome {
                ready,
                publication_point_started,
            } = *outcome;
            let repo_outcome = ready.repo_outcome.clone();
            metrics.fallback_count = 1;
            let fallback_started = Instant::now();
            let fallback = runner.run_publication_point(&ready.node.handle);
            metrics.fallback_full_run_ms = elapsed_ms(fallback_started);
            if let Ok(result) = fallback.as_ref() {
                metrics.discovered_children = result.discovered_children.len();
                let child_enqueue_started = Instant::now();
                enqueue_discovered_children(
                    next_id,
                    ca_queue,
                    &ready.node,
                    config,
                    traversal_guard,
                    traversal_warnings,
                    result.discovered_children.clone(),
                );
                metrics.child_enqueue_ms = elapsed_ms(child_enqueue_started);
            }
            finished.push(FinishedPublicationPoint {
                node: FinishedPublicationPointNode::from_queued(ready.node),
                result: compact_phase2_finished_result_result(fallback, compact_audit),
            });
            metrics.total_ms = elapsed_ms(publication_point_started);
            emit_ready_publication_point_control_slow(
                metrics.manifest_rsync_uri.as_deref().unwrap_or_default(),
                metrics
                    .publication_point_rsync_uri
                    .as_deref()
                    .unwrap_or_default(),
                &repo_outcome,
                &metrics,
                "fallback",
                true,
            );
            metrics
        }
        StageOutcome::Complete(outcome) => {
            let CompleteOutcome {
                ready,
                publication_point_started,
                fresh_stage,
                warnings,
                objects,
            } = *outcome;
            let repo_outcome = ready.repo_outcome.clone();
            if !objects.stats.publication_point_dropped {
                let child_enqueue_started = Instant::now();
                enqueue_discovered_children(
                    next_id,
                    ca_queue,
                    &ready.node,
                    config,
                    traversal_guard,
                    traversal_warnings,
                    fresh_stage.discovered_children.clone(),
                );
                metrics.child_enqueue_ms = elapsed_ms(child_enqueue_started);
            }
            // The finalize no longer runs synchronously here: the publication
            // point is queued for the shared finalize worker through the same
            // pending_finalization path (queue capacity backpressure and
            // finalize_inflight accounting included) as zero-task staging. The
            // per-publication-point total timing is recorded by the finalize
            // worker, exactly like the zero-task and staged paths.
            let direct_finalize_started = Instant::now();
            pending_finalization.push_back(FinalizeTask {
                state: InflightPublicationPoint {
                    node: ready.node,
                    fresh_stage,
                    objects_prepare: ParallelObjectsPrepare::Complete(objects),
                    repo_outcome: repo_outcome.clone(),
                    warnings,
                    started_at: publication_point_started,
                    objects_started_at: Instant::now(),
                    task_count: 0,
                    tasks_submitted: 0,
                    first_task_submitted_at: None,
                    last_task_submitted_at: None,
                    first_result_at: None,
                    last_result_at: None,
                    worker_ms_total: 0,
                    worker_ms_max: 0,
                    queue_wait_ms_total: 0,
                    queue_wait_ms_max: 0,
                    finalize_enqueued_at: Some(Instant::now()),
                    results: Vec::new(),
                },
            });
            metrics.direct_finalize_ms = elapsed_ms(direct_finalize_started);
            runner.record_publication_point_step_ms(
                &metrics.manifest_rsync_uri.clone().unwrap_or_default(),
                "fresh_direct_finalize",
                metrics.direct_finalize_ms,
            );
            metrics.total_ms = elapsed_ms(publication_point_started);
            emit_ready_publication_point_control_slow(
                metrics.manifest_rsync_uri.as_deref().unwrap_or_default(),
                metrics
                    .publication_point_rsync_uri
                    .as_deref()
                    .unwrap_or_default(),
                &repo_outcome,
                &metrics,
                "complete",
                false,
            );
            metrics
        }
        StageOutcome::ZeroTask(outcome) => {
            let StagedOutcome {
                ready,
                publication_point_started,
                fresh_stage,
                warnings,
                objects_stage,
            } = *outcome;
            let repo_outcome = ready.repo_outcome.clone();
            let child_enqueue_started = Instant::now();
            enqueue_discovered_children(
                next_id,
                ca_queue,
                &ready.node,
                config,
                traversal_guard,
                traversal_warnings,
                fresh_stage.discovered_children.clone(),
            );
            metrics.child_enqueue_ms = elapsed_ms(child_enqueue_started);
            let build_tasks_started = Instant::now();
            objects_stage.append_roa_tasks_to(pending_roa_dispatch);
            metrics.build_roa_tasks_ms = elapsed_ms(build_tasks_started);
            runner.record_publication_point_step_ms(
                &ready.node.handle.manifest_rsync_uri,
                "fresh_build_roa_tasks",
                metrics.build_roa_tasks_ms,
            );
            let task_count = objects_stage.roa_task_count();
            pending_finalization.push_back(FinalizeTask {
                state: InflightPublicationPoint {
                    node: ready.node,
                    fresh_stage,
                    objects_prepare: ParallelObjectsPrepare::Staged(objects_stage),
                    repo_outcome: repo_outcome.clone(),
                    warnings,
                    started_at: publication_point_started,
                    objects_started_at: Instant::now(),
                    task_count,
                    tasks_submitted: 0,
                    first_task_submitted_at: None,
                    last_task_submitted_at: None,
                    first_result_at: None,
                    last_result_at: None,
                    worker_ms_total: 0,
                    worker_ms_max: 0,
                    queue_wait_ms_total: 0,
                    queue_wait_ms_max: 0,
                    finalize_enqueued_at: Some(Instant::now()),
                    results: Vec::new(),
                },
            });
            metrics.total_ms = elapsed_ms(publication_point_started);
            emit_ready_publication_point_control_slow(
                metrics.manifest_rsync_uri.as_deref().unwrap_or_default(),
                metrics
                    .publication_point_rsync_uri
                    .as_deref()
                    .unwrap_or_default(),
                &repo_outcome,
                &metrics,
                "zero_task",
                false,
            );
            metrics
        }
        StageOutcome::Fresh(outcome) => {
            let StagedOutcome {
                ready,
                publication_point_started,
                fresh_stage,
                warnings,
                objects_stage,
            } = *outcome;
            let repo_outcome = ready.repo_outcome.clone();
            let child_enqueue_started = Instant::now();
            enqueue_discovered_children(
                next_id,
                ca_queue,
                &ready.node,
                config,
                traversal_guard,
                traversal_warnings,
                fresh_stage.discovered_children.clone(),
            );
            metrics.child_enqueue_ms = elapsed_ms(child_enqueue_started);
            let build_tasks_started = Instant::now();
            objects_stage.append_roa_tasks_to(pending_roa_dispatch);
            metrics.build_roa_tasks_ms = elapsed_ms(build_tasks_started);
            runner.record_publication_point_step_ms(
                &ready.node.handle.manifest_rsync_uri,
                "fresh_build_roa_tasks",
                metrics.build_roa_tasks_ms,
            );
            let task_count = objects_stage.roa_task_count();
            inflight_publication_points.insert(
                ready.node.id,
                InflightPublicationPoint {
                    node: ready.node,
                    fresh_stage,
                    objects_prepare: ParallelObjectsPrepare::Staged(objects_stage),
                    repo_outcome: repo_outcome.clone(),
                    warnings,
                    started_at: publication_point_started,
                    objects_started_at: Instant::now(),
                    task_count,
                    tasks_submitted: 0,
                    first_task_submitted_at: None,
                    last_task_submitted_at: None,
                    first_result_at: None,
                    last_result_at: None,
                    worker_ms_total: 0,
                    worker_ms_max: 0,
                    queue_wait_ms_total: 0,
                    queue_wait_ms_max: 0,
                    finalize_enqueued_at: None,
                    results: Vec::with_capacity(task_count),
                },
            );
            metrics.total_ms = elapsed_ms(publication_point_started);
            emit_ready_publication_point_control_slow(
                metrics.manifest_rsync_uri.as_deref().unwrap_or_default(),
                metrics
                    .publication_point_rsync_uri
                    .as_deref()
                    .unwrap_or_default(),
                &repo_outcome,
                &metrics,
                "staged",
                false,
            );
            metrics
        }
    }
}

fn emit_ready_publication_point_control_slow(
    manifest_rsync_uri: &str,
    publication_point_rsync_uri: &str,
    repo_outcome: &RepoSyncRuntimeOutcome,
    metrics: &ReadyStageMetrics,
    status: &str,
    force_error_path: bool,
) {
    let threshold_ms = crate::logging::progress::pp_control_slow_threshold_ms();
    if !force_error_path && metrics.total_ms < threshold_ms {
        return;
    }
    crate::logging::progress::emit!(
        "phase2_ready_publication_point_control_slow",
        serde_json::json!({
            "manifest_rsync_uri": manifest_rsync_uri,
            "publication_point_rsync_uri": publication_point_rsync_uri,
            "status": status,
            "repo_sync_source": repo_outcome.repo_sync_source.as_deref(),
            "repo_sync_phase": repo_outcome.repo_sync_phase.as_deref(),
            "repo_sync_duration_ms": repo_outcome.repo_sync_duration_ms,
            "repo_sync_ok": repo_outcome.repo_sync_ok,
            "repo_sync_err": repo_outcome.repo_sync_err.as_deref(),
            "ready_queue_wait_ms": metrics.ready_queue_wait_ms,
            "ready_queue_len_after_pop": metrics.ready_queue_len_after_pop,
            "stage_fresh_ms": metrics.stage_fresh_ms,
            "child_discovery_ms": metrics.child_discovery_ms,
            "child_enqueue_ms": metrics.child_enqueue_ms,
            "discovered_children": metrics.discovered_children,
            "roa_presence_scan_ms": metrics.roa_presence_scan_ms,
            "prepare_ms": metrics.prepare_ms,
            "build_roa_tasks_ms": metrics.build_roa_tasks_ms,
            "direct_finalize_ms": metrics.direct_finalize_ms,
            "fallback_full_run_ms": metrics.fallback_full_run_ms,
            "locked_files": metrics.locked_files,
            "roa_tasks": metrics.roa_tasks,
            "aspa_objects": metrics.aspa_objects,
            "complete_count": metrics.complete_count,
            "staged_count": metrics.staged_count,
            "zero_task_count": metrics.zero_task_count,
            "fallback_count": metrics.fallback_count,
            "total_ms": metrics.total_ms,
            "slow_threshold_ms": threshold_ms,
        }),
    );
    crate::logging::progress::emit!(
        "phase2_ready_publication_point_control_snapshot_breakdown",
        serde_json::json!({
            "manifest_rsync_uri": manifest_rsync_uri,
            "publication_point_rsync_uri": publication_point_rsync_uri,
            "status": status,
            "snapshot_prepare_ms": metrics.snapshot_prepare_ms,
            "snapshot_current_index_lock_ms": metrics.snapshot_current_index_lock_ms,
            "snapshot_manifest_load_ms": metrics.snapshot_manifest_load_ms,
            "snapshot_manifest_index_lookup_ms": metrics.snapshot_manifest_index_lookup_ms,
            "snapshot_manifest_blob_load_ms": metrics.snapshot_manifest_blob_load_ms,
            "snapshot_manifest_decode_ms": metrics.snapshot_manifest_decode_ms,
            "snapshot_anti_rollback_ms": metrics.snapshot_anti_rollback_ms,
            "anti_rollback_meta_hit_count": metrics.anti_rollback_meta_hit_count,
            "anti_rollback_meta_miss_count": metrics.anti_rollback_meta_miss_count,
            "snapshot_manifest_entries_ms": metrics.snapshot_manifest_entries_ms,
            "snapshot_pack_files_ms": metrics.snapshot_pack_files_ms,
            "snapshot_pack_files_index_lookup_ms": metrics.snapshot_pack_files_index_lookup_ms,
            "snapshot_pack_files_blob_load_ms": metrics.snapshot_pack_files_blob_load_ms,
            "snapshot_ee_path_validate_ms": metrics.snapshot_ee_path_validate_ms,
            "snapshot_manifest_file_count": metrics.snapshot_manifest_file_count,
            "total_ms": metrics.total_ms,
            "slow_threshold_ms": threshold_ms,
        }),
    );
}

fn enqueue_discovered_children(
    next_id: &mut u64,
    ca_queue: &mut VecDeque<QueuedCaInstance>,
    parent: &QueuedCaInstance,
    config: &TreeRunConfig,
    traversal_guard: &mut TraversalGuard,
    traversal_warnings: &mut Vec<(u64, Warning)>,
    children: Vec<DiscoveredChildCaInstance>,
) {
    let Some(child_depth) = next_allowed_ca_depth(config, parent.handle.depth) else {
        return;
    };

    let (children, fanout_warnings) =
        traversal_guard.filter_parent_children_fanout(&parent.handle.manifest_rsync_uri, children);
    traversal_warnings.extend(fanout_warnings.into_iter().map(|w| (parent.id, w)));
    for child in children {
        let mut handle = child.handle.with_depth(child_depth);
        handle.parent_manifest_rsync_uri = Some(parent.handle.manifest_rsync_uri.clone());
        traversal_guard.register_node(*next_id, Some(parent.id), &handle);
        ca_queue.push_back(QueuedCaInstance {
            id: *next_id,
            handle,
            parent_id: Some(parent.id),
            discovered_from: Some(child.discovered_from),
        });
        *next_id += 1;
    }
}

fn finalize_metrics_from_output(
    output: &FreshPublicationPointFinalizeOutput,
    reduce_ms: u64,
    finalize_ms: u64,
    finalize_queue_wait_ms: Option<u64>,
    finalize_worker_ms: u64,
    locked_files: usize,
) -> FinalizePublicationPointMetrics {
    FinalizePublicationPointMetrics {
        reduce_ms,
        finalize_ms,
        finalize_queue_wait_ms,
        finalize_worker_ms,
        snapshot_pack_ms: output.snapshot_pack_ms,
        ccr_projection_build_ms: output.ccr_projection_build_ms,
        ccr_append_ms: output.ccr_append_ms,
        audit_build_ms: output.audit_build_ms,
        locked_files,
        child_count: output.result.discovered_children.len(),
        warning_count: output.result.warnings.len(),
        vrp_count: output.result.objects.vrps.len(),
        vap_count: output.result.objects.aspas.len(),
        router_key_count: output.result.objects.router_keys.len(),
        audit_object_count: output.result.audit.objects.len(),
    }
}

fn emit_finalize_breakdown(
    event_name: &str,
    manifest_rsync_uri: &str,
    publication_point_rsync_uri: &str,
    metrics: &FinalizePublicationPointMetrics,
) {
    crate::logging::progress::emit!(
        event_name,
        serde_json::json!({
            "manifest_rsync_uri": manifest_rsync_uri,
            "publication_point_rsync_uri": publication_point_rsync_uri,
            "reduce_ms": metrics.reduce_ms,
            "finalize_ms": metrics.finalize_ms,
            "finalize_queue_wait_ms": metrics.finalize_queue_wait_ms,
            "finalize_worker_ms": metrics.finalize_worker_ms,
            "snapshot_pack_ms": metrics.snapshot_pack_ms,
            "ccr_projection_build_ms": metrics.ccr_projection_build_ms,
            "ccr_append_ms": metrics.ccr_append_ms,
            "audit_build_ms": metrics.audit_build_ms,
            "locked_files": metrics.locked_files,
            "child_count": metrics.child_count,
            "warning_count": metrics.warning_count,
            "vrp_count": metrics.vrp_count,
            "vap_count": metrics.vap_count,
            "router_key_count": metrics.router_key_count,
            "audit_object_count": metrics.audit_object_count,
        }),
    );
}
