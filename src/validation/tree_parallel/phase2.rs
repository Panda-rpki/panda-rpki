pub fn run_tree_parallel_phase2_audit_multi_root(
    roots: Vec<CaInstanceHandle>,
    runner: &Rpkiv1PublicationPointRunner<'_>,
    config: &TreeRunConfig,
) -> Result<TreeRunAuditOutput, TreeRunError> {
    if runner.policy.signed_object_failure_policy == SignedObjectFailurePolicy::DropPublicationPoint
    {
        return run_tree_serial_audit_multi_root(roots, runner, config);
    }

    let Some(repo_runtime) = runner.repo_sync_runtime.as_ref() else {
        return run_tree_serial_audit_multi_root(roots, runner, config);
    };
    if runner.parallel_roa_worker_pool.is_none() {
        return run_tree_serial_audit_multi_root(roots, runner, config);
    }

    let mut next_id: u64 = 0;
    let mut ca_queue: VecDeque<QueuedCaInstance> = VecDeque::new();
    let mut traversal_guard = TraversalGuard::new(config);
    let mut traversal_warnings = Vec::new();
    for root in roots {
        traversal_guard.register_node(next_id, None, &root);
        ca_queue.push_back(QueuedCaInstance {
            id: next_id,
            handle: root,
            parent_id: None,
            discovered_from: None,
        });
        next_id += 1;
    }

    let mut ca_waiting_repo_by_identity: HashMap<RepoIdentity, Vec<QueuedCaInstance>> =
        HashMap::new();
    let mut ready_queue: VecDeque<ReadyCaInstance> = VecDeque::new();
    let mut inflight_publication_points: HashMap<u64, InflightPublicationPoint> = HashMap::new();
    let mut pending_finalization: VecDeque<FinalizeTask> = VecDeque::new();
    let mut pending_roa_dispatch: VecDeque<OwnedRoaTask> = VecDeque::new();
    let mut finished: Vec<FinishedPublicationPoint> = Vec::new();
    let mut instances_started = 0usize;
    let phase2_config = runner.parallel_phase2_config.as_ref();
    let ready_batch_size = phase2_config
        .map(|cfg| cfg.ready_batch_size)
        .unwrap_or(256)
        .max(1);
    let ready_batch_wall_time_budget_ms = phase2_config
        .map(|cfg| cfg.ready_batch_wall_time_budget_ms)
        .unwrap_or(100)
        .max(1);
    let ready_batch_wall_time_budget = Duration::from_millis(ready_batch_wall_time_budget_ms);
    let object_result_drain_batch_size = phase2_config
        .map(|cfg| cfg.object_result_drain_batch_size)
        .unwrap_or(2048)
        .max(1);
    let publication_point_finalize_queue_capacity = phase2_config
        .map(|cfg| cfg.publication_point_finalize_queue_capacity)
        .unwrap_or(32768)
        .max(1);
    // Experimental ready-stage pool: `stage_workers == 0` keeps the inline
    // compute+apply staging path byte-for-byte; any positive value moves the
    // compute phase to a scoped worker pool.
    let stage_worker_count = phase2_config.map(|cfg| cfg.stage_workers).unwrap_or(0);
    let stage_queue_capacity = phase2_config
        .map(|cfg| cfg.worker_queue_capacity)
        .unwrap_or(256)
        .max(1);

    let (finalize_task_tx, finalize_task_rx) =
        mpsc::sync_channel::<FinalizeTask>(publication_point_finalize_queue_capacity);
    let (finalize_result_tx, finalize_result_rx) = mpsc::channel::<FinalizeWorkerResult>();
    let mut finalize_inflight = 0usize;

    std::thread::scope(|scope| {
        let finalize_worker = scope.spawn(move || {
            run_finalize_worker(
                runner,
                finalize_task_rx,
                finalize_result_tx,
                config.compact_audit,
            )
        });

        // The stage pool borrows the runner like the finalize worker does; it
        // lives inside this scope and is dropped before the scope joins.
        let mut stage_pool = if stage_worker_count > 0 {
            Some(
                ReadyStagePool::new(
                    scope,
                    stage_worker_count,
                    stage_queue_capacity,
                    ReadyStageTaskExecutor { runner },
                )
                .map_err(TreeRunError::Runner)?,
            )
        } else {
            None
        };
        // Submitted-but-not-yet-drained stage tasks. The drain loop collects
        // every available result each turn, so `staging_inflight == 0` also
        // implies the stage result channel is empty.
        let mut staging_inflight = 0usize;

        let run_result: Result<(), TreeRunError> = (|| {
            loop {
                let control_loop_started = Instant::now();
                // With the stage pool enabled the batch wall clock covers the
                // whole turn (turn-head drain + dispatch + apply); the inline
                // path keeps its historical start point at the ready batch.
                let turn_stage_started = Instant::now();
                let mut ready_batch_metrics = ReadyStageBatchMetrics::default();
                let mut stage_drain_metrics = StageDrainMetrics::default();
                drain_finalize_results_with_progress(
                    &finalize_result_rx,
                    &mut finished,
                    &mut finalize_inflight,
                    pending_finalization.len(),
                    pending_roa_dispatch.len(),
                    inflight_publication_points.len(),
                )?;
                flush_pending_roa_dispatch_with_progress(
                    runner,
                    &mut pending_roa_dispatch,
                    &mut inflight_publication_points,
                    &pending_finalization,
                )?;
                drain_object_results_with_progress(
                    runner,
                    &mut inflight_publication_points,
                    &mut pending_finalization,
                    pending_roa_dispatch.len(),
                    object_result_drain_batch_size,
                )?;
                if let Some(pool) = stage_pool.as_ref() {
                    drain_stage_results(
                        pool,
                        runner,
                        &mut next_id,
                        &mut ca_queue,
                        &mut pending_roa_dispatch,
                        &mut inflight_publication_points,
                        &mut pending_finalization,
                        &mut finished,
                        &mut traversal_guard,
                        &mut traversal_warnings,
                        &mut staging_inflight,
                        &mut ready_batch_metrics,
                        &mut stage_drain_metrics,
                        config,
                    )?;
                }
                submit_pending_finalization_with_progress(
                    &finalize_task_tx,
                    &mut pending_finalization,
                    &mut finalize_inflight,
                    publication_point_finalize_queue_capacity,
                    pending_roa_dispatch.len(),
                    inflight_publication_points.len(),
                )?;

                start_queued_ca_instances(
                    repo_runtime.as_ref(),
                    &mut ca_queue,
                    &mut ready_queue,
                    &mut ca_waiting_repo_by_identity,
                    &mut finished,
                    &mut traversal_guard,
                    &mut traversal_warnings,
                    &mut instances_started,
                    config,
                );

                crate::logging::observer::update(finished.len() as u64, || {
                    serde_json::json!({
                        "publication_points_completed": finished.len(),
                        "publication_points_started": instances_started,
                        "ca_queue": ca_queue.len(), "ready_queue": ready_queue.len(),
                        "waiting_repository_identities": ca_waiting_repo_by_identity.len(),
                        "publication_points_inflight": inflight_publication_points.len(),
                        "pending_object_dispatch": pending_roa_dispatch.len(),
                        "pending_finalization": pending_finalization.len(),
                        "finalization_inflight": finalize_inflight,
                        "staging_inflight": staging_inflight,
                    })
                });
                let repo_poll_timeout = event_poll_timeout(
                    &ca_queue,
                    &ready_queue,
                    &pending_roa_dispatch,
                    &inflight_publication_points,
                    &pending_finalization,
                    finalize_inflight,
                    staging_inflight,
                    instances_started,
                    config,
                );
                let repo_metrics = drain_repo_events(
                    repo_runtime.as_ref(),
                    &mut ca_waiting_repo_by_identity,
                    &mut ready_queue,
                    repo_poll_timeout,
                )?;
                if repo_metrics.event_count > 0 {
                    crate::logging::progress::emit!(
                        "phase2_repo_events_drain",
                        serde_json::json!({
                            "event_count": repo_metrics.event_count,
                            "completions": repo_metrics.completions,
                            "ready_enqueued": repo_metrics.ready_enqueued,
                            "duration_ms": repo_metrics.duration_ms,
                            "ready_queue_len": ready_queue.len(),
                            "ca_waiting_repo_identities": ca_waiting_repo_by_identity.len(),
                        }),
                    );
                }

                let ready_batch_started = Instant::now();
                let mut ready_time_budget_exhausted = false;
                let mut stage_dispatch_metrics = StageDispatchMetrics::default();
                if let Some(pool) = stage_pool.as_mut() {
                    // Pool path: the ready batch becomes a dispatch loop that
                    // submits compute tasks and applies whatever results are
                    // already available; backpressure requeues for next turn.
                    stage_dispatch_metrics = submit_ready_batch_to_stage_pool(
                        pool,
                        &mut ready_queue,
                        &mut staging_inflight,
                        ready_batch_size,
                        ready_batch_wall_time_budget,
                    )?;
                    ready_time_budget_exhausted = stage_dispatch_metrics.queue_full
                        || (!ready_queue.is_empty()
                            && ready_batch_started.elapsed() >= ready_batch_wall_time_budget);
                    drain_stage_results(
                        pool,
                        runner,
                        &mut next_id,
                        &mut ca_queue,
                        &mut pending_roa_dispatch,
                        &mut inflight_publication_points,
                        &mut pending_finalization,
                        &mut finished,
                        &mut traversal_guard,
                        &mut traversal_warnings,
                        &mut staging_inflight,
                        &mut ready_batch_metrics,
                        &mut stage_drain_metrics,
                        config,
                    )?;
                } else {
                    while ready_batch_metrics.ready_count < ready_batch_size {
                        let Some(ready) = ready_queue.pop_front() else {
                            break;
                        };
                        let ready_queue_len_after_pop = ready_queue.len();
                        let (outcome, metrics) = compute_ready_publication_point_stage(
                            runner,
                            ready,
                            ready_queue_len_after_pop,
                        );
                        let metrics = apply_ready_publication_point_stage(
                            runner,
                            &mut next_id,
                            &mut ca_queue,
                            &mut pending_roa_dispatch,
                            &mut inflight_publication_points,
                            &mut pending_finalization,
                            &mut finished,
                            &mut traversal_guard,
                            &mut traversal_warnings,
                            outcome,
                            metrics,
                            config,
                            config.compact_audit,
                        );
                        ready_batch_metrics.record(metrics);
                        if ready_batch_metrics.ready_count > 0
                            && ready_batch_started.elapsed() >= ready_batch_wall_time_budget
                        {
                            ready_time_budget_exhausted = !ready_queue.is_empty();
                            break;
                        }
                    }
                }
                if ready_batch_metrics.ready_count > 0 {
                    ready_batch_metrics.total_ms = if stage_pool.is_some() {
                        elapsed_ms(turn_stage_started)
                    } else {
                        elapsed_ms(ready_batch_started)
                    };
                    let ready_count_budget_exhausted = ready_batch_metrics.ready_count
                        >= ready_batch_size
                        && !ready_queue.is_empty();
                    ready_time_budget_exhausted = ready_time_budget_exhausted
                        || (!ready_queue.is_empty()
                            && ready_batch_metrics.total_ms >= ready_batch_wall_time_budget_ms);
                    emit_ready_queue_batch_progress(
                        &ready_batch_metrics,
                        ready_batch_size,
                        ready_batch_wall_time_budget_ms,
                        ready_queue.len(),
                        ready_count_budget_exhausted,
                        ready_time_budget_exhausted,
                        ca_queue.len(),
                        pending_roa_dispatch.len(),
                        inflight_publication_points.len(),
                        pending_finalization.len(),
                        finalize_inflight,
                    );
                    crate::logging::progress::emit!(
                        "phase2_ready_queue_stage_fresh_breakdown",
                        serde_json::json!({
                            "ready_count": ready_batch_metrics.ready_count,
                            "stage_fresh_ms_total": ready_batch_metrics.stage_fresh_ms_total,
                            "stage_fresh_ms_max": ready_batch_metrics.stage_fresh_ms_max,
                            "stage_fresh_ms_max_manifest_rsync_uri": ready_batch_metrics.stage_fresh_ms_max_manifest_rsync_uri,
                            "stage_fresh_ms_max_publication_point_rsync_uri": ready_batch_metrics.stage_fresh_ms_max_publication_point_rsync_uri,
                            "snapshot_prepare_ms_total": ready_batch_metrics.snapshot_prepare_ms_total,
                            "snapshot_prepare_ms_max": ready_batch_metrics.snapshot_prepare_ms_max,
                            "snapshot_current_index_lock_ms_total": ready_batch_metrics.snapshot_current_index_lock_ms_total,
                            "snapshot_current_index_lock_ms_max": ready_batch_metrics.snapshot_current_index_lock_ms_max,
                            "snapshot_manifest_load_ms_total": ready_batch_metrics.snapshot_manifest_load_ms_total,
                            "snapshot_manifest_load_ms_max": ready_batch_metrics.snapshot_manifest_load_ms_max,
                            "snapshot_manifest_index_lookup_ms_total": ready_batch_metrics.snapshot_manifest_index_lookup_ms_total,
                            "snapshot_manifest_index_lookup_ms_max": ready_batch_metrics.snapshot_manifest_index_lookup_ms_max,
                            "snapshot_manifest_blob_load_ms_total": ready_batch_metrics.snapshot_manifest_blob_load_ms_total,
                            "snapshot_manifest_blob_load_ms_max": ready_batch_metrics.snapshot_manifest_blob_load_ms_max,
                            "snapshot_manifest_decode_ms_total": ready_batch_metrics.snapshot_manifest_decode_ms_total,
                            "snapshot_manifest_decode_ms_max": ready_batch_metrics.snapshot_manifest_decode_ms_max,
                            "snapshot_anti_rollback_ms_total": ready_batch_metrics.snapshot_anti_rollback_ms_total,
                            "snapshot_anti_rollback_ms_max": ready_batch_metrics.snapshot_anti_rollback_ms_max,
                            "anti_rollback_meta_hit_count": ready_batch_metrics.anti_rollback_meta_hit_count,
                            "anti_rollback_meta_miss_count": ready_batch_metrics.anti_rollback_meta_miss_count,
                            "snapshot_manifest_entries_ms_total": ready_batch_metrics.snapshot_manifest_entries_ms_total,
                            "snapshot_manifest_entries_ms_max": ready_batch_metrics.snapshot_manifest_entries_ms_max,
                            "snapshot_pack_files_ms_total": ready_batch_metrics.snapshot_pack_files_ms_total,
                            "snapshot_pack_files_ms_max": ready_batch_metrics.snapshot_pack_files_ms_max,
                            "snapshot_pack_files_index_lookup_ms_total": ready_batch_metrics.snapshot_pack_files_index_lookup_ms_total,
                            "snapshot_pack_files_index_lookup_ms_max": ready_batch_metrics.snapshot_pack_files_index_lookup_ms_max,
                            "snapshot_pack_files_blob_load_ms_total": ready_batch_metrics.snapshot_pack_files_blob_load_ms_total,
                            "snapshot_pack_files_blob_load_ms_max": ready_batch_metrics.snapshot_pack_files_blob_load_ms_max,
                            "snapshot_ee_path_validate_ms_total": ready_batch_metrics.snapshot_ee_path_validate_ms_total,
                            "snapshot_ee_path_validate_ms_max": ready_batch_metrics.snapshot_ee_path_validate_ms_max,
                            "snapshot_manifest_file_count_total": ready_batch_metrics.snapshot_manifest_file_count_total,
                            "snapshot_manifest_file_count_max": ready_batch_metrics.snapshot_manifest_file_count_max,
                            "child_discovery_ms_total": ready_batch_metrics.child_discovery_ms_total,
                            "child_discovery_ms_max": ready_batch_metrics.child_discovery_ms_max,
                            "batch_duration_ms": ready_batch_metrics.total_ms,
                        }),
                    );
                }
                if stage_pool.is_some()
                    && (stage_dispatch_metrics.submitted > 0
                        || stage_drain_metrics.results_drained > 0
                        || stage_dispatch_metrics.queue_full)
                {
                    crate::logging::progress::emit!(
                        "phase2_stage_pool_stats",
                        serde_json::json!({
                            "stage_workers": stage_worker_count,
                            "submitted": stage_dispatch_metrics.submitted,
                            "results_drained": stage_drain_metrics.results_drained,
                            "queue_full": stage_dispatch_metrics.queue_full,
                            "staging_inflight": staging_inflight,
                            "ready_queue_len": ready_queue.len(),
                            "queue_wait_ms_total": stage_drain_metrics.queue_wait_ms_total,
                            "queue_wait_ms_max": stage_drain_metrics.queue_wait_ms_max,
                            "worker_ms_total": stage_drain_metrics.worker_ms_total,
                            "worker_ms_max": stage_drain_metrics.worker_ms_max,
                            "dispatch_duration_ms": stage_dispatch_metrics.duration_ms,
                            "drain_duration_ms": stage_drain_metrics.duration_ms,
                        }),
                    );
                }

                flush_pending_roa_dispatch_with_progress(
                    runner,
                    &mut pending_roa_dispatch,
                    &mut inflight_publication_points,
                    &pending_finalization,
                )?;
                drain_object_results_with_progress(
                    runner,
                    &mut inflight_publication_points,
                    &mut pending_finalization,
                    pending_roa_dispatch.len(),
                    object_result_drain_batch_size,
                )?;
                submit_pending_finalization_with_progress(
                    &finalize_task_tx,
                    &mut pending_finalization,
                    &mut finalize_inflight,
                    publication_point_finalize_queue_capacity,
                    pending_roa_dispatch.len(),
                    inflight_publication_points.len(),
                )?;
                drain_finalize_results_with_progress(
                    &finalize_result_rx,
                    &mut finished,
                    &mut finalize_inflight,
                    pending_finalization.len(),
                    pending_roa_dispatch.len(),
                    inflight_publication_points.len(),
                )?;

                emit_control_loop_slow(
                    elapsed_ms(control_loop_started),
                    repo_poll_timeout,
                    &repo_metrics,
                    &ready_batch_metrics,
                    ca_queue.len(),
                    ready_queue.len(),
                    ca_waiting_repo_by_identity.len(),
                    pending_roa_dispatch.len(),
                    inflight_publication_points.len(),
                    pending_finalization.len(),
                    finalize_inflight,
                );

                if is_complete(
                    &ca_queue,
                    &ready_queue,
                    &ca_waiting_repo_by_identity,
                    &pending_roa_dispatch,
                    &inflight_publication_points,
                    &pending_finalization,
                    finalize_inflight,
                    staging_inflight,
                    instances_started,
                    config,
                ) {
                    break;
                }
            }

            repo_runtime
                .reset_run_state()
                .map_err(TreeRunError::Runner)?;
            Ok(())
        })();

        drop(finalize_task_tx);
        // Dropping the pool closes the stage task queues so the scoped stage
        // workers exit before the scope joins them below.
        drop(stage_pool);
        let worker_result = finalize_worker
            .join()
            .map_err(|_| TreeRunError::Runner("phase2 finalize worker panicked".to_string()))?;
        run_result?;
        worker_result?;
        drain_finalize_results_with_progress(
            &finalize_result_rx,
            &mut finished,
            &mut finalize_inflight,
            pending_finalization.len(),
            pending_roa_dispatch.len(),
            inflight_publication_points.len(),
        )?;
        if finalize_inflight != 0 || !pending_finalization.is_empty() {
            return Err(TreeRunError::Runner(format!(
                "phase2 finalize worker stopped with pending work: queued={} inflight={}",
                pending_finalization.len(),
                finalize_inflight
            )));
        }
        Ok(build_tree_output(finished, traversal_warnings))
    })
}
