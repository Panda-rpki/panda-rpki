fn finalize_publication_point_state(
    runner: &Rpkiv1PublicationPointRunner<'_>,
    state: InflightPublicationPoint,
    compact_audit: bool,
) -> FinalizeWorkerResult {
    let finalize_worker_started = Instant::now();
    let InflightPublicationPoint {
        node,
        fresh_stage,
        objects_prepare,
        repo_outcome,
        warnings,
        started_at,
        objects_started_at,
        task_count,
        tasks_submitted,
        first_task_submitted_at,
        last_task_submitted_at,
        first_result_at,
        last_result_at,
        worker_ms_total,
        worker_ms_max,
        queue_wait_ms_total,
        queue_wait_ms_max,
        finalize_enqueued_at,
        results,
    } = state;
    let finalize_queue_wait_ms = finalize_enqueued_at.or(last_result_at).map(|ready_at| {
        Instant::now()
            .saturating_duration_since(ready_at)
            .as_millis() as u64
    });
    let objects_processing_ms = objects_started_at.elapsed().as_millis() as u64;
    runner.record_publication_point_step_ms(
        &node.handle.manifest_rsync_uri,
        "fresh_objects_processing_lifetime",
        objects_processing_ms,
    );

    let (result, mut metrics, reduce_ms) = match objects_prepare {
        ParallelObjectsPrepare::Staged(objects_stage) => {
            let reduce_started = Instant::now();
            let locked_files = objects_stage.locked_file_count();
            let reduce_result =
                reduce_parallel_roa_stage(objects_stage, results, runner.timing.as_ref());
            let reduce_ms = elapsed_ms(reduce_started);
            runner.record_publication_point_step_ms(
                &node.handle.manifest_rsync_uri,
                "fresh_roa_reduce",
                reduce_ms,
            );

            let (result, metrics) = match reduce_result {
                Ok(mut objects) => {
                    let finalize_started = Instant::now();
                    objects
                        .router_keys
                        .extend(fresh_stage.discovered_router_keys.clone());
                    let finalized = runner.finalize_fresh_publication_point_from_reducer(
                        &node.handle,
                        &fresh_stage.fresh_point,
                        warnings,
                        objects,
                        fresh_stage.child_audits,
                        fresh_stage.discovered_children,
                        repo_outcome.repo_sync_source.as_deref(),
                        repo_outcome.repo_sync_phase.as_deref(),
                        repo_outcome.repo_sync_duration_ms,
                        repo_outcome.repo_sync_err.as_deref(),
                    );
                    let finalize_ms = elapsed_ms(finalize_started);
                    match finalized {
                        Ok(output) => {
                            let metrics = finalize_metrics_from_output(
                                &output,
                                reduce_ms,
                                finalize_ms,
                                finalize_queue_wait_ms,
                                0,
                                locked_files,
                            );
                            (
                                compact_phase2_finished_result(output.result, compact_audit),
                                metrics,
                            )
                        }
                        Err(err) => (
                            FinishedPublicationPointResult::Err(err),
                            FinalizePublicationPointMetrics {
                                reduce_ms,
                                finalize_ms,
                                finalize_queue_wait_ms,
                                locked_files,
                                ..FinalizePublicationPointMetrics::default()
                            },
                        ),
                    }
                }
                Err(err) => (
                    FinishedPublicationPointResult::Err(err),
                    FinalizePublicationPointMetrics {
                        reduce_ms,
                        finalize_queue_wait_ms,
                        locked_files,
                        ..FinalizePublicationPointMetrics::default()
                    },
                ),
            };
            (result, metrics, reduce_ms)
        }
        ParallelObjectsPrepare::Complete(objects) => {
            // ROA prepare already produced complete objects for this publication
            // point, so there is nothing to reduce; finalize directly. This is
            // the former control-thread "direct finalize", now running on the
            // finalize worker through the regular task queue.
            let locked_files = fresh_stage.fresh_point.files().len();
            let finalize_started = Instant::now();
            let finalized = runner.finalize_fresh_publication_point_from_reducer(
                &node.handle,
                &fresh_stage.fresh_point,
                warnings,
                objects,
                fresh_stage.child_audits,
                fresh_stage.discovered_children,
                repo_outcome.repo_sync_source.as_deref(),
                repo_outcome.repo_sync_phase.as_deref(),
                repo_outcome.repo_sync_duration_ms,
                repo_outcome.repo_sync_err.as_deref(),
            );
            let finalize_ms = elapsed_ms(finalize_started);
            let (result, metrics) = match finalized {
                Ok(output) => {
                    let metrics = finalize_metrics_from_output(
                        &output,
                        0,
                        finalize_ms,
                        finalize_queue_wait_ms,
                        0,
                        locked_files,
                    );
                    (
                        compact_phase2_finished_result(output.result, compact_audit),
                        metrics,
                    )
                }
                Err(err) => (
                    FinishedPublicationPointResult::Err(err),
                    FinalizePublicationPointMetrics {
                        finalize_ms,
                        finalize_queue_wait_ms,
                        locked_files,
                        ..FinalizePublicationPointMetrics::default()
                    },
                ),
            };
            (result, metrics, 0)
        }
    };
    let finalize_worker_ms = elapsed_ms(finalize_worker_started);
    metrics.finalize_worker_ms = finalize_worker_ms;
    runner.record_publication_point_step_ms(
        &node.handle.manifest_rsync_uri,
        "fresh_finalize_worker",
        finalize_worker_ms,
    );
    runner.record_publication_point_step_ms(
        &node.handle.manifest_rsync_uri,
        "fresh_finalize_queue_wait",
        finalize_queue_wait_ms.unwrap_or(0),
    );
    runner.record_publication_point_step_ms(
        &node.handle.manifest_rsync_uri,
        "fresh_finalize",
        metrics.finalize_ms,
    );
    runner.record_publication_point_total_ms(
        &node.handle.manifest_rsync_uri,
        started_at.elapsed().as_millis() as u64,
    );
    emit_finalize_breakdown(
        "phase2_finalize_worker_breakdown",
        node.handle.manifest_rsync_uri.as_str(),
        node.handle.publication_point_rsync_uri.as_str(),
        &metrics,
    );
    crate::logging::progress::emit!(
        "phase2_publication_point_reduced",
        serde_json::json!({
            "manifest_rsync_uri": node.handle.manifest_rsync_uri.as_str(),
            "publication_point_rsync_uri": node.handle.publication_point_rsync_uri.as_str(),
            "objects_processing_ms": objects_processing_ms,
            "task_count": task_count,
            "tasks_submitted": tasks_submitted,
            "first_task_submitted_ms": first_task_submitted_at.map(|t| t.saturating_duration_since(objects_started_at).as_millis() as u64),
            "last_task_submitted_ms": last_task_submitted_at.map(|t| t.saturating_duration_since(objects_started_at).as_millis() as u64),
            "task_submit_span_ms": match (first_task_submitted_at, last_task_submitted_at) {
                (Some(first), Some(last)) => Some(last.saturating_duration_since(first).as_millis() as u64),
                _ => None,
            },
            "first_result_ms": first_result_at.map(|t| t.saturating_duration_since(objects_started_at).as_millis() as u64),
            "last_result_ms": last_result_at.map(|t| t.saturating_duration_since(objects_started_at).as_millis() as u64),
            "all_results_ready_ms": last_result_at.map(|t| t.saturating_duration_since(objects_started_at).as_millis() as u64),
            "finalize_queue_wait_ms": finalize_queue_wait_ms,
            "result_span_ms": match (first_result_at, last_result_at) {
                (Some(first), Some(last)) => Some(last.saturating_duration_since(first).as_millis() as u64),
                _ => None,
            },
            "worker_ms_total": worker_ms_total,
            "worker_ms_max": worker_ms_max,
            "worker_ms_avg": if task_count > 0 { worker_ms_total / task_count as u64 } else { 0 },
            "queue_wait_ms_total": queue_wait_ms_total,
            "queue_wait_ms_max": queue_wait_ms_max,
            "queue_wait_ms_avg": if task_count > 0 { queue_wait_ms_total / task_count as u64 } else { 0 },
            "reduce_ms": reduce_ms,
            "finalize_ms": metrics.finalize_ms,
            "finalize_worker_ms": finalize_worker_ms,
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
            "total_duration_ms": started_at.elapsed().as_millis() as u64,
        }),
    );
    FinalizeWorkerResult {
        finished: FinishedPublicationPoint {
            node: FinishedPublicationPointNode::from_queued(node),
            result,
        },
        metrics,
    }
}

fn drain_repo_events(
    repo_runtime: &dyn crate::scheduler::repo_runtime::RepoSyncRuntime,
    ca_waiting_repo_by_identity: &mut HashMap<RepoIdentity, Vec<QueuedCaInstance>>,
    ready_queue: &mut VecDeque<ReadyCaInstance>,
    timeout: Duration,
) -> Result<RepoDrainMetrics, TreeRunError> {
    let started = Instant::now();
    let mut metrics = RepoDrainMetrics::default();
    let events = repo_runtime
        .drain_repo_results_timeout(timeout, REPO_RESULT_DRAIN_MAX_EVENTS)
        .map_err(TreeRunError::Runner)?;
    for event in events {
        metrics.event_count += 1;
        metrics.completions += event.completions.len();
        for completion in event.completions {
            let mut outcome = completion.outcome;
            if completion.identity != event.transport_identity {
                // Shared RRDP/rsync transports release many publication points, but the transport
                // wall time should only be counted once in per-PP stage timing aggregation.
                outcome.repo_sync_duration_ms = 0;
            }
            if let Some(waiters) = ca_waiting_repo_by_identity.remove(&completion.identity) {
                metrics.ready_enqueued += waiters.len();
                for node in waiters {
                    ready_queue.push_back(ReadyCaInstance {
                        node,
                        repo_outcome: outcome.clone(),
                        ready_enqueued_at: Instant::now(),
                    });
                }
            }
        }
    }
    metrics.duration_ms = elapsed_ms(started);
    Ok(metrics)
}

fn event_poll_timeout(
    ca_queue: &VecDeque<QueuedCaInstance>,
    ready_queue: &VecDeque<ReadyCaInstance>,
    pending_roa_dispatch: &VecDeque<OwnedRoaTask>,
    inflight_publication_points: &HashMap<u64, InflightPublicationPoint>,
    pending_finalization: &VecDeque<FinalizeTask>,
    finalize_inflight: usize,
    staging_inflight: usize,
    instances_started: usize,
    config: &TreeRunConfig,
) -> Duration {
    // Stage results pending collection must not let the loop sleep: with the
    // stage pool enabled a 50ms nap per turn would collapse throughput.
    if !ready_queue.is_empty()
        || !pending_roa_dispatch.is_empty()
        || !inflight_publication_points.is_empty()
        || !pending_finalization.is_empty()
        || staging_inflight > 0
        || (!ca_queue.is_empty() && can_start_more(instances_started, config))
    {
        Duration::from_millis(0)
    } else if finalize_inflight > 0 {
        Duration::from_millis(10)
    } else {
        Duration::from_millis(50)
    }
}

fn is_complete(
    ca_queue: &VecDeque<QueuedCaInstance>,
    ready_queue: &VecDeque<ReadyCaInstance>,
    ca_waiting_repo_by_identity: &HashMap<RepoIdentity, Vec<QueuedCaInstance>>,
    pending_roa_dispatch: &VecDeque<OwnedRoaTask>,
    inflight_publication_points: &HashMap<u64, InflightPublicationPoint>,
    pending_finalization: &VecDeque<FinalizeTask>,
    finalize_inflight: usize,
    staging_inflight: usize,
    instances_started: usize,
    config: &TreeRunConfig,
) -> bool {
    // `staging_inflight == 0` additionally implies the stage result channel is
    // drained empty: the drain loop collects every available result each turn
    // and only decrements the counter while collecting.
    let ca_queue_done = ca_queue.is_empty() || !can_start_more(instances_started, config);
    ca_queue_done
        && ready_queue.is_empty()
        && ca_waiting_repo_by_identity.is_empty()
        && pending_roa_dispatch.is_empty()
        && inflight_publication_points.is_empty()
        && pending_finalization.is_empty()
        && finalize_inflight == 0
        && staging_inflight == 0
}

/// Minimum publication points per reduction shard; smaller runs stay
/// single-threaded to avoid thread-spawn overhead dominating the reduction.
const TREE_OUTPUT_MIN_SHARD_LEN: usize = 4096;
/// Hard cap on reduction shards regardless of core count.
const TREE_OUTPUT_MAX_SHARDS: usize = 8;

fn tree_output_shard_count(len: usize) -> usize {
    if len < TREE_OUTPUT_MIN_SHARD_LEN * 2 {
        return 1;
    }
    let parallel = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    parallel
        .min(TREE_OUTPUT_MAX_SHARDS)
        .min(len / TREE_OUTPUT_MIN_SHARD_LEN)
        .max(1)
}

/// Per-shard reduction result of the phase2 output merge. Shards cover
/// contiguous ranges of the id-sorted finished list, so concatenating shard
/// outputs in shard order reproduces the sequential single-threaded order
/// exactly.
#[derive(Default)]
struct TreeOutputShardReduction {
    instances_processed: usize,
    instances_failed: usize,
    warnings: Vec<Warning>,
    vrps: Vec<crate::validation::objects::Vrp>,
    aspas: Vec<crate::validation::objects::AspaAttestation>,
    router_keys: Vec<crate::validation::objects::RouterKeyPayload>,
    publication_points: Vec<PublicationPointAudit>,
}

fn reduce_finished_shard(items: Vec<FinishedPublicationPoint>) -> TreeOutputShardReduction {
    let mut reduction = TreeOutputShardReduction::default();
    for item in items {
        match item.result {
            FinishedPublicationPointResult::Ok {
                warnings: result_warnings,
                objects,
                audit,
            } => {
                reduction.instances_processed += 1;
                reduction.warnings.extend(result_warnings);
                reduction.warnings.extend(objects.warnings);
                reduction.vrps.extend(objects.vrps);
                reduction.aspas.extend(objects.aspas);
                reduction.router_keys.extend(objects.router_keys);

                let mut audit: PublicationPointAudit = audit;
                audit.node_id = Some(item.node.id);
                audit.parent_node_id = item.node.parent_id;
                audit.discovered_from = item.node.discovered_from;
                reduction.publication_points.push(audit);
            }
            FinishedPublicationPointResult::Err(err) => {
                reduction.instances_failed += 1;
                reduction.warnings.push(
                    Warning::new(format!("publication point failed: {err}"))
                        .with_context(&item.node.manifest_rsync_uri),
                );
            }
        }
    }
    reduction
}

fn merge_shard_reductions(reductions: Vec<TreeOutputShardReduction>) -> TreeOutputShardReduction {
    let mut iter = reductions.into_iter();
    let mut merged = iter.next().unwrap_or_default();
    for mut other in iter {
        merged.instances_processed += other.instances_processed;
        merged.instances_failed += other.instances_failed;
        merged.warnings.append(&mut other.warnings);
        merged.vrps.append(&mut other.vrps);
        merged.aspas.append(&mut other.aspas);
        merged.router_keys.append(&mut other.router_keys);
        merged
            .publication_points
            .append(&mut other.publication_points);
    }
    merged
}

fn build_tree_output(
    mut finished: Vec<FinishedPublicationPoint>,
    mut traversal_warnings: Vec<(u64, Warning)>,
) -> TreeRunAuditOutput {
    let total_started = Instant::now();
    finished.sort_by_key(|item| item.node.id);
    let sort_ms = total_started.elapsed().as_millis() as u64;
    let shard_count = tree_output_shard_count(finished.len());

    let reduce_started = Instant::now();
    let reductions = if shard_count <= 1 {
        vec![reduce_finished_shard(finished)]
    } else {
        let chunk_len = finished.len().div_ceil(shard_count);
        let mut shards: Vec<Vec<FinishedPublicationPoint>> = Vec::new();
        let mut rest = finished;
        while !rest.is_empty() {
            let split_at = chunk_len.min(rest.len());
            let tail = rest.split_off(split_at);
            shards.push(std::mem::replace(&mut rest, tail));
        }
        std::thread::scope(|scope| {
            let handles: Vec<_> = shards
                .into_iter()
                .map(|shard| scope.spawn(move || reduce_finished_shard(shard)))
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().expect("tree output reduction shard panicked"))
                .collect()
        })
    };
    let reduce_ms = reduce_started.elapsed().as_millis() as u64;

    let merge_started = Instant::now();
    let mut merged = merge_shard_reductions(reductions);
    let merge_ms = merge_started.elapsed().as_millis() as u64;

    let finalize_started = Instant::now();
    traversal_warnings.sort_by_key(|(id, _)| *id);
    merged
        .warnings
        .extend(traversal_warnings.into_iter().map(|(_, warning)| warning));
    let output = TreeRunAuditOutput {
        tree: TreeRunOutput {
            instances_processed: merged.instances_processed,
            instances_failed: merged.instances_failed,
            warnings: merged.warnings,
            vrps: merged.vrps,
            aspas: merged.aspas,
            router_keys: merged.router_keys,
        },
        publication_points: merged.publication_points,
    };
    let finalize_ms = finalize_started.elapsed().as_millis() as u64;

    crate::logging::progress::emit!(
        "phase2_build_tree_output",
        serde_json::json!({
            "sort_ms": sort_ms,
            "shard_count": shard_count,
            "reduce_ms": reduce_ms,
            "merge_ms": merge_ms,
            "finalize_ms": finalize_ms,
            "total_ms": total_started.elapsed().as_millis() as u64,
            "publication_points": output.publication_points.len(),
            "instances_processed": output.tree.instances_processed,
            "instances_failed": output.tree.instances_failed,
        }),
    );
    output
}

pub fn run_tree_parallel_phase2_audit(
    root: CaInstanceHandle,
    runner: &Rpkiv1PublicationPointRunner<'_>,
    config: &TreeRunConfig,
) -> Result<TreeRunAuditOutput, TreeRunError> {
    run_tree_parallel_phase2_audit_multi_root(vec![root], runner, config)
}
