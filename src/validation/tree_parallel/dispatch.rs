fn flush_pending_roa_dispatch(
    runner: &Rpkiv1PublicationPointRunner<'_>,
    pending_roa_dispatch: &mut VecDeque<OwnedRoaTask>,
    inflight_publication_points: &mut HashMap<u64, InflightPublicationPoint>,
) -> Result<RoaDispatchMetrics, TreeRunError> {
    let started = Instant::now();
    let mut metrics = RoaDispatchMetrics::default();
    let Some(pool) = runner.parallel_roa_worker_pool.as_ref() else {
        return Ok(metrics);
    };
    while let Some(mut task) = pending_roa_dispatch.pop_front() {
        metrics.attempted += 1;
        let pp_id = task.publication_point_id;
        task.submitted_at = Some(Instant::now());
        match pool.try_submit_round_robin(task) {
            Ok(_) => {
                metrics.submitted += 1;
                if let Some(state) = inflight_publication_points.get_mut(&pp_id) {
                    let now = Instant::now();
                    state.tasks_submitted += 1;
                    if state.first_task_submitted_at.is_none() {
                        state.first_task_submitted_at = Some(now);
                    }
                    state.last_task_submitted_at = Some(now);
                }
            }
            Err(ObjectWorkerSubmitError::QueueFull { task, .. }) => {
                pending_roa_dispatch.push_front(task);
                metrics.queue_full = true;
                break;
            }
            Err(ObjectWorkerSubmitError::Disconnected { .. }) => {
                return Err(TreeRunError::Runner(
                    "parallel ROA worker queue disconnected".to_string(),
                ));
            }
        }
    }
    metrics.pending_remaining = pending_roa_dispatch.len();
    metrics.duration_ms = elapsed_ms(started);
    Ok(metrics)
}

fn flush_pending_roa_dispatch_with_progress(
    runner: &Rpkiv1PublicationPointRunner<'_>,
    pending_roa_dispatch: &mut VecDeque<OwnedRoaTask>,
    inflight_publication_points: &mut HashMap<u64, InflightPublicationPoint>,
    pending_finalization: &VecDeque<FinalizeTask>,
) -> Result<(), TreeRunError> {
    let dispatch_metrics =
        flush_pending_roa_dispatch(runner, pending_roa_dispatch, inflight_publication_points)?;
    if dispatch_metrics.attempted > 0 || dispatch_metrics.queue_full {
        crate::logging::progress::emit!(
            "phase2_roa_dispatch_batch",
            serde_json::json!({
                "attempted": dispatch_metrics.attempted,
                "submitted": dispatch_metrics.submitted,
                "queue_full": dispatch_metrics.queue_full,
                "pending_remaining": dispatch_metrics.pending_remaining,
                "duration_ms": dispatch_metrics.duration_ms,
                "inflight_publication_points": inflight_publication_points.len(),
                "pending_finalization_len": pending_finalization.len(),
            }),
        );
    }
    Ok(())
}

fn drain_object_results(
    runner: &Rpkiv1PublicationPointRunner<'_>,
    inflight_publication_points: &mut HashMap<u64, InflightPublicationPoint>,
    pending_finalization: &mut VecDeque<FinalizeTask>,
    result_budget: usize,
) -> Result<ObjectDrainMetrics, TreeRunError> {
    let started = Instant::now();
    let mut metrics = ObjectDrainMetrics::default();
    let Some(pool) = runner.parallel_roa_worker_pool.as_ref() else {
        return Ok(metrics);
    };
    let result_budget = result_budget.max(1);
    while metrics.results_drained < result_budget {
        let Some(result) = pool
            .recv_result_timeout(Duration::from_millis(0))
            .map_err(TreeRunError::Runner)?
        else {
            break;
        };
        metrics.results_drained += 1;
        let pp_id = result.publication_point_id;
        let _worker_index = result.worker_index;
        metrics.worker_ms_total += result.worker_ms;
        metrics.worker_ms_max = metrics.worker_ms_max.max(result.worker_ms);
        metrics.queue_wait_ms_total += result.queue_wait_ms;
        metrics.queue_wait_ms_max = metrics.queue_wait_ms_max.max(result.queue_wait_ms);
        let should_finalize = if let Some(state) = inflight_publication_points.get_mut(&pp_id) {
            let now = Instant::now();
            if state.first_result_at.is_none() {
                state.first_result_at = Some(now);
            }
            state.last_result_at = Some(now);
            state.worker_ms_total += result.worker_ms;
            state.worker_ms_max = state.worker_ms_max.max(result.worker_ms);
            state.queue_wait_ms_total += result.queue_wait_ms;
            state.queue_wait_ms_max = state.queue_wait_ms_max.max(result.queue_wait_ms);
            state.results.push(result);
            state.results.len() == state.task_count
        } else {
            false
        };
        if should_finalize {
            let mut state = inflight_publication_points
                .remove(&pp_id)
                .expect("inflight publication point must exist");
            state.finalize_enqueued_at = Some(Instant::now());
            metrics.publication_points_completed += 1;
            pending_finalization.push_back(FinalizeTask { state });
        }
    }
    metrics.result_budget_exhausted = metrics.results_drained == result_budget;
    metrics.duration_ms = elapsed_ms(started);
    Ok(metrics)
}

fn drain_object_results_with_progress(
    runner: &Rpkiv1PublicationPointRunner<'_>,
    inflight_publication_points: &mut HashMap<u64, InflightPublicationPoint>,
    pending_finalization: &mut VecDeque<FinalizeTask>,
    pending_roa_dispatch_len: usize,
    result_budget: usize,
) -> Result<(), TreeRunError> {
    let drain_metrics = drain_object_results(
        runner,
        inflight_publication_points,
        pending_finalization,
        result_budget,
    )?;
    if drain_metrics.results_drained > 0 || drain_metrics.result_budget_exhausted {
        crate::logging::progress::emit!(
            "phase2_object_results_drain",
            serde_json::json!({
                "results_drained": drain_metrics.results_drained,
                "publication_points_completed": drain_metrics.publication_points_completed,
                "result_budget_exhausted": drain_metrics.result_budget_exhausted,
                "result_drain_batch_size": result_budget,
                "worker_ms_total": drain_metrics.worker_ms_total,
                "worker_ms_max": drain_metrics.worker_ms_max,
                "queue_wait_ms_total": drain_metrics.queue_wait_ms_total,
                "queue_wait_ms_max": drain_metrics.queue_wait_ms_max,
                "duration_ms": drain_metrics.duration_ms,
                "pending_roa_dispatch_len": pending_roa_dispatch_len,
                "inflight_publication_points": inflight_publication_points.len(),
                "pending_finalization_len": pending_finalization.len(),
            }),
        );
    }
    Ok(())
}

/// Submission endpoint of the stage pool, abstracted so the dispatch loop can
/// be tested with a deterministic backpressure source.
trait ReadyStageSubmitter {
    // The error must hand the task back so the dispatch loop can requeue it;
    // boxing it away would only shuffle the same bytes around.
    #[allow(clippy::result_large_err)]
    fn try_submit_ready_stage(
        &mut self,
        task: ReadyStageTask,
    ) -> Result<(), ObjectWorkerSubmitError<ReadyStageTask>>;
}

impl ReadyStageSubmitter for ReadyStagePool<'_, '_> {
    fn try_submit_ready_stage(
        &mut self,
        task: ReadyStageTask,
    ) -> Result<(), ObjectWorkerSubmitError<ReadyStageTask>> {
        self.try_submit_round_robin(task).map(|_| ())
    }
}

/// Dispatch loop of the pool-enabled ready batch: pop ready publication
/// points and submit their compute tasks to the stage pool, following the
/// `flush_pending_roa_dispatch` backpressure pattern — on a full worker queue
/// the publication point goes back to the head of the ready queue so the next
/// turn retries it first (nothing lost, nothing duplicated).
fn submit_ready_batch_to_stage_pool(
    stage_pool: &mut impl ReadyStageSubmitter,
    ready_queue: &mut VecDeque<ReadyCaInstance>,
    staging_inflight: &mut usize,
    ready_batch_size: usize,
    ready_batch_wall_time_budget: Duration,
) -> Result<StageDispatchMetrics, TreeRunError> {
    let started = Instant::now();
    let mut metrics = StageDispatchMetrics::default();
    while metrics.submitted < ready_batch_size {
        let Some(ready) = ready_queue.pop_front() else {
            break;
        };
        let task = ReadyStageTask {
            ready_queue_len_after_pop: ready_queue.len(),
            ready,
            submitted_at: Instant::now(),
        };
        match stage_pool.try_submit_ready_stage(task) {
            Ok(_) => {
                *staging_inflight += 1;
                metrics.submitted += 1;
            }
            Err(ObjectWorkerSubmitError::QueueFull { task, .. }) => {
                ready_queue.push_front(task.ready);
                metrics.queue_full = true;
                break;
            }
            Err(ObjectWorkerSubmitError::Disconnected { .. }) => {
                return Err(TreeRunError::Runner(
                    "ready stage worker queue disconnected".to_string(),
                ));
            }
        }
        if metrics.submitted > 0 && started.elapsed() >= ready_batch_wall_time_budget {
            break;
        }
    }
    metrics.duration_ms = elapsed_ms(started);
    Ok(metrics)
}

/// Collect every available stage result without blocking and run the apply
/// phase for each on the control thread, exactly like the inline path would
/// have done right after compute. Drained metrics aggregate into the same
/// `ReadyStageBatchMetrics`, keeping the `phase2_ready_queue_*` events
/// unchanged.
#[allow(clippy::too_many_arguments)]
fn drain_stage_results(
    stage_pool: &ReadyStagePool<'_, '_>,
    runner: &Rpkiv1PublicationPointRunner<'_>,
    next_id: &mut u64,
    ca_queue: &mut VecDeque<QueuedCaInstance>,
    pending_roa_dispatch: &mut VecDeque<OwnedRoaTask>,
    inflight_publication_points: &mut HashMap<u64, InflightPublicationPoint>,
    pending_finalization: &mut VecDeque<FinalizeTask>,
    finished: &mut Vec<FinishedPublicationPoint>,
    traversal_guard: &mut TraversalGuard,
    traversal_warnings: &mut Vec<(u64, Warning)>,
    staging_inflight: &mut usize,
    batch_metrics: &mut ReadyStageBatchMetrics,
    pool_metrics: &mut StageDrainMetrics,
    config: &TreeRunConfig,
) -> Result<(), TreeRunError> {
    let started = Instant::now();
    loop {
        let Some(result) = stage_pool
            .recv_result_timeout(Duration::from_millis(0))
            .map_err(TreeRunError::Runner)?
        else {
            break;
        };
        pool_metrics.results_drained += 1;
        pool_metrics.queue_wait_ms_total += result.queue_wait_ms;
        pool_metrics.queue_wait_ms_max = pool_metrics.queue_wait_ms_max.max(result.queue_wait_ms);
        pool_metrics.worker_ms_total += result.worker_ms;
        pool_metrics.worker_ms_max = pool_metrics.worker_ms_max.max(result.worker_ms);
        *staging_inflight = staging_inflight.saturating_sub(1);
        let metrics = apply_ready_publication_point_stage(
            runner,
            next_id,
            ca_queue,
            pending_roa_dispatch,
            inflight_publication_points,
            pending_finalization,
            finished,
            traversal_guard,
            traversal_warnings,
            result.outcome,
            result.metrics,
            config,
            config.compact_audit,
        );
        batch_metrics.record(metrics);
    }
    pool_metrics.duration_ms += elapsed_ms(started);
    Ok(())
}

fn submit_pending_finalization(
    finalize_task_tx: &SyncSender<FinalizeTask>,
    pending_finalization: &mut VecDeque<FinalizeTask>,
    finalize_inflight: &mut usize,
) -> Result<FinalizeSubmitMetrics, TreeRunError> {
    let started = Instant::now();
    let mut metrics = FinalizeSubmitMetrics::default();
    while let Some(task) = pending_finalization.pop_front() {
        match finalize_task_tx.try_send(task) {
            Ok(()) => {
                metrics.submitted += 1;
                *finalize_inflight += 1;
            }
            Err(TrySendError::Full(task)) => {
                pending_finalization.push_front(task);
                metrics.queue_full = true;
                break;
            }
            Err(TrySendError::Disconnected(_task)) => {
                return Err(TreeRunError::Runner(
                    "phase2 finalize worker queue disconnected".to_string(),
                ));
            }
        }
    }
    metrics.duration_ms = elapsed_ms(started);
    Ok(metrics)
}

fn submit_pending_finalization_with_progress(
    finalize_task_tx: &SyncSender<FinalizeTask>,
    pending_finalization: &mut VecDeque<FinalizeTask>,
    finalize_inflight: &mut usize,
    finalize_queue_capacity: usize,
    pending_roa_dispatch_len: usize,
    inflight_publication_points_len: usize,
) -> Result<(), TreeRunError> {
    let submit_metrics =
        submit_pending_finalization(finalize_task_tx, pending_finalization, finalize_inflight)?;
    if submit_metrics.submitted > 0 || submit_metrics.queue_full {
        crate::logging::progress::emit!(
            "phase2_finalize_task_submit",
            serde_json::json!({
                "submitted": submit_metrics.submitted,
                "queue_full": submit_metrics.queue_full,
                "duration_ms": submit_metrics.duration_ms,
                "finalize_queue_capacity": finalize_queue_capacity,
                "pending_finalization_len": pending_finalization.len(),
                "finalize_inflight": *finalize_inflight,
                "pending_roa_dispatch_len": pending_roa_dispatch_len,
                "inflight_publication_points": inflight_publication_points_len,
            }),
        );
    }
    Ok(())
}

fn drain_finalize_results(
    finalize_result_rx: &Receiver<FinalizeWorkerResult>,
    finished: &mut Vec<FinishedPublicationPoint>,
    finalize_inflight: &mut usize,
) -> Result<FinalizeResultsDrainMetrics, TreeRunError> {
    let started = Instant::now();
    let mut metrics = FinalizeResultsDrainMetrics::default();
    loop {
        match finalize_result_rx.try_recv() {
            Ok(result) => {
                metrics.results_drained += 1;
                metrics.reduce_ms_total += result.metrics.reduce_ms;
                metrics.reduce_ms_max = metrics.reduce_ms_max.max(result.metrics.reduce_ms);
                metrics.finalize_ms_total += result.metrics.finalize_ms;
                metrics.finalize_ms_max = metrics.finalize_ms_max.max(result.metrics.finalize_ms);
                metrics.finalize_queue_wait_ms_max = metrics
                    .finalize_queue_wait_ms_max
                    .max(result.metrics.finalize_queue_wait_ms.unwrap_or(0));
                metrics.finalize_worker_ms_total += result.metrics.finalize_worker_ms;
                metrics.finalize_worker_ms_max = metrics
                    .finalize_worker_ms_max
                    .max(result.metrics.finalize_worker_ms);
                metrics.snapshot_pack_ms_total += result.metrics.snapshot_pack_ms;
                metrics.snapshot_pack_ms_max = metrics
                    .snapshot_pack_ms_max
                    .max(result.metrics.snapshot_pack_ms);
                metrics.ccr_projection_build_ms_total += result.metrics.ccr_projection_build_ms;
                metrics.ccr_projection_build_ms_max = metrics
                    .ccr_projection_build_ms_max
                    .max(result.metrics.ccr_projection_build_ms);
                metrics.ccr_append_ms_total += result.metrics.ccr_append_ms;
                metrics.ccr_append_ms_max =
                    metrics.ccr_append_ms_max.max(result.metrics.ccr_append_ms);
                metrics.audit_build_ms_total += result.metrics.audit_build_ms;
                metrics.audit_build_ms_max = metrics
                    .audit_build_ms_max
                    .max(result.metrics.audit_build_ms);
                *finalize_inflight = finalize_inflight.saturating_sub(1);
                finished.push(result.finished);
            }
            Err(TryRecvError::Empty) => break,
            Err(TryRecvError::Disconnected) => {
                if *finalize_inflight == 0 {
                    break;
                }
                return Err(TreeRunError::Runner(
                    "phase2 finalize result channel disconnected".to_string(),
                ));
            }
        }
    }
    metrics.duration_ms = elapsed_ms(started);
    Ok(metrics)
}

fn drain_finalize_results_with_progress(
    finalize_result_rx: &Receiver<FinalizeWorkerResult>,
    finished: &mut Vec<FinishedPublicationPoint>,
    finalize_inflight: &mut usize,
    pending_finalization_len: usize,
    pending_roa_dispatch_len: usize,
    inflight_publication_points_len: usize,
) -> Result<(), TreeRunError> {
    let drain_metrics = drain_finalize_results(finalize_result_rx, finished, finalize_inflight)?;
    if drain_metrics.results_drained >= 64
        || (drain_metrics.results_drained > 0
            && (*finalize_inflight == 0 || pending_finalization_len > 0))
    {
        crate::logging::progress::emit!(
            "phase2_finalize_results_drain",
            serde_json::json!({
                "results_drained": drain_metrics.results_drained,
                "reduce_ms_total": drain_metrics.reduce_ms_total,
                "reduce_ms_max": drain_metrics.reduce_ms_max,
                "finalize_ms_total": drain_metrics.finalize_ms_total,
                "finalize_ms_max": drain_metrics.finalize_ms_max,
                "finalize_queue_wait_ms_max": drain_metrics.finalize_queue_wait_ms_max,
                "finalize_worker_ms_total": drain_metrics.finalize_worker_ms_total,
                "finalize_worker_ms_max": drain_metrics.finalize_worker_ms_max,
                "snapshot_pack_ms_total": drain_metrics.snapshot_pack_ms_total,
                "snapshot_pack_ms_max": drain_metrics.snapshot_pack_ms_max,
                "ccr_projection_build_ms_total": drain_metrics.ccr_projection_build_ms_total,
                "ccr_projection_build_ms_max": drain_metrics.ccr_projection_build_ms_max,
                "ccr_append_ms_total": drain_metrics.ccr_append_ms_total,
                "ccr_append_ms_max": drain_metrics.ccr_append_ms_max,
                "audit_build_ms_total": drain_metrics.audit_build_ms_total,
                "audit_build_ms_max": drain_metrics.audit_build_ms_max,
                "duration_ms": drain_metrics.duration_ms,
                "pending_finalization_len": pending_finalization_len,
                "finalize_inflight": *finalize_inflight,
                "pending_roa_dispatch_len": pending_roa_dispatch_len,
                "inflight_publication_points": inflight_publication_points_len,
            }),
        );
    }
    Ok(())
}

fn run_finalize_worker(
    runner: &Rpkiv1PublicationPointRunner<'_>,
    finalize_task_rx: Receiver<FinalizeTask>,
    finalize_result_tx: mpsc::Sender<FinalizeWorkerResult>,
    compact_audit: bool,
) -> Result<(), TreeRunError> {
    while let Ok(task) = finalize_task_rx.recv() {
        let result = finalize_publication_point_state(runner, task.state, compact_audit);
        if finalize_result_tx.send(result).is_err() {
            return Err(TreeRunError::Runner(
                "phase2 finalize result receiver disconnected".to_string(),
            ));
        }
    }
    Ok(())
}
