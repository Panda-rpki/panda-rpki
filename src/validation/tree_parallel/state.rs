#[derive(Clone, Debug)]
struct QueuedCaInstance {
    id: u64,
    handle: CaInstanceHandle,
    parent_id: Option<u64>,
    discovered_from: Option<DiscoveredFrom>,
}

#[derive(Clone, Debug)]
struct ReadyCaInstance {
    node: QueuedCaInstance,
    repo_outcome: RepoSyncRuntimeOutcome,
    ready_enqueued_at: Instant,
}

struct InflightPublicationPoint {
    node: QueuedCaInstance,
    fresh_stage: FreshPublicationPointStage,
    objects_prepare: ParallelObjectsPrepare,
    repo_outcome: RepoSyncRuntimeOutcome,
    warnings: Vec<Warning>,
    started_at: Instant,
    objects_started_at: Instant,
    task_count: usize,
    tasks_submitted: usize,
    first_task_submitted_at: Option<Instant>,
    last_task_submitted_at: Option<Instant>,
    first_result_at: Option<Instant>,
    last_result_at: Option<Instant>,
    worker_ms_total: u64,
    worker_ms_max: u64,
    queue_wait_ms_total: u64,
    queue_wait_ms_max: u64,
    finalize_enqueued_at: Option<Instant>,
    results: Vec<crate::validation::objects::RoaTaskResult>,
}

struct FinishedPublicationPoint {
    node: FinishedPublicationPointNode,
    result: FinishedPublicationPointResult,
}

#[derive(Clone, Debug)]
struct FinishedPublicationPointNode {
    id: u64,
    parent_id: Option<u64>,
    discovered_from: Option<DiscoveredFrom>,
    manifest_rsync_uri: String,
}

impl FinishedPublicationPointNode {
    fn from_queued(node: QueuedCaInstance) -> Self {
        Self {
            id: node.id,
            parent_id: node.parent_id,
            discovered_from: node.discovered_from,
            manifest_rsync_uri: node.handle.manifest_rsync_uri,
        }
    }
}

#[derive(Debug)]
enum FinishedPublicationPointResult {
    Ok {
        warnings: Vec<Warning>,
        objects: ObjectsOutput,
        audit: PublicationPointAudit,
    },
    Err(String),
}

struct FinalizeTask {
    state: InflightPublicationPoint,
}

/// Outcome of the pure compute phase for one ready publication point.
///
/// `compute_ready_publication_point_stage` only performs read-only validation
/// work (repository-view lookup, fresh snapshot staging, ROA prepare)
/// and returns this enum. `apply_ready_publication_point_stage` then performs
/// every write to control-loop state (`ca_queue`/`next_id`, `finished`,
/// `pending_roa_dispatch`, `pending_finalization`, `inflight_publication_points`)
/// in the same per-publication-point order the monolithic staging function did.
/// Each variant payload is boxed so the enum itself stays small.
enum StageOutcome {
    /// A repository-view request was already completed during this run and only
    /// needs child enqueueing plus a `finished` entry.
    /// Fresh staging failed: apply runs the existing blocking
    /// `run_publication_point` fallback inline on the control thread.
    FreshError(Box<FreshErrorOutcome>),
    /// Fresh staging succeeded and ROA prepare returned complete objects (no
    /// ROA tasks to dispatch): apply hands the publication point to the
    /// finalize worker through `pending_finalization` instead of running the
    /// finalize synchronously on the control thread.
    Complete(Box<CompleteOutcome>),
    /// Fresh staging succeeded with a staged objects plan that contains zero
    /// ROA tasks: apply queues the finalize task directly.
    ZeroTask(Box<StagedOutcome>),
    /// Fresh staging succeeded with ROA tasks to dispatch: apply appends the
    /// tasks to `pending_roa_dispatch` and registers the inflight publication
    /// point.
    Fresh(Box<StagedOutcome>),
}

struct FreshErrorOutcome {
    ready: ReadyCaInstance,
    publication_point_started: Instant,
}

struct CompleteOutcome {
    ready: ReadyCaInstance,
    publication_point_started: Instant,
    fresh_stage: FreshPublicationPointStage,
    warnings: Vec<Warning>,
    objects: ObjectsOutput,
}

struct StagedOutcome {
    ready: ReadyCaInstance,
    publication_point_started: Instant,
    fresh_stage: FreshPublicationPointStage,
    warnings: Vec<Warning>,
    objects_stage: ParallelObjectsStage,
}

struct FinalizeWorkerResult {
    finished: FinishedPublicationPoint,
    metrics: FinalizePublicationPointMetrics,
}

/// Task submitted to the experimental ready-stage worker pool: everything
/// `compute_ready_publication_point_stage` needs for one ready publication
/// point.
struct ReadyStageTask {
    ready: ReadyCaInstance,
    ready_queue_len_after_pop: usize,
    submitted_at: Instant,
}

/// Result drained from the ready-stage worker pool: the compute outcome and
/// its metrics plus per-task pool timing for the `phase2_stage_pool_stats`
/// observability event.
struct ReadyStageWorkerResult {
    outcome: StageOutcome,
    metrics: ReadyStageMetrics,
    queue_wait_ms: u64,
    worker_ms: u64,
}

/// Executor borrowing the publication point runner so stage workers can run
/// the read-only compute phase off the control thread. The runner is shared
/// with the finalize worker and the ROA pool in the same way; the scoped pool
/// guarantees all borrows end before the enclosing `std::thread::scope`.
struct ReadyStageTaskExecutor<'a> {
    runner: &'a Rpkiv1PublicationPointRunner<'a>,
}

impl<'a> ObjectTaskExecutor<ReadyStageTask, ReadyStageWorkerResult> for ReadyStageTaskExecutor<'a> {
    fn execute(&self, _worker_index: usize, task: ReadyStageTask) -> ReadyStageWorkerResult {
        let worker_started = Instant::now();
        let queue_wait_ms = worker_started
            .saturating_duration_since(task.submitted_at)
            .as_millis() as u64;
        let (outcome, metrics) = compute_ready_publication_point_stage(
            self.runner,
            task.ready,
            task.ready_queue_len_after_pop,
        );
        ReadyStageWorkerResult {
            outcome,
            metrics,
            queue_wait_ms,
            worker_ms: elapsed_ms(worker_started),
        }
    }
}

type ReadyStagePool<'scope, 'env> = ScopedObjectWorkerPool<
    'scope,
    'env,
    ReadyStageTask,
    ReadyStageWorkerResult,
    ReadyStageTaskExecutor<'env>,
>;

#[derive(Default)]
struct StageDispatchMetrics {
    submitted: usize,
    queue_full: bool,
    duration_ms: u64,
}

#[derive(Default)]
struct StageDrainMetrics {
    results_drained: usize,
    queue_wait_ms_total: u64,
    queue_wait_ms_max: u64,
    worker_ms_total: u64,
    worker_ms_max: u64,
    duration_ms: u64,
}

#[derive(Default)]
struct ReadyStageMetrics {
    manifest_rsync_uri: Option<String>,
    publication_point_rsync_uri: Option<String>,
    ready_count: usize,
    fallback_count: usize,
    complete_count: usize,
    staged_count: usize,
    zero_task_count: usize,
    error_count: usize,
    discovered_children: usize,
    locked_files: usize,
    roa_tasks: usize,
    aspa_objects: usize,
    stage_fresh_ms: u64,
    snapshot_prepare_ms: u64,
    snapshot_current_index_lock_ms: u64,
    snapshot_manifest_load_ms: u64,
    snapshot_manifest_index_lookup_ms: u64,
    snapshot_manifest_blob_load_ms: u64,
    snapshot_manifest_decode_ms: u64,
    snapshot_anti_rollback_ms: u64,
    anti_rollback_meta_hit_count: usize,
    anti_rollback_meta_miss_count: usize,
    snapshot_manifest_entries_ms: u64,
    snapshot_pack_files_ms: u64,
    snapshot_pack_files_index_lookup_ms: u64,
    snapshot_pack_files_blob_load_ms: u64,
    snapshot_ee_path_validate_ms: u64,
    snapshot_manifest_file_count: usize,
    child_discovery_ms: u64,
    child_enqueue_ms: u64,
    ready_queue_wait_ms: u64,
    ready_queue_len_after_pop: usize,
    roa_presence_scan_ms: u64,
    direct_finalize_ms: u64,
    fallback_full_run_ms: u64,
    prepare_ms: u64,
    build_roa_tasks_ms: u64,
    total_ms: u64,
}

#[derive(Default)]
struct ReadyStageBatchMetrics {
    ready_count: usize,
    fallback_count: usize,
    complete_count: usize,
    staged_count: usize,
    zero_task_count: usize,
    error_count: usize,
    discovered_children: usize,
    locked_files: usize,
    roa_tasks: usize,
    aspa_objects: usize,
    stage_fresh_ms_total: u64,
    stage_fresh_ms_max: u64,
    stage_fresh_ms_max_manifest_rsync_uri: Option<String>,
    stage_fresh_ms_max_publication_point_rsync_uri: Option<String>,
    snapshot_prepare_ms_total: u64,
    snapshot_prepare_ms_max: u64,
    snapshot_current_index_lock_ms_total: u64,
    snapshot_current_index_lock_ms_max: u64,
    snapshot_manifest_load_ms_total: u64,
    snapshot_manifest_load_ms_max: u64,
    snapshot_manifest_index_lookup_ms_total: u64,
    snapshot_manifest_index_lookup_ms_max: u64,
    snapshot_manifest_blob_load_ms_total: u64,
    snapshot_manifest_blob_load_ms_max: u64,
    snapshot_manifest_decode_ms_total: u64,
    snapshot_manifest_decode_ms_max: u64,
    snapshot_anti_rollback_ms_total: u64,
    snapshot_anti_rollback_ms_max: u64,
    anti_rollback_meta_hit_count: usize,
    anti_rollback_meta_miss_count: usize,
    snapshot_manifest_entries_ms_total: u64,
    snapshot_manifest_entries_ms_max: u64,
    snapshot_pack_files_ms_total: u64,
    snapshot_pack_files_ms_max: u64,
    snapshot_pack_files_index_lookup_ms_total: u64,
    snapshot_pack_files_index_lookup_ms_max: u64,
    snapshot_pack_files_blob_load_ms_total: u64,
    snapshot_pack_files_blob_load_ms_max: u64,
    snapshot_ee_path_validate_ms_total: u64,
    snapshot_ee_path_validate_ms_max: u64,
    snapshot_manifest_file_count_total: usize,
    snapshot_manifest_file_count_max: usize,
    child_discovery_ms_total: u64,
    child_discovery_ms_max: u64,
    child_enqueue_ms_total: u64,
    child_enqueue_ms_max: u64,
    ready_queue_wait_ms_total: u64,
    ready_queue_wait_ms_max: u64,
    roa_presence_scan_ms_total: u64,
    roa_presence_scan_ms_max: u64,
    direct_finalize_ms_total: u64,
    direct_finalize_ms_max: u64,
    fallback_full_run_ms_total: u64,
    fallback_full_run_ms_max: u64,
    prepare_ms_total: u64,
    prepare_ms_max: u64,
    build_roa_tasks_ms_total: u64,
    build_roa_tasks_ms_max: u64,
    total_ms: u64,
}

impl ReadyStageBatchMetrics {
    fn record(&mut self, metrics: ReadyStageMetrics) {
        self.ready_count += metrics.ready_count;
        self.fallback_count += metrics.fallback_count;
        self.complete_count += metrics.complete_count;
        self.staged_count += metrics.staged_count;
        self.zero_task_count += metrics.zero_task_count;
        self.error_count += metrics.error_count;
        self.discovered_children += metrics.discovered_children;
        self.locked_files += metrics.locked_files;
        self.roa_tasks += metrics.roa_tasks;
        self.aspa_objects += metrics.aspa_objects;
        if metrics.stage_fresh_ms >= self.stage_fresh_ms_max {
            self.stage_fresh_ms_max_manifest_rsync_uri = metrics.manifest_rsync_uri.clone();
            self.stage_fresh_ms_max_publication_point_rsync_uri =
                metrics.publication_point_rsync_uri.clone();
        }
        self.stage_fresh_ms_total += metrics.stage_fresh_ms;
        self.stage_fresh_ms_max = self.stage_fresh_ms_max.max(metrics.stage_fresh_ms);
        self.snapshot_prepare_ms_total += metrics.snapshot_prepare_ms;
        self.snapshot_prepare_ms_max = self
            .snapshot_prepare_ms_max
            .max(metrics.snapshot_prepare_ms);
        self.snapshot_current_index_lock_ms_total += metrics.snapshot_current_index_lock_ms;
        self.snapshot_current_index_lock_ms_max = self
            .snapshot_current_index_lock_ms_max
            .max(metrics.snapshot_current_index_lock_ms);
        self.snapshot_manifest_load_ms_total += metrics.snapshot_manifest_load_ms;
        self.snapshot_manifest_load_ms_max = self
            .snapshot_manifest_load_ms_max
            .max(metrics.snapshot_manifest_load_ms);
        self.snapshot_manifest_index_lookup_ms_total += metrics.snapshot_manifest_index_lookup_ms;
        self.snapshot_manifest_index_lookup_ms_max = self
            .snapshot_manifest_index_lookup_ms_max
            .max(metrics.snapshot_manifest_index_lookup_ms);
        self.snapshot_manifest_blob_load_ms_total += metrics.snapshot_manifest_blob_load_ms;
        self.snapshot_manifest_blob_load_ms_max = self
            .snapshot_manifest_blob_load_ms_max
            .max(metrics.snapshot_manifest_blob_load_ms);
        self.snapshot_manifest_decode_ms_total += metrics.snapshot_manifest_decode_ms;
        self.snapshot_manifest_decode_ms_max = self
            .snapshot_manifest_decode_ms_max
            .max(metrics.snapshot_manifest_decode_ms);
        self.snapshot_anti_rollback_ms_total += metrics.snapshot_anti_rollback_ms;
        self.snapshot_anti_rollback_ms_max = self
            .snapshot_anti_rollback_ms_max
            .max(metrics.snapshot_anti_rollback_ms);
        self.anti_rollback_meta_hit_count += metrics.anti_rollback_meta_hit_count;
        self.anti_rollback_meta_miss_count += metrics.anti_rollback_meta_miss_count;
        self.snapshot_manifest_entries_ms_total += metrics.snapshot_manifest_entries_ms;
        self.snapshot_manifest_entries_ms_max = self
            .snapshot_manifest_entries_ms_max
            .max(metrics.snapshot_manifest_entries_ms);
        self.snapshot_pack_files_ms_total += metrics.snapshot_pack_files_ms;
        self.snapshot_pack_files_ms_max = self
            .snapshot_pack_files_ms_max
            .max(metrics.snapshot_pack_files_ms);
        self.snapshot_pack_files_index_lookup_ms_total +=
            metrics.snapshot_pack_files_index_lookup_ms;
        self.snapshot_pack_files_index_lookup_ms_max = self
            .snapshot_pack_files_index_lookup_ms_max
            .max(metrics.snapshot_pack_files_index_lookup_ms);
        self.snapshot_pack_files_blob_load_ms_total += metrics.snapshot_pack_files_blob_load_ms;
        self.snapshot_pack_files_blob_load_ms_max = self
            .snapshot_pack_files_blob_load_ms_max
            .max(metrics.snapshot_pack_files_blob_load_ms);
        self.snapshot_ee_path_validate_ms_total += metrics.snapshot_ee_path_validate_ms;
        self.snapshot_ee_path_validate_ms_max = self
            .snapshot_ee_path_validate_ms_max
            .max(metrics.snapshot_ee_path_validate_ms);
        self.snapshot_manifest_file_count_total += metrics.snapshot_manifest_file_count;
        self.snapshot_manifest_file_count_max = self
            .snapshot_manifest_file_count_max
            .max(metrics.snapshot_manifest_file_count);
        self.child_discovery_ms_total += metrics.child_discovery_ms;
        self.child_discovery_ms_max = self.child_discovery_ms_max.max(metrics.child_discovery_ms);
        self.child_enqueue_ms_total += metrics.child_enqueue_ms;
        self.child_enqueue_ms_max = self.child_enqueue_ms_max.max(metrics.child_enqueue_ms);
        self.ready_queue_wait_ms_total += metrics.ready_queue_wait_ms;
        self.ready_queue_wait_ms_max = self
            .ready_queue_wait_ms_max
            .max(metrics.ready_queue_wait_ms);
        self.roa_presence_scan_ms_total += metrics.roa_presence_scan_ms;
        self.roa_presence_scan_ms_max = self
            .roa_presence_scan_ms_max
            .max(metrics.roa_presence_scan_ms);
        self.direct_finalize_ms_total += metrics.direct_finalize_ms;
        self.direct_finalize_ms_max = self.direct_finalize_ms_max.max(metrics.direct_finalize_ms);
        self.fallback_full_run_ms_total += metrics.fallback_full_run_ms;
        self.fallback_full_run_ms_max = self
            .fallback_full_run_ms_max
            .max(metrics.fallback_full_run_ms);
        self.prepare_ms_total += metrics.prepare_ms;
        self.prepare_ms_max = self.prepare_ms_max.max(metrics.prepare_ms);
        self.build_roa_tasks_ms_total += metrics.build_roa_tasks_ms;
        self.build_roa_tasks_ms_max = self.build_roa_tasks_ms_max.max(metrics.build_roa_tasks_ms);
        self.total_ms += metrics.total_ms;
    }
}

#[derive(Default)]
struct RoaDispatchMetrics {
    attempted: usize,
    submitted: usize,
    queue_full: bool,
    pending_remaining: usize,
    duration_ms: u64,
}

#[derive(Default)]
struct ObjectDrainMetrics {
    results_drained: usize,
    publication_points_completed: usize,
    worker_ms_total: u64,
    worker_ms_max: u64,
    queue_wait_ms_total: u64,
    queue_wait_ms_max: u64,
    result_budget_exhausted: bool,
    duration_ms: u64,
}

#[derive(Default)]
struct FinalizeSubmitMetrics {
    submitted: usize,
    queue_full: bool,
    duration_ms: u64,
}

#[derive(Default)]
struct FinalizePublicationPointMetrics {
    reduce_ms: u64,
    finalize_ms: u64,
    finalize_queue_wait_ms: Option<u64>,
    finalize_worker_ms: u64,
    snapshot_pack_ms: u64,
    ccr_projection_build_ms: u64,
    ccr_append_ms: u64,
    audit_build_ms: u64,
    locked_files: usize,
    child_count: usize,
    warning_count: usize,
    vrp_count: usize,
    vap_count: usize,
    router_key_count: usize,
    audit_object_count: usize,
}

#[derive(Default)]
struct FinalizeResultsDrainMetrics {
    results_drained: usize,
    reduce_ms_total: u64,
    reduce_ms_max: u64,
    finalize_ms_total: u64,
    finalize_ms_max: u64,
    finalize_queue_wait_ms_max: u64,
    finalize_worker_ms_total: u64,
    finalize_worker_ms_max: u64,
    snapshot_pack_ms_total: u64,
    snapshot_pack_ms_max: u64,
    ccr_projection_build_ms_total: u64,
    ccr_projection_build_ms_max: u64,
    ccr_append_ms_total: u64,
    ccr_append_ms_max: u64,
    audit_build_ms_total: u64,
    audit_build_ms_max: u64,
    duration_ms: u64,
}

#[derive(Default)]
struct RepoDrainMetrics {
    event_count: usize,
    completions: usize,
    ready_enqueued: usize,
    duration_ms: u64,
}

const REPO_RESULT_DRAIN_MAX_EVENTS: usize = 64;

fn elapsed_ms(started: Instant) -> u64 {
    started.elapsed().as_millis() as u64
}

fn emit_control_loop_slow(
    duration_ms: u64,
    repo_poll_timeout: Duration,
    repo_metrics: &RepoDrainMetrics,
    ready_batch_metrics: &ReadyStageBatchMetrics,
    ca_queue_len: usize,
    ready_queue_len: usize,
    ca_waiting_repo_identities: usize,
    pending_roa_dispatch_len: usize,
    inflight_publication_points_len: usize,
    pending_finalization_len: usize,
    finalize_inflight: usize,
) {
    let threshold_ms = crate::logging::progress::control_loop_slow_threshold_ms();
    if duration_ms < threshold_ms {
        return;
    }
    crate::logging::progress::emit!(
        "phase2_control_loop_slow",
        serde_json::json!({
            "duration_ms": duration_ms,
            "slow_threshold_ms": threshold_ms,
            "repo_poll_timeout_ms": repo_poll_timeout.as_millis() as u64,
            "repo_event_count": repo_metrics.event_count,
            "repo_completions": repo_metrics.completions,
            "repo_ready_enqueued": repo_metrics.ready_enqueued,
            "repo_drain_duration_ms": repo_metrics.duration_ms,
            "ready_count": ready_batch_metrics.ready_count,
            "ready_batch_duration_ms": ready_batch_metrics.total_ms,
            "ready_batch_stage_fresh_ms_total": ready_batch_metrics.stage_fresh_ms_total,
            "ready_batch_stage_fresh_ms_max": ready_batch_metrics.stage_fresh_ms_max,
            "ready_batch_stage_fresh_ms_max_manifest_rsync_uri": ready_batch_metrics.stage_fresh_ms_max_manifest_rsync_uri,
            "ready_batch_child_discovery_ms_total": ready_batch_metrics.child_discovery_ms_total,
            "ready_batch_child_discovery_ms_max": ready_batch_metrics.child_discovery_ms_max,
            "ready_batch_prepare_ms_total": ready_batch_metrics.prepare_ms_total,
            "ready_batch_prepare_ms_max": ready_batch_metrics.prepare_ms_max,
            "ready_batch_direct_finalize_ms_total": ready_batch_metrics.direct_finalize_ms_total,
            "ready_batch_direct_finalize_ms_max": ready_batch_metrics.direct_finalize_ms_max,
            "ca_queue_len": ca_queue_len,
            "ready_queue_len": ready_queue_len,
            "ca_waiting_repo_identities": ca_waiting_repo_identities,
            "pending_roa_dispatch_len": pending_roa_dispatch_len,
            "inflight_publication_points_len": inflight_publication_points_len,
            "pending_finalization_len": pending_finalization_len,
            "finalize_inflight": finalize_inflight,
        }),
    );
}

fn compact_phase2_finished_result(
    mut result: PublicationPointRunResult,
    compact_audit: bool,
) -> FinishedPublicationPointResult {
    result.objects.audit.clear();
    if compact_audit {
        result.audit.objects.clear();
        result.audit.warnings.clear();
    }
    FinishedPublicationPointResult::Ok {
        warnings: result.warnings,
        objects: result.objects,
        audit: result.audit,
    }
}

fn compact_phase2_finished_result_result(
    result: Result<PublicationPointRunResult, String>,
    compact_audit: bool,
) -> FinishedPublicationPointResult {
    match result {
        Ok(result) => compact_phase2_finished_result(result, compact_audit),
        Err(err) => FinishedPublicationPointResult::Err(err),
    }
}
