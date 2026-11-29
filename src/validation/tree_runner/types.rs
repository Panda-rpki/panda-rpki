#[derive(Clone, Debug)]
pub(crate) struct FreshPublicationPointStage {
    pub(crate) fresh_point: FreshValidatedPublicationPoint,
    pub(crate) issuer_ca_der: Arc<[u8]>,
    pub(crate) snapshot_prepare_timing: FreshPublicationPointTimingBreakdown,
    pub(crate) snapshot_prepare_ms: u64,
    pub(crate) discovered_children: Vec<DiscoveredChildCaInstance>,
    pub(crate) child_audits: Vec<ObjectAuditEntry>,
    pub(crate) discovered_router_keys: Vec<RouterKeyPayload>,
    pub(crate) child_discovery_ms: u64,
    pub(crate) warnings: Vec<Warning>,
}

#[derive(Debug)]
pub(crate) struct FreshPublicationPointStageError {
    pub(crate) warnings: Vec<Warning>,
    pub(crate) error: ManifestFreshError,
    pub(crate) snapshot_prepare_ms: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct FreshPublicationPointFinalizeOutput {
    pub(crate) result: PublicationPointRunResult,
    pub(crate) snapshot_pack_ms: u64,
    pub(crate) ccr_projection_build_ms: u64,
    pub(crate) ccr_append_ms: u64,
    pub(crate) audit_build_ms: u64,
}

pub struct Rpkiv1PublicationPointRunner<'a> {
    pub store: &'a RocksStore,
    pub policy: &'a Policy,
    pub http_fetcher: &'a dyn Fetcher,
    pub rsync_fetcher: &'a dyn RsyncFetcher,
    pub validation_time: time::OffsetDateTime,
    pub timing: Option<TimingHandle>,
    pub download_log: Option<DownloadLogHandle>,
    pub current_repo_index: Option<CurrentRepoIndexHandle>,
    pub repo_sync_runtime: Option<Arc<dyn RepoSyncRuntime>>,
    pub parallel_phase2_config: Option<ParallelPhase2Config>,
    pub parallel_roa_worker_pool: Option<ParallelRoaWorkerPool>,
    pub ccr_accumulator: Option<Mutex<CcrAccumulator>>,
}
