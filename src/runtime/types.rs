// CLI timing and argument data types.

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct RunStageTiming {
    validation_ms: u64,
    report_build_ms: u64,
    report_write_ms: Option<u64>,
    ccr_build_ms: Option<u64>,
    ccr_write_ms: Option<u64>,
    compare_view_build_ms: Option<u64>,
    compare_view_write_ms: Option<u64>,
    total_ms: u64,
    publication_points: usize,
    repo_sync_ms_total: u64,
    publication_point_repo_sync_ms_total: u64,
    download_event_count: u64,
    rrdp_download_ms_total: u64,
    rsync_download_ms_total: u64,
    download_bytes_total: u64,
    analysis_counts: HashMap<String, u64>,
    analysis_phases: HashMap<String, DurationStats>,
    analysis_top_publication_points: Vec<TopDurationEntry>,
    analysis_top_publication_point_steps: Vec<TopDurationEntry>,
    memory_telemetry: Option<MemoryTelemetrySummary>,
}

fn record_memory_checkpoint(
    checkpoints: &mut Vec<MemoryTelemetryCheckpoint>,
    label: &str,
    total_started: &std::time::Instant,
    store: &RocksStore,
) {
    checkpoints.push(MemoryTelemetryCheckpoint {
        label: label.to_string(),
        elapsed_ms: total_started.elapsed().as_millis() as u64,
        process: crate::output::memory::process_memory_snapshot(label),
        rocksdb: store.memory_snapshot(),
    });
}

fn memory_trim_probe_enabled() -> bool {
    std::env::var("RPKI_MEMORY_TRIM_PROBE")
        .map(|value| matches!(value.as_str(), "1" | "true" | "TRUE" | "yes" | "YES"))
        .unwrap_or(false)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RunConfig {
    /// Validation summary output path.
    pub summary_out_path: Option<PathBuf>,
    pub tal_urls: Vec<String>,
    pub tal_paths: Vec<PathBuf>,
    pub ta_paths: Vec<PathBuf>,
    pub tal_url: Option<String>,
    pub tal_path: Option<PathBuf>,
    pub ta_path: Option<PathBuf>,
    pub parallel_phase1_config: ParallelPhase1Config,
    pub parallel_phase2_config: ParallelPhase2Config,
    pub tal_inputs: Vec<TalInputSpec>,
    pub ta_constraints: TaConstraintsByTal,
    pub tak_observations_dir: Option<PathBuf>,
    pub tak_defer_successors: bool,

    pub db_path: PathBuf,
    pub raw_store_db: Option<PathBuf>,
    pub repo_bytes_db: Option<PathBuf>,
    pub policy_path: Option<PathBuf>,
    pub strict_policy: Option<StrictPolicy>,
    pub resource_validation_mode: Option<ResourceValidationMode>,
    pub report_json_path: Option<PathBuf>,
    pub report_json_compact: bool,
    pub skip_report_build: bool,
    pub ccr_out_path: Option<PathBuf>,
    pub vrps_csv_out_path: Option<PathBuf>,
    pub vaps_csv_out_path: Option<PathBuf>,
    pub compare_view_trust_anchor: Option<String>,
    pub memory_trim_after_validation: bool,

    pub rsync_local_dir: Option<PathBuf>,
    pub disable_rrdp: bool,
    pub rsync_command: Option<PathBuf>,

    pub http_timeout_secs: u64,
    /// Per-resource RRDP response timeouts; None selects the fetcher default.
    pub rrdp_snapshot_timeout_secs: Option<u64>,
    pub rrdp_delta_timeout_secs: Option<u64>,
    pub http_root_cert_paths: Vec<PathBuf>,
    pub rsync_timeout_secs: u64,
    pub rsync_mirror_root: Option<PathBuf>,
    pub rsync_scope_policy: RsyncScopePolicy,

    pub max_ca_depth: usize,
    pub max_instances: Option<usize>,
    pub validation_time: Option<time::OffsetDateTime>,

    pub analyze: bool,
    pub analysis_out_path: Option<PathBuf>,
}
