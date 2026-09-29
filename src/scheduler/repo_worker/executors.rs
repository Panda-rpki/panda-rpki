// Repository sync and transport executor implementations.

const RETRY_SHORT_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoWorkerPoolConfig {
    pub max_workers: usize,
}

impl From<&ParallelPhase1Config> for RepoWorkerPoolConfig {
    fn from(value: &ParallelPhase1Config) -> Self {
        Self {
            max_workers: value.max_repo_sync_workers_global,
        }
    }
}

pub trait RepoSyncExecutor: Send + Sync + 'static {
    fn execute(&self, task: RepoSyncTask) -> RepoSyncResultEnvelope;
}

pub trait RepoTransportExecutor: Send + Sync + 'static {
    fn execute_transport(&self, task: RepoTransportTask) -> RepoTransportResultEnvelope;
}

pub struct LiveRrdpTransportExecutor<H: Fetcher> {
    store: Arc<RocksStore>,
    current_repo_index: CurrentRepoIndexHandle,
    http_fetcher: Arc<H>,
    timing: Option<TimingHandle>,
    download_log: Option<DownloadLogHandle>,
}

impl<H: Fetcher> LiveRrdpTransportExecutor<H> {
    pub fn new(
        store: Arc<RocksStore>,
        current_repo_index: CurrentRepoIndexHandle,
        http_fetcher: Arc<H>,
        timing: Option<TimingHandle>,
        download_log: Option<DownloadLogHandle>,
    ) -> Self {
        Self {
            store,
            current_repo_index,
            http_fetcher,
            timing,
            download_log,
        }
    }
}

impl<H: Fetcher + 'static> RepoTransportExecutor for LiveRrdpTransportExecutor<H> {
    fn execute_transport(&self, task: RepoTransportTask) -> RepoTransportResultEnvelope {
        let started = std::time::Instant::now();
        debug_assert_eq!(task.mode, RepoTransportMode::Rrdp);
        let notification_uri = task
            .repo_identity
            .notification_uri
            .as_deref()
            .expect("rrdp transport requires notification uri");
        let sync_result = if task.retry_short_timeout {
            crate::repository::fetch::http::with_scoped_http_timeout_override(
                RETRY_SHORT_TIMEOUT,
                || {
                    run_rrdp_transport(
                        self.store.as_ref(),
                        notification_uri,
                        Some(&self.current_repo_index),
                        self.http_fetcher.as_ref(),
                        self.timing.as_ref(),
                        self.download_log.as_ref(),
                    )
                },
            )
        } else {
            run_rrdp_transport(
                self.store.as_ref(),
                notification_uri,
                Some(&self.current_repo_index),
                self.http_fetcher.as_ref(),
                self.timing.as_ref(),
                self.download_log.as_ref(),
            )
        };
        match sync_result {
            Ok(_) => RepoTransportResultEnvelope {
                dedup_key: task.dedup_key,
                rsync_failure_scope_uri: task.rsync_failure_scope_uri,
                repo_identity: task.repo_identity,
                mode: RepoTransportMode::Rrdp,
                tal_id: task.tal_id,
                rir_id: task.rir_id,
                timing_ms: started.elapsed().as_millis() as u64,
                result: RepoTransportResultKind::Success {
                    source: "rrdp".to_string(),
                    warnings: Vec::new(),
                },
            },
            Err(err) => RepoTransportResultEnvelope {
                dedup_key: task.dedup_key,
                rsync_failure_scope_uri: task.rsync_failure_scope_uri,
                repo_identity: task.repo_identity,
                mode: RepoTransportMode::Rrdp,
                tal_id: task.tal_id,
                rir_id: task.rir_id,
                timing_ms: started.elapsed().as_millis() as u64,
                result: RepoTransportResultKind::Failed {
                    detail: err.to_string(),
                    warnings: Vec::new(),
                    error_class: RepoTransportErrorClass::Unknown,
                },
            },
        }
    }
}

pub struct LiveRsyncTransportExecutor<R: RsyncFetcher> {
    store: Arc<RocksStore>,
    current_repo_index: CurrentRepoIndexHandle,
    rsync_fetcher: Arc<R>,
    timing: Option<TimingHandle>,
    download_log: Option<DownloadLogHandle>,
}

impl<R: RsyncFetcher> LiveRsyncTransportExecutor<R> {
    pub fn new(
        store: Arc<RocksStore>,
        current_repo_index: CurrentRepoIndexHandle,
        rsync_fetcher: Arc<R>,
        timing: Option<TimingHandle>,
        download_log: Option<DownloadLogHandle>,
    ) -> Self {
        Self {
            store,
            current_repo_index,
            rsync_fetcher,
            timing,
            download_log,
        }
    }
}

impl<R: RsyncFetcher + 'static> RepoTransportExecutor for LiveRsyncTransportExecutor<R> {
    fn execute_transport(&self, task: RepoTransportTask) -> RepoTransportResultEnvelope {
        let started = std::time::Instant::now();
        debug_assert_eq!(task.mode, RepoTransportMode::Rsync);
        let sync_result = if task.retry_short_timeout {
            with_scoped_rsync_timeout_override(RETRY_SHORT_TIMEOUT, || {
                with_scoped_rsync_fail_fast_profile(
                    RsyncFailFastProfile {
                        initial_wall_clock_timeout: RETRY_SHORT_TIMEOUT,
                        max_wall_clock_timeout: RETRY_SHORT_TIMEOUT,
                        max_attempts: 1,
                    },
                    || {
                        run_rsync_transport(
                            self.store.as_ref(),
                            &task.repo_identity.rsync_base_uri,
                            Some(&self.current_repo_index),
                            self.rsync_fetcher.as_ref(),
                            self.timing.as_ref(),
                            self.download_log.as_ref(),
                        )
                    },
                )
            })
        } else {
            run_rsync_transport(
                self.store.as_ref(),
                &task.repo_identity.rsync_base_uri,
                Some(&self.current_repo_index),
                self.rsync_fetcher.as_ref(),
                self.timing.as_ref(),
                self.download_log.as_ref(),
            )
        };
        match sync_result {
            Ok(_) => RepoTransportResultEnvelope {
                dedup_key: task.dedup_key,
                rsync_failure_scope_uri: task.rsync_failure_scope_uri,
                repo_identity: task.repo_identity,
                mode: RepoTransportMode::Rsync,
                tal_id: task.tal_id,
                rir_id: task.rir_id,
                timing_ms: started.elapsed().as_millis() as u64,
                result: RepoTransportResultKind::Success {
                    source: "rsync".to_string(),
                    warnings: Vec::new(),
                },
            },
            Err(err) => RepoTransportResultEnvelope {
                dedup_key: task.dedup_key,
                rsync_failure_scope_uri: task.rsync_failure_scope_uri,
                repo_identity: task.repo_identity,
                mode: RepoTransportMode::Rsync,
                tal_id: task.tal_id,
                rir_id: task.rir_id,
                timing_ms: started.elapsed().as_millis() as u64,
                result: RepoTransportResultKind::Failed {
                    detail: err.to_string(),
                    warnings: Vec::new(),
                    error_class: RepoTransportErrorClass::Unknown,
                },
            },
        }
    }
}

pub struct LiveRepoTransportExecutor<H: Fetcher, R: RsyncFetcher> {
    rrdp: LiveRrdpTransportExecutor<H>,
    rsync: LiveRsyncTransportExecutor<R>,
}

impl<H: Fetcher, R: RsyncFetcher> LiveRepoTransportExecutor<H, R> {
    pub fn new(
        store: Arc<RocksStore>,
        current_repo_index: CurrentRepoIndexHandle,
        http_fetcher: Arc<H>,
        rsync_fetcher: Arc<R>,
        timing: Option<TimingHandle>,
        download_log: Option<DownloadLogHandle>,
    ) -> Self {
        Self {
            rrdp: LiveRrdpTransportExecutor::new(
                Arc::clone(&store),
                current_repo_index.clone(),
                http_fetcher,
                timing.clone(),
                download_log.clone(),
            ),
            rsync: LiveRsyncTransportExecutor::new(
                store,
                current_repo_index,
                rsync_fetcher,
                timing,
                download_log,
            ),
        }
    }
}

impl<H: Fetcher + 'static, R: RsyncFetcher + 'static> RepoTransportExecutor
    for LiveRepoTransportExecutor<H, R>
{
    fn execute_transport(&self, task: RepoTransportTask) -> RepoTransportResultEnvelope {
        match task.mode {
            RepoTransportMode::Rrdp => self.rrdp.execute_transport(task),
            RepoTransportMode::Rsync => self.rsync.execute_transport(task),
        }
    }
}

pub struct LiveRepoSyncExecutor<H: Fetcher, R: RsyncFetcher> {
    store: Arc<RocksStore>,
    policy: Policy,
    http_fetcher: Arc<H>,
    rsync_fetcher: Arc<R>,
    timing: Option<TimingHandle>,
    download_log: Option<DownloadLogHandle>,
}

impl<H: Fetcher, R: RsyncFetcher> LiveRepoSyncExecutor<H, R> {
    pub fn new(
        store: Arc<RocksStore>,
        policy: Policy,
        http_fetcher: Arc<H>,
        rsync_fetcher: Arc<R>,
        timing: Option<TimingHandle>,
        download_log: Option<DownloadLogHandle>,
    ) -> Self {
        Self {
            store,
            policy,
            http_fetcher,
            rsync_fetcher,
            timing,
            download_log,
        }
    }
}

impl<H: Fetcher + 'static, R: RsyncFetcher + 'static> RepoSyncExecutor
    for LiveRepoSyncExecutor<H, R>
{
    fn execute(&self, task: RepoSyncTask) -> RepoSyncResultEnvelope {
        let started = std::time::Instant::now();
        crate::logging::progress::emit!(
            "phase1_repo_worker_execute_start",
            serde_json::json!({
                "repo_key_rsync_base_uri": task.repo_key.rsync_base_uri,
                "repo_key_notification_uri": task.repo_key.notification_uri,
                "tal_id": task.tal_id,
                "rir_id": task.rir_id,
            }),
        );
        match sync_publication_point(
            self.store.as_ref(),
            &self.policy,
            task.repo_key.notification_uri.as_deref(),
            &task.repo_key.rsync_base_uri,
            self.http_fetcher.as_ref(),
            self.rsync_fetcher.as_ref(),
            self.timing.as_ref(),
            self.download_log.as_ref(),
        ) {
            Ok(res) => {
                let timing_ms = started.elapsed().as_millis() as u64;
                crate::logging::progress::emit!(
                    "phase1_repo_worker_execute_finish",
                    serde_json::json!({
                        "repo_key_rsync_base_uri": task.repo_key.rsync_base_uri,
                        "repo_key_notification_uri": task.repo_key.notification_uri,
                        "result": "success",
                        "phase": repo_sync_phase_label(res.phase),
                        "timing_ms": timing_ms,
                    }),
                );
                RepoSyncResultEnvelope {
                    repo_key: task.repo_key.clone(),
                    tal_id: task.tal_id,
                    rir_id: task.rir_id,
                    result: super::types::RepoSyncResultKind::Success(
                        super::types::RepoSyncResultRef {
                            repo_key: task.repo_key,
                            source: repo_sync_source_label(res.source).to_string(),
                        },
                    ),
                    phase: Some(repo_sync_phase_label(res.phase).to_string()),
                    timing_ms,
                    warnings: res.warnings,
                }
            }
            Err(err) => {
                let timing_ms = started.elapsed().as_millis() as u64;
                crate::logging::progress::emit!(
                    "phase1_repo_worker_execute_finish",
                    serde_json::json!({
                        "repo_key_rsync_base_uri": task.repo_key.rsync_base_uri,
                        "repo_key_notification_uri": task.repo_key.notification_uri,
                        "result": "failed",
                        "phase": "repo_sync_failed",
                        "timing_ms": timing_ms,
                        "error": err.to_string(),
                    }),
                );
                RepoSyncResultEnvelope {
                    repo_key: task.repo_key,
                    tal_id: task.tal_id,
                    rir_id: task.rir_id,
                    result: super::types::RepoSyncResultKind::Failed {
                        detail: err.to_string(),
                    },
                    phase: Some("repo_sync_failed".to_string()),
                    timing_ms,
                    warnings: Vec::new(),
                }
            }
        }
    }
}

fn repo_sync_source_label(source: RepoSyncSource) -> &'static str {
    match source {
        RepoSyncSource::Rrdp => "rrdp",
        RepoSyncSource::Rsync => "rsync",
    }
}

fn repo_sync_phase_label(phase: crate::repository::sync::repo::RepoSyncPhase) -> &'static str {
    match phase {
        crate::repository::sync::repo::RepoSyncPhase::RrdpOk => "rrdp_ok",
        crate::repository::sync::repo::RepoSyncPhase::RrdpFailedRsyncOk => "rrdp_failed_rsync_ok",
        crate::repository::sync::repo::RepoSyncPhase::RsyncOnlyOk => "rsync_only_ok",
    }
}
