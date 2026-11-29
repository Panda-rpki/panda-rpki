fn tal_id_from_url_like(s: &str) -> Option<String> {
    let url = Url::parse(s).ok()?;
    if let Some(last) = url
        .path_segments()
        .and_then(|mut segments| segments.rfind(|seg| !seg.is_empty()))
    {
        let stem = last.rsplit_once('.').map(|(stem, _)| stem).unwrap_or(last);
        let trimmed = stem.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    url.host_str().map(|host| host.to_string())
}

fn derive_tal_id(discovery: &DiscoveredRootCaInstance) -> String {
    discovery
        .tal_url
        .as_deref()
        .and_then(tal_id_from_url_like)
        .or_else(|| {
            discovery
                .trust_anchor
                .resolved_ta_uri
                .as_ref()
                .and_then(|uri| tal_id_from_url_like(uri.as_str()))
        })
        .or_else(|| {
            discovery
                .trust_anchor
                .tal
                .ta_uris
                .first()
                .and_then(|uri| tal_id_from_url_like(uri.as_str()))
        })
        .unwrap_or_else(|| "unknown-tal".to_string())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunTreeFromTalOutput {
    pub discovery: DiscoveredRootCaInstance,
    pub tree: TreeRunOutput,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunTreeFromTalAuditOutput {
    pub discovery: DiscoveredRootCaInstance,
    pub discoveries: Vec<DiscoveredRootCaInstance>,
    pub successful_tal_inputs: Vec<TalInputSpec>,
    pub tree: TreeRunOutput,
    pub publication_points: Vec<PublicationPointAudit>,
    pub downloads: Vec<crate::output::audit::AuditDownloadEvent>,
    pub download_stats: crate::output::audit::AuditDownloadStats,
    pub current_repo_objects: Vec<CurrentRepoObject>,
    pub ccr_accumulator: Option<CcrAccumulator>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TalRootDiscovery {
    pub tal_input: TalInputSpec,
    pub discovery: DiscoveredRootCaInstance,
    pub root_handle: CaInstanceHandle,
}

fn snapshot_current_repo_objects(
    current_repo_index: Option<&CurrentRepoIndexHandle>,
    collect: bool,
) -> Vec<CurrentRepoObject> {
    if !collect {
        return Vec::new();
    }
    current_repo_index
        .and_then(|handle| handle.read().ok().map(|idx| idx.snapshot_objects()))
        .unwrap_or_default()
}

fn make_live_runner<'a>(
    store: &'a crate::repository::storage::RocksStore,
    policy: &'a crate::validation::policy::Policy,
    http_fetcher: &'a dyn Fetcher,
    rsync_fetcher: &'a dyn crate::repository::fetch::rsync::RsyncFetcher,
    validation_time: time::OffsetDateTime,
    timing: Option<TimingHandle>,
    download_log: Option<DownloadLogHandle>,
    current_repo_index: Option<CurrentRepoIndexHandle>,
    repo_sync_runtime: Option<Arc<dyn RepoSyncRuntime>>,
    parallel_phase2_config: Option<ParallelPhase2Config>,
    ccr_accumulator: Option<CcrAccumulator>,
) -> Rpkiv1PublicationPointRunner<'a> {
    let parallel_roa_worker_pool = parallel_phase2_config
        .as_ref()
        .and_then(|config| ParallelRoaWorkerPool::new(config).ok());
    Rpkiv1PublicationPointRunner {
        store,
        policy,
        http_fetcher,
        rsync_fetcher,
        validation_time,
        timing,
        download_log,
        current_repo_index,
        repo_sync_runtime,
        parallel_phase2_config,
        parallel_roa_worker_pool,
        ccr_accumulator: ccr_accumulator.map(Mutex::new),
    }
}

fn build_phase1_repo_sync_runtime<H, R>(
    store: Arc<crate::repository::storage::RocksStore>,
    policy: &crate::validation::policy::Policy,
    http_fetcher: &H,
    rsync_fetcher: &R,
    parallel_config: ParallelPhase1Config,
    timing: Option<TimingHandle>,
    download_log: Option<DownloadLogHandle>,
    tal_inputs: Vec<crate::scheduler::types::TalInputSpec>,
) -> Result<(Arc<dyn RepoSyncRuntime>, CurrentRepoIndexHandle), RunTreeFromTalError>
where
    H: Fetcher + Clone + 'static,
    R: crate::repository::fetch::rsync::RsyncFetcher + Clone + 'static,
{
    let coordinator = GlobalRunCoordinator::new(parallel_config.clone(), tal_inputs);
    let current_repo_index = coordinator.current_repo_index_handle();
    let rsync_fetcher_arc = Arc::new(rsync_fetcher.clone());
    let executor = LiveRepoTransportExecutor::new(
        Arc::clone(&store),
        current_repo_index.clone(),
        Arc::new(http_fetcher.clone()),
        Arc::clone(&rsync_fetcher_arc),
        timing.clone(),
        download_log,
    );
    let pool = RepoTransportWorkerPool::new(RepoWorkerPoolConfig::from(&parallel_config), executor)
        .map_err(RunTreeFromTalError::Setup)?;
    let resolver_rsync_fetcher_arc = Arc::clone(&rsync_fetcher_arc);
    let resolver: Arc<dyn Fn(&str) -> String + Send + Sync> =
        Arc::new(move |base: &str| resolver_rsync_fetcher_arc.dedup_key(base));
    let failure_rsync_fetcher_arc = Arc::clone(&rsync_fetcher_arc);
    let failure_resolver: Arc<dyn Fn(&str) -> Option<String> + Send + Sync> =
        Arc::new(move |base: &str| failure_rsync_fetcher_arc.failure_dedup_key(base));
    let _ = policy; // policy reserved for later runtime-level decisions
    let runtime = Arc::new(Phase1RepoSyncRuntime::new_with_failure_scope(
        coordinator,
        pool,
        resolver,
        failure_resolver,
        policy.sync_preference,
    ));
    Ok((runtime, current_repo_index))
}

fn root_discovery_from_tal_input(
    tal_input: &TalInputSpec,
    http_fetcher: &dyn Fetcher,
    rsync_fetcher: &dyn crate::repository::fetch::rsync::RsyncFetcher,
    strict_name: bool,
) -> Result<DiscoveredRootCaInstance, FromTalError> {
    match &tal_input.source {
        TalSource::Url(url) => {
            if strict_name {
                discover_root_ca_instance_from_tal_url_with_fetchers_strict_name(
                    http_fetcher,
                    rsync_fetcher,
                    url,
                )
            } else {
                discover_root_ca_instance_from_tal_url_with_fetchers(
                    http_fetcher,
                    rsync_fetcher,
                    url,
                )
            }
        }
        TalSource::DerBytes {
            tal_bytes, ta_der, ..
        } => {
            if strict_name {
                discover_root_ca_instance_from_tal_and_ta_der_with_strict_name(
                    tal_bytes, ta_der, None,
                )
            } else {
                discover_root_ca_instance_from_tal_and_ta_der(tal_bytes, ta_der, None)
            }
        }
        TalSource::FilePath(path) => {
            let tal_bytes = std::fs::read(path).map_err(|e| {
                FromTalError::TalFetch(format!("read TAL file failed: {}: {e}", path.display()))
            })?;
            let tal =
                crate::model::tal::Tal::decode_bytes(&tal_bytes).map_err(FromTalError::from)?;
            if strict_name {
                discover_root_ca_instance_from_tal_with_fetchers_strict_name(
                    http_fetcher,
                    rsync_fetcher,
                    tal,
                    None,
                )
            } else {
                discover_root_ca_instance_from_tal_with_fetchers(
                    http_fetcher,
                    rsync_fetcher,
                    tal,
                    None,
                )
            }
        }
        TalSource::FilePathWithTa { tal_path, ta_path } => {
            let tal_bytes = std::fs::read(tal_path).map_err(|e| {
                FromTalError::TalFetch(format!("read TAL file failed: {}: {e}", tal_path.display()))
            })?;
            let ta_der = std::fs::read(ta_path).map_err(|e| {
                FromTalError::TaFetch(format!("read TA file failed: {}: {e}", ta_path.display()))
            })?;
            let resolved_ta_uri = canonical_tal_rsync_uri_from_bytes(&tal_bytes)?;
            if strict_name {
                discover_root_ca_instance_from_tal_and_ta_der_with_strict_name(
                    &tal_bytes,
                    &ta_der,
                    Some(&resolved_ta_uri),
                )
            } else {
                discover_root_ca_instance_from_tal_and_ta_der(
                    &tal_bytes,
                    &ta_der,
                    Some(&resolved_ta_uri),
                )
            }
        }
    }
}

fn discover_root_ca_instance_from_tal_url_with_policy(
    policy: &crate::validation::policy::Policy,
    http_fetcher: &dyn Fetcher,
    rsync_fetcher: &dyn crate::repository::fetch::rsync::RsyncFetcher,
    tal_url: &str,
) -> Result<DiscoveredRootCaInstance, FromTalError> {
    if policy.strict.name {
        discover_root_ca_instance_from_tal_url_with_fetchers_strict_name(
            http_fetcher,
            rsync_fetcher,
            tal_url,
        )
    } else {
        discover_root_ca_instance_from_tal_url_with_fetchers(http_fetcher, rsync_fetcher, tal_url)
    }
}

fn discover_root_ca_instance_from_tal_and_ta_der_with_policy(
    policy: &crate::validation::policy::Policy,
    tal_bytes: &[u8],
    ta_der: &[u8],
    resolved_ta_uri: Option<&Url>,
) -> Result<DiscoveredRootCaInstance, FromTalError> {
    if policy.strict.name {
        discover_root_ca_instance_from_tal_and_ta_der_with_strict_name(
            tal_bytes,
            ta_der,
            resolved_ta_uri,
        )
    } else {
        discover_root_ca_instance_from_tal_and_ta_der(tal_bytes, ta_der, resolved_ta_uri)
    }
}

fn discover_multiple_roots_from_tal_inputs(
    tal_inputs: &[TalInputSpec],
    http_fetcher: &dyn Fetcher,
    rsync_fetcher: &dyn crate::repository::fetch::rsync::RsyncFetcher,
    strict_name: bool,
) -> Result<Vec<TalRootDiscovery>, RunTreeFromTalError> {
    let mut roots = Vec::with_capacity(tal_inputs.len());
    crate::logging::observer::phase("trust_anchor_discovery");
    for tal_input in tal_inputs {
        crate::logging::emit(
            crate::logging::Level::Info,
            "trust_anchor_started",
            || serde_json::json!({"tal_id": tal_input.tal_id}),
        );
        let discovery = match root_discovery_from_tal_input(
            tal_input,
            http_fetcher,
            rsync_fetcher,
            strict_name,
        ) {
            Ok(discovery) => discovery,
            Err(error)
                if should_isolate_multi_tal_strict_name_failure(
                    tal_inputs.len(),
                    strict_name,
                    &error,
                ) =>
            {
                crate::logging::warning!(
                    "warning: skipping TAL '{}' because strict name validation failed during trust anchor discovery: {error}",
                    tal_input.tal_id
                );
                continue;
            }
            Err(error) => {
                crate::logging::emit(
                    crate::logging::Level::Error,
                    "trust_anchor_failed",
                    || serde_json::json!({"tal_id": tal_input.tal_id, "error": error.to_string()}),
                );
                return Err(error.into());
            }
        };
        let root_handle = root_handle_from_trust_anchor(
            &discovery.trust_anchor,
            tal_input.tal_id.clone(),
            None,
            &discovery.ca_instance,
        );
        roots.push(TalRootDiscovery {
            tal_input: tal_input.clone(),
            discovery,
            root_handle,
        });
        crate::logging::emit(
            crate::logging::Level::Info,
            "trust_anchor_completed",
            || serde_json::json!({"tal_id": tal_input.tal_id}),
        );
    }
    if roots.is_empty() {
        return Err(RunTreeFromTalError::Setup(
            "multi-TAL root discovery returned no usable roots after strict name filtering"
                .to_string(),
        ));
    }
    crate::logging::observer::phase("online_validation");
    Ok(roots)
}

fn should_isolate_multi_tal_strict_name_failure(
    tal_input_count: usize,
    strict_name: bool,
    error: &FromTalError,
) -> bool {
    strict_name
        && tal_input_count > 1
        && error.to_string().contains("Name strict validation failed")
}

#[derive(Debug, thiserror::Error)]
pub enum RunTreeFromTalError {
    #[error("{0}")]
    FromTal(#[from] FromTalError),

    #[error("validation setup failed: {0}")]
    Setup(String),

    #[error("{0}")]
    Tree(#[from] TreeRunError),
}

pub fn root_handle_from_trust_anchor(
    trust_anchor: &TrustAnchor,
    tal_id: String,
    ca_certificate_rsync_uri: Option<String>,
    ca_instance: &crate::validation::ca_instance::CaInstanceUris,
) -> CaInstanceHandle {
    let ta_rc = trust_anchor.ta_certificate.rc_ca.clone();
    CaInstanceHandle {
        anchor_namespace: <sha2::Sha256 as sha2::Digest>::digest(
            &trust_anchor.tal.subject_public_key_info_der,
        )
        .into(),
        depth: 0,
        tal_id,
        parent_manifest_rsync_uri: None,
        ca_certificate: CaCertificateRef::inline_der(trust_anchor.ta_certificate.raw_der.clone()),
        ca_certificate_rsync_uri,
        effective_ip_resources: ta_rc.tbs.extensions.ip_resources.clone(),
        effective_as_resources: ta_rc.tbs.extensions.as_resources.clone(),
        rsync_base_uri: ca_instance.rsync_base_uri.clone(),
        manifest_rsync_uri: ca_instance.manifest_rsync_uri.clone(),
        manifest_sia_uris: ca_instance.manifest_sia_uris.clone(),
        publication_point_rsync_uri: ca_instance.publication_point_rsync_uri.clone(),
        rrdp_notification_uri: ca_instance.rrdp_notification_uri.clone(),
    }
}
