pub fn run_tree_from_tal_url_parallel_phase1_audit<H, R>(
    store: Arc<crate::repository::storage::RocksStore>,
    policy: &crate::validation::policy::Policy,
    tal_url: &str,
    http_fetcher: &H,
    rsync_fetcher: &R,
    validation_time: time::OffsetDateTime,
    config: &TreeRunConfig,
    parallel_config: ParallelPhase1Config,
    collect_current_repo_objects: bool,
) -> Result<RunTreeFromTalAuditOutput, RunTreeFromTalError>
where
    H: Fetcher + Clone + 'static,
    R: crate::repository::fetch::rsync::RsyncFetcher + Clone + 'static,
{
    let discovery = discover_root_ca_instance_from_tal_url_with_policy(
        policy,
        http_fetcher,
        rsync_fetcher,
        tal_url,
    )?;
    run_single_root_parallel_audit_inner(
        store,
        policy,
        discovery,
        vec![TalInputSpec::from_url(tal_url.to_string())],
        http_fetcher,
        rsync_fetcher,
        validation_time,
        config,
        parallel_config,
        None,
        collect_current_repo_objects,
        None,
    )
}

pub fn run_tree_from_tal_and_ta_der_parallel_phase1_audit<H, R>(
    store: Arc<crate::repository::storage::RocksStore>,
    policy: &crate::validation::policy::Policy,
    tal_bytes: &[u8],
    ta_der: &[u8],
    resolved_ta_uri: Option<&url::Url>,
    http_fetcher: &H,
    rsync_fetcher: &R,
    validation_time: time::OffsetDateTime,
    config: &TreeRunConfig,
    parallel_config: ParallelPhase1Config,
    collect_current_repo_objects: bool,
) -> Result<RunTreeFromTalAuditOutput, RunTreeFromTalError>
where
    H: Fetcher + Clone + 'static,
    R: crate::repository::fetch::rsync::RsyncFetcher + Clone + 'static,
{
    let discovery = discover_root_ca_instance_from_tal_and_ta_der_with_policy(
        policy,
        tal_bytes,
        ta_der,
        resolved_ta_uri,
    )?;
    let derived_tal_id = derive_tal_id(&discovery);
    let tal_inputs = vec![TalInputSpec {
        tal_id: derived_tal_id.clone(),
        rir_id: derived_tal_id,
        source: TalSource::DerBytes {
            tal_url: discovery
                .tal_url
                .clone()
                .unwrap_or_else(|| "embedded-tal".to_string()),
            tal_bytes: tal_bytes.to_vec(),
            ta_der: ta_der.to_vec(),
        },
    }];
    run_single_root_parallel_audit_inner(
        store,
        policy,
        discovery,
        tal_inputs,
        http_fetcher,
        rsync_fetcher,
        validation_time,
        config,
        parallel_config,
        None,
        collect_current_repo_objects,
        None,
    )
}

pub fn run_tree_from_multiple_tals_parallel_phase1_audit<H, R>(
    store: Arc<crate::repository::storage::RocksStore>,
    policy: &crate::validation::policy::Policy,
    tal_inputs: Vec<TalInputSpec>,
    http_fetcher: &H,
    rsync_fetcher: &R,
    validation_time: time::OffsetDateTime,
    config: &TreeRunConfig,
    parallel_config: ParallelPhase1Config,
    collect_current_repo_objects: bool,
) -> Result<RunTreeFromTalAuditOutput, RunTreeFromTalError>
where
    H: Fetcher + Clone + 'static,
    R: crate::repository::fetch::rsync::RsyncFetcher + Clone + 'static,
{
    run_multi_root_parallel_audit_inner(
        store,
        policy,
        tal_inputs,
        http_fetcher,
        rsync_fetcher,
        validation_time,
        config,
        parallel_config,
        None,
        collect_current_repo_objects,
        None,
    )
}

pub fn run_tree_from_tal_url_parallel_phase2_audit<H, R>(
    store: Arc<crate::repository::storage::RocksStore>,
    policy: &crate::validation::policy::Policy,
    tal_url: &str,
    http_fetcher: &H,
    rsync_fetcher: &R,
    validation_time: time::OffsetDateTime,
    config: &TreeRunConfig,
    parallel_config: ParallelPhase1Config,
    phase2_config: ParallelPhase2Config,
    collect_current_repo_objects: bool,
) -> Result<RunTreeFromTalAuditOutput, RunTreeFromTalError>
where
    H: Fetcher + Clone + 'static,
    R: crate::repository::fetch::rsync::RsyncFetcher + Clone + 'static,
{
    let discovery = discover_root_ca_instance_from_tal_url_with_policy(
        policy,
        http_fetcher,
        rsync_fetcher,
        tal_url,
    )?;
    run_single_root_parallel_audit_inner(
        store,
        policy,
        discovery,
        vec![TalInputSpec::from_url(tal_url.to_string())],
        http_fetcher,
        rsync_fetcher,
        validation_time,
        config,
        parallel_config,
        Some(phase2_config),
        collect_current_repo_objects,
        None,
    )
}

pub fn run_tree_from_tal_url_parallel_phase2_audit_with_timing<H, R>(
    store: Arc<crate::repository::storage::RocksStore>,
    policy: &crate::validation::policy::Policy,
    tal_url: &str,
    http_fetcher: &H,
    rsync_fetcher: &R,
    validation_time: time::OffsetDateTime,
    config: &TreeRunConfig,
    parallel_config: ParallelPhase1Config,
    phase2_config: ParallelPhase2Config,
    collect_current_repo_objects: bool,
    timing: &TimingHandle,
) -> Result<RunTreeFromTalAuditOutput, RunTreeFromTalError>
where
    H: Fetcher + Clone + 'static,
    R: crate::repository::fetch::rsync::RsyncFetcher + Clone + 'static,
{
    let discovery = discover_root_ca_instance_from_tal_url_with_policy(
        policy,
        http_fetcher,
        rsync_fetcher,
        tal_url,
    )?;
    run_single_root_parallel_audit_inner(
        store,
        policy,
        discovery,
        vec![TalInputSpec::from_url(tal_url.to_string())],
        http_fetcher,
        rsync_fetcher,
        validation_time,
        config,
        parallel_config,
        Some(phase2_config),
        collect_current_repo_objects,
        Some(timing.clone()),
    )
}

pub fn run_tree_from_tal_and_ta_der_parallel_phase2_audit<H, R>(
    store: Arc<crate::repository::storage::RocksStore>,
    policy: &crate::validation::policy::Policy,
    tal_bytes: &[u8],
    ta_der: &[u8],
    resolved_ta_uri: Option<&url::Url>,
    http_fetcher: &H,
    rsync_fetcher: &R,
    validation_time: time::OffsetDateTime,
    config: &TreeRunConfig,
    parallel_config: ParallelPhase1Config,
    phase2_config: ParallelPhase2Config,
    collect_current_repo_objects: bool,
) -> Result<RunTreeFromTalAuditOutput, RunTreeFromTalError>
where
    H: Fetcher + Clone + 'static,
    R: crate::repository::fetch::rsync::RsyncFetcher + Clone + 'static,
{
    let discovery = discover_root_ca_instance_from_tal_and_ta_der_with_policy(
        policy,
        tal_bytes,
        ta_der,
        resolved_ta_uri,
    )?;
    let derived_tal_id = derive_tal_id(&discovery);
    let tal_inputs = vec![TalInputSpec {
        tal_id: derived_tal_id.clone(),
        rir_id: derived_tal_id,
        source: TalSource::DerBytes {
            tal_url: discovery
                .tal_url
                .clone()
                .unwrap_or_else(|| "embedded-tal".to_string()),
            tal_bytes: tal_bytes.to_vec(),
            ta_der: ta_der.to_vec(),
        },
    }];
    run_single_root_parallel_audit_inner(
        store,
        policy,
        discovery,
        tal_inputs,
        http_fetcher,
        rsync_fetcher,
        validation_time,
        config,
        parallel_config,
        Some(phase2_config),
        collect_current_repo_objects,
        None,
    )
}

pub fn run_tree_from_tal_and_ta_der_parallel_phase2_audit_with_timing<H, R>(
    store: Arc<crate::repository::storage::RocksStore>,
    policy: &crate::validation::policy::Policy,
    tal_bytes: &[u8],
    ta_der: &[u8],
    resolved_ta_uri: Option<&url::Url>,
    http_fetcher: &H,
    rsync_fetcher: &R,
    validation_time: time::OffsetDateTime,
    config: &TreeRunConfig,
    parallel_config: ParallelPhase1Config,
    phase2_config: ParallelPhase2Config,
    collect_current_repo_objects: bool,
    timing: &TimingHandle,
) -> Result<RunTreeFromTalAuditOutput, RunTreeFromTalError>
where
    H: Fetcher + Clone + 'static,
    R: crate::repository::fetch::rsync::RsyncFetcher + Clone + 'static,
{
    let discovery = discover_root_ca_instance_from_tal_and_ta_der_with_policy(
        policy,
        tal_bytes,
        ta_der,
        resolved_ta_uri,
    )?;
    let derived_tal_id = derive_tal_id(&discovery);
    let tal_inputs = vec![TalInputSpec {
        tal_id: derived_tal_id.clone(),
        rir_id: derived_tal_id,
        source: TalSource::DerBytes {
            tal_url: discovery
                .tal_url
                .clone()
                .unwrap_or_else(|| "embedded-tal".to_string()),
            tal_bytes: tal_bytes.to_vec(),
            ta_der: ta_der.to_vec(),
        },
    }];
    run_single_root_parallel_audit_inner(
        store,
        policy,
        discovery,
        tal_inputs,
        http_fetcher,
        rsync_fetcher,
        validation_time,
        config,
        parallel_config,
        Some(phase2_config),
        collect_current_repo_objects,
        Some(timing.clone()),
    )
}

pub fn run_tree_from_multiple_tals_parallel_phase2_audit<H, R>(
    store: Arc<crate::repository::storage::RocksStore>,
    policy: &crate::validation::policy::Policy,
    tal_inputs: Vec<TalInputSpec>,
    http_fetcher: &H,
    rsync_fetcher: &R,
    validation_time: time::OffsetDateTime,
    config: &TreeRunConfig,
    parallel_config: ParallelPhase1Config,
    phase2_config: ParallelPhase2Config,
    collect_current_repo_objects: bool,
) -> Result<RunTreeFromTalAuditOutput, RunTreeFromTalError>
where
    H: Fetcher + Clone + 'static,
    R: crate::repository::fetch::rsync::RsyncFetcher + Clone + 'static,
{
    run_multi_root_parallel_audit_inner(
        store,
        policy,
        tal_inputs,
        http_fetcher,
        rsync_fetcher,
        validation_time,
        config,
        parallel_config,
        Some(phase2_config),
        collect_current_repo_objects,
        None,
    )
}

pub fn run_tree_from_multiple_tals_parallel_phase2_audit_with_timing<H, R>(
    store: Arc<crate::repository::storage::RocksStore>,
    policy: &crate::validation::policy::Policy,
    tal_inputs: Vec<TalInputSpec>,
    http_fetcher: &H,
    rsync_fetcher: &R,
    validation_time: time::OffsetDateTime,
    config: &TreeRunConfig,
    parallel_config: ParallelPhase1Config,
    phase2_config: ParallelPhase2Config,
    collect_current_repo_objects: bool,
    timing: &TimingHandle,
) -> Result<RunTreeFromTalAuditOutput, RunTreeFromTalError>
where
    H: Fetcher + Clone + 'static,
    R: crate::repository::fetch::rsync::RsyncFetcher + Clone + 'static,
{
    run_multi_root_parallel_audit_inner(
        store,
        policy,
        tal_inputs,
        http_fetcher,
        rsync_fetcher,
        validation_time,
        config,
        parallel_config,
        Some(phase2_config),
        collect_current_repo_objects,
        Some(timing.clone()),
    )
}
