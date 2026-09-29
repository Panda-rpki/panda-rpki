pub fn run_tree_from_tal_url_serial(
    store: &crate::repository::storage::RocksStore,
    policy: &crate::validation::policy::Policy,
    tal_url: &str,
    http_fetcher: &dyn Fetcher,
    rsync_fetcher: &dyn crate::repository::fetch::rsync::RsyncFetcher,
    validation_time: time::OffsetDateTime,
    config: &TreeRunConfig,
) -> Result<RunTreeFromTalOutput, RunTreeFromTalError> {
    let discovery = discover_root_ca_instance_from_tal_url_with_policy(
        policy,
        http_fetcher,
        rsync_fetcher,
        tal_url,
    )?;

    let runner = make_live_runner(
        store,
        policy,
        http_fetcher,
        rsync_fetcher,
        validation_time,
        None,
        None,
        None,
        None,
        None,
        None,
    );

    let root = root_handle_from_trust_anchor(
        &discovery.trust_anchor,
        derive_tal_id(&discovery),
        None,
        &discovery.ca_instance,
    );
    let tree = run_tree_serial(root, &runner, config)?;

    Ok(RunTreeFromTalOutput { discovery, tree })
}

pub fn run_tree_from_tal_url_serial_audit(
    store: &crate::repository::storage::RocksStore,
    policy: &crate::validation::policy::Policy,
    tal_url: &str,
    http_fetcher: &dyn Fetcher,
    rsync_fetcher: &dyn crate::repository::fetch::rsync::RsyncFetcher,
    validation_time: time::OffsetDateTime,
    config: &TreeRunConfig,
) -> Result<RunTreeFromTalAuditOutput, RunTreeFromTalError> {
    let discovery = discover_root_ca_instance_from_tal_url_with_policy(
        policy,
        http_fetcher,
        rsync_fetcher,
        tal_url,
    )?;

    let download_log = DownloadLogHandle::new();
    let runner = make_live_runner(
        store,
        policy,
        http_fetcher,
        rsync_fetcher,
        validation_time,
        None,
        Some(download_log.clone()),
        None,
        None,
        None,
        None,
    );

    let root = root_handle_from_trust_anchor(
        &discovery.trust_anchor,
        derive_tal_id(&discovery),
        None,
        &discovery.ca_instance,
    );
    let TreeRunAuditOutput {
        tree,
        publication_points,
    } = run_tree_serial_audit(root, &runner, config)?;

    let downloads = download_log.snapshot_events();
    let download_stats = DownloadLogHandle::stats_from_events(&downloads);
    Ok(RunTreeFromTalAuditOutput {
        discovery: discovery.clone(),
        discoveries: vec![discovery],
        successful_tal_inputs: Vec::new(),
        tree,
        publication_points,
        downloads,
        download_stats,
        current_repo_objects: Vec::new(),
        ccr_accumulator: None,
    })
}

pub fn run_tree_from_tal_url_serial_audit_with_timing(
    store: &crate::repository::storage::RocksStore,
    policy: &crate::validation::policy::Policy,
    tal_url: &str,
    http_fetcher: &dyn Fetcher,
    rsync_fetcher: &dyn crate::repository::fetch::rsync::RsyncFetcher,
    validation_time: time::OffsetDateTime,
    config: &TreeRunConfig,
    timing: &TimingHandle,
) -> Result<RunTreeFromTalAuditOutput, RunTreeFromTalError> {
    let _tal = timing.span_phase("tal_bootstrap");
    let discovery = discover_root_ca_instance_from_tal_url_with_policy(
        policy,
        http_fetcher,
        rsync_fetcher,
        tal_url,
    )?;
    drop(_tal);

    let download_log = DownloadLogHandle::new();
    let runner = make_live_runner(
        store,
        policy,
        http_fetcher,
        rsync_fetcher,
        validation_time,
        Some(timing.clone()),
        Some(download_log.clone()),
        None,
        None,
        None,
        None,
    );

    let root = root_handle_from_trust_anchor(
        &discovery.trust_anchor,
        derive_tal_id(&discovery),
        None,
        &discovery.ca_instance,
    );
    let _tree = timing.span_phase("tree_run_total");
    let TreeRunAuditOutput {
        tree,
        publication_points,
    } = run_tree_serial_audit(root, &runner, config)?;

    let downloads = download_log.snapshot_events();
    let download_stats = DownloadLogHandle::stats_from_events(&downloads);
    Ok(RunTreeFromTalAuditOutput {
        discovery: discovery.clone(),
        discoveries: vec![discovery],
        successful_tal_inputs: Vec::new(),
        tree,
        publication_points,
        downloads,
        download_stats,
        current_repo_objects: Vec::new(),
        ccr_accumulator: None,
    })
}

fn run_single_root_parallel_audit_inner<H, R>(
    store: Arc<crate::repository::storage::RocksStore>,
    policy: &crate::validation::policy::Policy,
    discovery: DiscoveredRootCaInstance,
    tal_inputs: Vec<TalInputSpec>,
    http_fetcher: &H,
    rsync_fetcher: &R,
    validation_time: time::OffsetDateTime,
    config: &TreeRunConfig,
    parallel_config: ParallelPhase1Config,
    phase2_config: Option<ParallelPhase2Config>,
    collect_current_repo_objects: bool,
    timing: Option<TimingHandle>,
) -> Result<RunTreeFromTalAuditOutput, RunTreeFromTalError>
where
    H: Fetcher + Clone + 'static,
    R: crate::repository::fetch::rsync::RsyncFetcher + Clone + 'static,
{
    let phase2_enabled = phase2_config.is_some();
    let download_log = DownloadLogHandle::new();
    let (runtime, current_repo_index) = build_phase1_repo_sync_runtime(
        Arc::clone(&store),
        policy,
        http_fetcher,
        rsync_fetcher,
        parallel_config,
        timing.clone(),
        Some(download_log.clone()),
        tal_inputs,
    )?;
    let current_repo_index_for_output = current_repo_index.clone();
    let runner = make_live_runner(
        store.as_ref(),
        policy,
        http_fetcher,
        rsync_fetcher,
        validation_time,
        timing.clone(),
        Some(download_log.clone()),
        Some(current_repo_index),
        Some(Arc::clone(&runtime)),
        phase2_config,
        (phase2_enabled && config.build_ccr_accumulator)
            .then(|| CcrAccumulator::new(vec![discovery.trust_anchor.clone()])),
    );

    let root = root_handle_from_trust_anchor(
        &discovery.trust_anchor,
        derive_tal_id(&discovery),
        None,
        &discovery.ca_instance,
    );
    let TreeRunAuditOutput {
        tree,
        publication_points,
    } = if phase2_enabled {
        run_tree_parallel_phase2_audit(root, &runner, config)?
    } else {
        run_tree_serial_audit(root, &runner, config)?
    };
    let downloads = download_log.snapshot_events();
    let download_stats = DownloadLogHandle::stats_from_events(&downloads);
    Ok(RunTreeFromTalAuditOutput {
        discovery: discovery.clone(),
        discoveries: vec![discovery],
        successful_tal_inputs: Vec::new(),
        tree,
        publication_points,
        downloads,
        download_stats,
        current_repo_objects: snapshot_current_repo_objects(
            Some(&current_repo_index_for_output),
            collect_current_repo_objects,
        ),
        ccr_accumulator: runner.ccr_accumulator_snapshot(),
    })
}

fn run_multi_root_parallel_audit_inner<H, R>(
    store: Arc<crate::repository::storage::RocksStore>,
    policy: &crate::validation::policy::Policy,
    tal_inputs: Vec<TalInputSpec>,
    http_fetcher: &H,
    rsync_fetcher: &R,
    validation_time: time::OffsetDateTime,
    config: &TreeRunConfig,
    parallel_config: ParallelPhase1Config,
    phase2_config: Option<ParallelPhase2Config>,
    collect_current_repo_objects: bool,
    timing: Option<TimingHandle>,
) -> Result<RunTreeFromTalAuditOutput, RunTreeFromTalError>
where
    H: Fetcher + Clone + 'static,
    R: crate::repository::fetch::rsync::RsyncFetcher + Clone + 'static,
{
    // Constraints are an immutable per-run policy snapshot.  The phase-2
    // ready-stage binds the snapshot to each CA's TAL and moves an Arc into
    // ROA/ASPA worker state, so constrained multi-TAL runs retain the same
    // parallel scheduler as unconstrained runs.
    let phase2_enabled = phase2_config.is_some();
    if tal_inputs.is_empty() {
        return Err(RunTreeFromTalError::Setup(
            "multi-TAL run requires at least one TAL input".to_string(),
        ));
    }
    let roots = discover_multiple_roots_from_tal_inputs(
        &tal_inputs,
        http_fetcher,
        rsync_fetcher,
        policy.strict.name,
    )?;
    let primary = roots.first().cloned().ok_or_else(|| {
        RunTreeFromTalError::Setup("multi-TAL root discovery returned no roots".to_string())
    })?;
    let discoveries = roots
        .iter()
        .map(|item| item.discovery.clone())
        .collect::<Vec<_>>();
    let successful_tal_inputs = roots
        .iter()
        .map(|item| item.tal_input.clone())
        .collect::<Vec<_>>();
    let root_handles = roots
        .iter()
        .map(|item| item.root_handle.clone())
        .collect::<Vec<_>>();

    let download_log = DownloadLogHandle::new();
    let (runtime, current_repo_index) = build_phase1_repo_sync_runtime(
        Arc::clone(&store),
        policy,
        http_fetcher,
        rsync_fetcher,
        parallel_config,
        timing.clone(),
        Some(download_log.clone()),
        successful_tal_inputs.clone(),
    )?;
    let current_repo_index_for_output = current_repo_index.clone();
    let runner = make_live_runner(
        store.as_ref(),
        policy,
        http_fetcher,
        rsync_fetcher,
        validation_time,
        timing.clone(),
        Some(download_log.clone()),
        Some(current_repo_index),
        Some(Arc::clone(&runtime)),
        phase2_config,
        (phase2_enabled && config.build_ccr_accumulator).then(|| {
            CcrAccumulator::new(
                discoveries
                    .iter()
                    .map(|item| item.trust_anchor.clone())
                    .collect::<Vec<_>>(),
            )
        }),
    );

    let TreeRunAuditOutput {
        tree,
        publication_points,
    } = if phase2_enabled {
        run_tree_parallel_phase2_audit_multi_root(root_handles, &runner, config)?
    } else {
        run_tree_serial_audit_multi_root(root_handles, &runner, config)?
    };
    let downloads = download_log.snapshot_events();
    let download_stats = DownloadLogHandle::stats_from_events(&downloads);
    Ok(RunTreeFromTalAuditOutput {
        discovery: primary.discovery.clone(),
        discoveries,
        successful_tal_inputs,
        tree,
        publication_points,
        downloads,
        download_stats,
        current_repo_objects: snapshot_current_repo_objects(
            Some(&current_repo_index_for_output),
            collect_current_repo_objects,
        ),
        ccr_accumulator: runner.ccr_accumulator_snapshot(),
    })
}
