// RRDP snapshot synchronization and timing instrumentation.

pub fn sync_from_notification_snapshot(
    store: &RocksStore,
    notification_uri: &str,
    notification_xml: &[u8],
    fetcher: &dyn Fetcher,
) -> RrdpSyncResult<usize> {
    sync_from_notification_snapshot_inner(
        store,
        notification_uri,
        notification_xml,
        fetcher,
        None,
        None,
    )
}

pub fn sync_from_notification_snapshot_with_timing(
    store: &RocksStore,
    notification_uri: &str,
    notification_xml: &[u8],
    fetcher: &dyn Fetcher,
    timing: Option<&TimingHandle>,
) -> RrdpSyncResult<usize> {
    sync_from_notification_snapshot_inner(
        store,
        notification_uri,
        notification_xml,
        fetcher,
        timing,
        None,
    )
}

pub fn sync_from_notification_snapshot_with_timing_and_download_log(
    store: &RocksStore,
    notification_uri: &str,
    notification_xml: &[u8],
    fetcher: &dyn Fetcher,
    timing: Option<&TimingHandle>,
    download_log: Option<&DownloadLogHandle>,
) -> RrdpSyncResult<usize> {
    sync_from_notification_snapshot_inner(
        store,
        notification_uri,
        notification_xml,
        fetcher,
        timing,
        download_log,
    )
}

fn sync_from_notification_snapshot_inner(
    store: &RocksStore,
    notification_uri: &str,
    notification_xml: &[u8],
    fetcher: &dyn Fetcher,
    timing: Option<&TimingHandle>,
    download_log: Option<&DownloadLogHandle>,
) -> RrdpSyncResult<usize> {
    let _parse_step = timing
        .as_ref()
        .map(|t| t.span_rrdp_repo_step(notification_uri, "parse_notification_snapshot"));
    let _parse_total = timing
        .as_ref()
        .map(|t| t.span_phase("rrdp_parse_notification_total"));
    let notif = parse_notification(notification_xml)?;
    let notification_origin = match validate_notification_references(notification_uri, &notif) {
        Ok(origin) => origin,
        Err(e) => {
            if let Some(t) = timing.as_ref() {
                t.record_count(
                    "rrdp_rejected_cross_origin_total",
                    e.is_cross_origin_violation() as u64,
                );
            }
            return Err(e.into());
        }
    };
    drop(_parse_step);
    drop(_parse_total);
    crate::logging::emit(crate::logging::Level::Debug, "rrdp_sync_selected", || {
        serde_json::json!({
            "notify_uri": notification_uri, "mode": "snapshot", "reason": "snapshot_requested",
            "session_id": notif.session_id.to_string(), "serial": notif.serial,
        })
    });

    let _fetch_step = timing
        .as_ref()
        .map(|t| t.span_rrdp_repo_step(notification_uri, "fetch_snapshot"));
    let _fetch_total = timing
        .as_ref()
        .map(|t| t.span_phase("rrdp_fetch_snapshot_total"));
    let mut dl_span = download_log
        .map(|dl| dl.span_download(AuditDownloadKind::RrdpSnapshot, &notif.snapshot_uri));
    let (snapshot_file, _snapshot_bytes) = match fetch_snapshot_into_tempfile(
        fetcher,
        &notif.snapshot_uri,
        &notif.snapshot_hash_sha256,
        &notification_origin,
    ) {
        Ok(v) => {
            crate::logging::progress::emit!(
                "rrdp_download_completed",
                serde_json::json!({
                    "resource": "snapshot", "bytes": v.1, "notify_uri": notification_uri,
                })
            );
            if let Some(t) = timing.as_ref() {
                t.record_count("rrdp_snapshot_fetch_ok_total", 1);
                t.record_count("rrdp_snapshot_bytes_total", v.1);
            }
            if let Some(s) = dl_span.as_mut() {
                s.set_bytes(v.1);
                s.set_ok();
            }
            v
        }
        Err(RrdpSyncError::Fetch(e)) => {
            if let Some(t) = timing.as_ref() {
                t.record_count("rrdp_snapshot_fetch_fail_total", 1);
            }
            if let Some(s) = dl_span.as_mut() {
                s.set_err(e.clone());
            }
            return Err(RrdpSyncError::Fetch(e));
        }
        Err(e) => return Err(e),
    };
    drop(_fetch_step);
    drop(_fetch_total);

    let _apply_step = timing
        .as_ref()
        .map(|t| t.span_rrdp_repo_step(notification_uri, "apply_snapshot"));
    let _apply_total = timing
        .as_ref()
        .map(|t| t.span_phase("rrdp_apply_snapshot_total"));
    let published = apply_snapshot_from_bufread(
        store,
        notification_uri,
        None,
        std::io::BufReader::new(
            snapshot_file
                .reopen()
                .map_err(|e| RrdpSyncError::Fetch(format!("tempfile reopen failed: {e}")))?,
        ),
        notif.session_id,
        notif.serial,
    )?;
    if let Some(t) = timing.as_ref() {
        t.record_count("rrdp_snapshot_objects_applied_total", published as u64);
    }
    drop(_apply_step);
    drop(_apply_total);

    let _write_state_step = timing
        .as_ref()
        .map(|t| t.span_rrdp_repo_step(notification_uri, "write_state"));
    let _write_state_total = timing
        .as_ref()
        .map(|t| t.span_phase("rrdp_write_state_total"));
    let state = RrdpState {
        session_id: notif.session_id.to_string(),
        serial: notif.serial,
    };
    persist_rrdp_local_state(
        store,
        notification_uri,
        &state,
        RrdpSourceSyncState::SnapshotOnly,
        Some(&notif.snapshot_uri),
        Some(&hex::encode(notif.snapshot_hash_sha256)),
    )
    .map_err(RrdpSyncError::Storage)?;
    drop(_write_state_step);
    drop(_write_state_total);

    Ok(published)
}
