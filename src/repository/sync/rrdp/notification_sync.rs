// RRDP notification, delta-chain, and state synchronization.

pub fn sync_from_notification(
    store: &RocksStore,
    notification_uri: &str,
    notification_xml: &[u8],
    fetcher: &dyn Fetcher,
) -> RrdpSyncResult<usize> {
    sync_from_notification_inner(
        store,
        notification_uri,
        None,
        notification_xml,
        fetcher,
        None,
        None,
    )
}

pub fn sync_from_notification_with_timing(
    store: &RocksStore,
    notification_uri: &str,
    notification_xml: &[u8],
    fetcher: &dyn Fetcher,
    timing: Option<&TimingHandle>,
) -> RrdpSyncResult<usize> {
    sync_from_notification_inner(
        store,
        notification_uri,
        None,
        notification_xml,
        fetcher,
        timing,
        None,
    )
}

pub fn sync_from_notification_with_timing_and_download_log(
    store: &RocksStore,
    notification_uri: &str,
    current_repo_index: Option<&CurrentRepoIndexHandle>,
    notification_xml: &[u8],
    fetcher: &dyn Fetcher,
    timing: Option<&TimingHandle>,
    download_log: Option<&DownloadLogHandle>,
) -> RrdpSyncResult<usize> {
    sync_from_notification_inner(
        store,
        notification_uri,
        current_repo_index,
        notification_xml,
        fetcher,
        timing,
        download_log,
    )
}

fn sync_from_notification_inner(
    store: &RocksStore,
    notification_uri: &str,
    current_repo_index: Option<&CurrentRepoIndexHandle>,
    notification_xml: &[u8],
    fetcher: &dyn Fetcher,
    timing: Option<&TimingHandle>,
    download_log: Option<&DownloadLogHandle>,
) -> RrdpSyncResult<usize> {
    let _parse_step = timing
        .as_ref()
        .map(|t| t.span_rrdp_repo_step(notification_uri, "parse_notification"));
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
    if let Some(t) = timing.as_ref() {
        t.record_count(
            "rrdp_notification_delta_refs_total",
            notif.deltas.len() as u64,
        );
    }

    let _read_state_step = timing
        .as_ref()
        .map(|t| t.span_rrdp_repo_step(notification_uri, "read_state"));
    let _read_state_total = timing
        .as_ref()
        .map(|t| t.span_phase("rrdp_read_state_total"));
    let state = load_rrdp_local_state(store, notification_uri).map_err(RrdpSyncError::Storage)?;
    drop(_read_state_step);
    drop(_read_state_total);

    let same_session_state = state
        .as_ref()
        .filter(|s| s.session_id == notif.session_id.to_string());
    let log_selection = |mode: &str, reason: &str| {
        crate::logging::emit(crate::logging::Level::Debug, "rrdp_sync_selected", || {
            serde_json::json!({
                "notify_uri": notification_uri, "mode": mode, "reason": reason,
                "session_id": notif.session_id.to_string(), "serial": notif.serial,
                "previous_serial": state.as_ref().map(|previous| previous.serial),
                "previous_session_id": state.as_ref().map(|previous| &previous.session_id),
            })
        });
    };
    let mut snapshot_reason = if state.is_none() {
        "no_local_state"
    } else if same_session_state.is_none() {
        "session_changed"
    } else {
        "delta_chain_unavailable"
    };

    if let Some(s) = same_session_state
        && s.serial > notif.serial
    {
        return Err(RrdpError::NotificationSerialRollback {
            old: s.serial,
            new: notif.serial,
        }
        .into());
    }

    // RFC 9697 §3–5: compare references before either the noop fast path or
    // fetching a new delta. Old delta files do not need to be downloaded.
    let mutation = same_session_state.and_then(|previous| {
        notif.deltas.iter().find_map(|delta| {
            previous
                .delta_hashes
                .get(&delta.serial)
                .filter(|old_hash| **old_hash != delta.hash_sha256)
                .map(|old_hash| (delta.serial, *old_hash, delta.hash_sha256))
        })
    });
    if let Some((serial, old_hash, new_hash)) = mutation {
        snapshot_reason = "session_desynchronized";
        crate::logging::emit(
            crate::logging::Level::Warn,
            "rrdp_session_desynchronized",
            || {
                serde_json::json!({
                    "notify_uri": notification_uri, "session_id": notif.session_id.to_string(),
                    "serial": serial, "old_hash": hex::encode(old_hash), "new_hash": hex::encode(new_hash),
                    "recovery": "snapshot", "rfc": "RFC 9697 §3–5",
                })
            },
        );
        if let Some(t) = timing.as_ref() {
            t.record_count("rrdp_session_desynchronization_total", 1);
        }
    }

    if let Some(s) = same_session_state.filter(|_| mutation.is_none())
        && s.serial == notif.serial
    {
        log_selection("unchanged", "same_session_and_serial");
        let _hydrate_step = timing
            .as_ref()
            .map(|t| t.span_rrdp_repo_step(notification_uri, "hydrate_current_index"));
        let _hydrate_total = timing
            .as_ref()
            .map(|t| t.span_phase("rrdp_hydrate_current_index_total"));
        let hydrated = hydrate_current_repo_index_from_rrdp_members(
            store,
            notification_uri,
            current_repo_index,
        )?;
        drop(_hydrate_step);
        drop(_hydrate_total);
        if let Some(t) = timing.as_ref() {
            t.record_count("rrdp_current_index_hydrated_objects_total", hydrated as u64);
        }
        persist_rrdp_local_state(store, notification_uri, &notif, None)
            .map_err(RrdpSyncError::Storage)?;
        return Ok(0);
    }

    if let Some(s) = same_session_state.filter(|_| mutation.is_none()) {
        // RFC 8182 §3.4.1: if session matches, MAY use deltas when a contiguous chain from the
        // last processed serial to the current serial can be processed (i.e. deltas cover the gap).
        let want_first = s.serial + 1;
        let want_last = notif.serial;

        if want_first <= want_last && !notif.deltas.is_empty() {
            let min_serial = notif.deltas[0].serial;
            let max_serial = notif.deltas[notif.deltas.len() - 1].serial;

            // `parse_notification` guarantees contiguity and max==notif.serial when deltas exist.
            if max_serial == notif.serial && want_first >= min_serial {
                log_selection("delta", "contiguous_delta_chain");
                // Fetch all required delta files first so a network failure doesn't leave us with
                // partially applied deltas and no snapshot fallback.
                let _fetch_d_step = timing
                    .as_ref()
                    .map(|t| t.span_rrdp_repo_step(notification_uri, "fetch_deltas"));
                let _fetch_d_total = timing
                    .as_ref()
                    .map(|t| t.span_phase("rrdp_fetch_deltas_total"));
                let mut fetched: Vec<(u64, [u8; 32], Vec<u8>)> =
                    Vec::with_capacity((want_last - want_first + 1) as usize);
                let mut fetch_ok = true;
                for serial in want_first..=want_last {
                    if let Some(t) = timing.as_ref() {
                        t.record_count("rrdp_delta_fetch_attempted_total", 1);
                    }
                    let idx = (serial - min_serial) as usize;
                    let dref = match notif.deltas.get(idx) {
                        Some(v) if v.serial == serial => v,
                        _ => {
                            fetch_ok = false;
                            break;
                        }
                    };

                    let mut dl_span = download_log
                        .map(|dl| dl.span_download(AuditDownloadKind::RrdpDelta, &dref.uri));
                    match fetcher.fetch_rrdp(
                        RrdpResourceKind::Delta,
                        &dref.uri,
                        &notification_origin,
                    ) {
                        Ok(bytes) => {
                            crate::logging::progress::emit!(
                                "rrdp_download_completed",
                                serde_json::json!({
                                    "resource": "delta", "bytes": bytes.len(), "notify_uri": notification_uri,
                                })
                            );
                            if let Some(t) = timing.as_ref() {
                                t.record_count("rrdp_delta_fetch_ok_total", 1);
                                t.record_count("rrdp_delta_bytes_total", bytes.len() as u64);
                            }
                            if let Some(s) = dl_span.as_mut() {
                                s.set_bytes(bytes.len() as u64);
                                s.set_ok();
                            }
                            fetched.push((serial, dref.hash_sha256, bytes))
                        }
                        Err(RrdpFetchError::Fetch(e)) => {
                            snapshot_reason = "delta_fetch_failed";
                            if let Some(t) = timing.as_ref() {
                                t.record_count("rrdp_delta_fetch_fail_total", 1);
                            }
                            if let Some(s) = dl_span.as_mut() {
                                s.set_err(e.clone());
                            }
                            fetch_ok = false;
                            break;
                        }
                        Err(RrdpFetchError::Rrdp(e)) => return Err(e.into()),
                    }
                }
                drop(_fetch_d_step);
                drop(_fetch_d_total);

                if fetch_ok {
                    let _apply_d_step = timing
                        .as_ref()
                        .map(|t| t.span_rrdp_repo_step(notification_uri, "apply_deltas"));
                    let _apply_d_total = timing
                        .as_ref()
                        .map(|t| t.span_phase("rrdp_apply_deltas_total"));
                    let mut applied_total = 0usize;
                    let mut ok = true;
                    for (serial, expected_hash, bytes) in &fetched {
                        match apply_delta(
                            store,
                            notification_uri,
                            current_repo_index,
                            bytes.as_slice(),
                            *expected_hash,
                            notif.session_id,
                            *serial,
                        ) {
                            Ok(n) => applied_total += n,
                            Err(error) => {
                                snapshot_reason = "delta_apply_failed";
                                crate::logging::emit(
                                    crate::logging::Level::Warn,
                                    "rrdp_delta_fallback",
                                    || serde_json::json!({"notify_uri": notification_uri, "error": error.to_string(), "serial": serial}),
                                );
                                ok = false;
                                break;
                            }
                        }
                    }
                    drop(_apply_d_step);
                    drop(_apply_d_total);

                    if ok {
                        let _write_state_step = timing
                            .as_ref()
                            .map(|t| t.span_rrdp_repo_step(notification_uri, "write_state"));
                        let _write_state_total = timing
                            .as_ref()
                            .map(|t| t.span_phase("rrdp_write_state_total"));
                        persist_rrdp_local_state(
                            store,
                            notification_uri,
                            &notif,
                            Some(RrdpSourceSyncState::DeltaReady),
                        )
                        .map_err(RrdpSyncError::Storage)?;
                        drop(_write_state_step);
                        drop(_write_state_total);
                        if let Some(t) = timing.as_ref() {
                            t.record_count("rrdp_delta_ops_applied_total", applied_total as u64);
                        }
                        let _hydrate_step = timing.as_ref().map(|t| {
                            t.span_rrdp_repo_step(notification_uri, "hydrate_current_index")
                        });
                        let _hydrate_total = timing
                            .as_ref()
                            .map(|t| t.span_phase("rrdp_hydrate_current_index_total"));
                        let hydrated = hydrate_current_repo_index_from_rrdp_members(
                            store,
                            notification_uri,
                            current_repo_index,
                        )?;
                        drop(_hydrate_step);
                        drop(_hydrate_total);
                        if let Some(t) = timing.as_ref() {
                            t.record_count(
                                "rrdp_current_index_hydrated_objects_total",
                                hydrated as u64,
                            );
                        }
                        return Ok(applied_total);
                    }
                }
            }
        }
    }

    // Snapshot fallback (RFC 8182 §3.4.3).
    log_selection("snapshot", snapshot_reason);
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
        current_repo_index,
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
    persist_rrdp_local_state(
        store,
        notification_uri,
        &notif,
        Some(RrdpSourceSyncState::SnapshotOnly),
    )
    .map_err(RrdpSyncError::Storage)?;
    drop(_write_state_step);
    drop(_write_state_total);

    Ok(published)
}
