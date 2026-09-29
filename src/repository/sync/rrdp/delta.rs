// Current-repository hydration and delta application.

fn hydrate_current_repo_index_from_rrdp_members(
    store: &RocksStore,
    notification_uri: &str,
    current_repo_index: Option<&CurrentRepoIndexHandle>,
) -> Result<usize, RrdpSyncError> {
    let Some(index) = current_repo_index else {
        return Ok(0);
    };

    let members = store
        .list_current_rrdp_source_members(notification_uri)
        .map_err(|e| RrdpSyncError::Storage(e.to_string()))?;
    if members.is_empty() {
        return Ok(0);
    }

    let mut entries = Vec::with_capacity(members.len());
    for member in members {
        let current_hash = member.current_hash.ok_or_else(|| {
            RrdpSyncError::Storage(format!(
                "rrdp source member missing current_hash for current object {}",
                member.rsync_uri
            ))
        })?;
        entries.push(RepositoryViewEntry {
            rsync_uri: member.rsync_uri,
            current_hash: Some(current_hash),
            repository_source: Some(notification_uri.to_string()),
            object_type: member.object_type,
            state: RepositoryViewState::Present,
        });
    }

    index
        .write()
        .map_err(|_| RrdpSyncError::Storage("current repo index lock poisoned".to_string()))?
        .apply_repository_view_entries(&entries)
        .map_err(RrdpSyncError::Storage)?;
    Ok(entries.len())
}

fn apply_delta(
    store: &RocksStore,
    notification_uri: &str,
    current_repo_index: Option<&CurrentRepoIndexHandle>,
    delta_xml: &[u8],
    expected_hash_sha256: [u8; 32],
    expected_session_id: Uuid,
    expected_serial: u64,
) -> Result<usize, RrdpSyncError> {
    let computed = sha2::Sha256::digest(delta_xml);
    if computed.as_slice() != expected_hash_sha256.as_slice() {
        return Err(RrdpError::DeltaHashMismatch.into());
    }

    let delta = parse_delta_file(delta_xml)?;
    if delta.session_id != expected_session_id {
        return Err(RrdpError::DeltaSessionIdMismatch {
            expected: expected_session_id.to_string(),
            got: delta.session_id.to_string(),
        }
        .into());
    }
    if delta.serial != expected_serial {
        return Err(RrdpError::DeltaSerialMismatch {
            expected: expected_serial,
            got: delta.serial,
        }
        .into());
    }

    enum DeltaProjectionEffect {
        Upsert {
            rsync_uri: String,
            bytes: Vec<u8>,
        },
        Delete {
            rsync_uri: String,
            previous_hash: String,
        },
    }

    let session_id = expected_session_id.to_string();
    let mut ops: Vec<RrdpDeltaOp> = Vec::with_capacity(delta.elements.len());
    let mut projection: Vec<DeltaProjectionEffect> = Vec::with_capacity(delta.elements.len());
    for e in delta.elements {
        match e {
            DeltaElement::Publish {
                uri,
                hash_sha256: Some(old_hash),
                bytes,
            } => {
                let is_member = store
                    .is_current_rrdp_source_member(notification_uri, uri.as_str())
                    .map_err(|e| RrdpSyncError::Storage(e.to_string()))?;
                if !is_member {
                    return Err(RrdpError::DeltaTargetNotFromRepository { rsync_uri: uri }.into());
                }
                ensure_rrdp_uri_can_be_owned_by(store, notification_uri, uri.as_str())
                    .map_err(RrdpSyncError::Storage)?;
                let old_bytes = store
                    .load_current_object_bytes_by_uri(uri.as_str())
                    .map_err(|e| RrdpSyncError::Storage(e.to_string()))?
                    .ok_or_else(|| RrdpError::DeltaTargetMissing {
                        rsync_uri: uri.clone(),
                    })?;
                let old_computed = sha2::Sha256::digest(old_bytes.as_slice());
                if old_computed.as_slice() != old_hash.as_slice() {
                    return Err(RrdpError::DeltaTargetHashMismatch { rsync_uri: uri }.into());
                }

                ops.push(RrdpDeltaOp::Upsert {
                    rsync_uri: uri.clone(),
                    bytes: bytes.clone(),
                });
                projection.push(DeltaProjectionEffect::Upsert {
                    rsync_uri: uri,
                    bytes,
                });
            }
            DeltaElement::Publish {
                uri,
                hash_sha256: None,
                bytes,
            } => {
                let is_member = store
                    .is_current_rrdp_source_member(notification_uri, uri.as_str())
                    .map_err(|e| RrdpSyncError::Storage(e.to_string()))?;
                if is_member {
                    return Err(
                        RrdpError::DeltaPublishWithoutHashForExisting { rsync_uri: uri }.into(),
                    );
                }
                ensure_rrdp_uri_can_be_owned_by(store, notification_uri, uri.as_str())
                    .map_err(RrdpSyncError::Storage)?;
                ops.push(RrdpDeltaOp::Upsert {
                    rsync_uri: uri.clone(),
                    bytes: bytes.clone(),
                });
                projection.push(DeltaProjectionEffect::Upsert {
                    rsync_uri: uri,
                    bytes,
                });
            }
            DeltaElement::Withdraw { uri, hash_sha256 } => {
                let is_member = store
                    .is_current_rrdp_source_member(notification_uri, uri.as_str())
                    .map_err(|e| RrdpSyncError::Storage(e.to_string()))?;
                if !is_member {
                    return Err(RrdpError::DeltaTargetNotFromRepository { rsync_uri: uri }.into());
                }
                ensure_rrdp_uri_can_be_owned_by(store, notification_uri, uri.as_str())
                    .map_err(RrdpSyncError::Storage)?;
                let old_bytes = store
                    .load_current_object_bytes_by_uri(uri.as_str())
                    .map_err(|e| RrdpSyncError::Storage(e.to_string()))?
                    .ok_or_else(|| RrdpError::DeltaTargetMissing {
                        rsync_uri: uri.clone(),
                    })?;
                let old_computed = sha2::Sha256::digest(old_bytes.as_slice());
                if old_computed.as_slice() != hash_sha256.as_slice() {
                    return Err(RrdpError::DeltaTargetHashMismatch { rsync_uri: uri }.into());
                }
                let previous_hash = hex::encode(old_computed);
                ops.push(RrdpDeltaOp::Delete {
                    rsync_uri: uri.clone(),
                });
                projection.push(DeltaProjectionEffect::Delete {
                    rsync_uri: uri,
                    previous_hash,
                });
            }
        }
    }

    for effect in projection {
        match effect {
            DeltaProjectionEffect::Upsert { rsync_uri, bytes } => {
                let current_hash =
                    upsert_repo_blob_bytes(store, &bytes).map_err(RrdpSyncError::Storage)?;
                put_repository_view_present(store, notification_uri, &rsync_uri, &current_hash)
                    .map_err(RrdpSyncError::Storage)?;
                if let Some(index) = current_repo_index {
                    let entry = build_repository_view_present_entry(
                        notification_uri,
                        &rsync_uri,
                        &current_hash,
                    );
                    index
                        .write()
                        .map_err(|_| {
                            RrdpSyncError::Storage("current repo index lock poisoned".to_string())
                        })?
                        .apply_repository_view_entries(&[entry])
                        .map_err(RrdpSyncError::Storage)?;
                }
                put_rrdp_source_member_present(
                    store,
                    notification_uri,
                    &session_id,
                    expected_serial,
                    &rsync_uri,
                    &current_hash,
                )
                .map_err(RrdpSyncError::Storage)?;
                put_rrdp_uri_owner_active(
                    store,
                    notification_uri,
                    &session_id,
                    expected_serial,
                    &rsync_uri,
                    &current_hash,
                )
                .map_err(RrdpSyncError::Storage)?;
            }
            DeltaProjectionEffect::Delete {
                rsync_uri,
                previous_hash,
            } => {
                put_rrdp_source_member_withdrawn(
                    store,
                    notification_uri,
                    &session_id,
                    expected_serial,
                    &rsync_uri,
                    Some(previous_hash.clone()),
                )
                .map_err(RrdpSyncError::Storage)?;
                if current_rrdp_owner_is(store, notification_uri, &rsync_uri)
                    .map_err(RrdpSyncError::Storage)?
                {
                    put_repository_view_withdrawn(
                        store,
                        notification_uri,
                        &rsync_uri,
                        Some(previous_hash.clone()),
                    )
                    .map_err(RrdpSyncError::Storage)?;
                    if let Some(index) = current_repo_index {
                        let entry = build_repository_view_withdrawn_entry(
                            notification_uri,
                            &rsync_uri,
                            Some(previous_hash.clone()),
                        );
                        index
                            .write()
                            .map_err(|_| {
                                RrdpSyncError::Storage(
                                    "current repo index lock poisoned".to_string(),
                                )
                            })?
                            .apply_repository_view_entries(&[entry])
                            .map_err(RrdpSyncError::Storage)?;
                    }
                    put_rrdp_uri_owner_withdrawn(
                        store,
                        notification_uri,
                        &session_id,
                        expected_serial,
                        &rsync_uri,
                        Some(previous_hash),
                    )
                    .map_err(RrdpSyncError::Storage)?;
                }
            }
        }
    }

    Ok(ops.len())
}
