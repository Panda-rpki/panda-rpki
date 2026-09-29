fn build_publication_point_audit_from_snapshot(
    ca: &CaInstanceHandle,
    source: PublicationPointSource,
    repo_sync_source: Option<&str>,
    repo_sync_phase: Option<&str>,
    repo_sync_duration_ms: Option<u64>,
    repo_sync_error: Option<&str>,
    pack: &PublicationPointSnapshot,
    runner_warnings: &[Warning],
    objects: &crate::validation::objects::ObjectsOutput,
    child_audits: &[ObjectAuditEntry],
) -> PublicationPointAudit {
    use crate::model::crl::RpkixCrl;
    use std::collections::HashMap;

    let mut audit_by_uri: HashMap<String, ObjectAuditEntry> = pack
        .files
        .iter()
        .map(|file| {
            (
                file.rsync_uri.clone(),
                ObjectAuditEntry {
                    rsync_uri: file.rsync_uri.clone(),
                    sha256_hex: sha256_hex_from_32(&file.sha256),
                    kind: kind_from_rsync_uri(&file.rsync_uri),
                    result: AuditObjectResult::Skipped,
                    detail: Some("skipped: not processed in this run".to_string()),
                },
            )
        })
        .collect();

    for file in &pack.files {
        if !file.rsync_uri.ends_with(".crl") {
            continue;
        }
        let decoded = file
            .bytes()
            .ok()
            .and_then(|bytes| RpkixCrl::decode_der(bytes).ok())
            .is_some();
        audit_by_uri.insert(
            file.rsync_uri.clone(),
            ObjectAuditEntry {
                rsync_uri: file.rsync_uri.clone(),
                sha256_hex: sha256_hex_from_32(&file.sha256),
                kind: AuditObjectKind::Crl,
                result: if decoded {
                    AuditObjectResult::Ok
                } else {
                    AuditObjectResult::Error
                },
                detail: if decoded {
                    None
                } else {
                    Some("CRL decode failed".to_string())
                },
            },
        );
    }

    for entry in child_audits {
        audit_by_uri.insert(entry.rsync_uri.clone(), entry.clone());
    }
    for entry in &objects.audit {
        audit_by_uri.insert(entry.rsync_uri.clone(), entry.clone());
    }

    let mut objects_out = Vec::with_capacity(pack.files.len() + 1);
    objects_out.push(ObjectAuditEntry {
        rsync_uri: pack.manifest_rsync_uri.clone(),
        sha256_hex: sha256_hex(&pack.manifest_bytes),
        kind: AuditObjectKind::Manifest,
        result: AuditObjectResult::Ok,
        detail: None,
    });
    for file in &pack.files {
        objects_out.push(audit_by_uri.remove(&file.rsync_uri).unwrap_or_else(|| {
            ObjectAuditEntry {
                rsync_uri: file.rsync_uri.clone(),
                sha256_hex: sha256_hex_from_32(&file.sha256),
                kind: kind_from_rsync_uri(&file.rsync_uri),
                result: AuditObjectResult::Skipped,
                detail: Some("skipped: no audit entry".to_string()),
            }
        }));
    }

    let mut warnings = runner_warnings
        .iter()
        .map(AuditWarning::from)
        .collect::<Vec<_>>();
    warnings.extend(objects.warnings.iter().map(AuditWarning::from));
    PublicationPointAudit {
        node_id: None,
        parent_node_id: None,
        discovered_from: None,
        rsync_base_uri: ca.rsync_base_uri.clone(),
        manifest_rsync_uri: ca.manifest_rsync_uri.clone(),
        publication_point_rsync_uri: ca.publication_point_rsync_uri.clone(),
        rrdp_notification_uri: ca.rrdp_notification_uri.clone(),
        source: source_label(source),
        repo_sync_source: repo_sync_source.map(ToString::to_string),
        repo_sync_phase: repo_sync_phase.map(ToString::to_string),
        repo_sync_duration_ms,
        repo_sync_error: repo_sync_error.map(ToString::to_string),
        repo_terminal_state: terminal_state_label(source).to_string(),
        this_update_rfc3339_utc: pack.this_update.rfc3339_utc.clone(),
        next_update_rfc3339_utc: pack.next_update.rfc3339_utc.clone(),
        verified_at_rfc3339_utc: pack.verified_at.rfc3339_utc.clone(),
        warnings,
        objects: objects_out,
    }
}

fn build_publication_point_audit_from_failed_fetch(
    ca: &CaInstanceHandle,
    repo_sync_source: Option<&str>,
    repo_sync_phase: Option<&str>,
    repo_sync_duration_ms: Option<u64>,
    repo_sync_error: Option<&str>,
    runner_warnings: &[Warning],
    fresh_error: &ManifestFreshError,
) -> PublicationPointAudit {
    let mut warnings = runner_warnings
        .iter()
        .map(AuditWarning::from)
        .collect::<Vec<_>>();
    warnings.push(AuditWarning::from(
        &Warning::new(fresh_error.to_string())
            .with_category(fresh_error.warning_category())
            .with_context(&ca.manifest_rsync_uri),
    ));
    PublicationPointAudit {
        node_id: None,
        parent_node_id: None,
        discovered_from: None,
        rsync_base_uri: ca.rsync_base_uri.clone(),
        manifest_rsync_uri: ca.manifest_rsync_uri.clone(),
        publication_point_rsync_uri: ca.publication_point_rsync_uri.clone(),
        rrdp_notification_uri: ca.rrdp_notification_uri.clone(),
        source: source_label(PublicationPointSource::FailedFetchNoCache),
        repo_sync_source: repo_sync_source.map(ToString::to_string),
        repo_sync_phase: repo_sync_phase.map(ToString::to_string),
        repo_sync_duration_ms,
        repo_sync_error: repo_sync_error.map(ToString::to_string),
        repo_terminal_state: terminal_state_label(PublicationPointSource::FailedFetchNoCache)
            .to_string(),
        this_update_rfc3339_utc: String::new(),
        next_update_rfc3339_utc: String::new(),
        verified_at_rfc3339_utc: String::new(),
        warnings,
        objects: vec![ObjectAuditEntry {
            rsync_uri: ca.manifest_rsync_uri.clone(),
            sha256_hex: String::new(),
            kind: AuditObjectKind::Manifest,
            result: AuditObjectResult::Error,
            detail: Some(fresh_error.to_string()),
        }],
    }
}

fn empty_objects_output() -> crate::validation::objects::ObjectsOutput {
    crate::validation::objects::ObjectsOutput {
        vrps: Vec::new(),
        aspas: Vec::new(),
        router_keys: Vec::new(),
        warnings: Vec::new(),
        stats: crate::validation::objects::ObjectsStats::default(),
        audit: Vec::new(),
    }
}
