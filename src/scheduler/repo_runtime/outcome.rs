// Conversion from transport envelopes to runtime outcomes.

fn outcome_from_transport_result(
    envelope: &RepoTransportResultEnvelope,
    state: RepoRuntimeState,
) -> RepoSyncRuntimeOutcome {
    match (&envelope.result, state) {
        (RepoTransportResultKind::Success { source, warnings }, RepoRuntimeState::RrdpOk) => {
            RepoSyncRuntimeOutcome {
                repo_sync_ok: true,
                repo_sync_err: None,
                repo_sync_source: Some(source.clone()),
                repo_sync_phase: Some("rrdp_ok".to_string()),
                repo_sync_duration_ms: envelope.timing_ms,
                warnings: warnings.clone(),
            }
        }
        (RepoTransportResultKind::Success { source, warnings }, RepoRuntimeState::RsyncOk) => {
            RepoSyncRuntimeOutcome {
                repo_sync_ok: true,
                repo_sync_err: None,
                repo_sync_source: Some(source.clone()),
                repo_sync_phase: Some(if envelope.repo_identity.notification_uri.is_some() {
                    "rrdp_failed_rsync_ok".to_string()
                } else {
                    "rsync_only_ok".to_string()
                }),
                repo_sync_duration_ms: envelope.timing_ms,
                warnings: warnings.clone(),
            }
        }
        (
            RepoTransportResultKind::Failed {
                detail, warnings, ..
            },
            RepoRuntimeState::FailedTerminal,
        ) => RepoSyncRuntimeOutcome {
            repo_sync_ok: false,
            repo_sync_err: Some(detail.clone()),
            repo_sync_source: None,
            repo_sync_phase: Some(if envelope.repo_identity.notification_uri.is_some() {
                "rrdp_failed_rsync_failed".to_string()
            } else {
                "rsync_failed".to_string()
            }),
            repo_sync_duration_ms: envelope.timing_ms,
            warnings: warnings.clone(),
        },
        _ => RepoSyncRuntimeOutcome {
            repo_sync_ok: false,
            repo_sync_err: Some("repo runtime state unresolved".to_string()),
            repo_sync_source: None,
            repo_sync_phase: Some("repo_runtime_unresolved".to_string()),
            repo_sync_duration_ms: envelope.timing_ms,
            warnings: Vec::new(),
        },
    }
}
