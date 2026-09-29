// Repository scheduler state transition tests.

#[cfg(test)]
mod tests {
    use crate::scheduler::repo_scheduler::{InFlightRepoTable, RepoRequestAction};
    use crate::scheduler::types::{
        RepoKey, RepoRequester, RepoSyncResultEnvelope, RepoSyncResultKind, RepoSyncResultRef,
        RepoTaskState,
    };
    use crate::validation::policy::SyncPreference;

    fn requester(tal_id: &str, rir_id: &str, manifest: &str) -> RepoRequester {
        RepoRequester {
            tal_id: tal_id.to_string(),
            rir_id: rir_id.to_string(),
            parent_node_id: None,
            ca_instance_handle_id: format!("{tal_id}:{manifest}"),
            publication_point_rsync_uri: "rsync://example.test/repo/".to_string(),
            manifest_rsync_uri: manifest.to_string(),
        }
    }

    #[test]
    fn inflight_repo_table_stores_entries_by_repo_key() {
        let key = RepoKey::new("rsync://example.test/repo/", None);
        let mut table = InFlightRepoTable::new();
        let action = table.register_request(
            key.clone(),
            requester("arin", "arin", "rsync://example.test/repo/root.mft"),
            time::OffsetDateTime::UNIX_EPOCH,
            SyncPreference::RrdpThenRsync,
            0,
        );
        assert!(matches!(action, RepoRequestAction::Enqueued(_)));
        assert_eq!(table.len(), 1);
        assert_eq!(
            table.get(&key).map(|entry| entry.state),
            Some(RepoTaskState::Pending)
        );
    }

    #[test]
    fn running_repo_request_is_merged_into_waiting_list() {
        let key = RepoKey::new("rsync://example.test/repo/", None);
        let mut table = InFlightRepoTable::new();
        let _ = table.register_request(
            key.clone(),
            requester("arin", "arin", "rsync://example.test/repo/root.mft"),
            time::OffsetDateTime::UNIX_EPOCH,
            SyncPreference::RrdpThenRsync,
            0,
        );
        table
            .mark_running(&key, time::OffsetDateTime::UNIX_EPOCH)
            .expect("mark running");

        let action = table.register_request(
            key.clone(),
            requester("apnic", "apnic", "rsync://example.test/repo/other.mft"),
            time::OffsetDateTime::UNIX_EPOCH,
            SyncPreference::RrdpThenRsync,
            0,
        );
        assert_eq!(action, RepoRequestAction::Waiting);
        assert_eq!(table.get(&key).unwrap().waiting_requesters.len(), 1);
    }

    #[test]
    fn complete_success_releases_waiting_requesters_and_reuses_result() {
        let key = RepoKey::new("rsync://example.test/repo/", None);
        let mut table = InFlightRepoTable::new();
        let _ = table.register_request(
            key.clone(),
            requester("arin", "arin", "rsync://example.test/repo/root.mft"),
            time::OffsetDateTime::UNIX_EPOCH,
            SyncPreference::RrdpThenRsync,
            0,
        );
        table
            .mark_running(&key, time::OffsetDateTime::UNIX_EPOCH)
            .expect("mark running");
        let waiting = requester("ripe", "ripe", "rsync://example.test/repo/child.mft");
        let _ = table.register_request(
            key.clone(),
            waiting.clone(),
            time::OffsetDateTime::UNIX_EPOCH,
            SyncPreference::RrdpThenRsync,
            0,
        );

        let result_ref = RepoSyncResultRef {
            repo_key: key.clone(),
            source: "rrdp".to_string(),
        };
        let completion = table
            .complete_success(
                &key,
                RepoSyncResultEnvelope {
                    repo_key: key.clone(),
                    tal_id: "arin".to_string(),
                    rir_id: "arin".to_string(),
                    result: RepoSyncResultKind::Success(result_ref.clone()),
                    phase: Some("rrdp_ok".to_string()),
                    timing_ms: 10,
                    warnings: Vec::new(),
                },
                time::OffsetDateTime::UNIX_EPOCH,
            )
            .expect("complete success");
        assert_eq!(completion.released_requesters, vec![waiting]);
        assert_eq!(table.get(&key).unwrap().state, RepoTaskState::Succeeded);

        let action = table.register_request(
            key,
            requester("afrinic", "afrinic", "rsync://example.test/repo/again.mft"),
            time::OffsetDateTime::UNIX_EPOCH,
            SyncPreference::RrdpThenRsync,
            0,
        );
        assert_eq!(action, RepoRequestAction::Reused(result_ref));
    }

    #[test]
    fn complete_failure_releases_waiting_requesters_and_reuses_failure() {
        let key = RepoKey::new("rsync://example.test/repo/", None);
        let mut table = InFlightRepoTable::new();
        let _ = table.register_request(
            key.clone(),
            requester("arin", "arin", "rsync://example.test/repo/root.mft"),
            time::OffsetDateTime::UNIX_EPOCH,
            SyncPreference::RrdpThenRsync,
            0,
        );
        table
            .mark_running(&key, time::OffsetDateTime::UNIX_EPOCH)
            .expect("mark running");
        let waiting = requester("ripe", "ripe", "rsync://example.test/repo/child.mft");
        let _ = table.register_request(
            key.clone(),
            waiting.clone(),
            time::OffsetDateTime::UNIX_EPOCH,
            SyncPreference::RrdpThenRsync,
            0,
        );

        let completion = table
            .complete_failure(
                &key,
                RepoSyncResultEnvelope {
                    repo_key: key.clone(),
                    tal_id: "arin".to_string(),
                    rir_id: "arin".to_string(),
                    result: RepoSyncResultKind::Failed {
                        detail: "network timeout".to_string(),
                    },
                    phase: Some("rrdp_failed_rsync_failed".to_string()),
                    timing_ms: 10,
                    warnings: Vec::new(),
                },
                time::OffsetDateTime::UNIX_EPOCH,
            )
            .expect("complete failure");
        assert_eq!(completion.released_requesters, vec![waiting]);
        assert_eq!(table.get(&key).unwrap().state, RepoTaskState::Failed);

        let action = table.register_request(
            key,
            requester("afrinic", "afrinic", "rsync://example.test/repo/again.mft"),
            time::OffsetDateTime::UNIX_EPOCH,
            SyncPreference::RrdpThenRsync,
            0,
        );
        assert_eq!(
            action,
            RepoRequestAction::FailedReuse {
                detail: "network timeout".to_string()
            }
        );
    }

    #[test]
    fn requesters_from_different_tals_do_not_lose_identity() {
        let key = RepoKey::new("rsync://shared.example/repo/", None);
        let mut table = InFlightRepoTable::new();
        let _ = table.register_request(
            key.clone(),
            requester("arin", "arin", "rsync://shared.example/repo/a.mft"),
            time::OffsetDateTime::UNIX_EPOCH,
            SyncPreference::RrdpThenRsync,
            0,
        );
        table
            .mark_running(&key, time::OffsetDateTime::UNIX_EPOCH)
            .expect("mark running");
        let wait_apnic = requester("apnic", "apnic", "rsync://shared.example/repo/b.mft");
        let wait_ripe = requester("ripe", "ripe", "rsync://shared.example/repo/c.mft");
        let _ = table.register_request(
            key.clone(),
            wait_apnic.clone(),
            time::OffsetDateTime::UNIX_EPOCH,
            SyncPreference::RrdpThenRsync,
            0,
        );
        let _ = table.register_request(
            key.clone(),
            wait_ripe.clone(),
            time::OffsetDateTime::UNIX_EPOCH,
            SyncPreference::RrdpThenRsync,
            0,
        );
        let completion = table
            .complete_success(
                &key,
                RepoSyncResultEnvelope {
                    repo_key: key.clone(),
                    tal_id: "arin".to_string(),
                    rir_id: "arin".to_string(),
                    result: RepoSyncResultKind::Success(RepoSyncResultRef {
                        repo_key: key.clone(),
                        source: "rrdp".to_string(),
                    }),
                    phase: Some("rrdp_ok".to_string()),
                    timing_ms: 10,
                    warnings: Vec::new(),
                },
                time::OffsetDateTime::UNIX_EPOCH,
            )
            .expect("complete success");
        assert_eq!(completion.released_requesters, vec![wait_apnic, wait_ripe]);
    }
}
