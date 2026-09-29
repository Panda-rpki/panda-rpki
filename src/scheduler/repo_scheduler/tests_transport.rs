// Transport scheduler deduplication and fallback tests.

#[cfg(test)]
mod transport_tests {
    use crate::scheduler::repo_scheduler::{
        TransportRequestAction, TransportStateTables, TransportTaskState,
    };
    use crate::scheduler::types::{
        RepoDedupKey, RepoIdentity, RepoRequester, RepoRuntimeState, RepoTransportMode,
        RepoTransportResultEnvelope, RepoTransportResultKind,
    };
    use crate::validation::policy::SyncPreference;

    fn requester(id: &str) -> RepoRequester {
        RepoRequester::with_tal_rir(
            "apnic",
            "apnic",
            format!("rsync://example.test/repo/{id}.mft"),
            "rsync://example.test/repo/".to_string(),
            format!("node:{id}"),
        )
    }

    #[test]
    fn register_transport_request_enqueues_initial_rrdp_task() {
        let mut tables = TransportStateTables::new();
        let identity = RepoIdentity::new(
            Some("https://example.test/notify.xml".to_string()),
            "rsync://example.test/repo/",
        );
        let action = tables.register_transport_request(
            identity.clone(),
            requester("root"),
            time::OffsetDateTime::UNIX_EPOCH,
            0,
            "rsync://example.test/module/".to_string(),
            None,
            SyncPreference::RrdpThenRsync,
        );
        let task = match action {
            TransportRequestAction::Enqueue(task) => task,
            other => panic!("expected enqueue, got {other:?}"),
        };
        assert_eq!(task.mode, RepoTransportMode::Rrdp);
        assert_eq!(
            task.dedup_key,
            RepoDedupKey::RrdpNotify {
                notification_uri: "https://example.test/notify.xml".to_string()
            }
        );
        let key = "https://example.test/notify.xml".to_string();
        assert_eq!(
            tables.rrdp_inflight.get(&key).unwrap().state,
            TransportTaskState::Pending
        );
        assert_eq!(
            tables.runtime_records.get(&identity).unwrap().state,
            RepoRuntimeState::WaitingRrdp
        );
    }

    #[test]
    fn register_transport_request_waits_on_existing_rrdp_task() {
        let mut tables = TransportStateTables::new();
        let identity = RepoIdentity::new(
            Some("https://example.test/notify.xml".to_string()),
            "rsync://example.test/repo/a/",
        );
        let _ = tables.register_transport_request(
            identity.clone(),
            requester("a"),
            time::OffsetDateTime::UNIX_EPOCH,
            0,
            "rsync://example.test/module/".to_string(),
            None,
            SyncPreference::RrdpThenRsync,
        );
        let other_identity = RepoIdentity::new(
            Some("https://example.test/notify.xml".to_string()),
            "rsync://example.test/repo/b/",
        );
        let action = tables.register_transport_request(
            other_identity.clone(),
            requester("b"),
            time::OffsetDateTime::UNIX_EPOCH,
            0,
            "rsync://example.test/module/".to_string(),
            None,
            SyncPreference::RrdpThenRsync,
        );
        assert_eq!(
            action,
            TransportRequestAction::Waiting {
                state: RepoRuntimeState::WaitingRrdp
            }
        );
        assert_eq!(
            tables.runtime_records.get(&other_identity).unwrap().state,
            RepoRuntimeState::WaitingRrdp
        );
        assert_eq!(
            tables
                .rrdp_inflight
                .get("https://example.test/notify.xml")
                .unwrap()
                .waiting_requesters
                .len(),
            1
        );
    }

    #[test]
    fn complete_rrdp_success_reuses_for_later_identity_requests() {
        let mut tables = TransportStateTables::new();
        let identity = RepoIdentity::new(
            Some("https://example.test/notify.xml".to_string()),
            "rsync://example.test/repo/a/",
        );
        let _ = tables.register_transport_request(
            identity.clone(),
            requester("a"),
            time::OffsetDateTime::UNIX_EPOCH,
            0,
            "rsync://example.test/module/".to_string(),
            None,
            SyncPreference::RrdpThenRsync,
        );
        tables
            .mark_transport_running(
                &RepoDedupKey::RrdpNotify {
                    notification_uri: "https://example.test/notify.xml".to_string(),
                },
                time::OffsetDateTime::UNIX_EPOCH,
            )
            .expect("mark running");
        let completion = tables
            .complete_transport_result(
                RepoTransportResultEnvelope {
                    dedup_key: RepoDedupKey::RrdpNotify {
                        notification_uri: "https://example.test/notify.xml".to_string(),
                    },
                    rsync_failure_scope_uri: None,
                    repo_identity: identity.clone(),
                    mode: RepoTransportMode::Rrdp,
                    tal_id: "apnic".to_string(),
                    rir_id: "apnic".to_string(),
                    timing_ms: 10,
                    result: RepoTransportResultKind::Success {
                        source: "rrdp".to_string(),
                        warnings: Vec::new(),
                    },
                },
                time::OffsetDateTime::UNIX_EPOCH,
            )
            .expect("complete success");
        assert!(completion.follow_up_tasks.is_empty());
        let later_identity = RepoIdentity::new(
            Some("https://example.test/notify.xml".to_string()),
            "rsync://example.test/repo/b/",
        );
        let action = tables.register_transport_request(
            later_identity.clone(),
            requester("b"),
            time::OffsetDateTime::UNIX_EPOCH,
            0,
            "rsync://example.test/module/".to_string(),
            None,
            SyncPreference::RrdpThenRsync,
        );
        assert!(matches!(action, TransportRequestAction::ReusedSuccess(_)));
        assert_eq!(
            tables.runtime_records.get(&later_identity).unwrap().state,
            RepoRuntimeState::RrdpOk
        );

        let same_identity_action = tables.register_transport_request(
            later_identity.clone(),
            requester("b-again"),
            time::OffsetDateTime::UNIX_EPOCH,
            0,
            "rsync://example.test/module/".to_string(),
            None,
            SyncPreference::RrdpThenRsync,
        );
        assert!(matches!(
            same_identity_action,
            TransportRequestAction::ReusedSuccess(_)
        ));

        let finalized = tables.finalized_runtime_records_for_transport(&RepoDedupKey::RrdpNotify {
            notification_uri: "https://example.test/notify.xml".to_string(),
        });
        assert_eq!(finalized.len(), 2);
    }

    #[test]
    fn complete_rrdp_failure_enqueues_rsync_follow_up() {
        let mut tables = TransportStateTables::new();
        let identity = RepoIdentity::new(
            Some("https://example.test/notify.xml".to_string()),
            "rsync://example.test/repo/a/",
        );
        let _ = tables.register_transport_request(
            identity.clone(),
            requester("a"),
            time::OffsetDateTime::UNIX_EPOCH,
            0,
            "rsync://example.test/module/".to_string(),
            None,
            SyncPreference::RrdpThenRsync,
        );
        tables
            .mark_transport_running(
                &RepoDedupKey::RrdpNotify {
                    notification_uri: "https://example.test/notify.xml".to_string(),
                },
                time::OffsetDateTime::UNIX_EPOCH,
            )
            .expect("mark running");
        let completion = tables
            .complete_transport_result(
                RepoTransportResultEnvelope {
                    dedup_key: RepoDedupKey::RrdpNotify {
                        notification_uri: "https://example.test/notify.xml".to_string(),
                    },
                    rsync_failure_scope_uri: None,
                    repo_identity: identity.clone(),
                    mode: RepoTransportMode::Rrdp,
                    tal_id: "apnic".to_string(),
                    rir_id: "apnic".to_string(),
                    timing_ms: 10,
                    result: RepoTransportResultKind::Failed {
                        detail: "rrdp timeout".to_string(),
                        warnings: Vec::new(),
                        error_class: crate::scheduler::types::RepoTransportErrorClass::Unknown,
                    },
                },
                time::OffsetDateTime::UNIX_EPOCH,
            )
            .expect("complete failure");
        assert_eq!(completion.follow_up_tasks.len(), 1);
        assert_eq!(completion.follow_up_tasks[0].mode, RepoTransportMode::Rsync);
        assert_eq!(
            tables.runtime_records.get(&identity).unwrap().state,
            RepoRuntimeState::WaitingRsync
        );

        let same_identity_action = tables.register_transport_request(
            identity.clone(),
            requester("a-again"),
            time::OffsetDateTime::UNIX_EPOCH,
            0,
            "rsync://example.test/module/".to_string(),
            None,
            SyncPreference::RrdpThenRsync,
        );
        assert_eq!(
            same_identity_action,
            TransportRequestAction::Waiting {
                state: RepoRuntimeState::WaitingRsync
            }
        );

        let later_identity = RepoIdentity::new(
            Some("https://example.test/notify.xml".to_string()),
            "rsync://example.test/repo/b/",
        );
        let later_action = tables.register_transport_request(
            later_identity.clone(),
            requester("b"),
            time::OffsetDateTime::UNIX_EPOCH,
            0,
            "rsync://example.test/module/".to_string(),
            None,
            SyncPreference::RrdpThenRsync,
        );
        assert_eq!(
            later_action,
            TransportRequestAction::Waiting {
                state: RepoRuntimeState::WaitingRsync
            }
        );
        assert_eq!(
            tables.runtime_records.get(&later_identity).unwrap().state,
            RepoRuntimeState::WaitingRsync
        );
    }

    #[test]
    fn host_failure_scope_probes_once_then_reuses_terminal_failure() {
        let mut tables = TransportStateTables::new();
        let identity_a = RepoIdentity::new(
            Some("https://example.test/notify.xml".to_string()),
            "rsync://example.test/repo/a/",
        );
        let identity_b = RepoIdentity::new(
            Some("https://example.test/notify.xml".to_string()),
            "rsync://example.test/repo/b/",
        );
        let _ = tables.register_transport_request(
            identity_a.clone(),
            requester("a"),
            time::OffsetDateTime::UNIX_EPOCH,
            0,
            "rsync://example.test/repo/a/".to_string(),
            Some("rsync://example.test/".to_string()),
            SyncPreference::RrdpThenRsync,
        );
        let _ = tables.register_transport_request(
            identity_b.clone(),
            requester("b"),
            time::OffsetDateTime::UNIX_EPOCH,
            0,
            "rsync://example.test/repo/b/".to_string(),
            Some("rsync://example.test/".to_string()),
            SyncPreference::RrdpThenRsync,
        );
        tables
            .mark_transport_running(
                &RepoDedupKey::RrdpNotify {
                    notification_uri: "https://example.test/notify.xml".to_string(),
                },
                time::OffsetDateTime::UNIX_EPOCH,
            )
            .expect("mark running");
        let completion = tables
            .complete_transport_result(
                RepoTransportResultEnvelope {
                    dedup_key: RepoDedupKey::RrdpNotify {
                        notification_uri: "https://example.test/notify.xml".to_string(),
                    },
                    rsync_failure_scope_uri: None,
                    repo_identity: identity_a.clone(),
                    mode: RepoTransportMode::Rrdp,
                    tal_id: "apnic".to_string(),
                    rir_id: "apnic".to_string(),
                    timing_ms: 10,
                    result: RepoTransportResultKind::Failed {
                        detail: "rrdp timeout".to_string(),
                        warnings: Vec::new(),
                        error_class: crate::scheduler::types::RepoTransportErrorClass::Unknown,
                    },
                },
                time::OffsetDateTime::UNIX_EPOCH,
            )
            .expect("complete rrdp failure");
        assert_eq!(completion.follow_up_tasks.len(), 1);
        assert_eq!(
            completion.follow_up_tasks[0]
                .rsync_failure_scope_uri
                .as_deref(),
            Some("rsync://example.test/")
        );
        let probe_task = completion.follow_up_tasks[0].clone();

        tables
            .mark_transport_running(&probe_task.dedup_key, time::OffsetDateTime::UNIX_EPOCH)
            .expect("mark rsync running");
        let completion = tables
            .complete_transport_result(
                RepoTransportResultEnvelope {
                    dedup_key: probe_task.dedup_key,
                    rsync_failure_scope_uri: probe_task.rsync_failure_scope_uri,
                    repo_identity: probe_task.repo_identity,
                    mode: RepoTransportMode::Rsync,
                    tal_id: "apnic".to_string(),
                    rir_id: "apnic".to_string(),
                    timing_ms: 15_000,
                    result: RepoTransportResultKind::Failed {
                        detail: "rsync error: timeout waiting for daemon connection".to_string(),
                        warnings: Vec::new(),
                        error_class: crate::scheduler::types::RepoTransportErrorClass::Unknown,
                    },
                },
                time::OffsetDateTime::UNIX_EPOCH,
            )
            .expect("complete rsync failure");
        assert!(completion.follow_up_tasks.is_empty());
        assert_eq!(
            tables.runtime_records.get(&identity_a).unwrap().state,
            RepoRuntimeState::FailedTerminal
        );
        assert_eq!(
            tables.runtime_records.get(&identity_b).unwrap().state,
            RepoRuntimeState::FailedTerminal
        );
        let finalized = tables.finalized_runtime_records_for_transport_result(
            tables
                .runtime_records
                .get(&identity_a)
                .unwrap()
                .terminal_failure
                .as_ref()
                .unwrap(),
        );
        assert_eq!(finalized.len(), 2);
    }

    #[test]
    fn complete_rsync_failure_reuses_terminal_failure() {
        let mut tables = TransportStateTables::new();
        let identity = RepoIdentity::new(None, "rsync://example.test/repo/a/");
        let _ = tables.register_transport_request(
            identity.clone(),
            requester("a"),
            time::OffsetDateTime::UNIX_EPOCH,
            0,
            "rsync://example.test/module/".to_string(),
            None,
            SyncPreference::RsyncOnly,
        );
        tables
            .mark_transport_running(
                &RepoDedupKey::RsyncScope {
                    rsync_scope_uri: "rsync://example.test/module/".to_string(),
                },
                time::OffsetDateTime::UNIX_EPOCH,
            )
            .expect("mark running");
        let _ = tables
            .complete_transport_result(
                RepoTransportResultEnvelope {
                    dedup_key: RepoDedupKey::RsyncScope {
                        rsync_scope_uri: "rsync://example.test/module/".to_string(),
                    },
                    rsync_failure_scope_uri: None,
                    repo_identity: identity.clone(),
                    mode: RepoTransportMode::Rsync,
                    tal_id: "apnic".to_string(),
                    rir_id: "apnic".to_string(),
                    timing_ms: 20,
                    result: RepoTransportResultKind::Failed {
                        detail: "rsync timeout".to_string(),
                        warnings: Vec::new(),
                        error_class: crate::scheduler::types::RepoTransportErrorClass::Unknown,
                    },
                },
                time::OffsetDateTime::UNIX_EPOCH,
            )
            .expect("complete rsync failure");
        let later_identity = RepoIdentity::new(None, "rsync://example.test/repo/b/");
        let action = tables.register_transport_request(
            later_identity,
            requester("b"),
            time::OffsetDateTime::UNIX_EPOCH,
            0,
            "rsync://example.test/module/".to_string(),
            None,
            SyncPreference::RsyncOnly,
        );
        assert!(matches!(
            action,
            TransportRequestAction::ReusedTerminalFailure(_)
        ));

        let finalized = tables.finalized_runtime_records_for_transport(&RepoDedupKey::RsyncScope {
            rsync_scope_uri: "rsync://example.test/module/".to_string(),
        });
        assert_eq!(finalized.len(), 2);

        let same_identity_action = tables.register_transport_request(
            identity,
            requester("a-again"),
            time::OffsetDateTime::UNIX_EPOCH,
            0,
            "rsync://example.test/module/".to_string(),
            None,
            SyncPreference::RsyncOnly,
        );
        assert!(matches!(
            same_identity_action,
            TransportRequestAction::ReusedTerminalFailure(_)
        ));
    }

    #[test]
    fn complete_rsync_success_reuses_for_later_identity_requests() {
        let mut tables = TransportStateTables::new();
        let identity = RepoIdentity::new(None, "rsync://example.test/repo/a/");
        let action = tables.register_transport_request(
            identity.clone(),
            requester("a"),
            time::OffsetDateTime::UNIX_EPOCH,
            0,
            "rsync://example.test/module/".to_string(),
            None,
            SyncPreference::RsyncOnly,
        );
        assert!(matches!(action, TransportRequestAction::Enqueue(_)));
        tables
            .mark_transport_running(
                &RepoDedupKey::RsyncScope {
                    rsync_scope_uri: "rsync://example.test/module/".to_string(),
                },
                time::OffsetDateTime::UNIX_EPOCH,
            )
            .expect("mark running");
        tables
            .complete_transport_result(
                RepoTransportResultEnvelope {
                    dedup_key: RepoDedupKey::RsyncScope {
                        rsync_scope_uri: "rsync://example.test/module/".to_string(),
                    },
                    rsync_failure_scope_uri: None,
                    repo_identity: identity.clone(),
                    mode: RepoTransportMode::Rsync,
                    tal_id: "apnic".to_string(),
                    rir_id: "apnic".to_string(),
                    timing_ms: 20,
                    result: RepoTransportResultKind::Success {
                        source: "rsync".to_string(),
                        warnings: Vec::new(),
                    },
                },
                time::OffsetDateTime::UNIX_EPOCH,
            )
            .expect("complete rsync success");

        let later_identity = RepoIdentity::new(None, "rsync://example.test/repo/b/");
        let action = tables.register_transport_request(
            later_identity.clone(),
            requester("b"),
            time::OffsetDateTime::UNIX_EPOCH,
            0,
            "rsync://example.test/module/".to_string(),
            None,
            SyncPreference::RsyncOnly,
        );
        assert!(matches!(action, TransportRequestAction::ReusedSuccess(_)));
        assert_eq!(
            tables.runtime_records.get(&later_identity).unwrap().state,
            RepoRuntimeState::RsyncOk
        );
    }

    #[test]
    fn register_rsync_request_waits_on_existing_rsync_task() {
        let mut tables = TransportStateTables::new();
        let identity_a = RepoIdentity::new(None, "rsync://example.test/repo/a/");
        let identity_b = RepoIdentity::new(None, "rsync://example.test/repo/b/");
        let _ = tables.register_transport_request(
            identity_a,
            requester("a"),
            time::OffsetDateTime::UNIX_EPOCH,
            0,
            "rsync://example.test/module/".to_string(),
            None,
            SyncPreference::RsyncOnly,
        );
        let action = tables.register_transport_request(
            identity_b.clone(),
            requester("b"),
            time::OffsetDateTime::UNIX_EPOCH,
            0,
            "rsync://example.test/module/".to_string(),
            None,
            SyncPreference::RsyncOnly,
        );
        assert_eq!(
            action,
            TransportRequestAction::Waiting {
                state: RepoRuntimeState::WaitingRsync
            }
        );
        assert_eq!(
            tables.runtime_records.get(&identity_b).unwrap().state,
            RepoRuntimeState::WaitingRsync
        );
        assert_eq!(
            tables
                .rsync_inflight
                .get("rsync://example.test/module/")
                .unwrap()
                .waiting_requesters
                .len(),
            1
        );
    }

    #[test]
    fn host_failure_scope_success_marks_host_reachable_and_schedules_waiters() {
        let mut tables = TransportStateTables::new();
        let identity_a = RepoIdentity::new(None, "rsync://example.test/repo/a/");
        let identity_b = RepoIdentity::new(None, "rsync://example.test/repo/b/");
        let action_a = tables.register_transport_request(
            identity_a.clone(),
            requester("a"),
            time::OffsetDateTime::UNIX_EPOCH,
            0,
            "rsync://example.test/repo/a/".to_string(),
            Some("rsync://example.test/".to_string()),
            SyncPreference::RsyncOnly,
        );
        let probe_task = match action_a {
            TransportRequestAction::Enqueue(task) => task,
            other => panic!("expected first host probe enqueue, got {other:?}"),
        };
        let action_b = tables.register_transport_request(
            identity_b.clone(),
            requester("b"),
            time::OffsetDateTime::UNIX_EPOCH,
            0,
            "rsync://example.test/repo/b/".to_string(),
            Some("rsync://example.test/".to_string()),
            SyncPreference::RsyncOnly,
        );
        assert_eq!(
            action_b,
            TransportRequestAction::Waiting {
                state: RepoRuntimeState::WaitingRsync
            }
        );

        tables
            .mark_transport_running(&probe_task.dedup_key, time::OffsetDateTime::UNIX_EPOCH)
            .expect("mark rsync running");
        let completion = tables
            .complete_transport_result(
                RepoTransportResultEnvelope {
                    dedup_key: probe_task.dedup_key,
                    rsync_failure_scope_uri: probe_task.rsync_failure_scope_uri,
                    repo_identity: probe_task.repo_identity,
                    mode: RepoTransportMode::Rsync,
                    tal_id: "apnic".to_string(),
                    rir_id: "apnic".to_string(),
                    timing_ms: 5,
                    result: RepoTransportResultKind::Success {
                        source: "rsync".to_string(),
                        warnings: Vec::new(),
                    },
                },
                time::OffsetDateTime::UNIX_EPOCH,
            )
            .expect("complete rsync success");

        assert_eq!(
            tables.runtime_records.get(&identity_a).unwrap().state,
            RepoRuntimeState::RsyncOk
        );
        assert_eq!(completion.follow_up_tasks.len(), 1);
        assert_eq!(
            completion.follow_up_tasks[0].dedup_key,
            RepoDedupKey::RsyncScope {
                rsync_scope_uri: "rsync://example.test/repo/b/".to_string()
            }
        );
        assert_eq!(
            tables.runtime_records.get(&identity_b).unwrap().state,
            RepoRuntimeState::WaitingRsync
        );
    }

    #[test]
    fn non_host_level_rsync_failure_does_not_poison_host_scope() {
        let mut tables = TransportStateTables::new();
        let identity_a = RepoIdentity::new(None, "rsync://example.test/repo/a/");
        let identity_b = RepoIdentity::new(None, "rsync://example.test/repo/b/");
        let action_a = tables.register_transport_request(
            identity_a.clone(),
            requester("a"),
            time::OffsetDateTime::UNIX_EPOCH,
            0,
            "rsync://example.test/repo/a/".to_string(),
            Some("rsync://example.test/".to_string()),
            SyncPreference::RsyncOnly,
        );
        let probe_task = match action_a {
            TransportRequestAction::Enqueue(task) => task,
            other => panic!("expected first host probe enqueue, got {other:?}"),
        };
        let _ = tables.register_transport_request(
            identity_b.clone(),
            requester("b"),
            time::OffsetDateTime::UNIX_EPOCH,
            0,
            "rsync://example.test/repo/b/".to_string(),
            Some("rsync://example.test/".to_string()),
            SyncPreference::RsyncOnly,
        );

        tables
            .mark_transport_running(&probe_task.dedup_key, time::OffsetDateTime::UNIX_EPOCH)
            .expect("mark rsync running");
        let completion = tables
            .complete_transport_result(
                RepoTransportResultEnvelope {
                    dedup_key: probe_task.dedup_key,
                    rsync_failure_scope_uri: probe_task.rsync_failure_scope_uri,
                    repo_identity: probe_task.repo_identity,
                    mode: RepoTransportMode::Rsync,
                    tal_id: "apnic".to_string(),
                    rir_id: "apnic".to_string(),
                    timing_ms: 5,
                    result: RepoTransportResultKind::Failed {
                        detail: "rsync file digest mismatch after download".to_string(),
                        warnings: Vec::new(),
                        error_class: crate::scheduler::types::RepoTransportErrorClass::Unknown,
                    },
                },
                time::OffsetDateTime::UNIX_EPOCH,
            )
            .expect("complete rsync failure");

        assert_eq!(
            tables.runtime_records.get(&identity_a).unwrap().state,
            RepoRuntimeState::FailedTerminal
        );
        assert_eq!(completion.follow_up_tasks.len(), 1);
        assert_eq!(
            completion.follow_up_tasks[0].dedup_key,
            RepoDedupKey::RsyncScope {
                rsync_scope_uri: "rsync://example.test/repo/b/".to_string()
            }
        );
    }

    #[test]
    fn cached_host_level_failure_reuses_for_later_rsync_only_requests() {
        let mut tables = TransportStateTables::new();
        let identity_a = RepoIdentity::new(None, "rsync://example.test/repo/a/");
        let action_a = tables.register_transport_request(
            identity_a,
            requester("a"),
            time::OffsetDateTime::UNIX_EPOCH,
            0,
            "rsync://example.test/repo/a/".to_string(),
            Some("rsync://example.test/".to_string()),
            SyncPreference::RsyncOnly,
        );
        let probe_task = match action_a {
            TransportRequestAction::Enqueue(task) => task,
            other => panic!("expected first host probe enqueue, got {other:?}"),
        };
        tables
            .mark_transport_running(&probe_task.dedup_key, time::OffsetDateTime::UNIX_EPOCH)
            .expect("mark rsync running");
        let _ = tables
            .complete_transport_result(
                RepoTransportResultEnvelope {
                    dedup_key: probe_task.dedup_key,
                    rsync_failure_scope_uri: probe_task.rsync_failure_scope_uri,
                    repo_identity: probe_task.repo_identity,
                    mode: RepoTransportMode::Rsync,
                    tal_id: "apnic".to_string(),
                    rir_id: "apnic".to_string(),
                    timing_ms: 15_000,
                    result: RepoTransportResultKind::Failed {
                        detail: "rsync error: failed to connect to daemon".to_string(),
                        warnings: Vec::new(),
                        error_class: crate::scheduler::types::RepoTransportErrorClass::Unknown,
                    },
                },
                time::OffsetDateTime::UNIX_EPOCH,
            )
            .expect("complete host failure");

        let later_identity = RepoIdentity::new(None, "rsync://example.test/repo/c/");
        let action = tables.register_transport_request(
            later_identity.clone(),
            requester("c"),
            time::OffsetDateTime::UNIX_EPOCH,
            0,
            "rsync://example.test/repo/c/".to_string(),
            Some("rsync://example.test/".to_string()),
            SyncPreference::RsyncOnly,
        );
        assert!(matches!(
            action,
            TransportRequestAction::ReusedTerminalFailure(_)
        ));
        assert_eq!(
            tables.runtime_records.get(&later_identity).unwrap().state,
            RepoRuntimeState::FailedTerminal
        );
    }

    #[test]
    fn reset_run_state_clears_host_failure_scope_cache() {
        let mut tables = TransportStateTables::new();
        let identity = RepoIdentity::new(None, "rsync://example.test/repo/a/");
        let action = tables.register_transport_request(
            identity,
            requester("a"),
            time::OffsetDateTime::UNIX_EPOCH,
            0,
            "rsync://example.test/repo/a/".to_string(),
            Some("rsync://example.test/".to_string()),
            SyncPreference::RsyncOnly,
        );
        let probe_task = match action {
            TransportRequestAction::Enqueue(task) => task,
            other => panic!("expected host probe enqueue, got {other:?}"),
        };
        tables
            .mark_transport_running(&probe_task.dedup_key, time::OffsetDateTime::UNIX_EPOCH)
            .expect("mark rsync running");
        let _ = tables
            .complete_transport_result(
                RepoTransportResultEnvelope {
                    dedup_key: probe_task.dedup_key,
                    rsync_failure_scope_uri: probe_task.rsync_failure_scope_uri,
                    repo_identity: probe_task.repo_identity,
                    mode: RepoTransportMode::Rsync,
                    tal_id: "apnic".to_string(),
                    rir_id: "apnic".to_string(),
                    timing_ms: 15_000,
                    result: RepoTransportResultKind::Failed {
                        detail: "temporary failure in name resolution".to_string(),
                        warnings: Vec::new(),
                        error_class: crate::scheduler::types::RepoTransportErrorClass::Unknown,
                    },
                },
                time::OffsetDateTime::UNIX_EPOCH,
            )
            .expect("complete host failure");

        tables.reset_run_state();
        let later_identity = RepoIdentity::new(None, "rsync://example.test/repo/b/");
        let action = tables.register_transport_request(
            later_identity,
            requester("b"),
            time::OffsetDateTime::UNIX_EPOCH,
            0,
            "rsync://example.test/repo/b/".to_string(),
            Some("rsync://example.test/".to_string()),
            SyncPreference::RsyncOnly,
        );
        assert!(matches!(action, TransportRequestAction::Enqueue(_)));
    }

    #[test]
    fn register_transport_request_skips_rrdp_when_sync_preference_is_rsync_only() {
        let mut tables = TransportStateTables::new();
        let identity = RepoIdentity::new(
            Some("https://example.test/notify.xml".to_string()),
            "rsync://example.test/repo/",
        );
        let action = tables.register_transport_request(
            identity.clone(),
            requester("root"),
            time::OffsetDateTime::UNIX_EPOCH,
            0,
            "rsync://example.test/module/".to_string(),
            None,
            SyncPreference::RsyncOnly,
        );
        let task = match action {
            TransportRequestAction::Enqueue(task) => task,
            other => panic!("expected enqueue, got {other:?}"),
        };
        assert_eq!(task.mode, RepoTransportMode::Rsync);
        assert_eq!(
            task.dedup_key,
            RepoDedupKey::RsyncScope {
                rsync_scope_uri: "rsync://example.test/module/".to_string()
            }
        );
        assert!(tables.rrdp_inflight.is_empty());
        assert_eq!(
            tables.runtime_records.get(&identity).unwrap().state,
            RepoRuntimeState::WaitingRsync
        );
    }
}
