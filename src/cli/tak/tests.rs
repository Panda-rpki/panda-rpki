use super::*;

fn state() -> State {
    let key = TaKey::from_tal(
        &Tal::decode_bytes(&fs::read(crate::test_support::synthetic_repository().tal()).unwrap())
            .unwrap(),
    );
    State {
        schema: 1,
        anchor_id: "one".into(),
        bootstrap: key.clone(),
        active: key,
        pending: None,
        in_progress: false,
        last_transition: None,
        uri_scoped_cache: false,
    }
}

#[test]
fn acceptance_boundary_and_verified_candidate_continuity() {
    let mut state = state();
    let mut candidate = state.active.clone();
    candidate.certificate_uris = vec!["rsync://new.example/repo/root.cer".into()];
    assert!(!state.consider(Some(&candidate), 100, ACCEPTANCE_SECONDS));
    assert!(!state.consider(
        Some(&candidate),
        100 + ACCEPTANCE_SECONDS - 1,
        ACCEPTANCE_SECONDS
    ));
    assert!(state.consider(
        Some(&candidate),
        100 + ACCEPTANCE_SECONDS,
        ACCEPTANCE_SECONDS
    ));
    state.consider(None, 100 + ACCEPTANCE_SECONDS + 1, ACCEPTANCE_SECONDS);
    assert!(state.pending.is_none());
    assert!(!state.consider(
        Some(&candidate),
        100 + ACCEPTANCE_SECONDS + 2,
        ACCEPTANCE_SECONDS
    ));
}

#[test]
fn configured_short_acceptance_period_enforces_exact_boundary() {
    let mut state = state();
    let mut candidate = state.active.clone();
    candidate.certificate_uris = vec!["https://new.example/repo/root.cer".into()];
    assert!(!state.consider(Some(&candidate), 1_000, 120));
    assert!(!state.consider(Some(&candidate), 1_119, 120));
    assert!(state.consider(Some(&candidate), 1_120, 120));
}

#[test]
fn uri_change_and_clock_rollback_restart_timer_but_comments_do_not() {
    let mut state = state();
    let mut candidate = state.active.clone();
    assert!(!state.consider(Some(&candidate), 100, ACCEPTANCE_SECONDS));
    candidate.comments.push("changed comment".into());
    assert!(state.consider(
        Some(&candidate),
        100 + ACCEPTANCE_SECONDS,
        ACCEPTANCE_SECONDS
    ));
    candidate.certificate_uris = vec!["https://new.example/root.cer".into()];
    assert!(!state.consider(
        Some(&candidate),
        200 + ACCEPTANCE_SECONDS,
        ACCEPTANCE_SECONDS
    ));
    assert!(!state.consider(Some(&candidate), 1, ACCEPTANCE_SECONDS));
    assert_eq!(state.pending.unwrap().first_seen, 1);
}

#[test]
fn active_key_survives_bootstrap_restart_and_interrupted_attempt_cancels_timer() {
    let fixture = crate::test_support::synthetic_repository();
    let directory = tempfile::tempdir().unwrap();
    let config = Config {
        rrdp_state_dir: Some(directory.path().join("state")),
        anchors: vec![super::super::config::Anchor {
            id: "one".into(),
            tal: fixture.tal(),
            ta: None,
            constraints: None,
        }],
        ..Default::default()
    };
    let mut session = Session::start(&config).unwrap();
    let mut next = session.entries[0].state.active.clone();
    next.certificate_uris = vec!["rsync://new.example/root.cer".into()];
    session.entries[0].state.active = next.clone();
    session.entries[0].state.pending = Some(Pending {
        key: next.clone(),
        first_seen: 0,
        last_seen: 1,
    });
    session.entries[0].state.in_progress = false;
    publication::write_json(
        &session.entries[0].path,
        &serde_json::to_value(&session.entries[0].state).unwrap(),
    )
    .unwrap();
    let mut resumed = Session::start(&config).unwrap();
    assert_eq!(resumed.entries[0].state.active, next);
    assert!(resumed.entries[0].state.pending.is_some());
    resumed.begin().unwrap();
    // The uncompleted attempt leaves in_progress=true in the durable record.
    let interrupted = Session::start(&config).unwrap();
    assert_eq!(interrupted.entries[0].state.active, next);
    assert!(interrupted.entries[0].state.pending.is_none());
    fs::write(&interrupted.entries[0].path, b"broken").unwrap();
    assert!(Session::start(&config).is_err());
}

#[test]
fn corrupt_later_state_does_not_mark_earlier_anchor_in_progress() {
    let directory = tempfile::tempdir().unwrap();
    let mut config = Config {
        rrdp_state_dir: Some(directory.path().join("state")),
        anchors: vec![],
        ..Default::default()
    };
    for id in ["one", "two"] {
        config.anchors.push(super::super::config::Anchor {
            id: id.into(),
            tal: crate::test_support::synthetic_repository().tal(),
            ta: None,
            constraints: None,
        });
    }
    let session = Session::start(&config).unwrap();
    let mut expected = session.entries[0].state.clone();
    expected.pending = Some(Pending {
        key: expected.active.clone(),
        first_seen: 1,
        last_seen: 2,
    });
    publication::write_json(
        &session.entries[0].path,
        &serde_json::to_value(&expected).unwrap(),
    )
    .unwrap();
    fs::write(&session.entries[1].path, b"broken").unwrap();
    let before = fs::read(&session.entries[0].path).unwrap();
    assert!(Session::start(&config).is_err());
    assert_eq!(fs::read(&session.entries[0].path).unwrap(), before);
}

#[test]
fn handled_operational_error_preserves_independent_pending_timers() {
    let directory = tempfile::tempdir().unwrap();
    let config = Config {
        rrdp_state_dir: Some(directory.path().join("state")),
        anchors: vec![super::super::config::Anchor {
            id: "one".into(),
            tal: crate::test_support::synthetic_repository().tal(),
            ta: None,
            constraints: None,
        }],
        ..Default::default()
    };
    let mut session = Session::start(&config).unwrap();
    session.entries[0]
        .state
        .consider(Some(&state().active), 10, ACCEPTANCE_SECONDS);
    session.begin().unwrap();
    session.finish_on_failure();
    let restored = Session::start(&config).unwrap();
    assert_eq!(
        restored.entries[0]
            .state
            .pending
            .as_ref()
            .unwrap()
            .first_seen,
        10
    );
    assert!(!restored.entries[0].state.in_progress);
}

#[test]
fn final_binding_uses_initial_tak_current_including_uris() {
    let directory = tempfile::tempdir().unwrap();
    let config = Config {
        rrdp_state_dir: Some(directory.path().join("state")),
        anchors: vec![super::super::config::Anchor {
            id: "one".into(),
            tal: crate::test_support::synthetic_repository().tal(),
            ta: None,
            constraints: None,
        }],
        ..Default::default()
    };
    let mut session = Session::start(&config).unwrap();
    let mut initial = session.entries[0].state.active.clone();
    initial.certificate_uris = vec!["rsync://initial.example/root.cer".into()];
    let mut successor = initial.clone();
    successor.certificate_uris = vec!["rsync://successor.example/root.cer".into()];
    let write = |current: TaKey, predecessor: TaKey| {
        let observation = TakObservation {
            tal_id: "one".into(),
            manifest_uri: "rsync://example/root.mft".into(),
            issuer_spki_sha256: hex::encode(Sha256::digest(&successor.subject_public_key_info_der)),
            tak: Some(crate::model::tak::TakContent {
                current,
                predecessor: Some(predecessor),
                successor: None,
            }),
            ignored_error: None,
        };
        publication::write_json(
            &observation_path(directory.path(), "one"),
            &serde_json::to_value(observation).unwrap(),
        )
        .unwrap();
    };
    session.entries[0].proposed = Some(Transition {
        successor: successor.clone(),
        predecessor: initial.clone(),
    });
    write(successor.clone(), session.entries[0].state.active.clone());
    assert!(session.finish(directory.path(), 30).is_err());
    write(initial.clone(), initial.clone());
    assert!(session.finish(directory.path(), 30).is_err());
    write(successor.clone(), initial);
    assert_eq!(
        session.finish(directory.path(), 30).unwrap()[0]["status"],
        "accepted"
    );
}

#[test]
fn daemon_runs_share_durable_state_and_explicit_path_survives_child_conversion() {
    let root = tempfile::tempdir().unwrap();
    let mut config = Config {
        state_root: Some(root.path().into()),
        ..Default::default()
    };
    let state = root.path().join("state");
    let child = |config: &Config, seq| {
        let text = config
            .child_config(&root.path().join(format!("runs/run_{seq}")), &state, "auto")
            .unwrap();
        toml::from_str::<Config>(&text).unwrap()
    };
    assert_eq!(
        state_root(&child(&config, 1)).unwrap(),
        root.path().join("state.trust-anchors")
    );
    assert_eq!(
        state_root(&child(&config, 1)).unwrap(),
        state_root(&child(&config, 99)).unwrap()
    );
    config.tak_state_dir = Some(root.path().join("trusted-keys"));
    assert_eq!(
        state_root(&child(&config, 1)).unwrap(),
        config.tak_state_dir.unwrap()
    );
}

#[test]
fn explicit_same_key_bootstrap_uri_edit_uses_scoped_cache_across_restarts() {
    let directory = tempfile::tempdir().unwrap();
    let tal_path = directory.path().join("operator.tal");
    fs::copy(crate::test_support::synthetic_repository().tal(), &tal_path).unwrap();
    let config = Config {
        rrdp_state_dir: Some(directory.path().join("state")),
        anchors: vec![super::super::config::Anchor {
            id: "one".into(),
            tal: tal_path.clone(),
            ta: None,
            constraints: None,
        }],
        ..Default::default()
    };
    let mut first = Session::start(&config).unwrap();
    first
        .finish(&directory.path().join("no-observations"), 0)
        .unwrap();
    let mut edited = first.entries[0].state.bootstrap.clone();
    edited.certificate_uris = vec!["rsync://new.example/repo/root.cer".into()];
    fs::write(&tal_path, edited.tal_bytes()).unwrap();
    let mut next = Session::start(&config).unwrap();
    assert!(
        next.effective_config(&config)
            .unwrap()
            .tak_migrated_anchors
            .contains("one")
    );
    next.finish(&directory.path().join("no-observations"), 1)
        .unwrap();
    let resumed = Session::start(&config).unwrap();
    assert!(
        resumed
            .effective_config(&config)
            .unwrap()
            .tak_migrated_anchors
            .contains("one")
    );
    assert!(resumed.entries[0].state.active.same_candidate(&edited));
}

#[test]
fn projected_active_tal_keeps_original_adjacent_constraints() {
    let root = tempfile::tempdir().unwrap();
    let tal_path = root.path().join("operator.tal");
    fs::copy(crate::test_support::synthetic_repository().tal(), &tal_path).unwrap();
    let original = tal_path.with_extension("constraints");
    fs::write(&original, "allow 203.0.113.0/24\n").unwrap();
    let config = Config {
        rrdp_state_dir: Some(root.path().join("state")),
        anchors: vec![super::super::config::Anchor {
            id: "one".into(),
            tal: tal_path,
            ta: None,
            constraints: None,
        }],
        ..Default::default()
    };
    let session = Session::start(&config).unwrap();
    let effective = session.effective_config(&config).unwrap();
    let private = effective.anchors[0].tal.with_extension("constraints");
    fs::write(&private, "deny 0.0.0.0/0\n").unwrap();
    let inputs = vec![effective.anchors[0].input(&root.path().join("ta.cer"))];
    let constraints = config.load_constraints(&inputs).unwrap();
    assert_eq!(constraints.for_tal("one").unwrap().source(), original);
    fs::remove_file(original).unwrap();
    assert!(config.load_constraints(&inputs).unwrap().is_empty());
}
