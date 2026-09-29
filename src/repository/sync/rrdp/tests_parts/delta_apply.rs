// RRDP test group: delta apply.

#[test]
fn apply_delta_applies_publish_replace_and_withdraw_with_membership_checks() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = RocksStore::open(tmp.path()).expect("open rocksdb");

    let sid = "550e8400-e29b-41d4-a716-446655440000";
    let notif_uri = "https://example.net/notification.xml";

    // Start from snapshot state with a + b
    let snapshot_uri = "https://example.net/snapshot.xml";
    let snapshot = snapshot_xml(
        sid,
        1,
        &[
            ("rsync://example.net/repo/a.mft", b"a1"),
            ("rsync://example.net/repo/b.roa", b"b1"),
        ],
    );
    let snapshot_hash = hex::encode(sha2::Sha256::digest(&snapshot));
    let notif = notification_xml(sid, 1, snapshot_uri, &snapshot_hash);
    let fetcher = MapFetcher {
        map: HashMap::from([(snapshot_uri.to_string(), snapshot)]),
    };
    sync_from_notification_snapshot(&store, notif_uri, &notif, &fetcher).expect("sync snapshot");

    let old_b = store
        .load_current_object_bytes_by_uri("rsync://example.net/repo/b.roa")
        .expect("load current b")
        .expect("b present");
    let old_b_hash = hex::encode(sha2::Sha256::digest(old_b.as_slice()));

    let withdraw_a_hash = hex::encode(sha2::Sha256::digest(b"a1".as_slice()));
    let publish_c_b64 = base64::engine::general_purpose::STANDARD.encode(b"c2");
    let replace_b_b64 = base64::engine::general_purpose::STANDARD.encode(b"b2");

    let delta = delta_xml(
        sid,
        2,
        &[
            &format!(
                r#"<withdraw uri="rsync://example.net/repo/a.mft" hash="{withdraw_a_hash}"/>"#
            ),
            &format!(
                r#"<publish uri="rsync://example.net/repo/b.roa" hash="{old_b_hash}">{replace_b_b64}</publish>"#
            ),
            &format!(r#"<publish uri="rsync://example.net/repo/c.crl">{publish_c_b64}</publish>"#),
        ],
    );
    let delta_hash = sha2::Sha256::digest(&delta);
    let mut expected_hash = [0u8; 32];
    expected_hash.copy_from_slice(delta_hash.as_slice());

    let applied = apply_delta(
        &store,
        notif_uri,
        None,
        &delta,
        expected_hash,
        Uuid::parse_str(sid).unwrap(),
        2,
    )
    .expect("apply delta");
    assert_eq!(applied, 3);

    assert_eq!(
        store
            .load_current_object_bytes_by_uri("rsync://example.net/repo/a.mft")
            .expect("load current a"),
        None,
        "a withdrawn"
    );
    let b = store
        .load_current_object_bytes_by_uri("rsync://example.net/repo/b.roa")
        .expect("load current b")
        .expect("b present");
    assert_eq!(b, b"b2");
    let c = store
        .load_current_object_bytes_by_uri("rsync://example.net/repo/c.crl")
        .expect("load current c")
        .expect("c present");
    assert_eq!(c, b"c2");

    assert!(
        !store
            .is_current_rrdp_source_member(notif_uri, "rsync://example.net/repo/a.mft")
            .expect("is member"),
        "a removed from rrdp repo index"
    );
    assert!(
        store
            .is_current_rrdp_source_member(notif_uri, "rsync://example.net/repo/c.crl")
            .expect("is member"),
        "c added to rrdp repo index"
    );

    let a_view = store
        .get_repository_view_entry("rsync://example.net/repo/a.mft")
        .expect("get a view")
        .expect("a view exists");
    assert_eq!(
        a_view.state,
        crate::repository::storage::RepositoryViewState::Withdrawn
    );
    let b_view = store
        .get_repository_view_entry("rsync://example.net/repo/b.roa")
        .expect("get b view")
        .expect("b view exists");
    assert_eq!(
        b_view.state,
        crate::repository::storage::RepositoryViewState::Present
    );
    assert_eq!(
        b_view.current_hash.as_deref(),
        Some(hex::encode(sha2::Sha256::digest(b"b2")).as_str())
    );
    let c_owner = store
        .get_rrdp_uri_owner_record("rsync://example.net/repo/c.crl")
        .expect("get c owner")
        .expect("c owner exists");
    assert_eq!(
        c_owner.owner_state,
        crate::repository::storage::RrdpUriOwnerState::Active
    );
    let a_member = store
        .get_rrdp_source_member_record(notif_uri, "rsync://example.net/repo/a.mft")
        .expect("get a member")
        .expect("a member exists");
    assert!(!a_member.present);
    let current_members = store
        .list_current_rrdp_source_members(notif_uri)
        .expect("list current members");
    assert_eq!(
        current_members
            .iter()
            .map(|record| record.rsync_uri.as_str())
            .collect::<Vec<_>>(),
        vec![
            "rsync://example.net/repo/b.roa",
            "rsync://example.net/repo/c.crl",
        ]
    );
}

#[test]
fn apply_delta_rejects_hash_mismatch() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = RocksStore::open(tmp.path()).expect("open rocksdb");
    let sid = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap();
    let notif_uri = "https://example.net/notification.xml";

    let delta = delta_xml(
        sid.to_string().as_str(),
        1,
        &[r#"<publish uri="rsync://example.net/repo/a.mft">QQ==</publish>"#],
    );
    let mut wrong = [0u8; 32];
    wrong[0] = 1;
    let err = apply_delta(&store, notif_uri, None, &delta, wrong, sid, 1).unwrap_err();
    assert!(matches!(
        err,
        RrdpSyncError::Rrdp(RrdpError::DeltaHashMismatch)
    ));
}

#[test]
fn apply_delta_rejects_withdraw_of_non_member() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = RocksStore::open(tmp.path()).expect("open rocksdb");
    let sid = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap();
    let notif_uri = "https://example.net/notification.xml";

    let withdraw_hash = "00".repeat(32);
    let delta = delta_xml(
        sid.to_string().as_str(),
        1,
        &[&format!(
            r#"<withdraw uri="rsync://example.net/repo/a.mft" hash="{withdraw_hash}"/>"#
        )],
    );
    let delta_hash = sha2::Sha256::digest(&delta);
    let mut expected_hash = [0u8; 32];
    expected_hash.copy_from_slice(delta_hash.as_slice());

    let err = apply_delta(&store, notif_uri, None, &delta, expected_hash, sid, 1).unwrap_err();
    assert!(matches!(
        err,
        RrdpSyncError::Rrdp(RrdpError::DeltaTargetNotFromRepository { .. })
    ));
}

#[test]
fn apply_delta_rejects_publish_without_hash_for_existing_object() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = RocksStore::open(tmp.path()).expect("open rocksdb");

    let sid = "550e8400-e29b-41d4-a716-446655440000";
    let notif_uri = "https://example.net/notification.xml";

    // Seed snapshot with a.mft.
    let snapshot_uri = "https://example.net/snapshot.xml";
    let snapshot = snapshot_xml(sid, 1, &[("rsync://example.net/repo/a.mft", b"a1")]);
    let snapshot_hash = hex::encode(sha2::Sha256::digest(&snapshot));
    let notif = notification_xml(sid, 1, snapshot_uri, &snapshot_hash);
    let fetcher = MapFetcher {
        map: HashMap::from([(snapshot_uri.to_string(), snapshot)]),
    };
    sync_from_notification_snapshot(&store, notif_uri, &notif, &fetcher).expect("seed");

    // Replace publish for an existing URI must have @hash.
    let publish_b64 = base64::engine::general_purpose::STANDARD.encode(b"a2");
    let delta = delta_xml(
        sid,
        2,
        &[&format!(
            r#"<publish uri="rsync://example.net/repo/a.mft">{publish_b64}</publish>"#
        )],
    );
    let delta_hash = sha2::Sha256::digest(&delta);
    let mut expected_hash = [0u8; 32];
    expected_hash.copy_from_slice(delta_hash.as_slice());

    let err = apply_delta(
        &store,
        notif_uri,
        None,
        &delta,
        expected_hash,
        Uuid::parse_str(sid).unwrap(),
        2,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        RrdpSyncError::Rrdp(RrdpError::DeltaPublishWithoutHashForExisting { .. })
    ));
}

#[test]
fn apply_delta_rejects_target_missing_and_hash_mismatch() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = RocksStore::open(tmp.path()).expect("open rocksdb");

    let sid = "550e8400-e29b-41d4-a716-446655440000";
    let notif_uri = "https://example.net/notification.xml";

    // Seed snapshot with a.mft.
    let snapshot_uri = "https://example.net/snapshot.xml";
    let snapshot = snapshot_xml(sid, 1, &[("rsync://example.net/repo/a.mft", b"a1")]);
    let snapshot_hash = hex::encode(sha2::Sha256::digest(&snapshot));
    let notif = notification_xml(sid, 1, snapshot_uri, &snapshot_hash);
    let fetcher = MapFetcher {
        map: HashMap::from([(snapshot_uri.to_string(), snapshot)]),
    };
    sync_from_notification_snapshot(&store, notif_uri, &notif, &fetcher).expect("seed");

    let old_bytes = store
        .load_current_object_bytes_by_uri("rsync://example.net/repo/a.mft")
        .expect("get")
        .expect("present");
    let old_hash = hex::encode(sha2::Sha256::digest(old_bytes.as_slice()));

    // Hash mismatch on withdraw.
    let wrong_hash = "11".repeat(32);
    let delta = delta_xml(
        sid,
        2,
        &[&format!(
            r#"<withdraw uri="rsync://example.net/repo/a.mft" hash="{wrong_hash}"/>"#
        )],
    );
    let delta_hash = sha2::Sha256::digest(&delta);
    let mut expected_hash = [0u8; 32];
    expected_hash.copy_from_slice(delta_hash.as_slice());
    let err = apply_delta(
        &store,
        notif_uri,
        None,
        &delta,
        expected_hash,
        Uuid::parse_str(sid).unwrap(),
        2,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        RrdpSyncError::Rrdp(RrdpError::DeltaTargetHashMismatch { .. })
    ));

    // Target missing in local cache (index still says it's a member).
    store
        .delete_repository_view_entry("rsync://example.net/repo/a.mft")
        .expect("delete current repository view entry");
    let delta = delta_xml(
        sid,
        2,
        &[&format!(
            r#"<withdraw uri="rsync://example.net/repo/a.mft" hash="{old_hash}"/>"#
        )],
    );
    let delta_hash = sha2::Sha256::digest(&delta);
    let mut expected_hash = [0u8; 32];
    expected_hash.copy_from_slice(delta_hash.as_slice());
    let err = apply_delta(
        &store,
        notif_uri,
        None,
        &delta,
        expected_hash,
        Uuid::parse_str(sid).unwrap(),
        2,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        RrdpSyncError::Rrdp(RrdpError::DeltaTargetMissing { .. })
    ));
}

#[test]
fn apply_delta_rejects_session_and_serial_mismatch() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = RocksStore::open(tmp.path()).expect("open rocksdb");

    let sid = "550e8400-e29b-41d4-a716-446655440000";
    let notif_uri = "https://example.net/notification.xml";

    let publish_b64 = base64::engine::general_purpose::STANDARD.encode(b"x");
    let delta = delta_xml(
        sid,
        2,
        &[&format!(
            r#"<publish uri="rsync://example.net/repo/x.cer">{publish_b64}</publish>"#
        )],
    );
    let delta_hash = sha2::Sha256::digest(&delta);
    let mut expected_hash = [0u8; 32];
    expected_hash.copy_from_slice(delta_hash.as_slice());

    // Session mismatch.
    let other_sid = Uuid::parse_str("550e8400-e29b-41d4-a716-446655440001").unwrap();
    let err =
        apply_delta(&store, notif_uri, None, &delta, expected_hash, other_sid, 2).unwrap_err();
    assert!(matches!(
        err,
        RrdpSyncError::Rrdp(RrdpError::DeltaSessionIdMismatch { .. })
    ));

    // Serial mismatch.
    let err = apply_delta(
        &store,
        notif_uri,
        None,
        &delta,
        expected_hash,
        Uuid::parse_str(sid).unwrap(),
        3,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        RrdpSyncError::Rrdp(RrdpError::DeltaSerialMismatch { .. })
    ));
}
