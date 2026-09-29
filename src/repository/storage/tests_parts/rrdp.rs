// Storage test group: rrdp.

#[test]
fn projection_batch_roundtrip_writes_repository_view_member_and_owner_records() {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = RocksStore::open(dir.path()).expect("open store");

    let view = RepositoryViewEntry {
        rsync_uri: "rsync://example.test/repo/a.roa".to_string(),
        current_hash: Some(hex::encode([1u8; 32])),
        repository_source: Some("https://example.test/notify.xml".to_string()),
        object_type: Some("roa".to_string()),
        state: RepositoryViewState::Present,
    };
    let member = RrdpSourceMemberRecord {
        notify_uri: "https://example.test/notify.xml".to_string(),
        rsync_uri: "rsync://example.test/repo/a.roa".to_string(),
        current_hash: Some(hex::encode([1u8; 32])),
        object_type: Some("roa".to_string()),
        present: true,
        last_confirmed_session_id: "session-1".to_string(),
        last_confirmed_serial: 7,
        last_changed_at: pack_time(1),
    };
    let owner = RrdpUriOwnerRecord {
        rsync_uri: "rsync://example.test/repo/a.roa".to_string(),
        notify_uri: "https://example.test/notify.xml".to_string(),
        current_hash: Some(hex::encode([1u8; 32])),
        last_confirmed_session_id: "session-1".to_string(),
        last_confirmed_serial: 7,
        last_changed_at: pack_time(1),
        owner_state: RrdpUriOwnerState::Active,
    };

    store
        .put_projection_batch(
            std::slice::from_ref(&view),
            std::slice::from_ref(&member),
            std::slice::from_ref(&owner),
        )
        .expect("write projection batch");

    assert_eq!(
        store
            .get_repository_view_entry(&view.rsync_uri)
            .expect("get view")
            .expect("present view"),
        view
    );
    assert_eq!(
        store
            .get_rrdp_source_member_record(&member.notify_uri, &member.rsync_uri)
            .expect("get member")
            .expect("present member"),
        member
    );
    assert_eq!(
        store
            .get_rrdp_uri_owner_record(&owner.rsync_uri)
            .expect("get owner")
            .expect("present owner"),
        owner
    );
}

#[test]
fn current_rrdp_source_member_helpers_filter_present_records() {
    let td = tempfile::tempdir().expect("tempdir");
    let store = RocksStore::open(td.path()).expect("open rocksdb");

    let notify_uri = "https://rrdp.example.test/notification.xml";
    let mut present_a =
        sample_rrdp_source_member_record(notify_uri, "rsync://example.test/repo/a.cer", 1);
    let mut withdrawn_b =
        sample_rrdp_source_member_record(notify_uri, "rsync://example.test/repo/b.roa", 2);
    withdrawn_b.present = false;
    let present_c =
        sample_rrdp_source_member_record(notify_uri, "rsync://example.test/repo/c.crl", 3);
    let other_source = sample_rrdp_source_member_record(
        "https://other.example.test/notification.xml",
        "rsync://other.example.test/repo/x.cer",
        4,
    );
    present_a.last_confirmed_serial = 10;

    store
        .put_rrdp_source_member_record(&present_a)
        .expect("put present a");
    store
        .put_rrdp_source_member_record(&withdrawn_b)
        .expect("put withdrawn b");
    store
        .put_rrdp_source_member_record(&present_c)
        .expect("put present c");
    store
        .put_rrdp_source_member_record(&other_source)
        .expect("put other source");

    let members = store
        .list_current_rrdp_source_members(notify_uri)
        .expect("list current members");
    assert_eq!(
        members
            .iter()
            .map(|record| record.rsync_uri.as_str())
            .collect::<Vec<_>>(),
        vec![
            "rsync://example.test/repo/a.cer",
            "rsync://example.test/repo/c.crl",
        ]
    );

    assert!(
        store
            .is_current_rrdp_source_member(notify_uri, &present_a.rsync_uri)
            .expect("current a")
    );
    assert!(
        !store
            .is_current_rrdp_source_member(notify_uri, &withdrawn_b.rsync_uri)
            .expect("withdrawn b")
    );
    assert!(
        !store
            .is_current_rrdp_source_member(notify_uri, &other_source.rsync_uri)
            .expect("other source")
    );
}

#[test]
fn load_current_object_bytes_by_uri_uses_repository_view_and_raw_by_hash() {
    let td = tempfile::tempdir().expect("tempdir");
    let store = RocksStore::open(td.path()).expect("open rocksdb");

    let present_bytes = b"present-object".to_vec();
    let present_hash = sha256_hex(&present_bytes);
    let mut present_raw = RawByHashEntry::from_bytes(present_hash.clone(), present_bytes.clone());
    present_raw
        .origin_uris
        .push("rsync://example.test/repo/present.roa".to_string());
    present_raw.object_type = Some("roa".to_string());
    store
        .put_raw_by_hash_entry(&present_raw)
        .expect("put present raw");
    store
        .put_repository_view_entry(&RepositoryViewEntry {
            rsync_uri: "rsync://example.test/repo/present.roa".to_string(),
            current_hash: Some(present_hash),
            repository_source: Some("https://rrdp.example.test/notification.xml".to_string()),
            object_type: Some("roa".to_string()),
            state: RepositoryViewState::Present,
        })
        .expect("put present view");

    let replaced_bytes = b"replaced-object".to_vec();
    let replaced_hash = sha256_hex(&replaced_bytes);
    let mut replaced_raw =
        RawByHashEntry::from_bytes(replaced_hash.clone(), replaced_bytes.clone());
    replaced_raw
        .origin_uris
        .push("rsync://example.test/repo/replaced.cer".to_string());
    replaced_raw.object_type = Some("cer".to_string());
    store
        .put_raw_by_hash_entry(&replaced_raw)
        .expect("put replaced raw");
    store
        .put_repository_view_entry(&RepositoryViewEntry {
            rsync_uri: "rsync://example.test/repo/replaced.cer".to_string(),
            current_hash: Some(replaced_hash),
            repository_source: Some("https://rrdp.example.test/notification.xml".to_string()),
            object_type: Some("cer".to_string()),
            state: RepositoryViewState::Replaced,
        })
        .expect("put replaced view");

    store
        .put_repository_view_entry(&RepositoryViewEntry {
            rsync_uri: "rsync://example.test/repo/withdrawn.crl".to_string(),
            current_hash: Some(sha256_hex(b"withdrawn")),
            repository_source: Some("https://rrdp.example.test/notification.xml".to_string()),
            object_type: Some("crl".to_string()),
            state: RepositoryViewState::Withdrawn,
        })
        .expect("put withdrawn view");

    assert_eq!(
        store
            .load_current_object_bytes_by_uri("rsync://example.test/repo/present.roa")
            .expect("load present"),
        Some(present_bytes)
    );
    assert_eq!(
        store
            .load_current_object_bytes_by_uri("rsync://example.test/repo/replaced.cer")
            .expect("load replaced"),
        Some(replaced_bytes)
    );
    assert_eq!(
        store
            .load_current_object_bytes_by_uri("rsync://example.test/repo/withdrawn.crl")
            .expect("load withdrawn"),
        None
    );
    assert_eq!(
        store
            .load_current_object_bytes_by_uri("rsync://example.test/repo/missing.roa")
            .expect("load missing"),
        None
    );
}

#[test]
fn load_current_object_bytes_by_uri_errors_when_raw_by_hash_is_missing() {
    let td = tempfile::tempdir().expect("tempdir");
    let store = RocksStore::open(td.path()).expect("open rocksdb");
    let rsync_uri = "rsync://example.test/repo/missing.cer";

    store
        .put_repository_view_entry(&RepositoryViewEntry {
            rsync_uri: rsync_uri.to_string(),
            current_hash: Some(hex::encode([0x11; 32])),
            repository_source: Some("https://rrdp.example.test/notification.xml".to_string()),
            object_type: Some("cer".to_string()),
            state: RepositoryViewState::Present,
        })
        .expect("put view");
    let err = store
        .load_current_object_bytes_by_uri(rsync_uri)
        .expect_err("missing raw_by_hash should error");
    assert!(matches!(err, StorageError::InvalidData { .. }));
}

#[test]
fn load_current_object_with_hash_by_uri_returns_hash_and_bytes() {
    let td = tempfile::tempdir().expect("tempdir");
    let store = RocksStore::open(td.path()).expect("open rocksdb");
    let rsync_uri = "rsync://example.test/repo/present.roa";
    let bytes = b"present-object".to_vec();
    let hash = sha256_hex(&bytes);

    let mut raw = RawByHashEntry::from_bytes(hash.clone(), bytes.clone());
    raw.origin_uris.push(rsync_uri.to_string());
    raw.object_type = Some("roa".to_string());
    store.put_raw_by_hash_entry(&raw).expect("put raw");
    store
        .put_repository_view_entry(&RepositoryViewEntry {
            rsync_uri: rsync_uri.to_string(),
            current_hash: Some(hash.clone()),
            repository_source: Some("https://rrdp.example.test/notification.xml".to_string()),
            object_type: Some("roa".to_string()),
            state: RepositoryViewState::Present,
        })
        .expect("put view");

    let got = store
        .load_current_object_with_hash_by_uri(rsync_uri)
        .expect("load current object")
        .expect("current object exists");
    assert_eq!(got.current_hash_hex, hash);
    assert_eq!(got.current_hash, compute_sha256_32(&bytes));
    assert_eq!(got.bytes, bytes);
}
