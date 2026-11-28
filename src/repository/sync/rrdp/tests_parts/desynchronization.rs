// RFC 9697: compare notification history without downloading old delta files.
const DESYNC_NOTIFY: &str = "https://example.net/notification.xml";
const DESYNC_SESSION: &str = "550e8400-e29b-41d4-a716-446655440000";
const DESYNC_OBJECT: &str = "rsync://example.net/repo/a.roa";
const DESYNC_OBSOLETE: &str = "rsync://example.net/repo/obsolete.roa";

struct DesyncFetcher {
    files: HashMap<String, Vec<u8>>,
    requests: std::sync::Mutex<Vec<String>>,
}

impl DesyncFetcher {
    fn snapshot(bytes: Vec<u8>) -> Self {
        Self {
            files: HashMap::from([("https://example.net/snapshot.xml".to_string(), bytes)]),
            requests: Default::default(),
        }
    }

    fn requested(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

impl Fetcher for DesyncFetcher {
    fn fetch(&self, uri: &str) -> Result<Vec<u8>, String> {
        self.requests.lock().unwrap().push(uri.to_string());
        self.files
            .get(uri)
            .cloned()
            .ok_or_else(|| format!("not found: {uri}"))
    }
}

fn desync_notification(session: &str, serial: u64, snapshot: &[u8], old_hash: &str) -> Vec<u8> {
    let snapshot_hash = hex::encode(sha2::Sha256::digest(snapshot));
    let mut deltas = vec![("old", 100, "https://example.net/delta-100.xml", old_hash)];
    let hash_101 = "22".repeat(32);
    if serial == 101 {
        deltas.push(("new", 101, "https://example.net/delta-101.xml", &hash_101));
    }
    notification_xml_with_deltas(
        session,
        serial,
        "https://example.net/snapshot.xml",
        &snapshot_hash,
        &deltas,
    )
}

fn seed_desync_repository(store: &RocksStore) {
    let snapshot = snapshot_xml(
        DESYNC_SESSION,
        100,
        &[(DESYNC_OBJECT, b"old"), (DESYNC_OBSOLETE, b"obsolete")],
    );
    let notification = desync_notification(DESYNC_SESSION, 100, &snapshot, &"11".repeat(32));
    sync_from_notification_snapshot(
        store,
        DESYNC_NOTIFY,
        &notification,
        &DesyncFetcher::snapshot(snapshot),
    )
    .unwrap();
}

#[test]
fn desynchronization_same_serial_recovers_snapshot_before_noop() {
    let temp = tempfile::tempdir().unwrap();
    let store = RocksStore::open(temp.path()).unwrap();
    seed_desync_repository(&store);
    let snapshot = snapshot_xml(DESYNC_SESSION, 100, &[(DESYNC_OBJECT, b"recovered")]);
    let notification = desync_notification(DESYNC_SESSION, 100, &snapshot, &"33".repeat(32));
    let fetcher = DesyncFetcher::snapshot(snapshot);
    assert_eq!(
        sync_from_notification(&store, DESYNC_NOTIFY, &notification, &fetcher).unwrap(),
        1
    );
    assert_eq!(fetcher.requested(), ["https://example.net/snapshot.xml"]);
    assert_current_object(&store, DESYNC_OBJECT, b"recovered");
    assert!(
        store
            .load_current_object_bytes_by_uri(DESYNC_OBSOLETE)
            .unwrap()
            .is_none()
    );
}

#[test]
fn desynchronization_advanced_serial_survives_restart_and_skips_all_deltas() {
    let temp = tempfile::tempdir().unwrap();
    {
        let store = RocksStore::open(temp.path()).unwrap();
        seed_desync_repository(&store);
    }
    let store = RocksStore::open(temp.path()).unwrap();
    let snapshot = snapshot_xml(DESYNC_SESSION, 101, &[(DESYNC_OBJECT, b"recovered")]);
    let notification = desync_notification(DESYNC_SESSION, 101, &snapshot, &"33".repeat(32));
    let fetcher = DesyncFetcher::snapshot(snapshot);
    sync_from_notification(&store, DESYNC_NOTIFY, &notification, &fetcher).unwrap();
    assert_eq!(fetcher.requested(), ["https://example.net/snapshot.xml"]);
    assert_current_object(&store, DESYNC_OBJECT, b"recovered");
    assert!(
        store
            .load_current_object_bytes_by_uri(DESYNC_OBSOLETE)
            .unwrap()
            .is_none()
    );
}

#[test]
fn desynchronization_failed_recovery_keeps_baseline_for_retry() {
    let temp = tempfile::tempdir().unwrap();
    let store = RocksStore::open(temp.path()).unwrap();
    seed_desync_repository(&store);
    let before = store
        .get_rrdp_source_record(DESYNC_NOTIFY)
        .unwrap()
        .unwrap();
    let snapshot = snapshot_xml(DESYNC_SESSION, 100, &[(DESYNC_OBJECT, b"recovered")]);
    let notification = desync_notification(DESYNC_SESSION, 100, &snapshot, &"33".repeat(32));
    // A failed download must not bless the new notification history.
    let mut failing = DesyncFetcher::snapshot(snapshot.clone());
    failing.files.clear();
    assert!(sync_from_notification(&store, DESYNC_NOTIFY, &notification, &failing).is_err());
    assert_eq!(
        store
            .get_rrdp_source_record(DESYNC_NOTIFY)
            .unwrap()
            .unwrap(),
        before
    );
    assert_current_object(&store, DESYNC_OBJECT, b"old");

    // Nor may a downloaded snapshot with a bad hash advance the baseline.
    let corrupt = DesyncFetcher::snapshot(b"corrupt snapshot".to_vec());
    assert!(matches!(
        sync_from_notification(&store, DESYNC_NOTIFY, &notification, &corrupt),
        Err(RrdpSyncError::Rrdp(RrdpError::SnapshotHashMismatch))
    ));
    assert_eq!(
        store
            .get_rrdp_source_record(DESYNC_NOTIFY)
            .unwrap()
            .unwrap(),
        before
    );

    let fetcher = DesyncFetcher::snapshot(snapshot);
    sync_from_notification(&store, DESYNC_NOTIFY, &notification, &fetcher).unwrap();
    assert_eq!(fetcher.requested(), ["https://example.net/snapshot.xml"]);
    assert_current_object(&store, DESYNC_OBJECT, b"recovered");
    // Once recovery succeeds the changed hash becomes the new baseline.
    assert_eq!(
        sync_from_notification(&store, DESYNC_NOTIFY, &notification, &PanicOnRrdpFetch).unwrap(),
        0
    );
}

#[test]
fn desynchronization_noop_learns_new_references_before_future_mutation() {
    let temp = tempfile::tempdir().unwrap();
    let store = RocksStore::open(temp.path()).unwrap();
    seed_desync_repository(&store);
    let snapshot = snapshot_xml(DESYNC_SESSION, 100, &[(DESYNC_OBJECT, b"recovered")]);
    let hash = hex::encode(sha2::Sha256::digest(&snapshot));
    let h99 = "99".repeat(32);
    let h100 = "11".repeat(32);
    let expanded = notification_xml_with_deltas(
        DESYNC_SESSION,
        100,
        "https://example.net/snapshot.xml",
        &hash,
        &[
            ("d99", 99, "https://example.net/d99.xml", &h99),
            ("d100", 100, "https://example.net/d100.xml", &h100),
        ],
    );
    assert_eq!(
        sync_from_notification(&store, DESYNC_NOTIFY, &expanded, &PanicOnRrdpFetch).unwrap(),
        0
    );
    assert_current_object(&store, DESYNC_OBJECT, b"old");
    let mutated = String::from_utf8(expanded)
        .unwrap()
        .replace(&h99, &"88".repeat(32));
    let fetcher = DesyncFetcher::snapshot(snapshot);
    sync_from_notification(&store, DESYNC_NOTIFY, mutated.as_bytes(), &fetcher).unwrap();
    assert_eq!(fetcher.requested(), ["https://example.net/snapshot.xml"]);
    assert_current_object(&store, DESYNC_OBJECT, b"recovered");
}

#[test]
fn desynchronization_successful_delta_updates_and_prunes_history_window() {
    let temp = tempfile::tempdir().unwrap();
    let store = RocksStore::open(temp.path()).unwrap();
    seed_desync_repository(&store);
    let delta = delta_xml(
        DESYNC_SESSION,
        101,
        &[&format!(
            r#"<withdraw uri="{DESYNC_OBSOLETE}" hash="{}"/>"#,
            hex::encode(sha2::Sha256::digest(b"obsolete"))
        )],
    );
    let hash = hex::encode(sha2::Sha256::digest(&delta));
    let snapshot = snapshot_xml(DESYNC_SESSION, 101, &[(DESYNC_OBJECT, b"recovered")]);
    let snapshot_hash = hex::encode(sha2::Sha256::digest(&snapshot));
    let notification = notification_xml_with_deltas(
        DESYNC_SESSION,
        101,
        "https://example.net/snapshot.xml",
        &snapshot_hash,
        &[("new", 101, "https://example.net/delta-101.xml", &hash)],
    );
    let fetcher = DesyncFetcher {
        files: HashMap::from([("https://example.net/delta-101.xml".into(), delta)]),
        requests: Default::default(),
    };
    assert_eq!(
        sync_from_notification(&store, DESYNC_NOTIFY, &notification, &fetcher).unwrap(),
        1
    );
    assert_eq!(fetcher.requested(), ["https://example.net/delta-101.xml"]);
    let state = load_rrdp_local_state(&store, DESYNC_NOTIFY)
        .unwrap()
        .unwrap();
    assert_eq!(state.delta_hashes.len(), 1);
    assert_eq!(hex::encode(state.delta_hashes[&101]), hash);
    assert_current_object(&store, DESYNC_OBJECT, b"old");

    let mutated = String::from_utf8(notification)
        .unwrap()
        .replace(&hash, &"ff".repeat(32));
    let recovery = DesyncFetcher::snapshot(snapshot);
    sync_from_notification(&store, DESYNC_NOTIFY, mutated.as_bytes(), &recovery).unwrap();
    assert_eq!(recovery.requested(), ["https://example.net/snapshot.xml"]);
    assert_current_object(&store, DESYNC_OBJECT, b"recovered");
}

#[test]
fn desynchronization_new_session_replaces_hash_baseline() {
    let temp = tempfile::tempdir().unwrap();
    let store = RocksStore::open(temp.path()).unwrap();
    seed_desync_repository(&store);
    let session = "550e8400-e29b-41d4-a716-446655440001";
    let snapshot = snapshot_xml(session, 100, &[(DESYNC_OBJECT, b"new session")]);
    let notification = desync_notification(session, 100, &snapshot, &"44".repeat(32));
    sync_from_notification(
        &store,
        DESYNC_NOTIFY,
        &notification,
        &DesyncFetcher::snapshot(snapshot),
    )
    .unwrap();
    let state = load_rrdp_local_state(&store, DESYNC_NOTIFY)
        .unwrap()
        .unwrap();
    assert_eq!(state.session_id, session);
    assert_eq!(state.delta_hashes[&100], [0x44; 32]);
    assert_eq!(
        sync_from_notification(&store, DESYNC_NOTIFY, &notification, &PanicOnRrdpFetch).unwrap(),
        0
    );
    assert_current_object(&store, DESYNC_OBJECT, b"new session");
}

#[test]
fn desynchronization_legacy_source_record_defaults_to_empty_history() {
    let temp = tempfile::tempdir().unwrap();
    let store = RocksStore::open(temp.path()).unwrap();
    seed_desync_repository(&store);
    let record = store
        .get_rrdp_source_record(DESYNC_NOTIFY)
        .unwrap()
        .unwrap();
    let mut legacy = serde_cbor::value::to_value(&record).unwrap();
    if let serde_cbor::Value::Map(map) = &mut legacy {
        map.remove(&serde_cbor::Value::Text("last_delta_hashes".into()));
    } else {
        panic!("source record must encode as a CBOR map");
    }
    let decoded: crate::repository::storage::RrdpSourceRecord =
        serde_cbor::from_slice(&serde_cbor::to_vec(&legacy).unwrap()).unwrap();
    assert!(decoded.last_delta_hashes.is_empty());
    store.put_rrdp_source_record(&decoded).unwrap();
    let snapshot = snapshot_xml(DESYNC_SESSION, 100, &[(DESYNC_OBJECT, b"unused")]);
    let notification = desync_notification(DESYNC_SESSION, 100, &snapshot, &"55".repeat(32));
    assert_eq!(
        sync_from_notification(&store, DESYNC_NOTIFY, &notification, &PanicOnRrdpFetch).unwrap(),
        0
    );
    assert_eq!(
        load_rrdp_local_state(&store, DESYNC_NOTIFY)
            .unwrap()
            .unwrap()
            .delta_hashes[&100],
        [0x55; 32]
    );
    assert_current_object(&store, DESYNC_OBJECT, b"old");
}

#[test]
fn desynchronization_does_not_override_serial_rollback_guard() {
    let temp = tempfile::tempdir().unwrap();
    let store = RocksStore::open(temp.path()).unwrap();
    seed_desync_repository(&store);
    let before = store.get_rrdp_source_record(DESYNC_NOTIFY).unwrap();
    let notification = notification_xml(
        DESYNC_SESSION,
        99,
        "https://example.net/snapshot.xml",
        &"00".repeat(32),
    );
    assert!(matches!(
        sync_from_notification(&store, DESYNC_NOTIFY, &notification, &PanicOnRrdpFetch),
        Err(RrdpSyncError::Rrdp(RrdpError::NotificationSerialRollback {
            old: 100,
            new: 99
        }))
    ));
    assert_eq!(store.get_rrdp_source_record(DESYNC_NOTIFY).unwrap(), before);
}
