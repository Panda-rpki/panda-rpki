// Storage test group: repository.

fn sample_rrdp_source_member_record(
    notify_uri: &str,
    rsync_uri: &str,
    serial: u64,
) -> RrdpSourceMemberRecord {
    RrdpSourceMemberRecord {
        notify_uri: notify_uri.to_string(),
        rsync_uri: rsync_uri.to_string(),
        current_hash: Some(sha256_hex(rsync_uri.as_bytes())),
        object_type: Some("cer".to_string()),
        present: true,
        last_confirmed_session_id: "session-1".to_string(),
        last_confirmed_serial: serial,
        last_changed_at: pack_time(serial as i64),
    }
}

#[test]
fn repository_view_and_raw_by_hash_roundtrip() {
    let td = tempfile::tempdir().expect("tempdir");
    let store = RocksStore::open(td.path()).expect("open rocksdb");

    let entry1 = sample_repository_view_entry("rsync://example.test/repo/a.cer", b"object-a");
    let entry2 = sample_repository_view_entry("rsync://example.test/repo/sub/b.roa", b"object-b");
    store
        .put_repository_view_entry(&entry1)
        .expect("put repository view entry1");
    store
        .put_repository_view_entry(&entry2)
        .expect("put repository view entry2");

    let got1 = store
        .get_repository_view_entry(&entry1.rsync_uri)
        .expect("get repository view entry1")
        .expect("entry1 exists");
    assert_eq!(got1, entry1);

    let got_prefix = store
        .list_repository_view_entries_with_prefix("rsync://example.test/repo/sub/")
        .expect("list repository view prefix");
    assert_eq!(got_prefix, vec![entry2.clone()]);

    store
        .delete_repository_view_entry(&entry1.rsync_uri)
        .expect("delete repository view entry1");
    assert!(
        store
            .get_repository_view_entry(&entry1.rsync_uri)
            .expect("get deleted repository view entry1")
            .is_none()
    );

    let raw = sample_raw_by_hash_entry(b"raw-der-object".to_vec());
    store
        .put_raw_by_hash_entry(&raw)
        .expect("put raw_by_hash entry");
    let got_raw = store
        .get_raw_by_hash_entry(&raw.sha256_hex)
        .expect("get raw_by_hash entry")
        .expect("raw entry exists");
    assert_eq!(got_raw, raw);
}

#[test]
fn raw_by_hash_routes_to_external_raw_store_when_configured() {
    let td = tempfile::tempdir().expect("tempdir");
    let main_db = td.path().join("main-db");
    let raw_db = td.path().join("raw-store.db");

    let raw = sample_raw_by_hash_entry(b"external-raw".to_vec());
    {
        let store =
            RocksStore::open_with_external_raw_store(&main_db, &raw_db).expect("open store");
        store.put_raw_by_hash_entry(&raw).expect("put external raw");

        let got = store
            .get_raw_by_hash_entry(&raw.sha256_hex)
            .expect("get external raw")
            .expect("raw exists");
        assert_eq!(got, raw);
    }

    let main_store = RocksStore::open(&main_db).expect("open main only");
    assert!(
        main_store
            .get_raw_by_hash_entry(&raw.sha256_hex)
            .expect("read main store")
            .is_none(),
        "main db should not contain raw entry when external raw store is configured"
    );
}

#[test]
fn put_blob_bytes_batch_uses_internal_blob_cf_without_raw_entry() {
    let td = tempfile::tempdir().expect("tempdir");
    let store = RocksStore::open(td.path()).expect("open rocksdb");
    let bytes = b"internal-blob-only".to_vec();
    let hash = sha256_hex(&bytes);

    store
        .put_blob_bytes_batch(&[(hash.clone(), bytes.clone())])
        .expect("put blob bytes");

    assert_eq!(
        store.get_blob_bytes(&hash).expect("get blob bytes"),
        Some(bytes.clone())
    );
    assert!(
        store
            .get_raw_by_hash_entry(&hash)
            .expect("get raw entry")
            .is_none()
    );
}

#[test]
fn put_blob_bytes_batch_routes_to_external_raw_store_without_raw_entry() {
    let td = tempfile::tempdir().expect("tempdir");
    let store = RocksStore::open_with_external_raw_store(
        &td.path().join("main-db"),
        &td.path().join("raw-store.db"),
    )
    .expect("open store");
    let bytes = b"external-blob-only".to_vec();
    let hash = sha256_hex(&bytes);

    store
        .put_blob_bytes_batch(&[(hash.clone(), bytes.clone())])
        .expect("put external blob bytes");

    assert_eq!(store.get_blob_bytes(&hash).unwrap(), Some(bytes));
    assert!(store.get_raw_by_hash_entry(&hash).unwrap().is_none());
}

#[test]
fn repo_bytes_db_is_physically_separate_from_external_raw_store() {
    let td = tempfile::tempdir().expect("tempdir");
    let main_db = td.path().join("main-db");
    let raw_db = td.path().join("raw-store.db");
    let repo_bytes_db = td.path().join("repo-bytes.db");
    let store =
        RocksStore::open_with_external_stores(&main_db, Some(&raw_db), Some(&repo_bytes_db))
            .expect("open store");
    let repo_bytes = b"repo-object".to_vec();
    let repo_hash = sha256_hex(&repo_bytes);
    let raw = sample_raw_by_hash_entry(b"raw-evidence".to_vec());

    store
        .put_blob_bytes_batch(&[(repo_hash.clone(), repo_bytes.clone())])
        .expect("put repo bytes");
    store.put_raw_by_hash_entry(&raw).expect("put raw evidence");

    assert_eq!(store.get_blob_bytes(&repo_hash).unwrap(), Some(repo_bytes));
    assert_eq!(
        store.get_raw_by_hash_entry(&raw.sha256_hex).unwrap(),
        Some(raw.clone())
    );
    drop(store);

    let raw_only = RocksStore::open_with_external_raw_store(&td.path().join("raw-reader"), &raw_db)
        .expect("open raw only");
    assert!(
        raw_only.get_blob_bytes(&repo_hash).unwrap().is_none(),
        "repo object bytes must not be written into raw-store.db"
    );

    let repo_only =
        RocksStore::open_with_external_repo_bytes(&td.path().join("repo-reader"), &repo_bytes_db)
            .expect("open repo bytes only");
    assert_eq!(
        repo_only.get_blob_bytes(&repo_hash).unwrap(),
        Some(b"repo-object".to_vec())
    );
    assert!(
        repo_only.get_blob_bytes(&raw.sha256_hex).unwrap().is_none(),
        "raw evidence bytes must not be written into repo-bytes.db"
    );
}

#[test]
fn memory_snapshot_includes_work_db_and_external_stores() {
    let td = tempfile::tempdir().expect("tempdir");
    let store = RocksStore::open_with_external_stores(
        &td.path().join("main-db"),
        Some(&td.path().join("raw-store.db")),
        Some(&td.path().join("repo-bytes.db")),
    )
    .expect("open store");

    let snapshot = store.memory_snapshot();
    let labels: Vec<&str> = snapshot
        .databases
        .iter()
        .map(|db| db.label.as_str())
        .collect();
    assert_eq!(labels, vec!["work-db", "raw-store.db", "repo-bytes.db"]);
    assert!(
        snapshot.databases[0]
            .column_families
            .iter()
            .any(|cf| cf.name == CF_REPOSITORY_VIEW)
    );
    serde_json::to_value(&snapshot).expect("serialize memory snapshot");
}

#[test]
fn put_blob_bytes_batch_accepts_empty_batch_with_external_raw_store() {
    let td = tempfile::tempdir().expect("tempdir");
    let store = RocksStore::open_with_external_raw_store(
        &td.path().join("main-db"),
        &td.path().join("raw-store.db"),
    )
    .expect("open store");

    store
        .put_blob_bytes_batch(&[])
        .expect("empty external blob batch should be a no-op");
}

#[test]
fn get_blob_bytes_internal_falls_back_to_raw_entry_when_blob_missing() {
    let td = tempfile::tempdir().expect("tempdir");
    let store = RocksStore::open(td.path()).expect("open rocksdb");
    let raw = sample_raw_by_hash_entry(b"raw-fallback".to_vec());

    store.put_raw_by_hash_entry(&raw).expect("put raw entry");

    assert_eq!(
        store
            .get_blob_bytes(&raw.sha256_hex)
            .expect("get blob bytes via raw fallback"),
        Some(raw.bytes.clone())
    );
}

#[test]
fn get_blob_bytes_batch_internal_prefers_blob_cf_and_falls_back_to_raw_entry() {
    let td = tempfile::tempdir().expect("tempdir");
    let store = RocksStore::open(td.path()).expect("open rocksdb");

    let blob_bytes = b"blob-cf-object".to_vec();
    let blob_hash = sha256_hex(&blob_bytes);
    store
        .put_blob_bytes_batch(&[(blob_hash.clone(), blob_bytes.clone())])
        .expect("put blob bytes");

    let raw = sample_raw_by_hash_entry(b"raw-fallback-batch".to_vec());
    store.put_raw_by_hash_entry(&raw).expect("put raw fallback");

    let batch = store
        .get_blob_bytes_batch(&[blob_hash.clone(), raw.sha256_hex.clone(), "00".repeat(32)])
        .expect("get blob bytes batch");
    assert_eq!(batch, vec![Some(blob_bytes), Some(raw.bytes.clone()), None]);
}

#[test]
fn get_blob_bytes_batch_routes_to_external_raw_store_without_raw_entry() {
    let td = tempfile::tempdir().expect("tempdir");
    let store = RocksStore::open_with_external_raw_store(
        &td.path().join("main-db"),
        &td.path().join("raw-store.db"),
    )
    .expect("open store");
    let bytes = b"external-batch-blob".to_vec();
    let hash = sha256_hex(&bytes);

    store
        .put_blob_bytes_batch(&[(hash.clone(), bytes.clone())])
        .expect("put external blob bytes");

    assert_eq!(
        store
            .get_blob_bytes_batch(&[hash, "00".repeat(32)])
            .expect("get external blob batch"),
        vec![Some(bytes), None]
    );
}

#[test]
fn get_blob_bytes_rejects_invalid_hash_for_internal_store() {
    let td = tempfile::tempdir().expect("tempdir");
    let store = RocksStore::open(td.path()).expect("open rocksdb");

    let err = store
        .get_blob_bytes("not-a-valid-hash")
        .expect_err("invalid hash must fail");
    assert!(matches!(err, StorageError::InvalidData { .. }));
}

#[test]
fn get_blob_bytes_batch_rejects_invalid_hash_for_internal_store() {
    let td = tempfile::tempdir().expect("tempdir");
    let store = RocksStore::open(td.path()).expect("open rocksdb");

    let err = store
        .get_blob_bytes_batch(&["not-a-valid-hash".to_string()])
        .expect_err("invalid hash must fail");
    assert!(matches!(err, StorageError::InvalidData { .. }));
}

#[test]
fn get_blob_bytes_batch_returns_empty_for_empty_request_internal() {
    let td = tempfile::tempdir().expect("tempdir");
    let store = RocksStore::open(td.path()).expect("open rocksdb");

    assert!(
        store
            .get_blob_bytes_batch(&[])
            .expect("empty blob batch request")
            .is_empty()
    );
}

#[test]
fn put_blob_bytes_batch_accepts_empty_batch() {
    let td = tempfile::tempdir().expect("tempdir");
    let store = RocksStore::open(td.path()).expect("open rocksdb");

    store
        .put_blob_bytes_batch(&[])
        .expect("empty blob batch should be a no-op");
}

#[test]
fn put_blob_bytes_batch_rejects_empty_bytes() {
    let td = tempfile::tempdir().expect("tempdir");
    let store = RocksStore::open(td.path()).expect("open rocksdb");

    let err = store
        .put_blob_bytes_batch(&[(sha256_hex(b"valid"), Vec::new())])
        .expect_err("empty bytes must fail");
    assert!(matches!(err, StorageError::InvalidData { .. }));
}

#[test]
fn delete_raw_by_hash_entry_internal_preserves_blob_bytes() {
    let td = tempfile::tempdir().expect("tempdir");
    let store = RocksStore::open(td.path()).expect("open rocksdb");
    let bytes = b"blob-persists-after-raw-delete".to_vec();
    let hash = sha256_hex(&bytes);
    let raw = RawByHashEntry::from_bytes(hash.clone(), bytes.clone());

    store
        .put_blob_bytes_batch(&[(hash.clone(), bytes.clone())])
        .expect("put blob bytes");
    store.put_raw_by_hash_entry(&raw).expect("put raw entry");

    store
        .delete_raw_by_hash_entry(&hash)
        .expect("delete raw entry only");

    assert!(store.get_raw_by_hash_entry(&hash).unwrap().is_none());
    assert_eq!(store.get_blob_bytes(&hash).unwrap(), Some(bytes));
}

#[test]
fn delete_raw_by_hash_entry_rejects_invalid_hash() {
    let td = tempfile::tempdir().expect("tempdir");
    let store = RocksStore::open(td.path()).expect("open rocksdb");

    let err = store
        .delete_raw_by_hash_entry("not-a-valid-hash")
        .expect_err("invalid hash must fail");
    assert!(matches!(err, StorageError::InvalidData { .. }));
}

#[test]
fn delete_raw_by_hash_entry_routes_to_external_raw_store() {
    let td = tempfile::tempdir().expect("tempdir");
    let store = RocksStore::open_with_external_raw_store(
        &td.path().join("main-db"),
        &td.path().join("raw-store.db"),
    )
    .expect("open store");
    let raw = sample_raw_by_hash_entry(b"external-delete".to_vec());

    store.put_raw_by_hash_entry(&raw).expect("put raw entry");
    store
        .delete_raw_by_hash_entry(&raw.sha256_hex)
        .expect("delete external raw entry");

    assert!(
        store
            .get_raw_by_hash_entry(&raw.sha256_hex)
            .unwrap()
            .is_none()
    );
    assert!(store.get_blob_bytes(&raw.sha256_hex).unwrap().is_none());
}
