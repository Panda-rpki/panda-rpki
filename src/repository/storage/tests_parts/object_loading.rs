// Storage test group: object loading.

#[test]
fn load_current_object_with_hash_by_uri_uses_internal_blob_cf_without_raw_entry() {
    let td = tempfile::tempdir().expect("tempdir");
    let store = RocksStore::open(td.path()).expect("open rocksdb");
    let rsync_uri = "rsync://example.test/repo/blob-only.roa";
    let bytes = b"blob-only-current-object".to_vec();
    let hash = sha256_hex(&bytes);

    store
        .put_blob_bytes_batch(&[(hash.clone(), bytes.clone())])
        .expect("put blob bytes");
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
    assert!(
        store
            .get_raw_by_hash_entry(&got.current_hash_hex)
            .expect("get raw entry")
            .is_none()
    );
}

#[test]
fn load_current_object_bytes_by_uri_uses_internal_blob_cf_without_raw_entry() {
    let td = tempfile::tempdir().expect("tempdir");
    let store = RocksStore::open(td.path()).expect("open rocksdb");
    let rsync_uri = "rsync://example.test/repo/blob-only-bytes.roa";
    let bytes = b"blob-only-current-object-bytes".to_vec();
    let hash = sha256_hex(&bytes);

    store
        .put_blob_bytes_batch(&[(hash, bytes.clone())])
        .expect("put blob bytes");
    store
        .put_repository_view_entry(&RepositoryViewEntry {
            rsync_uri: rsync_uri.to_string(),
            current_hash: Some(sha256_hex(&bytes)),
            repository_source: Some("https://rrdp.example.test/notification.xml".to_string()),
            object_type: Some("roa".to_string()),
            state: RepositoryViewState::Present,
        })
        .expect("put view");

    assert_eq!(
        store
            .load_current_object_bytes_by_uri(rsync_uri)
            .expect("load current object bytes"),
        Some(bytes)
    );
}

#[test]
fn pack_file_can_lazy_load_bytes_from_external_raw_store() {
    let td = tempfile::tempdir().expect("tempdir");
    let raw_store = std::sync::Arc::new(
        ExternalRawStoreDb::open(td.path().join("raw-store.db")).expect("open raw store"),
    );
    let bytes = b"lazy-pack-file".to_vec();
    let sha256_hex = sha256_hex(&bytes);
    raw_store
        .put_raw_entry(&RawByHashEntry::from_bytes(
            sha256_hex.clone(),
            bytes.clone(),
        ))
        .expect("put raw entry");

    let file = PackFile::from_lazy_external_raw_store(
        "rsync://example.test/repo/a.roa",
        sha256_hex,
        compute_sha256_32(&bytes),
        raw_store,
    );

    assert_eq!(file.bytes().expect("lazy bytes"), bytes.as_slice());
    assert_eq!(file.bytes_cloned().expect("cloned bytes"), bytes);
}

#[test]
fn pack_file_can_lazy_load_bytes_from_external_repo_bytes_store() {
    let td = tempfile::tempdir().expect("tempdir");
    let repo_bytes_store = std::sync::Arc::new(
        ExternalRepoBytesDb::open(td.path().join("repo-bytes.db")).expect("open repo bytes"),
    );
    let bytes = b"repo-object-pack-file".to_vec();
    let sha256_hex = sha256_hex(&bytes);
    repo_bytes_store
        .put_blob_bytes_batch(&[(sha256_hex.clone(), bytes.clone())])
        .expect("put repo bytes");

    let file = PackFile::from_lazy_repo_bytes(
        "rsync://example.test/repo/a.roa",
        sha256_hex,
        compute_sha256_32(&bytes),
        repo_bytes_store,
    );

    assert_eq!(file.bytes().expect("lazy repo bytes"), bytes.as_slice());
    assert_eq!(file.bytes_cloned().expect("cloned repo bytes"), bytes);
    assert_eq!(file.compute_sha256().expect("compute sha256"), file.sha256);
}

#[test]
fn read_only_checkpoint_isolated_from_source_work_db() {
    let td = tempfile::tempdir().expect("tempdir");
    let source_path = td.path().join("source-work-db");
    let checkpoint_path = td.path().join("checkpoint-work-db");
    let uri = "rsync://example.test/repo/a.roa";
    let bytes = b"checkpoint-object";
    let hash = sha256_hex(bytes);
    {
        let source = RocksStore::open(&source_path).expect("open source");
        source
            .put_blob_bytes_batch(&[(hash.clone(), bytes.to_vec())])
            .expect("put blob");
        source
            .put_repository_view_entry(&RepositoryViewEntry {
                rsync_uri: uri.to_string(),
                current_hash: Some(hash),
                repository_source: Some("fixture".to_string()),
                object_type: Some("roa".to_string()),
                state: RepositoryViewState::Present,
            })
            .expect("put view");
    }

    RocksStore::create_read_only_checkpoint(&source_path, &checkpoint_path)
        .expect("create checkpoint");
    let checkpoint = RocksStore::open(&checkpoint_path).expect("open checkpoint");
    checkpoint
        .delete_repository_view_entry(uri)
        .expect("delete checkpoint entry");
    drop(checkpoint);

    let source = RocksStore::open(&source_path).expect("reopen source");
    assert!(
        source
            .get_repository_view_entry(uri)
            .expect("get source entry")
            .is_some()
    );
}

#[test]
fn read_only_external_repo_bytes_rejects_writes() {
    let td = tempfile::tempdir().expect("tempdir");
    let path = td.path().join("repo-bytes.db");
    let hash = sha256_hex(b"repo-object");
    {
        let writable = ExternalRepoBytesDb::open(&path).expect("open writable repo bytes");
        writable
            .put_blob_bytes_batch(&[(hash.clone(), b"repo-object".to_vec())])
            .expect("seed repo bytes");
    }
    let read_only = ExternalRepoBytesDb::open_read_only(&path).expect("open read-only repo bytes");
    assert_eq!(
        read_only
            .get_blob_bytes(&hash)
            .expect("read repo bytes")
            .expect("blob"),
        b"repo-object"
    );
    assert!(
        read_only
            .put_blob_bytes_batch(&[(hash, b"repo-object".to_vec())])
            .is_err()
    );
}

#[test]
fn read_only_store_accepts_only_idempotent_existing_blob_apply() {
    let td = tempfile::tempdir().expect("tempdir");
    let work_db_path = td.path().join("work-db");
    let repo_bytes_path = td.path().join("repo-bytes.db");
    let bytes = b"repo-object".to_vec();
    let hash = sha256_hex(&bytes);
    {
        let repo_bytes = ExternalRepoBytesDb::open(&repo_bytes_path).expect("open repo bytes");
        repo_bytes
            .put_blob_bytes_batch(&[(hash.clone(), bytes.clone())])
            .expect("seed repo bytes");
    }
    let store =
        RocksStore::open_with_external_repo_bytes_read_only(&work_db_path, &repo_bytes_path)
            .expect("open read-only store");
    store
        .put_blob_bytes_batch(&[(hash.clone(), bytes)])
        .expect("idempotent apply");
    assert!(
        store
            .put_blob_bytes_batch(&[(hash, b"different".to_vec())])
            .is_err()
    );
}

#[test]
fn repository_blob_verification_detects_missing_external_blob() {
    let td = tempfile::tempdir().expect("tempdir");
    let repo_bytes_path = td.path().join("repo-bytes.db");
    ExternalRepoBytesDb::open(&repo_bytes_path).expect("create repo bytes");
    let store = RocksStore::open_with_external_repo_bytes_read_only(
        &td.path().join("work-db"),
        &repo_bytes_path,
    )
    .expect("open work db");
    store
        .put_repository_view_entry(&RepositoryViewEntry {
            rsync_uri: "rsync://example.test/repo/missing.roa".to_string(),
            current_hash: Some(sha256_hex(b"missing")),
            repository_source: Some("fixture".to_string()),
            object_type: Some("roa".to_string()),
            state: RepositoryViewState::Present,
        })
        .expect("put view");
    let error = store
        .verify_current_repository_blobs(16)
        .expect_err("missing blob must fail");
    assert!(error.to_string().contains("missing.roa"), "{error}");
}
