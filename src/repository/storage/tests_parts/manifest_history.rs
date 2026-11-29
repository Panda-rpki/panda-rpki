fn sample_ca_history() -> CaManifestHistory {
    CaManifestHistory {
        reference_filename: "a.mft".into(),
        manifest_rsync_uri: "rsync://example.net/r/a.mft".into(),
        manifest_number_be: vec![1],
        manifest_this_update: pack_time(100),
        manifest_sha256: vec![1; 32],
        updated_at_validation_time: pack_time(101),
        generation: 1,
    }
}

#[test]
fn manifest_history_survives_restart_and_reports_corrupt_records() {
    let td = tempfile::tempdir().unwrap();
    let id = CaIdentity::from_spki([1; 32], b"key");
    let history = sample_ca_history();
    {
        let store = RocksStore::open(td.path()).unwrap();
        store
            .update_ca_manifest_history::<StorageError>(&id, |_| Ok(history.clone()))
            .unwrap();
    }
    let mut store = RocksStore::open(td.path()).unwrap();
    assert_eq!(store.get_ca_manifest_history(&id).unwrap(), Some(history));
    let cf = store.cf(CF_MANIFEST_ANTI_ROLLBACK).unwrap();
    store
        .db
        .put_cf(cf, ca_manifest_key(&id), b"not CBOR")
        .unwrap();
    assert!(matches!(
        store.get_ca_manifest_history(&id),
        Err(StorageError::Codec { .. })
    ));
    store
        .db
        .put_cf(
            cf,
            ca_manifest_key(&id),
            encode_cbor(
                &CaManifestHistory {
                    generation: 0,
                    ..sample_ca_history()
                },
                "test",
            )
            .unwrap(),
        )
        .unwrap();
    assert!(matches!(
        store.get_ca_manifest_history(&id),
        Err(StorageError::InvalidData { .. })
    ));
    store.db.drop_cf(CF_MANIFEST_ANTI_ROLLBACK).unwrap();
    assert!(matches!(
        store.get_ca_manifest_history(&id),
        Err(StorageError::MissingColumnFamily(_))
    ));
}

#[test]
fn manifest_history_write_failure_is_returned_and_does_not_create_success() {
    let td = tempfile::tempdir().unwrap();
    drop(RocksStore::open(td.path()).unwrap());
    let db = DB::open_cf_descriptors_read_only(
        &Options::default(),
        td.path(),
        column_family_descriptors(),
        false,
    )
    .unwrap();
    let store = RocksStore {
        db,
        manifest_history_commit: std::sync::Mutex::new(()),
        external_raw_store: None,
        external_repo_bytes: None,
    };
    let id = CaIdentity::from_spki([1; 32], b"key");
    assert!(matches!(
        store.update_ca_manifest_history::<StorageError>(&id, |_| Ok(sample_ca_history())),
        Err(StorageError::RocksDb(_))
    ));
    assert_eq!(store.get_ca_manifest_history(&id).unwrap(), None);
}

#[test]
fn result_cache_storage_failure_cannot_commit_history_alone() {
    let td = tempfile::tempdir().unwrap();
    let mut store = RocksStore::open(td.path()).unwrap();
    let id = CaIdentity::from_spki([5; 32], b"key");
    let history = sample_ca_history();
    store
        .update_ca_manifest_history::<StorageError>(&id, |_| Ok(history.clone()))
        .unwrap();
    store.db.drop_cf(CF_VALIDATED_PUBLICATION_POINT).unwrap();
    let mut newer = history.clone();
    newer.manifest_number_be = vec![2];
    assert!(
        store
            .update_ca_manifest_history::<StorageError>(&id, |_| Ok(newer))
            .is_err()
    );
    assert_eq!(store.get_ca_manifest_history(&id).unwrap(), Some(history));
    assert!(
        store
            .get_validated_publication_point(&id, "test-context")
            .is_err()
    );
}

#[test]
fn first_manifest_commit_does_not_seek_the_cache_column_family() {
    use rocksdb::perf::{PerfContext, PerfMetric, PerfStatsLevel, set_perf_stats};

    let td = tempfile::tempdir().unwrap();
    let store = RocksStore::open(td.path()).unwrap();
    let id = CaIdentity::from_spki([1; 32], b"key");
    let other = CaIdentity::from_spki([2; 32], b"key");
    let cache_cf = store.cf(CF_VALIDATED_PUBLICATION_POINT).unwrap();
    let independent = ca_cache_key(&other, "existing-context");
    store
        .db
        .put_cf(cache_cf, &independent, b"simulated cache record")
        .unwrap();

    let history = sample_ca_history();
    let mut perf = PerfContext::default();
    set_perf_stats(PerfStatsLevel::EnableCount);
    perf.reset();
    let committed = store.update_ca_manifest_history::<StorageError>(&id, |_| Ok(history.clone()));
    let cache_seeks = perf.metric(PerfMetric::SeekOnMemtableCount);
    set_perf_stats(PerfStatsLevel::Disable);

    assert_eq!(committed.unwrap(), history);
    assert_eq!(cache_seeks, 0);
    assert_eq!(store.get_ca_manifest_history(&id).unwrap(), Some(history));
    assert!(store.db.get_cf(cache_cf, independent).unwrap().is_some());
}

#[test]
fn history_advance_clears_only_the_current_identity_cache_prefix_without_seeking() {
    use rocksdb::perf::{PerfContext, PerfMetric, PerfStatsLevel, set_perf_stats};

    let td = tempfile::tempdir().unwrap();
    let store = RocksStore::open(td.path()).unwrap();
    let id = CaIdentity::from_spki([1; 32], b"key");
    let other = CaIdentity::from_spki([2; 32], b"key");
    let old = sample_ca_history();
    store
        .update_ca_manifest_history::<StorageError>(&id, |_| Ok(old.clone()))
        .unwrap();

    let cf = store.cf(CF_VALIDATED_PUBLICATION_POINT).unwrap();
    let legacy = ca_manifest_key(&id);
    let first = ca_cache_key(&id, "first");
    let second = ca_cache_key(&id, "second");
    let independent = ca_cache_key(&other, "first");
    for key in [&legacy, &first, &second, &independent] {
        store.db.put_cf(cf, key, b"simulated cache record").unwrap();
    }

    let mut next = old;
    next.generation += 1;
    next.manifest_number_be = vec![2];
    let mut perf = PerfContext::default();
    set_perf_stats(PerfStatsLevel::EnableCount);
    perf.reset();
    let committed = store.update_ca_manifest_history_and_cache::<StorageError>(
        &id,
        Some("first"),
        None,
        |_| Ok(next),
    );
    let cache_seeks = perf.metric(PerfMetric::SeekOnMemtableCount);
    set_perf_stats(PerfStatsLevel::Disable);

    committed.unwrap();
    assert_eq!(cache_seeks, 0);
    for key in [legacy, first, second] {
        assert!(store.db.get_cf(cf, key).unwrap().is_none());
    }
    assert!(store.db.get_cf(cf, independent).unwrap().is_some());
}
