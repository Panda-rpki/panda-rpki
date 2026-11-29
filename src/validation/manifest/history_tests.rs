fn history_candidate(name: &str, number: Vec<u8>, seconds: i64) -> ManifestHistoryCandidate {
    let now = time::OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(seconds);
    let uri = format!("rsync://example.net/repo/{name}");
    ManifestHistoryCandidate {
        identity: CaIdentity::from_spki([1; 32], b"verified CA SPKI"),
        manifest_sia_uris: vec![uri.clone()],
        history: CaManifestHistory {
            reference_filename: name.into(),
            manifest_rsync_uri: uri,
            manifest_number_be: number,
            manifest_this_update: PackTime::from_utc_offset_datetime(now),
            manifest_sha256: sha2::Sha256::digest(seconds.to_be_bytes()).to_vec(),
            updated_at_validation_time: PackTime::from_utc_offset_datetime(now),
            generation: 1,
        },
    }
}

#[test]
fn filename_reset_keeps_time_guard_and_latest_history_across_a_b_a() {
    let td = tempfile::tempdir().unwrap();
    let store = RocksStore::open(td.path()).unwrap();
    let first = history_candidate("a.mft", vec![0x7f; 20], 100);
    let (h1, _) = commit_manifest_history(&store, &first).unwrap();
    let second = history_candidate("b.mft", vec![0], 101);
    assert!(
        manifest_rename_warning(
            &store,
            &second.identity,
            &second.manifest_sia_uris,
            &second.history.manifest_rsync_uri
        )
        .unwrap()
        .is_some()
    );
    let (h2, _) = commit_manifest_history(&store, &second).unwrap();
    assert_eq!(h2.reference_filename, "b.mft");
    assert_eq!(h2.generation, h1.generation + 1);
    assert!(
        manifest_rename_warning(
            &store,
            &second.identity,
            &second.manifest_sia_uris,
            &second.history.manifest_rsync_uri
        )
        .unwrap()
        .is_none()
    );
    assert!(matches!(
        commit_manifest_history(&store, &first),
        Err(ManifestFreshError::ThisUpdateNotIncreasing { .. })
    ));
    assert_eq!(
        store.get_ca_manifest_history(&first.identity).unwrap(),
        Some(h2.clone())
    );
    let third = history_candidate("a.mft", vec![0], 102);
    assert_eq!(
        commit_manifest_history(&store, &third)
            .unwrap()
            .0
            .reference_filename,
        "a.mft"
    );
    assert_eq!(
        checked_manifest_history(Some(&h2), &history_candidate("b.mft", vec![0], 103))
            .unwrap_err()
            .warning_category(),
        crate::output::report::WarningCategory::SecurityPolicy
    );
}

#[test]
fn multi_sia_reordering_and_directory_move_do_not_reset_number() {
    let first = history_candidate("a.mft", vec![10], 100).history;
    let mut reordered = history_candidate("b.mft", vec![1], 101);
    reordered
        .manifest_sia_uris
        .push("rsync://other.example/new/a.mft".into());
    assert!(!manifest_filename_changed(
        &first,
        &reordered.manifest_sia_uris
    ));
    assert!(matches!(
        checked_manifest_history(Some(&first), &reordered),
        Err(ManifestFreshError::ManifestNumberNotIncreasing { .. })
    ));
    reordered.history.manifest_number_be = vec![11];
    assert_eq!(
        checked_manifest_history(Some(&first), &reordered)
            .unwrap()
            .reference_filename,
        "a.mft"
    );
    let mut moved = history_candidate("a.mft", vec![1], 101);
    moved.history.manifest_rsync_uri = "rsync://new.example/another/a.mft".into();
    moved.manifest_sia_uris = vec![moved.history.manifest_rsync_uri.clone()];
    assert!(checked_manifest_history(Some(&first), &moved).is_err());
    moved.history.manifest_number_be = vec![11];
    moved.history.manifest_this_update = first.manifest_this_update.clone();
    assert!(matches!(
        checked_manifest_history(Some(&first), &moved),
        Err(ManifestFreshError::ThisUpdateNotIncreasing { .. })
    ));
    moved.history.manifest_this_update = PackTime::from_utc_offset_datetime(
        time::OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(101),
    );
    assert!(checked_manifest_history(Some(&first), &moved).is_ok());
}

#[test]
fn unchanged_bytes_never_bypass_filename_time_or_selected_sia() {
    let old = history_candidate("a.mft", vec![10], 100).history;
    let same = history_candidate("a.mft", vec![10], 100);
    assert!(checked_manifest_history(Some(&old), &same).is_ok());
    let mut renamed = same.clone();
    renamed.history.manifest_rsync_uri = "rsync://example.net/repo/b.mft".into();
    renamed.manifest_sia_uris = vec![renamed.history.manifest_rsync_uri.clone()];
    assert!(matches!(
        checked_manifest_history(Some(&old), &renamed),
        Err(ManifestFreshError::ThisUpdateNotIncreasing { .. })
    ));
    renamed.manifest_sia_uris.clear();
    assert!(checked_manifest_history(Some(&old), &renamed).is_err());
    let mut equal_changed = same;
    equal_changed.history.manifest_sha256[0] ^= 1;
    assert!(matches!(
        checked_manifest_history(Some(&old), &equal_changed),
        Err(ManifestFreshError::ManifestNumberNotIncreasing { .. })
    ));
}

#[test]
fn ca_history_isolates_keys_and_tal_namespaces_and_survives_restart() {
    let td = tempfile::tempdir().unwrap();
    let first = history_candidate("a.mft", vec![10], 100);
    {
        let store = RocksStore::open(td.path()).unwrap();
        commit_manifest_history(&store, &first).unwrap();
    }
    let store = RocksStore::open(td.path()).unwrap();
    let same_key = CaIdentity::from_spki([1; 32], b"verified CA SPKI");
    assert!(store.get_ca_manifest_history(&same_key).unwrap().is_some());
    let mut changed = history_candidate("a.mft", vec![0], 1);
    changed.identity = CaIdentity::from_spki([1; 32], b"rolled CA key");
    assert!(commit_manifest_history(&store, &changed).is_ok());
    changed.identity = CaIdentity::from_spki([2; 32], b"verified CA SPKI");
    assert!(commit_manifest_history(&store, &changed).is_ok());
    assert_eq!(
        store
            .get_ca_manifest_history(&same_key)
            .unwrap()
            .unwrap()
            .manifest_number_be,
        vec![10]
    );
}

#[test]
fn concurrent_candidates_recheck_latest_history_before_commit() {
    let td = tempfile::tempdir().unwrap();
    let store = std::sync::Arc::new(RocksStore::open(td.path()).unwrap());
    let first = history_candidate("a.mft", vec![1], 100);
    commit_manifest_history(&store, &first).unwrap();
    let next = history_candidate("a.mft", vec![2], 101);
    let latest = history_candidate("a.mft", vec![3], 102);
    // Both candidates pass against generation 1 before either commits.
    let baseline = store
        .get_ca_manifest_history(&first.identity)
        .unwrap()
        .unwrap();
    assert!(checked_manifest_history(Some(&baseline), &next).is_ok());
    assert!(checked_manifest_history(Some(&baseline), &latest).is_ok());
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    std::thread::scope(|scope| {
        let newer = scope.spawn(|| {
            commit_manifest_history(&store, &latest).unwrap();
            barrier.wait();
        });
        let older = scope.spawn(|| {
            barrier.wait();
            assert!(commit_manifest_history(&store, &next).is_err());
        });
        newer.join().unwrap();
        older.join().unwrap();
    });
    let saved = store
        .get_ca_manifest_history(&first.identity)
        .unwrap()
        .unwrap();
    assert_eq!(saved.manifest_number_be, vec![3]);
    assert_eq!(saved.generation, 2);
}

#[test]
fn signed_object_sia_requires_exact_location_and_accepts_any_matching_entry() {
    let (mut manifest, _, uri, _, _) = load_manifest_fixture();
    assert!(validate_manifest_sia_location(&manifest, &uri).is_ok());
    let alternate = uri.replace("child.mft", "another.mft");
    assert!(matches!(
        validate_manifest_sia_location(&manifest, &alternate),
        Err(ManifestFreshError::ManifestSiaUriMismatch { .. })
    ));
    manifest.signed_object.signed_data.certificates[0]
        .sia_signed_object_uris
        .insert(0, alternate);
    assert!(validate_manifest_sia_location(&manifest, &uri).is_ok());
    assert!(
        validate_manifest_sia_location(&manifest, &uri.replace("rsync://", "RSYNC://")).is_err()
    );
}

#[test]
fn ca_sia_preserves_all_names_and_identity_ignores_certificate_reissuance() {
    use crate::model::rc::{AccessDescription, SubjectInfoAccess};
    let mut cert =
        crate::model::rc::ResourceCertificate::decode_der(&issuer_ca_fixture_der()).unwrap();
    let old_identity = CaIdentity::from_spki([1; 32], &cert.tbs.subject_public_key_info);
    let original =
        crate::validation::ca_instance::ca_instance_uris_from_ca_certificate(&cert).unwrap();
    let SubjectInfoAccess::Ca(sia) = cert.tbs.extensions.subject_info_access.as_mut().unwrap()
    else {
        panic!("CA SIA")
    };
    let alternative = "rsync://rpki-local-rsync:873/custom/child/alternative.mft";
    sia.access_descriptions.insert(
        0,
        AccessDescription {
            access_method_oid: crate::model::oid::OID_AD_RPKI_MANIFEST.into(),
            access_location: alternative.into(),
        },
    );
    let updated =
        crate::validation::ca_instance::ca_instance_uris_from_ca_certificate(&cert).unwrap();
    assert_eq!(updated.manifest_rsync_uri, alternative);
    assert_eq!(
        updated.manifest_sia_uris,
        vec![alternative.to_string(), original.manifest_rsync_uri]
    );
    assert_eq!(
        old_identity,
        CaIdentity::from_spki([1; 32], &cert.tbs.subject_public_key_info)
    );
}

#[test]
fn expired_and_early_manifest_revalidation_cannot_bypass_validity() {
    let (manifest, bytes, _, _, _) = load_manifest_fixture();
    for now in [
        manifest.manifest.this_update - time::Duration::seconds(1),
        manifest.manifest.next_update + time::Duration::seconds(1),
    ] {
        assert!(matches!(
            decode_and_validate_manifest_with_current_time(&bytes, now),
            Err(ManifestFreshError::StaleOrEarly { .. })
        ));
    }
}

#[test]
fn maximum_number_cannot_wrap_without_rename_and_generation_cannot_wrap() {
    let old = history_candidate("a.mft", vec![0x7f; 20], 100).history;
    let same_name = history_candidate("a.mft", vec![0], 101);
    assert!(matches!(
        checked_manifest_history(Some(&old), &same_name),
        Err(ManifestFreshError::ManifestNumberNotIncreasing { .. })
    ));
    let exhausted = CaManifestHistory {
        generation: u64::MAX,
        ..old
    };
    let renamed = history_candidate("b.mft", vec![0], 101);
    assert!(matches!(
        checked_manifest_history(Some(&exhausted), &renamed),
        Err(ManifestFreshError::Storage(_))
    ));
    let invalid = ManifestHistoryCandidate {
        history: CaManifestHistory {
            manifest_number_be: vec![0x80; 20],
            ..renamed.history.clone()
        },
        ..renamed
    };
    assert!(matches!(
        checked_manifest_history(None, &invalid),
        Err(ManifestFreshError::Storage(_))
    ));
}

#[test]
fn interleaved_rename_is_reported_against_the_latest_committed_reference() {
    let td = tempfile::tempdir().unwrap();
    let store = RocksStore::open(td.path()).unwrap();
    let original = history_candidate("a.mft", vec![10], 100);
    commit_manifest_history(&store, &original).unwrap();
    let candidate = history_candidate("a.mft", vec![11], 103);
    assert!(
        manifest_rename_warning(
            &store,
            &candidate.identity,
            &candidate.manifest_sia_uris,
            &candidate.history.manifest_rsync_uri
        )
        .unwrap()
        .is_none()
    );
    commit_manifest_history(&store, &history_candidate("b.mft", vec![0], 102)).unwrap();
    let (history, warning) = commit_manifest_history(&store, &candidate).unwrap();
    assert_eq!(history.reference_filename, "a.mft");
    assert!(warning.unwrap().message.contains("old=b.mft"));
}

#[test]
fn filenames_compare_uri_path_segments_without_query_or_fragment() {
    assert_eq!(
        manifest_filename("rsync://host/r/a.mft?key=1#fragment"),
        "a.mft"
    );
    let old = history_candidate("a.mft", vec![10], 100).history;
    assert!(!manifest_filename_changed(
        &old,
        &["rsync://new-host/new/a.mft?key=2".into()]
    ));
    assert_eq!(manifest_filename("rsync://host/r/a%3Fmft"), "a%3Fmft");
}

#[test]
fn same_manifest_revalidation_preserves_committed_history() {
    let mut candidate = history_candidate("a.mft", vec![1], 100);
    let old = CaManifestHistory {
        generation: u64::MAX,
        ..candidate.history.clone()
    };
    candidate.history.updated_at_validation_time = history_candidate("a.mft", vec![1], 101)
        .history
        .updated_at_validation_time;
    assert_eq!(
        checked_manifest_history(Some(&old), &candidate).unwrap(),
        old
    );

    let newer = history_candidate("a.mft", vec![2], 101);
    assert!(matches!(
        checked_manifest_history(Some(&old), &newer),
        Err(ManifestFreshError::Storage(_))
    ));
}
