use super::*;
use crate::repository::fetch::rsync::{RsyncFetchError, RsyncFetchResult, RsyncFetcher};
use crate::validation::tree::{PublicationPointRunner, TreeRunConfig, run_tree_serial_audit};
use crate::validation::tree_runner::Rpkiv1PublicationPointRunner;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

struct Fixture {
    failed: AtomicBool,
    requests: AtomicUsize,
}
impl crate::repository::sync::rrdp::Fetcher for Fixture {
    fn fetch(&self, _: &str) -> Result<Vec<u8>, String> {
        panic!("unexpected HTTP request")
    }
}
impl RsyncFetcher for Fixture {
    fn fetch_objects(&self, base: &str) -> RsyncFetchResult<Vec<(String, Vec<u8>)>> {
        self.requests.fetch_add(1, Ordering::Relaxed);
        if self.failed.load(Ordering::Relaxed) {
            return Err(RsyncFetchError::Fetch("injected repository outage".into()));
        }
        let root = crate::test_support::synthetic_repository().case_repository("baseline-v1");
        let relative = url::Url::parse(base)
            .unwrap()
            .path()
            .trim_start_matches("/custom/")
            .to_string();
        fn read(
            root: &std::path::Path,
            path: &std::path::Path,
            output: &mut Vec<(String, Vec<u8>)>,
        ) {
            for entry in std::fs::read_dir(path).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    read(root, &path, output);
                } else {
                    output.push((
                        format!(
                            "rsync://rpki-local-rsync:873/custom/{}",
                            path.strip_prefix(root).unwrap().display()
                        ),
                        std::fs::read(path).unwrap(),
                    ));
                }
            }
        }
        let mut output = Vec::new();
        read(&root, &root.join(relative), &mut output);
        Ok(output)
    }
}
fn fixture() -> Fixture {
    Fixture {
        failed: AtomicBool::new(false),
        requests: AtomicUsize::new(0),
    }
}
fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1788825600).unwrap()
}
fn root() -> CaInstanceHandle {
    let fixture = crate::test_support::synthetic_repository();
    let discovery = crate::validation::from_tal::discover_root_ca_instance_from_tal_and_ta_der(
        &std::fs::read(fixture.tal()).unwrap(),
        &std::fs::read(fixture.trust_anchor()).unwrap(),
        None,
    )
    .unwrap();
    crate::validation::run_tree_from_tal::root_handle_from_trust_anchor(
        &discovery.trust_anchor,
        "custom".into(),
        None,
        &discovery.ca_instance,
    )
}
fn runner<'a>(
    store: &'a RocksStore,
    policy: &'a Policy,
    fetcher: &'a Fixture,
) -> Rpkiv1PublicationPointRunner<'a> {
    Rpkiv1PublicationPointRunner {
        store,
        policy,
        http_fetcher: fetcher,
        rsync_fetcher: fetcher,
        validation_time: now(),
        timing: None,
        download_log: None,
        current_repo_index: None,
        repo_sync_runtime: None,
        parallel_phase2_config: None,
        parallel_roa_worker_pool: None,
        ccr_accumulator: None,
    }
}
fn populate(store: &RocksStore, policy: &Policy, fetcher: &Fixture) -> CachedPublicationPoint {
    let tree = run_tree_serial_audit(
        root(),
        &runner(store, policy, fetcher),
        &TreeRunConfig::default(),
    )
    .unwrap();
    assert_eq!(tree.tree.vrps.len(), 1);
    assert_eq!(tree.tree.aspas.len(), 1);
    CachedPublicationPoint::load(store, &root(), policy, now()).unwrap()
}

#[test]
fn failed_fetch_serial_restart_cache_only_and_depth_limits() {
    let temp = tempfile::tempdir().unwrap();
    let policy = Policy {
        sync_preference: crate::validation::policy::SyncPreference::RsyncOnly,
        ..Default::default()
    };
    let fetcher = fixture();
    let store = RocksStore::open(temp.path()).unwrap();
    let initial = populate(&store, &policy, &fetcher);
    assert_eq!(initial.children.len(), 1);
    assert!(initial.children[0].handle.is_cache_only());
    let child =
        CachedPublicationPoint::load(&store, &initial.children[0].handle, &policy, now()).unwrap();
    assert_eq!(child.vrps.len(), 1);
    assert_eq!(child.aspas.len(), 1);
    let history = store
        .get_ca_manifest_history(&identity(&store, &root()).unwrap())
        .unwrap();
    drop(store);
    let store = RocksStore::open(temp.path()).unwrap();
    fetcher.failed.store(true, Ordering::Relaxed);
    for limit in [Some(0), Some(1), None] {
        let before = fetcher.requests.load(Ordering::Relaxed);
        let tree = run_tree_serial_audit(
            root(),
            &runner(&store, &policy, &fetcher),
            &TreeRunConfig {
                max_depth: limit,
                build_ccr_accumulator: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            fetcher.requests.load(Ordering::Relaxed),
            before + 1,
            "only failed parent may acquire data"
        );
        assert_eq!(tree.tree.vrps.len(), usize::from(limit != Some(0)));
        assert!(
            tree.publication_points
                .iter()
                .all(|p| p.repo_terminal_state == "failed_cached")
        );
    }
    assert_eq!(
        store
            .get_ca_manifest_history(&identity(&store, &root()).unwrap())
            .unwrap(),
        history
    );
    assert_eq!(
        CachedPublicationPoint::load(&store, &root(), &policy, now())
            .unwrap()
            .verified_at,
        initial.verified_at
    );
}

#[test]
fn failed_fetch_cache_context_and_temporal_boundaries() {
    let temp = tempfile::tempdir().unwrap();
    let store = RocksStore::open(temp.path()).unwrap();
    let policy = Policy {
        sync_preference: crate::validation::policy::SyncPreference::RsyncOnly,
        ..Default::default()
    };
    let fetcher = fixture();
    let cache = populate(&store, &policy, &fetcher);
    let context = cache_context(&store, &root(), &policy).unwrap();
    assert!(cache.check(&context, now()).is_ok());
    assert!(
        cache
            .check(&context, now() - time::Duration::seconds(1))
            .unwrap_err()
            .contains("future")
    );
    let end = cache.effective_until.parse().unwrap();
    assert!(
        cache
            .check(&context, end - time::Duration::seconds(1))
            .is_ok()
    );
    assert!(cache.check(&context, end).unwrap_err().contains("stale"));
    assert!(
        cache
            .check("different", now())
            .unwrap_err()
            .contains("context")
    );
    let mut changed = policy.clone();
    changed.strict.name = !changed.strict.name;
    assert!(CachedPublicationPoint::load(&store, &root(), &changed, now()).is_err());
    let mut changed = root();
    changed.effective_as_resources = Some(crate::model::rc::AsResourceSet {
        asnum: None,
        rdi: None,
    });
    assert!(CachedPublicationPoint::load(&store, &changed, &policy, now()).is_err());
    let mut changed = root();
    changed.manifest_rsync_uri.push_str(".new");
    assert!(CachedPublicationPoint::load(&store, &changed, &policy, now()).is_err());
    let mut changed = root();
    changed.anchor_namespace = [9; 32];
    assert!(CachedPublicationPoint::load(&store, &changed, &policy, now()).is_err());
    let mut reissued = root();
    let der =
        std::fs::read(crate::test_support::synthetic_repository().ta_variant("newer")).unwrap();
    reissued.ca_certificate = CaCertificateRef::InlineDer(der);
    assert_eq!(
        identity(&store, &root()).unwrap(),
        identity(&store, &reissued).unwrap()
    );
    assert!(CachedPublicationPoint::load(&store, &reissued, &policy, now()).is_err());
    let mut different_ca = root();
    different_ca.ca_certificate = cache.children[0].handle.ca_certificate.clone();
    assert!(CachedPublicationPoint::load(&store, &different_ca, &policy, now()).is_err());
    let mut changed_tal = root();
    changed_tal.tal_id = "another".into();
    assert!(CachedPublicationPoint::load(&store, &changed_tal, &policy, now()).is_err());
    let tal_path = temp.path().join("custom.tal");
    let constraints_path = temp.path().join("changed.constraints");
    std::fs::write(&constraints_path, "allow 192.0.2.0/24\nallow 64496\n").unwrap();
    let mut constrained = policy.clone();
    constrained.ta_constraints = crate::ta_constraints::TaConstraintsByTal::load_for_tals(
        &[crate::scheduler::types::TalInputSpec::from_file_path(
            tal_path,
        )],
        &[format!("custom={}", constraints_path.display())],
    )
    .unwrap();
    assert!(CachedPublicationPoint::load(&store, &root(), &constrained, now()).is_err());
    let child =
        CachedPublicationPoint::load(&store, &cache.children[0].handle, &policy, now()).unwrap();
    let roa = std::fs::read(
        crate::test_support::synthetic_repository()
            .case_repository("baseline-v1")
            .join("child/valid.roa"),
    )
    .unwrap();
    assert_eq!(
        child.effective_until.parse().unwrap(),
        signed_deadline(&roa).unwrap(),
        "accepted EE bounds reuse before manifest expires"
    );
    let mut invalid = cache.clone();
    invalid.children[0].handle.ca_certificate = CaCertificateRef::InlineDer(vec![]);
    assert!(
        invalid
            .check(&context, now())
            .unwrap_err()
            .contains("fresh child")
    );
    let mut invalid = cache.clone();
    invalid.stats.publication_point_dropped = true;
    assert!(
        invalid
            .check(&context, now())
            .unwrap_err()
            .contains("dropped")
    );
    let mut invalid = cache;
    invalid.effective_until.rfc3339_utc = "bad".into();
    assert!(invalid.check(&context, now()).is_err());
}

#[test]
fn failed_fetch_cache_atomic_replace_clear_and_rejected_commit() {
    let temp = tempfile::tempdir().unwrap();
    let store = RocksStore::open(temp.path()).unwrap();
    let policy = Policy {
        sync_preference: crate::validation::policy::SyncPreference::RsyncOnly,
        ..Default::default()
    };
    let fetcher = fixture();
    let cache = populate(&store, &policy, &fetcher);
    let identity = identity(&store, &root()).unwrap();
    let failure = store.update_ca_manifest_history_and_cache(
        &identity,
        Some(cache.context_hash()),
        Some(cache.clone()),
        |_| {
            Err::<CaManifestHistory, crate::repository::storage::StorageError>(
                crate::repository::storage::StorageError::InvalidData {
                    entity: "test",
                    detail: "reject stale candidate".into(),
                },
            )
        },
    );
    assert!(failure.is_err());
    assert_eq!(
        store
            .get_validated_publication_point(&identity, cache.context_hash())
            .unwrap()
            .unwrap()
            .history,
        cache.history
    );
    store
        .update_ca_manifest_history_and_cache(&identity, Some(cache.context_hash()), None, |old| {
            Ok::<_, crate::repository::storage::StorageError>(old.unwrap().clone())
        })
        .unwrap();
    assert!(
        store
            .get_validated_publication_point(&identity, cache.context_hash())
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store.get_ca_manifest_history(&identity).unwrap(),
        Some(cache.history)
    );
    fetcher.failed.store(true, Ordering::Relaxed);
    let result = runner(&store, &policy, &fetcher)
        .run_publication_point(&root())
        .unwrap();
    assert_eq!(
        result.source,
        crate::validation::manifest::PublicationPointSource::FailedFetchNoCache
    );
    assert!(result.discovered_children.is_empty());
}

#[test]
fn failed_fetch_cache_corruption_and_history_mismatch_fail_closed() {
    let temp = tempfile::tempdir().unwrap();
    let store = RocksStore::open(temp.path()).unwrap();
    let policy = Policy {
        sync_preference: crate::validation::policy::SyncPreference::RsyncOnly,
        ..Default::default()
    };
    let fetcher = fixture();
    let cache = populate(&store, &policy, &fetcher);
    let id = identity(&store, &root()).unwrap();
    let key = format!(
        "ca_manifest:{}:{}:{}",
        hex::encode(id.anchor_namespace),
        hex::encode(id.spki_sha256),
        cache.context_hash()
    );
    drop(store);
    for corrupt in [true, false] {
        {
            let db = rocksdb::DB::open_cf(
                &rocksdb::Options::default(),
                temp.path(),
                crate::repository::storage::ALL_COLUMN_FAMILY_NAMES,
            )
            .unwrap();
            let cf = db.cf_handle("validated_publication_point").unwrap();
            let mut mismatched = cache.clone();
            mismatched.history.generation += 1;
            let value = if corrupt {
                b"not CBOR".to_vec()
            } else {
                serde_cbor::to_vec(&mismatched).unwrap()
            };
            db.put_cf(cf, key.as_bytes(), value).unwrap();
        }
        let store = RocksStore::open(temp.path()).unwrap();
        assert!(CachedPublicationPoint::load(&store, &root(), &policy, now()).is_err());
        fetcher.failed.store(true, Ordering::Relaxed);
        let result = runner(&store, &policy, &fetcher)
            .run_publication_point(&root())
            .unwrap();
        assert_eq!(
            result.source,
            crate::validation::manifest::PublicationPointSource::FailedFetchNoCache
        );
        assert!(result.objects.vrps.is_empty());
        assert!(
            result
                .warnings
                .iter()
                .any(|w| w.message.contains("cache unavailable"))
        );
    }
}

#[test]
fn failed_fetch_preparation_deadline_and_ineligible_fresh_result() {
    let temp = tempfile::tempdir().unwrap();
    let store = RocksStore::open(temp.path()).unwrap();
    let fetcher = fixture();
    let policy = Policy {
        sync_preference: crate::validation::policy::SyncPreference::RsyncOnly,
        ..Default::default()
    };
    let runner = runner(&store, &policy, &fetcher);
    let result = runner.run_publication_point(&root()).unwrap();
    let mut pack = result.snapshot.unwrap();
    let history = store
        .get_ca_manifest_history(&identity(&store, &root()).unwrap())
        .unwrap()
        .unwrap();
    let cached = CachedPublicationPoint::load(&store, &root(), &policy, now()).unwrap();
    let prepare = |pack: &PublicationPointSnapshot, objects: &ObjectsOutput| {
        CachedPublicationPoint::prepare(
            &store,
            &root(),
            cached.context_hash().to_owned(),
            &history,
            pack,
            objects,
            &result.audit,
            &result.discovered_children,
            cached.ccr.clone(),
        )
    };
    pack.next_update = PackTime::from_utc_offset_datetime(now());
    assert!(prepare(&pack, &result.objects).unwrap().is_none());
    pack.next_update = PackTime::from_utc_offset_datetime(now() + time::Duration::seconds(20));
    assert_eq!(
        prepare(&pack, &result.objects)
            .unwrap()
            .unwrap()
            .effective_until,
        pack.next_update
    );
    let mut dropped = result.objects.clone();
    dropped.stats.publication_point_dropped = true;
    assert!(prepare(&pack, &dropped).unwrap().is_none());
    assert!(certificate_deadline(b"invalid").is_err());
    let mut der = root().ca_certificate_der(&store).unwrap().into_owned();
    der.push(0);
    assert!(certificate_deadline(&der).unwrap_err().contains("trailing"));
    assert!(signed_deadline(b"invalid").is_err());
}

#[test]
fn failed_fetch_cache_concurrent_history_and_payload_commit() {
    let temp = tempfile::tempdir().unwrap();
    let store = std::sync::Arc::new(RocksStore::open(temp.path()).unwrap());
    let policy = Policy {
        sync_preference: crate::validation::policy::SyncPreference::RsyncOnly,
        ..Default::default()
    };
    let fetcher = fixture();
    let cache = populate(&store, &policy, &fetcher);
    let identity = identity(&store, &root()).unwrap();
    let candidate = |number, delta| {
        let mut history = cache.history.clone();
        history.manifest_number_be = vec![number];
        history.manifest_this_update = PackTime::from_utc_offset_datetime(
            history.manifest_this_update.parse().unwrap() + time::Duration::seconds(delta),
        );
        history.manifest_sha256 = vec![number; 32];
        crate::validation::manifest::ManifestHistoryCandidate {
            identity: identity.clone(),
            manifest_sia_uris: vec![history.manifest_rsync_uri.clone()],
            history,
        }
    };
    let newer = candidate(3, 2);
    let older = candidate(2, 1);
    let barrier = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let mut newer_cache = cache.clone();
            newer_cache.ccr.manifest_number_be = vec![3];
            crate::validation::manifest::commit_manifest_history_with_cache(
                &store,
                &newer,
                Some(cache.context_hash()),
                Some(newer_cache),
            )
            .unwrap();
            barrier.wait();
        });
        scope.spawn(|| {
            barrier.wait();
            assert!(
                crate::validation::manifest::commit_manifest_history_with_cache(
                    &store,
                    &older,
                    Some(cache.context_hash()),
                    Some(cache.clone())
                )
                .is_err()
            );
            for _ in 0..20 {
                let loaded = store
                    .get_validated_publication_point(&identity, cache.context_hash())
                    .unwrap()
                    .unwrap();
                assert_eq!(loaded.history.manifest_number_be, vec![3]);
                assert_eq!(loaded.ccr.manifest_number_be, vec![3]);
            }
        });
    });
}

#[test]
fn failed_fetch_missing_child_cache_stops_only_that_branch_without_fetch() {
    let temp = tempfile::tempdir().unwrap();
    let store = RocksStore::open(temp.path()).unwrap();
    let fetcher = fixture();
    let policy = Policy {
        sync_preference: crate::validation::policy::SyncPreference::RsyncOnly,
        ..Default::default()
    };
    let cache = populate(&store, &policy, &fetcher);
    let id = identity(&store, &cache.children[0].handle).unwrap();
    store
        .update_ca_manifest_history_and_cache(&id, None, None, |old| {
            Ok::<_, crate::repository::storage::StorageError>(old.unwrap().clone())
        })
        .unwrap();
    fetcher.failed.store(true, Ordering::Relaxed);
    for instances in [Some(1), Some(2), None] {
        let before = fetcher.requests.load(Ordering::Relaxed);
        let tree = run_tree_serial_audit(
            root(),
            &runner(&store, &policy, &fetcher),
            &TreeRunConfig {
                max_instances: instances,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(tree.tree.vrps.is_empty());
        assert_eq!(fetcher.requests.load(Ordering::Relaxed), before + 1);
        assert_eq!(tree.publication_points[0].source, "failed_fetch_cached");
        if instances != Some(1) {
            assert_eq!(tree.publication_points[1].source, "failed_fetch_no_cache");
        }
    }
}

#[test]
fn failed_fetch_cache_retains_independent_contexts_until_history_advances() {
    let temp = tempfile::tempdir().unwrap();
    let store = RocksStore::open(temp.path()).unwrap();
    let policy = Policy {
        sync_preference: crate::validation::policy::SyncPreference::RsyncOnly,
        ..Default::default()
    };
    let primary = populate(&store, &policy, &fixture());
    let identity = identity(&store, &root()).unwrap();
    let mut alternate_ca = root();
    alternate_ca.tal_id = "alternate-context".into();
    let mut alternate = primary.clone();
    alternate.context = cache_context(&store, &alternate_ca, &policy).unwrap();
    alternate.vrps.clear();

    let write_alternate = |store: &RocksStore| {
        store
            .update_ca_manifest_history_and_cache(
                &identity,
                Some(alternate.context_hash()),
                Some(alternate.clone()),
                |old| Ok::<_, crate::repository::storage::StorageError>(old.unwrap().clone()),
            )
            .unwrap();
    };
    write_alternate(&store);
    drop(store);

    let store = RocksStore::open(temp.path()).unwrap();
    assert_eq!(
        CachedPublicationPoint::load(&store, &root(), &policy, now())
            .unwrap()
            .vrps,
        primary.vrps
    );
    assert!(
        CachedPublicationPoint::load(&store, &alternate_ca, &policy, now())
            .unwrap()
            .vrps
            .is_empty()
    );
    store
        .update_ca_manifest_history_and_cache(
            &identity,
            Some(alternate.context_hash()),
            None,
            |old| Ok::<_, crate::repository::storage::StorageError>(old.unwrap().clone()),
        )
        .unwrap();
    assert!(CachedPublicationPoint::load(&store, &root(), &policy, now()).is_ok());
    assert!(CachedPublicationPoint::load(&store, &alternate_ca, &policy, now()).is_err());
    write_alternate(&store);
    store
        .update_ca_manifest_history_and_cache(
            &identity,
            Some(primary.context_hash()),
            Some(primary.clone()),
            |old| {
                let mut next = old.unwrap().clone();
                next.generation += 1;
                Ok::<_, crate::repository::storage::StorageError>(next)
            },
        )
        .unwrap();
    assert!(
        store
            .get_validated_publication_point(&identity, alternate.context_hash())
            .unwrap()
            .is_none()
    );
    assert_eq!(
        CachedPublicationPoint::load(&store, &root(), &policy, now())
            .unwrap()
            .history
            .generation,
        primary.history.generation + 1
    );
}
