// Repository sync test group: setup and sync.

use super::*;
use crate::output::analysis::timing::{TimingHandle, TimingMeta};
use crate::repository::fetch::rsync::LocalDirRsyncFetcher;
use crate::repository::storage::RepositoryViewState;
use crate::repository::sync::rrdp::Fetcher as HttpFetcher;
use crate::repository::sync::store_projection::{
    build_repository_view_present_entry, compute_sha256_hex,
};
use sha2::Digest;
use std::sync::atomic::{AtomicUsize, Ordering};

struct DummyHttpFetcher;

impl HttpFetcher for DummyHttpFetcher {
    fn fetch(&self, _url: &str) -> Result<Vec<u8>, String> {
        panic!("http fetcher must not be used in rsync-only mode")
    }
}

fn assert_current_object(store: &RocksStore, uri: &str, expected: &[u8]) {
    assert_eq!(
        store
            .load_current_object_bytes_by_uri(uri)
            .expect("load current object"),
        Some(expected.to_vec())
    );
}

#[test]
fn rsync_sync_uses_fetcher_dedup_scope_for_repository_view_projection() {
    struct ScopeFetcher;
    impl RsyncFetcher for ScopeFetcher {
        fn fetch_objects(
            &self,
            _rsync_base_uri: &str,
        ) -> Result<Vec<(String, Vec<u8>)>, RsyncFetchError> {
            Ok(vec![(
                "rsync://example.net/repo/child/a.mft".to_string(),
                b"manifest".to_vec(),
            )])
        }

        fn dedup_key(&self, _rsync_base_uri: &str) -> String {
            "rsync://example.net/repo/".to_string()
        }
    }

    let td = tempfile::tempdir().expect("tempdir");
    let store = RocksStore::open(td.path()).expect("open rocksdb");
    let seeded = build_repository_view_present_entry(
        "rsync://example.net/repo/",
        "rsync://example.net/repo/sibling/old.roa",
        &compute_sha256_hex(b"old"),
    );
    store
        .put_projection_batch(&[seeded], &[], &[])
        .expect("seed repository view");

    let fetcher = ScopeFetcher;
    let written = rsync_sync_into_current_store(
        &store,
        "rsync://example.net/repo/child/",
        None,
        &fetcher,
        None,
        None,
    )
    .expect("sync ok");
    assert_eq!(written, 1);

    let entries = store
        .list_repository_view_entries_with_prefix("rsync://example.net/repo/")
        .expect("list repository view");
    let sibling = entries
        .iter()
        .find(|entry| entry.rsync_uri == "rsync://example.net/repo/sibling/old.roa")
        .expect("sibling entry exists");
    assert_eq!(sibling.state, RepositoryViewState::Withdrawn);
    let child = entries
        .iter()
        .find(|entry| entry.rsync_uri == "rsync://example.net/repo/child/a.mft")
        .expect("child entry exists");
    assert_eq!(child.state, RepositoryViewState::Present);
}

fn timing_to_json(temp_dir: &std::path::Path, timing: &TimingHandle) -> serde_json::Value {
    let timing_path = temp_dir.join("timing_retry.json");
    timing.write_json(&timing_path, 50).expect("write json");
    serde_json::from_slice(&std::fs::read(&timing_path).expect("read json")).expect("parse json")
}

#[test]
fn rsync_sync_writes_current_store_and_records_counts() {
    let temp = tempfile::tempdir().expect("tempdir");

    let repo_dir = temp.path().join("repo");
    std::fs::create_dir_all(repo_dir.join("sub")).expect("mkdir");
    std::fs::write(repo_dir.join("a.mft"), b"mft").expect("write");
    std::fs::write(repo_dir.join("sub").join("b.roa"), b"roa").expect("write");
    std::fs::write(repo_dir.join("sub").join("c.cer"), b"cer").expect("write");

    let store_dir = temp.path().join("db");
    let store = RocksStore::open(&store_dir).expect("open rocksdb");

    let timing = TimingHandle::new(TimingMeta {
        recorded_at_utc_rfc3339: "2026-02-28T00:00:00Z".to_string(),
        validation_time_utc_rfc3339: "2026-02-28T00:00:00Z".to_string(),
        tal_url: None,
        db_path: Some(store_dir.to_string_lossy().into_owned()),
    });

    let policy = Policy {
        sync_preference: SyncPreference::RsyncOnly,
        ..Policy::default()
    };
    let http = DummyHttpFetcher;
    let rsync = LocalDirRsyncFetcher::new(&repo_dir);

    let download_log = DownloadLogHandle::new();
    let out = sync_publication_point(
        &store,
        &policy,
        None,
        "rsync://example.test/repo/",
        &http,
        &rsync,
        Some(&timing),
        Some(&download_log),
    )
    .expect("sync ok");

    assert_eq!(out.source, RepoSyncSource::Rsync);
    assert_eq!(out.objects_written, 3);

    let events = download_log.snapshot_events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, AuditDownloadKind::Rsync);
    assert!(events[0].success);
    assert_eq!(events[0].bytes, Some(9));
    let objects = events[0].objects.as_ref().expect("objects stat");
    assert_eq!(objects.objects_count, 3);
    assert_eq!(objects.objects_bytes_total, 9);

    assert_current_object(&store, "rsync://example.test/repo/a.mft", b"mft");
    assert_current_object(&store, "rsync://example.test/repo/sub/b.roa", b"roa");
    assert_current_object(&store, "rsync://example.test/repo/sub/c.cer", b"cer");

    let view = store
        .get_repository_view_entry("rsync://example.test/repo/a.mft")
        .expect("get repository view")
        .expect("repository view entry present");
    assert_eq!(
        view.current_hash.as_deref(),
        Some(hex::encode(sha2::Sha256::digest(b"mft")).as_str())
    );
    assert_eq!(
        view.repository_source.as_deref(),
        Some("rsync://example.test/repo/")
    );

    let current_bytes = store
        .load_current_object_bytes_by_uri("rsync://example.test/repo/sub/b.roa")
        .expect("load current bytes")
        .expect("current object bytes exist");
    assert_eq!(current_bytes, b"roa".to_vec());
    assert!(
        store
            .get_raw_by_hash_entry(hex::encode(sha2::Sha256::digest(b"roa")).as_str())
            .expect("get raw_by_hash")
            .is_none()
    );

    let timing_path = temp.path().join("timing.json");
    timing.write_json(&timing_path, 5).expect("write json");
    let v: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&timing_path).expect("read json"))
            .expect("parse json");
    let counts = v.get("counts").expect("counts");
    assert_eq!(
        counts
            .get("rsync_objects_fetched_total")
            .and_then(|v| v.as_u64()),
        Some(3)
    );
    assert_eq!(
        counts
            .get("rsync_objects_bytes_total")
            .and_then(|v| v.as_u64()),
        Some(3 * 3)
    );
}

#[test]
fn rsync_second_sync_marks_missing_repository_view_entries_withdrawn() {
    let temp = tempfile::tempdir().expect("tempdir");

    let repo_dir = temp.path().join("repo");
    std::fs::create_dir_all(repo_dir.join("sub")).expect("mkdir");
    std::fs::write(repo_dir.join("a.mft"), b"mft-v1").expect("write a");
    std::fs::write(repo_dir.join("sub").join("b.roa"), b"roa-v1").expect("write b");

    let store_dir = temp.path().join("db");
    let store = RocksStore::open(&store_dir).expect("open rocksdb");
    let policy = Policy {
        sync_preference: SyncPreference::RsyncOnly,
        ..Policy::default()
    };
    let http = DummyHttpFetcher;
    let rsync = LocalDirRsyncFetcher::new(&repo_dir);

    sync_publication_point(
        &store,
        &policy,
        None,
        "rsync://example.test/repo/",
        &http,
        &rsync,
        None,
        None,
    )
    .expect("first sync ok");

    std::fs::remove_file(repo_dir.join("sub").join("b.roa")).expect("remove b");
    std::fs::write(repo_dir.join("c.crl"), b"crl-v2").expect("write c");

    sync_publication_point(
        &store,
        &policy,
        None,
        "rsync://example.test/repo/",
        &http,
        &rsync,
        None,
        None,
    )
    .expect("second sync ok");

    let withdrawn = store
        .get_repository_view_entry("rsync://example.test/repo/sub/b.roa")
        .expect("get withdrawn repo view")
        .expect("withdrawn entry exists");
    assert_eq!(
        withdrawn.state,
        crate::repository::storage::RepositoryViewState::Withdrawn
    );
    assert_eq!(
        withdrawn.repository_source.as_deref(),
        Some("rsync://example.test/repo/")
    );

    let added = store
        .get_repository_view_entry("rsync://example.test/repo/c.crl")
        .expect("get added repo view")
        .expect("added entry exists");
    assert_eq!(
        added.state,
        crate::repository::storage::RepositoryViewState::Present
    );
}

#[test]
fn rrdp_fetch_error_falls_back_to_rsync_without_retry() {
    let temp = tempfile::tempdir().expect("tempdir");
    let store_dir = temp.path().join("db");
    let store = RocksStore::open(&store_dir).expect("open rocksdb");

    let timing = TimingHandle::new(TimingMeta {
        recorded_at_utc_rfc3339: "2026-02-28T00:00:00Z".to_string(),
        validation_time_utc_rfc3339: "2026-02-28T00:00:00Z".to_string(),
        tal_url: None,
        db_path: Some(store_dir.to_string_lossy().into_owned()),
    });

    let notification_uri = "https://example.test/notification.xml";
    let published_uri = "rsync://example.test/repo/a.mft";
    let published_bytes = b"x";
    struct AlwaysFailHttp {
        notification_calls: AtomicUsize,
    }

    impl HttpFetcher for AlwaysFailHttp {
        fn fetch(&self, _uri: &str) -> Result<Vec<u8>, String> {
            self.notification_calls.fetch_add(1, Ordering::SeqCst);
            Err("http request failed: simulated transient".to_string())
        }
    }

    struct SingleObjectRsync {
        uri: String,
        bytes: Vec<u8>,
    }
    impl RsyncFetcher for SingleObjectRsync {
        fn fetch_objects(
            &self,
            _rsync_base_uri: &str,
        ) -> Result<Vec<(String, Vec<u8>)>, RsyncFetchError> {
            Ok(vec![(self.uri.clone(), self.bytes.clone())])
        }
    }

    let http = AlwaysFailHttp {
        notification_calls: AtomicUsize::new(0),
    };

    let policy = Policy {
        sync_preference: SyncPreference::RrdpThenRsync,
        ..Policy::default()
    };

    let download_log = DownloadLogHandle::new();
    let out = sync_publication_point(
        &store,
        &policy,
        Some(notification_uri),
        "rsync://example.test/repo/",
        &http,
        &SingleObjectRsync {
            uri: published_uri.to_string(),
            bytes: published_bytes.to_vec(),
        },
        Some(&timing),
        Some(&download_log),
    )
    .expect("sync ok");

    assert_eq!(out.source, RepoSyncSource::Rsync);
    assert_current_object(&store, published_uri, published_bytes);
    assert_eq!(http.notification_calls.load(Ordering::SeqCst), 1);

    let events = download_log.snapshot_events();
    assert_eq!(events.len(), 2, "expected 1x notification + 1x rsync");
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == AuditDownloadKind::RrdpNotification)
            .count(),
        1
    );
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == AuditDownloadKind::RrdpNotification && !e.success)
            .count(),
        1
    );
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == AuditDownloadKind::Rsync)
            .count(),
        1
    );

    let v = timing_to_json(temp.path(), &timing);
    let counts = v.get("counts").expect("counts");
    assert_eq!(
        counts
            .get("rrdp_retry_attempt_total")
            .and_then(|v| v.as_u64()),
        Some(1)
    );
    assert_eq!(
        counts
            .get("repo_sync_rrdp_failed_total")
            .and_then(|v| v.as_u64()),
        Some(1)
    );
    assert_eq!(
        counts
            .get("repo_sync_rsync_fallback_ok_total")
            .and_then(|v| v.as_u64()),
        Some(1)
    );
}
