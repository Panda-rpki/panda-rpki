// Repository worker and transport executor tests.

use base64::Engine;
use sha2::Digest;
use std::collections::HashMap;
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::time::Duration;

use super::{
    LiveRepoSyncExecutor, LiveRrdpTransportExecutor, LiveRsyncTransportExecutor, RepoSyncExecutor,
    RepoTransportExecutor, RepoTransportWorkerPool, RepoWorkerPool, RepoWorkerPoolConfig,
};
use crate::output::report::Warning;
use crate::repository::current_repo_index::CurrentRepoIndex;
use crate::repository::fetch::rsync::{
    LocalDirRsyncFetcher, RsyncFetchError, RsyncFetchResult, RsyncFetcher,
};
use crate::repository::storage::RocksStore;
use crate::repository::sync::rrdp::Fetcher;
use crate::scheduler::config::ParallelPhase1Config;
use crate::scheduler::types::{
    RepoDedupKey, RepoIdentity, RepoKey, RepoRequester, RepoSyncResultEnvelope, RepoSyncResultKind,
    RepoSyncResultRef, RepoSyncTask, RepoTransportMode, RepoTransportResultEnvelope,
    RepoTransportResultKind, RepoTransportTask,
};
use crate::validation::policy::SyncPreference;

fn sample_task(name: &str) -> RepoSyncTask {
    RepoSyncTask {
        repo_key: RepoKey::new(format!("rsync://example.test/{name}/"), None),
        validation_time: time::OffsetDateTime::UNIX_EPOCH,
        sync_preference: SyncPreference::RrdpThenRsync,
        tal_id: "arin".to_string(),
        rir_id: "arin".to_string(),
        priority: 0,
        requesters: vec![RepoRequester {
            tal_id: "arin".to_string(),
            rir_id: "arin".to_string(),
            parent_node_id: None,
            ca_instance_handle_id: format!("node:{name}"),
            publication_point_rsync_uri: format!("rsync://example.test/{name}/"),
            manifest_rsync_uri: format!("rsync://example.test/{name}/root.mft"),
        }],
    }
}

fn sample_rrdp_transport_task(notification_uri: &str, rsync_base_uri: &str) -> RepoTransportTask {
    RepoTransportTask {
        dedup_key: RepoDedupKey::RrdpNotify {
            notification_uri: notification_uri.to_string(),
        },
        rsync_failure_scope_uri: None,
        repo_identity: RepoIdentity::new(Some(notification_uri.to_string()), rsync_base_uri),
        mode: RepoTransportMode::Rrdp,
        retry_short_timeout: false,
        tal_id: "arin".to_string(),
        rir_id: "arin".to_string(),
        validation_time: time::OffsetDateTime::UNIX_EPOCH,
        priority: 0,
        requesters: vec![RepoRequester::with_tal_rir(
            "arin",
            "arin",
            format!("{rsync_base_uri}root.mft"),
            rsync_base_uri.to_string(),
            "node:rrdp",
        )],
    }
}

fn sample_rsync_transport_task(rsync_scope_uri: &str, rsync_base_uri: &str) -> RepoTransportTask {
    RepoTransportTask {
        dedup_key: RepoDedupKey::RsyncScope {
            rsync_scope_uri: rsync_scope_uri.to_string(),
        },
        rsync_failure_scope_uri: None,
        repo_identity: RepoIdentity::new(None, rsync_base_uri),
        mode: RepoTransportMode::Rsync,
        retry_short_timeout: false,
        tal_id: "arin".to_string(),
        rir_id: "arin".to_string(),
        validation_time: time::OffsetDateTime::UNIX_EPOCH,
        priority: 0,
        requesters: vec![RepoRequester::with_tal_rir(
            "arin",
            "arin",
            format!("{rsync_base_uri}root.mft"),
            rsync_base_uri.to_string(),
            "node:rsync",
        )],
    }
}

struct SuccessExecutor;

impl RepoSyncExecutor for SuccessExecutor {
    fn execute(&self, task: RepoSyncTask) -> RepoSyncResultEnvelope {
        RepoSyncResultEnvelope {
            repo_key: task.repo_key.clone(),
            tal_id: task.tal_id,
            rir_id: task.rir_id,
            result: RepoSyncResultKind::Success(RepoSyncResultRef {
                repo_key: task.repo_key,
                source: "rrdp".to_string(),
            }),
            phase: Some("rrdp_ok".to_string()),
            timing_ms: 12,
            warnings: Vec::new(),
        }
    }
}

struct FailureExecutor;

impl RepoSyncExecutor for FailureExecutor {
    fn execute(&self, task: RepoSyncTask) -> RepoSyncResultEnvelope {
        RepoSyncResultEnvelope {
            repo_key: task.repo_key,
            tal_id: task.tal_id,
            rir_id: task.rir_id,
            result: RepoSyncResultKind::Failed {
                detail: "timeout".to_string(),
            },
            phase: Some("repo_sync_failed".to_string()),
            timing_ms: 33,
            warnings: vec![Warning::new("timeout")],
        }
    }
}

struct BarrierExecutor {
    barrier: Arc<Barrier>,
    active: Arc<AtomicUsize>,
    peak: Arc<AtomicUsize>,
}

#[derive(Clone)]
struct PanicHttpFetcher;

impl Fetcher for PanicHttpFetcher {
    fn fetch(&self, _uri: &str) -> Result<Vec<u8>, String> {
        panic!("http fetch should not be used in this test")
    }
}

#[derive(Clone)]
struct ErrorHttpFetcher;

impl Fetcher for ErrorHttpFetcher {
    fn fetch(&self, uri: &str) -> Result<Vec<u8>, String> {
        Err(format!("fetch blocked for {uri}"))
    }
}

#[derive(Clone)]
struct FailingRsyncFetcher;

#[derive(Clone, Default)]
struct MockHttpFetcher {
    map: Arc<Mutex<HashMap<String, Vec<u8>>>>,
}

impl MockHttpFetcher {
    fn new() -> Self {
        Self::default()
    }

    fn insert(&self, uri: &str, bytes: Vec<u8>) {
        self.map
            .lock()
            .expect("http fixture lock")
            .insert(uri.to_string(), bytes);
    }
}

impl RsyncFetcher for FailingRsyncFetcher {
    fn fetch_objects(&self, _rsync_base_uri: &str) -> RsyncFetchResult<Vec<(String, Vec<u8>)>> {
        Err(RsyncFetchError::Fetch("boom".to_string()))
    }
}

impl Fetcher for MockHttpFetcher {
    fn fetch(&self, uri: &str) -> Result<Vec<u8>, String> {
        self.map
            .lock()
            .expect("http fixture lock")
            .get(uri)
            .cloned()
            .ok_or_else(|| format!("missing fixture for {uri}"))
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(sha2::Sha256::digest(bytes))
}

fn rrdp_notification_xml(session_id: &str, serial: u64, snapshot_uri: &str) -> String {
    let snapshot_body = rrdp_snapshot_xml(
        session_id,
        &[("rsync://example.test/repo/a.roa", b"a".as_ref())],
    );
    let snapshot_hash = sha256_hex(snapshot_body.as_bytes());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<notification xmlns="http://www.ripe.net/rpki/rrdp" version="1" session_id="{session_id}" serial="{serial}">
  <snapshot uri="{snapshot_uri}" hash="{snapshot_hash}"/>
</notification>"#
    )
}

fn rrdp_snapshot_xml(session_id: &str, objects: &[(&str, &[u8])]) -> String {
    let mut body = String::from(&format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<snapshot xmlns="http://www.ripe.net/rpki/rrdp" version="1" session_id="{session_id}" serial="1">
"#
    ));
    for (uri, bytes) in objects {
        body.push_str(&format!(
            "  <publish uri=\"{uri}\">{}</publish>\n",
            base64::engine::general_purpose::STANDARD.encode(bytes)
        ));
    }
    body.push_str("</snapshot>");
    body
}

impl RepoSyncExecutor for BarrierExecutor {
    fn execute(&self, task: RepoSyncTask) -> RepoSyncResultEnvelope {
        let now = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        loop {
            let peak = self.peak.load(Ordering::SeqCst);
            if now > peak {
                if self
                    .peak
                    .compare_exchange(peak, now, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
                {
                    break;
                }
            } else {
                break;
            }
        }
        self.barrier.wait();
        self.active.fetch_sub(1, Ordering::SeqCst);
        RepoSyncResultEnvelope {
            repo_key: task.repo_key.clone(),
            tal_id: task.tal_id,
            rir_id: task.rir_id,
            result: RepoSyncResultKind::Success(RepoSyncResultRef {
                repo_key: task.repo_key,
                source: "rsync".to_string(),
            }),
            phase: Some("rsync_only_ok".to_string()),
            timing_ms: 1,
            warnings: Vec::new(),
        }
    }
}

struct SuccessTransportExecutor;

impl RepoTransportExecutor for SuccessTransportExecutor {
    fn execute_transport(&self, task: RepoTransportTask) -> RepoTransportResultEnvelope {
        RepoTransportResultEnvelope {
            dedup_key: task.dedup_key,
            rsync_failure_scope_uri: task.rsync_failure_scope_uri,
            repo_identity: task.repo_identity,
            mode: task.mode,
            tal_id: task.tal_id,
            rir_id: task.rir_id,
            timing_ms: 5,
            result: RepoTransportResultKind::Success {
                source: match task.mode {
                    RepoTransportMode::Rrdp => "rrdp".to_string(),
                    RepoTransportMode::Rsync => "rsync".to_string(),
                },
                warnings: Vec::new(),
            },
        }
    }
}

#[test]
fn repo_worker_pool_config_uses_parallel_phase1_budget() {
    let cfg = ParallelPhase1Config {
        max_repo_sync_workers_global: 9,
        ..ParallelPhase1Config::default()
    };
    let pool_cfg = RepoWorkerPoolConfig::from(&cfg);
    assert_eq!(pool_cfg.max_workers, 9);
}

#[test]
fn repo_worker_pool_rejects_zero_workers() {
    let err = RepoWorkerPool::new(RepoWorkerPoolConfig { max_workers: 0 }, SuccessExecutor)
        .err()
        .expect("zero workers should fail");
    assert!(err.contains("at least one worker"));
}

#[test]
fn repo_worker_pool_processes_tasks_and_returns_results() {
    let pool = RepoWorkerPool::new(RepoWorkerPoolConfig { max_workers: 2 }, SuccessExecutor)
        .expect("pool");
    pool.submit(sample_task("a")).expect("submit task a");
    pool.submit(sample_task("b")).expect("submit task b");

    let results = [
        pool.recv_result_timeout(Duration::from_secs(1))
            .expect("recv result 1")
            .expect("result 1"),
        pool.recv_result_timeout(Duration::from_secs(1))
            .expect("recv result 2")
            .expect("result 2"),
    ];

    assert_eq!(results.len(), 2);
    assert!(
        results
            .iter()
            .all(|res| matches!(res.result, RepoSyncResultKind::Success(_)))
    );
}

#[test]
fn repo_worker_pool_returns_failure_envelopes() {
    let pool = RepoWorkerPool::new(RepoWorkerPoolConfig { max_workers: 1 }, FailureExecutor)
        .expect("pool");
    pool.submit(sample_task("fail")).expect("submit");
    let result = pool
        .recv_result_timeout(Duration::from_secs(1))
        .expect("recv")
        .expect("result");
    assert!(matches!(
        result.result,
        RepoSyncResultKind::Failed { ref detail } if detail == "timeout"
    ));
    assert_eq!(result.warnings, vec![Warning::new("timeout")]);
}

#[test]
fn repo_worker_pool_processes_work_in_parallel() {
    let barrier = Arc::new(Barrier::new(2));
    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let executor = BarrierExecutor {
        barrier: Arc::clone(&barrier),
        active: Arc::clone(&active),
        peak: Arc::clone(&peak),
    };
    let pool =
        RepoWorkerPool::new(RepoWorkerPoolConfig { max_workers: 2 }, executor).expect("pool");
    pool.submit(sample_task("a")).expect("submit a");
    pool.submit(sample_task("b")).expect("submit b");

    let _ = pool
        .recv_result_timeout(Duration::from_secs(1))
        .expect("recv 1")
        .expect("result 1");
    let _ = pool
        .recv_result_timeout(Duration::from_secs(1))
        .expect("recv 2")
        .expect("result 2");

    assert!(peak.load(Ordering::SeqCst) >= 2);
}

#[test]
fn repo_worker_pool_exposes_configured_worker_count() {
    let pool = RepoWorkerPool::new(RepoWorkerPoolConfig { max_workers: 3 }, SuccessExecutor)
        .expect("pool");
    assert_eq!(pool.worker_count(), 3);
}

#[test]
fn repo_transport_worker_pool_processes_transport_tasks() {
    let pool = RepoTransportWorkerPool::new(
        RepoWorkerPoolConfig { max_workers: 2 },
        SuccessTransportExecutor,
    )
    .expect("pool");
    pool.submit(sample_rrdp_transport_task(
        "https://example.test/notify.xml",
        "rsync://example.test/repo/",
    ))
    .expect("submit rrdp");
    pool.submit(sample_rsync_transport_task(
        "rsync://example.test/module/",
        "rsync://example.test/repo/",
    ))
    .expect("submit rsync");

    let first = pool
        .recv_result_timeout(Duration::from_secs(1))
        .expect("recv first")
        .expect("first result");
    let second = pool
        .recv_result_timeout(Duration::from_secs(1))
        .expect("recv second")
        .expect("second result");
    assert!(matches!(
        first.result,
        RepoTransportResultKind::Success { .. }
    ));
    assert!(matches!(
        second.result,
        RepoTransportResultKind::Success { .. }
    ));
}

#[test]
fn live_repo_sync_executor_runs_rsync_sync_and_updates_store() {
    let td = tempfile::tempdir().expect("tempdir");
    fs::create_dir_all(td.path().join("nested")).expect("mkdir");
    fs::write(td.path().join("a.roa"), b"a").expect("write a");
    fs::write(td.path().join("nested").join("b.cer"), b"b").expect("write b");

    let store_dir = tempfile::tempdir().expect("store tempdir");
    let store = Arc::new(RocksStore::open(store_dir.path()).expect("open store"));
    let executor = LiveRepoSyncExecutor::new(
        Arc::clone(&store),
        crate::validation::policy::Policy::default(),
        Arc::new(PanicHttpFetcher),
        Arc::new(LocalDirRsyncFetcher::new(td.path())),
        None,
        None,
    );

    let result = executor.execute(sample_task("repo"));
    assert!(matches!(result.result, RepoSyncResultKind::Success(_)));
    assert_eq!(result.tal_id, "arin");
    assert_eq!(result.rir_id, "arin");
    assert_eq!(result.warnings.len(), 0);

    let view = store
        .get_repository_view_entry("rsync://example.test/repo/a.roa")
        .expect("read view")
        .expect("entry exists");
    assert_eq!(view.rsync_uri, "rsync://example.test/repo/a.roa");
    assert!(view.current_hash.is_some());
}

#[test]
fn live_repo_sync_executor_returns_failure_when_rsync_fails() {
    let store_dir = tempfile::tempdir().expect("store tempdir");
    let store = Arc::new(RocksStore::open(store_dir.path()).expect("open store"));
    let executor = LiveRepoSyncExecutor::new(
        Arc::clone(&store),
        crate::validation::policy::Policy::default(),
        Arc::new(PanicHttpFetcher),
        Arc::new(FailingRsyncFetcher),
        None,
        None,
    );

    let result = executor.execute(sample_task("repo"));
    assert!(matches!(
        result.result,
        RepoSyncResultKind::Failed { ref detail } if detail.contains("rsync fallback failed")
    ));
    assert!(
        store
            .get_repository_view_entry("rsync://example.test/repo/a.roa")
            .expect("read view")
            .is_none()
    );
}

#[test]
fn live_rrdp_transport_executor_succeeds_on_valid_notification() {
    let td = tempfile::tempdir().expect("tempdir");
    let store = Arc::new(RocksStore::open(td.path()).expect("open store"));
    let http = MockHttpFetcher::new();
    let notify = "https://example.test/notification.xml";
    let snapshot = "https://example.test/snapshot.xml";
    let snapshot_bytes = rrdp_snapshot_xml(
        "123e4567-e89b-12d3-a456-426614174000",
        &[("rsync://example.test/repo/a.roa", b"a".as_ref())],
    );
    let notification_bytes =
        rrdp_notification_xml("123e4567-e89b-12d3-a456-426614174000", 1, snapshot);
    http.insert(notify, notification_bytes.into_bytes());
    http.insert(snapshot, snapshot_bytes.into_bytes());
    let current_repo_index = CurrentRepoIndex::shared();
    let executor = LiveRrdpTransportExecutor::new(
        Arc::clone(&store),
        current_repo_index.clone(),
        Arc::new(http),
        None,
        None,
    );
    let result = executor.execute_transport(sample_rrdp_transport_task(
        notify,
        "rsync://example.test/repo/",
    ));
    assert!(
        matches!(result.result, RepoTransportResultKind::Success { .. }),
        "{result:?}"
    );
    let index = current_repo_index.read().expect("index read lock");
    assert!(
        index
            .get_by_uri("rsync://example.test/repo/a.roa")
            .is_some()
    );
    assert_eq!(
        index.list_scope_uris(notify),
        vec!["rsync://example.test/repo/a.roa".to_string()]
    );
}

#[test]
fn live_rrdp_transport_executor_reports_failure_without_rsync_fallback() {
    let td = tempfile::tempdir().expect("tempdir");
    let store = Arc::new(RocksStore::open(td.path()).expect("open store"));
    let executor = LiveRrdpTransportExecutor::new(
        Arc::clone(&store),
        CurrentRepoIndex::shared(),
        Arc::new(ErrorHttpFetcher),
        None,
        None,
    );
    let result = executor.execute_transport(sample_rrdp_transport_task(
        "https://example.test/notification.xml",
        "rsync://example.test/repo/",
    ));
    assert!(matches!(
        result.result,
        RepoTransportResultKind::Failed { .. }
    ));
}

#[test]
fn live_rsync_transport_executor_succeeds_on_local_repo() {
    let td = tempfile::tempdir().expect("tempdir");
    fs::create_dir_all(td.path().join("nested")).expect("mkdir");
    fs::write(td.path().join("a.roa"), b"a").expect("write");
    fs::write(td.path().join("nested").join("b.cer"), b"b").expect("write");
    let store_dir = tempfile::tempdir().expect("store tempdir");
    let store = Arc::new(RocksStore::open(store_dir.path()).expect("open store"));
    let current_repo_index = CurrentRepoIndex::shared();
    let executor = LiveRsyncTransportExecutor::new(
        Arc::clone(&store),
        current_repo_index.clone(),
        Arc::new(LocalDirRsyncFetcher::new(td.path())),
        None,
        None,
    );
    let result = executor.execute_transport(sample_rsync_transport_task(
        "rsync://example.test/repo/",
        "rsync://example.test/repo/",
    ));
    assert!(matches!(
        result.result,
        RepoTransportResultKind::Success { .. }
    ));
    let index = current_repo_index.read().expect("index read lock");
    assert!(
        index
            .get_by_uri("rsync://example.test/repo/a.roa")
            .is_some()
    );
    assert!(
        index
            .get_by_uri("rsync://example.test/repo/nested/b.cer")
            .is_some()
    );
    assert_eq!(
        index.list_scope_uris("rsync://example.test/repo/"),
        vec![
            "rsync://example.test/repo/a.roa".to_string(),
            "rsync://example.test/repo/nested/b.cer".to_string()
        ]
    );
}

#[test]
fn live_rsync_transport_executor_reports_failure() {
    let store_dir = tempfile::tempdir().expect("store tempdir");
    let store = Arc::new(RocksStore::open(store_dir.path()).expect("open store"));
    let executor = LiveRsyncTransportExecutor::new(
        Arc::clone(&store),
        CurrentRepoIndex::shared(),
        Arc::new(FailingRsyncFetcher),
        None,
        None,
    );
    let result = executor.execute_transport(sample_rsync_transport_task(
        "rsync://example.test/module/",
        "rsync://example.test/repo/",
    ));
    assert!(matches!(
        result.result,
        RepoTransportResultKind::Failed { .. }
    ));
}
