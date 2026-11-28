use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use panda_rpki::ccr::CcrAccumulator;
use panda_rpki::model::roa::{IpPrefix, RoaAfi};
use panda_rpki::output::audit::AuditObjectResult;
use panda_rpki::output::report::WarningCategory;
use panda_rpki::repository::fetch::rsync::{
    RsyncFetchError, RsyncFetchResult, RsyncFetcher, normalize_rsync_base_uri,
};
use panda_rpki::repository::storage::RocksStore;
use panda_rpki::repository::sync::rrdp::Fetcher;
use panda_rpki::scheduler::config::{ParallelPhase1Config, ParallelPhase2Config};
use panda_rpki::scheduler::repo_runtime::Phase1RepoSyncRuntime;
use panda_rpki::scheduler::repo_worker::{
    LiveRepoTransportExecutor, RepoTransportWorkerPool, RepoWorkerPoolConfig,
};
use panda_rpki::scheduler::run_coordinator::GlobalRunCoordinator;
use panda_rpki::scheduler::types::{TalInputSpec, TalSource};
use panda_rpki::ta_constraints::TaConstraintsByTal;
use panda_rpki::validation::from_tal::discover_root_ca_instance_from_tal_and_ta_der_with_strict_name;
use panda_rpki::validation::objects::ParallelRoaWorkerPool;
use panda_rpki::validation::policy::{Policy, ResourceValidationMode, SyncPreference};
use panda_rpki::validation::run_tree_from_tal::root_handle_from_trust_anchor;
use panda_rpki::validation::tree::{
    TreeRunAuditOutput, TreeRunConfig, run_tree_serial_audit_multi_root,
};
use panda_rpki::validation::tree_parallel::run_tree_parallel_phase2_audit_multi_root;
use panda_rpki::validation::tree_runner::Rpkiv1PublicationPointRunner;
use serde_json::Value;
use tempfile::TempDir;
use time::OffsetDateTime;
use url::Url;

const RSYNC_MODULE_PREFIX: &str = "rsync://127.0.0.1:873/custom/";

#[derive(Clone)]
struct NoopHttpFetcher;

impl Fetcher for NoopHttpFetcher {
    fn fetch(&self, uri: &str) -> Result<Vec<u8>, String> {
        Err(format!("offline HTTP fetch disabled for {uri}"))
    }
}

#[derive(Clone)]
struct RecordingLocalRsyncFetcher {
    repo_root: PathBuf,
    requests: Arc<Mutex<Vec<String>>>,
}

impl RecordingLocalRsyncFetcher {
    fn new(repo_root: PathBuf) -> Self {
        Self {
            repo_root,
            requests: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn take_requests(&self) -> Vec<String> {
        std::mem::take(&mut *self.requests.lock().expect("lock rsync requests"))
    }
}

impl RsyncFetcher for RecordingLocalRsyncFetcher {
    fn fetch_objects(&self, rsync_base_uri: &str) -> RsyncFetchResult<Vec<(String, Vec<u8>)>> {
        let base = normalize_rsync_base_uri(rsync_base_uri);
        self.requests
            .lock()
            .expect("lock rsync requests")
            .push(base.clone());
        let rel = base
            .strip_prefix(RSYNC_MODULE_PREFIX)
            .ok_or_else(|| RsyncFetchError::Fetch(format!("unexpected rsync base URI: {base}")))?;
        let dir = self.repo_root.join(rel);
        if !dir.exists() {
            return Err(RsyncFetchError::Fetch(format!(
                "missing fixture directory: {}",
                dir.display()
            )));
        }
        let mut out = Vec::new();
        collect_dir(&dir, &base, &mut out).map_err(RsyncFetchError::Fetch)?;
        Ok(out)
    }
}

fn collect_dir(dir: &Path, base_uri: &str, out: &mut Vec<(String, Vec<u8>)>) -> Result<(), String> {
    let mut entries = std::fs::read_dir(dir)
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let path = entry.path();
        let meta = entry.metadata().map_err(|e| e.to_string())?;
        if meta.is_dir() {
            let name = entry.file_name();
            let sub_uri = format!("{base_uri}{}/", name.to_string_lossy());
            collect_dir(&path, &sub_uri, out)?;
        } else if meta.is_file() {
            let name = entry.file_name();
            let uri = format!("{base_uri}{}", name.to_string_lossy());
            let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
            out.push((uri, bytes));
        }
    }
    Ok(())
}

fn format_ip_prefix(prefix: &IpPrefix) -> String {
    match prefix.afi {
        RoaAfi::Ipv4 => {
            let ip = Ipv4Addr::new(
                prefix.addr[0],
                prefix.addr[1],
                prefix.addr[2],
                prefix.addr[3],
            );
            format!("{ip}/{}", prefix.prefix_len)
        }
        RoaAfi::Ipv6 => {
            let ip = Ipv6Addr::from(prefix.addr);
            format!("{ip}/{}", prefix.prefix_len)
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TreeMode {
    Serial,
    ParallelInline,
    ParallelStaged,
}

const ALL_MODES: [TreeMode; 3] = [
    TreeMode::Serial,
    TreeMode::ParallelInline,
    TreeMode::ParallelStaged,
];

#[derive(Clone)]
struct AnchorFixture {
    id: String,
    tal_path: PathBuf,
    ta_path: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct NormalizedRun {
    vrps: BTreeSet<(u32, String, u16)>,
    aspas: BTreeSet<(u32, Vec<u32>)>,
    router_keys: BTreeSet<(u32, String)>,
    ccr_mft_hash: Vec<u8>,
    ccr_vrp_hash: Vec<u8>,
    ccr_vap_hash: Vec<u8>,
    ccr_rk_hash: Vec<u8>,
    ccr_subordinate_skis: BTreeMap<Vec<u8>, Vec<Vec<u8>>>,
    security_warnings: Vec<String>,
    failed_fetch_cached_count: usize,
    instances_processed: usize,
}

fn validation_time() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_780_272_000).expect("2026-06-01T00:00:00Z")
}

fn run_in_process(
    mode: TreeMode,
    store: Arc<RocksStore>,
    repo_root: &Path,
    anchors: &[AnchorFixture],
    explicit_constraints: &[String],
) -> (NormalizedRun, Vec<String>, TreeRunAuditOutput) {
    run_in_process_with_budget(mode, store, repo_root, anchors, explicit_constraints, None)
}

fn run_in_process_with_budget(
    mode: TreeMode,
    store: Arc<RocksStore>,
    repo_root: &Path,
    anchors: &[AnchorFixture],
    explicit_constraints: &[String],
    max_instances: Option<usize>,
) -> (NormalizedRun, Vec<String>, TreeRunAuditOutput) {
    let mut policy = Policy {
        sync_preference: SyncPreference::RsyncOnly,
        resource_validation_mode: ResourceValidationMode::Rfc6487,
        ..Policy::default()
    };
    policy.strict.name = true;
    policy.strict.cms_der = true;
    policy.strict.signed_attrs = true;

    let mut tal_inputs = Vec::new();
    let mut trust_anchors = Vec::new();
    let mut root_handles = Vec::new();
    for anchor in anchors {
        let tal_bytes = std::fs::read(&anchor.tal_path).expect("read TAL");
        let ta_der = std::fs::read(&anchor.ta_path).expect("read TA DER");
        let resolved_uri = String::from_utf8_lossy(&tal_bytes)
            .lines()
            .find(|line| line.starts_with("rsync://"))
            .map(|line| Url::parse(line.trim()).expect("parse TAL URI"));
        let discovery = discover_root_ca_instance_from_tal_and_ta_der_with_strict_name(
            &tal_bytes,
            &ta_der,
            resolved_uri.as_ref(),
        )
        .expect("discover root CA");
        let root_handle = root_handle_from_trust_anchor(
            &discovery.trust_anchor,
            anchor.id.clone(),
            None,
            &discovery.ca_instance,
        );
        tal_inputs.push(TalInputSpec {
            tal_id: anchor.id.clone(),
            rir_id: anchor.id.clone(),
            source: TalSource::FilePathWithTa {
                tal_path: anchor.tal_path.clone(),
                ta_path: anchor.ta_path.clone(),
            },
        });
        trust_anchors.push(discovery.trust_anchor);
        root_handles.push(root_handle);
    }

    policy.ta_constraints =
        TaConstraintsByTal::load_for_tals(&tal_inputs, explicit_constraints).expect("constraints");

    let http_fetcher = NoopHttpFetcher;
    let rsync_fetcher = RecordingLocalRsyncFetcher::new(repo_root.to_path_buf());
    let config = TreeRunConfig {
        build_ccr_accumulator: true,
        max_instances,
        ..Default::default()
    };

    let (repo_runtime, phase2_config, roa_pool) = match mode {
        TreeMode::Serial => (None, None, None),
        TreeMode::ParallelInline | TreeMode::ParallelStaged => {
            let phase1 = ParallelPhase1Config {
                max_repo_sync_workers_global: 2,
                ..Default::default()
            };
            let phase2 = ParallelPhase2Config {
                object_workers: 2,
                stage_workers: if mode == TreeMode::ParallelStaged {
                    2
                } else {
                    0
                },
                ..Default::default()
            };
            let coordinator = GlobalRunCoordinator::new(phase1.clone(), tal_inputs);
            let current_repo_index = coordinator.current_repo_index_handle();
            let rsync_arc = Arc::new(rsync_fetcher.clone());
            let executor = LiveRepoTransportExecutor::new(
                Arc::clone(&store),
                current_repo_index,
                Arc::new(http_fetcher.clone()),
                Arc::clone(&rsync_arc),
                None,
                None,
            );
            let pool = RepoTransportWorkerPool::new(RepoWorkerPoolConfig::from(&phase1), executor)
                .expect("repo pool");
            let resolver_arc = Arc::clone(&rsync_arc);
            let resolver: Arc<dyn Fn(&str) -> String + Send + Sync> =
                Arc::new(move |base: &str| resolver_arc.dedup_key(base));
            type FailureKeyResolver = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;
            let failure_arc = Arc::clone(&rsync_arc);
            let failure_resolver: FailureKeyResolver =
                Arc::new(move |base: &str| failure_arc.failure_dedup_key(base));
            let runtime: Arc<dyn panda_rpki::scheduler::repo_runtime::RepoSyncRuntime> =
                Arc::new(Phase1RepoSyncRuntime::new_with_failure_scope(
                    coordinator,
                    pool,
                    resolver,
                    failure_resolver,
                    policy.sync_preference,
                ));
            let roa_pool = ParallelRoaWorkerPool::new(&phase2).expect("roa pool");
            (Some(runtime), Some(phase2), Some(roa_pool))
        }
    };

    let runner = Rpkiv1PublicationPointRunner {
        store: store.as_ref(),
        policy: &policy,
        http_fetcher: &http_fetcher,
        rsync_fetcher: &rsync_fetcher,
        validation_time: validation_time(),
        timing: None,
        download_log: None,
        current_repo_index: None,
        repo_sync_runtime: repo_runtime,
        parallel_phase2_config: phase2_config,
        parallel_roa_worker_pool: roa_pool,
        ccr_accumulator: Some(Mutex::new(CcrAccumulator::new(trust_anchors))),
    };

    let audit = match mode {
        TreeMode::Serial => run_tree_serial_audit_multi_root(root_handles, &runner, &config),
        TreeMode::ParallelInline | TreeMode::ParallelStaged => {
            run_tree_parallel_phase2_audit_multi_root(root_handles, &runner, &config)
        }
    }
    .expect("tree execution must succeed");

    let ccr = runner
        .ccr_accumulator
        .as_ref()
        .expect("ccr accumulator")
        .lock()
        .expect("lock ccr")
        .finish(
            validation_time(),
            &audit.tree.vrps,
            &audit.tree.aspas,
            &audit.tree.router_keys,
        )
        .expect("ccr finish");
    let mfts = ccr.mfts.expect("ccr manifest state");
    let ccr_vrp_hash = ccr.vrps.expect("ccr vrp state").hash;
    let ccr_vap_hash = ccr.vaps.expect("ccr vap state").hash;
    let ccr_rk_hash = ccr.rks.expect("ccr rk state").hash;
    let ccr_subordinate_skis = mfts
        .mis
        .iter()
        .map(|mi| (mi.hash.clone(), mi.subordinates.clone()))
        .collect::<BTreeMap<_, _>>();

    let vrps = audit
        .tree
        .vrps
        .iter()
        .map(|v| (v.asn, format_ip_prefix(&v.prefix), v.max_length))
        .collect::<BTreeSet<_>>();
    let aspas = audit
        .tree
        .aspas
        .iter()
        .map(|a| (a.customer_as_id, a.provider_as_ids.clone()))
        .collect::<BTreeSet<_>>();
    let router_keys = audit
        .tree
        .router_keys
        .iter()
        .map(|rk| (rk.as_id, hex::encode(&rk.ski)))
        .collect::<BTreeSet<_>>();
    let mut security_warnings = audit
        .tree
        .warnings
        .iter()
        .filter(|w| w.category == WarningCategory::SecurityPolicy)
        .map(|w| {
            assert!(
                w.rfc_refs.iter().any(|r| r.0 == "RFC 6487 §7.2"),
                "expected RFC 6487 §7.2 ref on SecurityPolicy warning: {w:?}"
            );
            w.message.clone()
        })
        .collect::<Vec<_>>();
    security_warnings.sort();
    let failed_fetch_cached_count = audit
        .publication_points
        .iter()
        .filter(|pp| pp.source == "failed_fetch_cached")
        .count();
    let normalized = NormalizedRun {
        vrps,
        aspas,
        router_keys,
        ccr_mft_hash: mfts.hash,
        ccr_vrp_hash,
        ccr_vap_hash,
        ccr_rk_hash,
        ccr_subordinate_skis,
        security_warnings,
        failed_fetch_cached_count,
        instances_processed: audit.tree.instances_processed,
    };
    (normalized, rsync_fetcher.take_requests(), audit)
}

fn generate_fixtures(dir: &Path) -> Value {
    let status = Command::new("python3")
        .arg("tests/support/test_manifest_multipath_traversal.py")
        .arg("--generate-fixtures")
        .arg(dir)
        .status()
        .expect("generate multipath fixtures");
    assert!(status.success(), "fixture generation failed: {status}");
    let raw = std::fs::read_to_string(dir.join("scenarios.json")).expect("read scenarios.json");
    serde_json::from_str(&raw).expect("parse scenarios.json")
}

fn single_anchor(sc: &Value) -> Vec<AnchorFixture> {
    vec![AnchorFixture {
        id: "custom".to_string(),
        tal_path: PathBuf::from(sc["tal"].as_str().expect("tal")),
        ta_path: PathBuf::from(sc["ta"].as_str().expect("ta")),
    }]
}

#[test]
fn in_process_serial_and_parallel_multipath_matrix_p01_to_p08() {
    let temp = TempDir::new().expect("tempdir");
    let fixtures_dir = temp.path().join("fixtures");
    let scenarios = generate_fixtures(&fixtures_dir);

    let expected_vrps: BTreeSet<(u32, String, u16)> = [
        (64496, "203.0.113.0/24".to_string(), 24),
        (64496, "203.0.113.128/25".to_string(), 25),
    ]
    .into_iter()
    .collect();
    let expected_aspas: BTreeSet<(u32, Vec<u32>)> =
        [(64496, vec![64497, 64498])].into_iter().collect();

    // Baseline (clean tree without alternate branch) across serial & parallel.
    let baseline_sc = &scenarios["baseline"];
    let baseline_anchors = single_anchor(baseline_sc);
    let baseline_repo = Path::new(baseline_sc["repo"].as_str().expect("repo"));
    let baseline_runs = ALL_MODES
        .iter()
        .map(|&mode| {
            let db = TempDir::new().expect("db");
            let store = Arc::new(RocksStore::open(db.path()).expect("open store"));
            run_in_process(mode, store, baseline_repo, &baseline_anchors, &[]).0
        })
        .collect::<Vec<_>>();
    for run in &baseline_runs {
        assert_eq!(run.vrps, expected_vrps);
        assert_eq!(run.aspas, expected_aspas);
        assert_eq!(run.router_keys.len(), 1);
        assert_eq!(run.ccr_mft_hash, baseline_runs[0].ccr_mft_hash);
    }

    // A strictly rejected manifest can still have valid certificates at discovery time.
    {
        let sc = &scenarios["strict_name_drop"];
        let anchors = single_anchor(sc);
        let repo = Path::new(sc["repo"].as_str().expect("repo"));
        let mut results = Vec::new();
        for mode in ALL_MODES {
            let db = TempDir::new().expect("db");
            let store = Arc::new(RocksStore::open(db.path()).expect("open strict name store"));
            let (run, _, audit) = run_in_process(mode, store, repo, &anchors, &[]);
            let target = audit
                .publication_points
                .iter()
                .find(|pp| pp.manifest_rsync_uri.ends_with("/target/target.mft"))
                .expect("target publication point");
            assert!(
                target.warnings.iter().any(|w| {
                    w.message
                        .contains("dropping publication point: manifest decode failed")
                        && w.message.contains("PrintableString")
                }),
                "{mode:?} did not drop the target for its manifest EE name"
            );
            for name in ["/router.cer", "/grandchild.cer"] {
                assert!(
                    target.objects.iter().any(|entry| {
                        entry.rsync_uri.ends_with(name) && entry.result == AuditObjectResult::Ok
                    }),
                    "{mode:?} discovery did not validate {name}"
                );
            }
            assert!(
                !audit.publication_points.iter().any(|pp| {
                    pp.manifest_rsync_uri
                        .ends_with("/grandchild/grandchild.mft")
                }),
                "{mode:?} traversed a child of the dropped point"
            );
            assert_eq!(audit.tree.instances_failed, 0, "{mode:?}");
            assert!(run.router_keys.is_empty(), "{mode:?}");
            assert!(run.vrps.is_empty(), "{mode:?}");
            assert!(run.aspas.is_empty(), "{mode:?}");
            results.push(run);
        }
        for run in &results[1..] {
            assert_eq!(run, &results[0]);
        }
    }

    // P01 (Scenario A, conflict branch first) & P02 (Scenario A, primary first).
    let mut p01_p02_results = Vec::new();
    for key in ["p01_alt_first", "p02_primary_first"] {
        let sc = &scenarios[key];
        let anchors = single_anchor(sc);
        let repo = Path::new(sc["repo"].as_str().expect("repo"));
        let grandchild_ski = hex::decode(sc["grandchild_ski_hex"].as_str().expect("ski")).unwrap();
        for mode in ALL_MODES {
            let db = TempDir::new().expect("db");
            let store = Arc::new(RocksStore::open(db.path()).expect("open store"));
            let (run, _, _) = run_in_process(mode, store, repo, &anchors, &[]);
            assert_eq!(run.vrps, expected_vrps, "{key} {mode:?}");
            assert_eq!(run.aspas, expected_aspas, "{key} {mode:?}");
            assert_eq!(
                run.router_keys, baseline_runs[0].router_keys,
                "{key} {mode:?}"
            );
            assert_eq!(
                run.ccr_vrp_hash, baseline_runs[0].ccr_vrp_hash,
                "{key} {mode:?}"
            );
            assert_eq!(
                run.ccr_vap_hash, baseline_runs[0].ccr_vap_hash,
                "{key} {mode:?}"
            );
            assert_eq!(
                run.ccr_rk_hash, baseline_runs[0].ccr_rk_hash,
                "{key} {mode:?}"
            );
            assert!(
                run.ccr_subordinate_skis
                    .values()
                    .any(|skis| skis.contains(&grandchild_ski)),
                "{key} {mode:?} missing grandchild SKI in CCR"
            );
            p01_p02_results.push(run);
        }
    }
    for run in &p01_p02_results {
        assert_eq!(run.vrps, p01_p02_results[0].vrps);
        assert_eq!(run.aspas, p01_p02_results[0].aspas);
        assert_eq!(run.router_keys, p01_p02_results[0].router_keys);
    }

    // P03 (Scenario B, Fresh non-overlapping conflict branch) & P04 (cross-restart failed-fetch recovery).
    for key in ["p03_alt_first", "p03_primary_first"] {
        let sc = &scenarios[key];
        let anchors = single_anchor(sc);
        let repo = Path::new(sc["repo"].as_str().expect("repo"));
        let grandchild_ski = hex::decode(sc["grandchild_ski_hex"].as_str().expect("ski")).unwrap();
        let fault_dir = temp.path().join(format!("fault-{key}"));
        copy_dir_all(repo, &fault_dir);
        std::fs::write(fault_dir.join("target/target.mft"), b"corrupted manifest").unwrap();

        let mut round1_ccr_hashes = Vec::new();
        for mode in ALL_MODES {
            let db = TempDir::new().expect("db");
            let r1 = {
                let store = Arc::new(RocksStore::open(db.path()).expect("open store r1"));
                let (run, _, _) = run_in_process(mode, store, repo, &anchors, &[]);
                assert_eq!(run.vrps, expected_vrps, "P03 {key} {mode:?}");
                assert_eq!(run.aspas, expected_aspas, "P03 {key} {mode:?}");
                assert_eq!(
                    run.router_keys, baseline_runs[0].router_keys,
                    "P03 {key} {mode:?}"
                );
                assert_eq!(
                    run.ccr_vrp_hash, baseline_runs[0].ccr_vrp_hash,
                    "P03 {key} {mode:?}"
                );
                assert_eq!(
                    run.ccr_vap_hash, baseline_runs[0].ccr_vap_hash,
                    "P03 {key} {mode:?}"
                );
                assert_eq!(
                    run.ccr_rk_hash, baseline_runs[0].ccr_rk_hash,
                    "P03 {key} {mode:?}"
                );
                assert!(
                    run.ccr_subordinate_skis
                        .values()
                        .any(|skis| skis.contains(&grandchild_ski)),
                    "P03 {key} {mode:?} lost grandchild SKI in CCR"
                );
                round1_ccr_hashes.push(run.ccr_mft_hash.clone());
                run
            };

            let store = Arc::new(RocksStore::open(db.path()).expect("open store r2"));
            let (r2, _, _) = run_in_process(mode, store, &fault_dir, &anchors, &[]);
            assert_eq!(r2.vrps, r1.vrps, "P04 {key} {mode:?}");
            assert_eq!(r2.aspas, r1.aspas, "P04 {key} {mode:?}");
            assert_eq!(r2.router_keys, r1.router_keys, "P04 {key} {mode:?}");
            assert!(
                r2.failed_fetch_cached_count >= 1,
                "P04 {key} {mode:?} expected failed_fetch_cached hit"
            );
        }
        assert!(
            round1_ccr_hashes.windows(2).all(|w| w[0] == w[1]),
            "P03 {key} CCR hash diverged across serial/parallel modes"
        );
    }

    // P05: CachedDer (zero network) + InlineDer Fresh (v2 content) coexistence.
    {
        let sc = &scenarios["p05_cached_fresh"];
        let anchors = single_anchor(sc);
        let r1_repo = Path::new(sc["repo_round1"].as_str().expect("r1"));
        let r2_repo = Path::new(sc["repo_round2"].as_str().expect("r2"));
        for mode in ALL_MODES {
            let db = TempDir::new().expect("db");
            {
                let store = Arc::new(RocksStore::open(db.path()).expect("open p05 r1"));
                let (r1, _, _) = run_in_process(mode, store, r1_repo, &anchors, &[]);
                assert!(r1.vrps.contains(&(64496, "203.0.113.0/24".to_string(), 24)));
                assert!(r1.vrps.contains(&(64496, "203.0.114.0/24".to_string(), 24)));
            }
            let store = Arc::new(RocksStore::open(db.path()).expect("open p05 r2"));
            let (r2, reqs, _) = run_in_process(mode, store, r2_repo, &anchors, &[]);
            assert!(
                !reqs.iter().any(|uri| uri.contains("cached_only")),
                "P05 {mode:?} CachedDer unexpectedly issued network fetch: {reqs:?}"
            );
            assert!(
                r2.vrps.contains(&(64496, "203.0.114.0/24".to_string(), 24)),
                "P05 {mode:?} lost CachedDer VRP: {:?}",
                r2.vrps
            );
            assert!(
                r2.vrps
                    .contains(&(64496, "203.0.113.128/25".to_string(), 25)),
                "P05 {mode:?} CachedDer blocked Fresh v2 VRP: {:?}",
                r2.vrps
            );
        }
    }

    // P06: Real-signed cycles + healthy sibling preservation.
    {
        let sc = &scenarios["p06_cycles"];
        let anchors = single_anchor(sc);
        let repo = Path::new(sc["repo"].as_str().expect("repo"));
        let mut results = Vec::new();
        for mode in ALL_MODES {
            let db = TempDir::new().expect("db");
            let store = Arc::new(RocksStore::open(db.path()).expect("open p06"));
            let (run, _, _) = run_in_process(mode, store, repo, &anchors, &[]);
            assert!(
                run.vrps
                    .contains(&(64500, "198.51.100.0/24".to_string(), 24)),
                "P06 {mode:?} lost healthy sibling VRP"
            );
            assert!(
                run.vrps
                    .contains(&(64496, "203.0.113.128/25".to_string(), 25)),
                "P06 {mode:?} lost CA_A VRP"
            );
            assert_eq!(run.aspas, [(64500, vec![64501])].into_iter().collect());
            assert!(
                run.security_warnings
                    .iter()
                    .any(|m| m.contains("ancestor manifest URI repeated")),
                "P06 {mode:?} missing cycle SecurityPolicy warning: {:?}",
                run.security_warnings
            );
            results.push(run);
        }
        for run in &results[1..] {
            assert_eq!(run.vrps, results[0].vrps);
            assert_eq!(run.aspas, results[0].aspas);
            assert_eq!(run.ccr_mft_hash, results[0].ccr_mft_hash);
            assert_eq!(run.security_warnings, results[0].security_warnings);
        }

        // The fourth start is CA_B. It discovers the back-edges after the
        // budget is exhausted, so they must never reach the admission guard.
        for (mode, unrestricted) in ALL_MODES.into_iter().zip(results) {
            let db = TempDir::new().expect("db");
            let store = Arc::new(RocksStore::open(db.path()).expect("open capped p06"));
            let (run, _, audit) =
                run_in_process_with_budget(mode, store, repo, &anchors, &[], Some(4));
            assert_eq!(run.instances_processed, 4, "{mode:?}");
            assert_eq!(audit.tree.instances_failed, 0, "{mode:?}");
            assert!(
                run.security_warnings.is_empty(),
                "{mode:?}: {:?}",
                run.security_warnings
            );
            assert_eq!(
                run,
                NormalizedRun {
                    security_warnings: Vec::new(),
                    ..unrestricted
                },
                "{mode:?}"
            );
        }
    }

    // P07a: 12-level inherit resource-splitting diamond DAG.
    {
        let sc = &scenarios["p07_diamond"];
        let anchors = single_anchor(sc);
        let repo = Path::new(sc["repo"].as_str().expect("repo"));
        let mut results = Vec::new();
        for mode in ALL_MODES {
            let db = TempDir::new().expect("db");
            let store = Arc::new(RocksStore::open(db.path()).expect("open p07d"));
            let started = Instant::now();
            let (run, _, _) = run_in_process(mode, store, repo, &anchors, &[]);
            assert!(
                started.elapsed().as_secs() < 15,
                "P07a {mode:?} took too long: {:?}",
                started.elapsed()
            );
            assert_eq!(
                run.vrps,
                [(64500, "198.51.100.0/24".to_string(), 24)]
                    .into_iter()
                    .collect()
            );
            assert!(
                run.security_warnings
                    .iter()
                    .any(|m| m.contains("resource variant limit (8) reached")),
                "P07a {mode:?} missing variant limit warning: {:?}",
                run.security_warnings
            );
            results.push(run);
        }
        for run in &results[1..] {
            assert_eq!(run.vrps, results[0].vrps);
            assert_eq!(run.security_warnings, results[0].security_warnings);
        }
    }

    // P07b: Single-parent 30-child fanout cap + independent healthy parent.
    {
        let sc = &scenarios["p07_fanout"];
        let anchors = single_anchor(sc);
        let repo = Path::new(sc["repo"].as_str().expect("repo"));
        let mut results = Vec::new();
        for mode in ALL_MODES {
            let db = TempDir::new().expect("db");
            let store = Arc::new(RocksStore::open(db.path()).expect("open p07f"));
            let (run, _, _) = run_in_process(mode, store, repo, &anchors, &[]);
            assert_eq!(
                run.vrps,
                [(64500, "198.51.100.0/24".to_string(), 24)]
                    .into_iter()
                    .collect(),
                "P07b {mode:?} lost healthy parent VRP"
            );
            assert!(
                run.security_warnings.iter().any(|m| {
                    m.contains("CA child fanout limit (16)") && m.contains("skipped 14 children")
                }),
                "P07b {mode:?} missing fanout cap warning: {:?}",
                run.security_warnings
            );
            assert_eq!(run.instances_processed, 20, "P07b {mode:?}");
            results.push(run);
        }
        for run in &results[1..] {
            assert_eq!(run.vrps, results[0].vrps);
            assert_eq!(run.security_warnings, results[0].security_warnings);
            assert_eq!(run.instances_processed, results[0].instances_processed);
        }
    }

    // P08a: Dual-root depth==0 shared manifest URI with per-TAL constraints.
    {
        let sc = &scenarios["p08_cross_ta"]["dual_root"];
        let repo = Path::new(sc["repo"].as_str().expect("repo"));
        let anchors = vec![
            AnchorFixture {
                id: "tal_alpha".to_string(),
                tal_path: PathBuf::from(sc["tal_alpha"].as_str().expect("tal_alpha")),
                ta_path: PathBuf::from(sc["ta"].as_str().expect("ta")),
            },
            AnchorFixture {
                id: "tal_beta".to_string(),
                tal_path: PathBuf::from(sc["tal_beta"].as_str().expect("tal_beta")),
                ta_path: PathBuf::from(sc["ta"].as_str().expect("ta")),
            },
        ];
        let mut results = Vec::new();
        for mode in ALL_MODES {
            let db = TempDir::new().expect("db");
            let store = Arc::new(RocksStore::open(db.path()).expect("open p08a"));
            let (run, _, audit) = run_in_process(mode, store, repo, &anchors, &[]);
            assert_eq!(
                audit.publication_points.len(),
                2,
                "P08a {mode:?} both roots must run"
            );
            assert_eq!(
                run.vrps,
                [(64496, "203.0.113.0/24".to_string(), 24)]
                    .into_iter()
                    .collect(),
                "P08a {mode:?} tal_beta must succeed while tal_alpha is constrained"
            );
            results.push(run);
        }
        for run in &results[1..] {
            assert_eq!(run.vrps, results[0].vrps);
            assert_eq!(run.ccr_mft_hash, results[0].ccr_mft_hash);
        }
    }

    // P08b: Cross-TA subordinate shared manifest URI.
    {
        let sc = &scenarios["p08_cross_ta"]["shared_child"];
        let repo = Path::new(sc["repo"].as_str().expect("repo"));
        let anchors = vec![
            AnchorFixture {
                id: "tal_one".to_string(),
                tal_path: PathBuf::from(sc["tal_one"].as_str().expect("tal_one")),
                ta_path: PathBuf::from(sc["ta_one"].as_str().expect("ta_one")),
            },
            AnchorFixture {
                id: "tal_two".to_string(),
                tal_path: PathBuf::from(sc["tal_two"].as_str().expect("tal_two")),
                ta_path: PathBuf::from(sc["ta_two"].as_str().expect("ta_two")),
            },
        ];
        let expected_p08b: BTreeSet<(u32, String, u16)> = [
            (64496, "203.0.113.0/24".to_string(), 24),
            (64500, "198.51.100.0/24".to_string(), 24),
        ]
        .into_iter()
        .collect();
        let mut results = Vec::new();
        for mode in ALL_MODES {
            let db = TempDir::new().expect("db");
            let store = Arc::new(RocksStore::open(db.path()).expect("open p08b"));
            let (run, _, audit) = run_in_process(mode, store, repo, &anchors, &[]);
            assert_eq!(audit.publication_points.len(), 4, "P08b {mode:?}");
            assert_eq!(run.vrps, expected_p08b, "P08b {mode:?}");
            results.push(run);
        }
        for run in &results[1..] {
            assert_eq!(run.vrps, results[0].vrps);
            assert_eq!(run.ccr_mft_hash, results[0].ccr_mft_hash);
        }
    }
}

#[test]
fn real_cli_rrdp_and_rsync_multipath_traversal_p01_to_p08() {
    let status = Command::new("python3")
        .arg("tests/support/test_manifest_multipath_traversal.py")
        .arg(env!("CARGO_BIN_EXE_panda-rpki"))
        .status()
        .expect("start multipath traversal CLI E2E driver");
    assert!(
        status.success(),
        "multipath traversal CLI E2E failed: {status}"
    );
}

fn copy_dir_all(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).expect("create dst dir");
    for entry in std::fs::read_dir(src).expect("read src dir") {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        let target = dst.join(entry.file_name());
        if path.is_dir() {
            copy_dir_all(&path, &target);
        } else {
            std::fs::copy(&path, &target).expect("copy file");
        }
    }
}
