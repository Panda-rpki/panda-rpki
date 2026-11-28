use super::*;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[test]
fn synthetic_snapshot_delta_restart_rollback_and_log_equivalence() {
    let tmp = tempfile::tempdir().unwrap();
    let fixture = tmp.path().join("fixture");
    let port = free_port();
    assert!(
        Command::new("python3")
            .args([
                "tests/support/generate_repository.py",
                "--rrdp-host",
                "127.0.0.1",
                "--rrdp-port",
                &port.to_string(),
                "--output"
            ])
            .arg(&fixture)
            .status()
            .unwrap()
            .success()
    );
    let active = tmp.path().join("active");
    std::os::unix::fs::symlink(fixture.join("cases/baseline-v1/http"), &active).unwrap();
    let mut server = ChildGuard(
        Command::new("python3")
            .arg("tests/support/serve_repository.py")
            .arg(&active)
            .arg(port.to_string())
            .arg(fixture.join("certs/rrdp-server.pem"))
            .arg(fixture.join("certs/rrdp-server.key"))
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let mut ready = String::new();
    BufReader::new(server.0.stdout.take().unwrap())
        .read_line(&mut ready)
        .unwrap();
    assert_eq!(ready.trim(), "ready");
    // Exercise the public serial tree with CCR disabled independently from
    // runtime's parallel coordinator, retaining history across real syncs.
    {
        struct NoRsync;
        impl crate::repository::fetch::rsync::RsyncFetcher for NoRsync {
            fn fetch_objects(
                &self,
                _: &str,
            ) -> crate::repository::fetch::rsync::RsyncFetchResult<Vec<(String, Vec<u8>)>>
            {
                Err(crate::repository::fetch::rsync::RsyncFetchError::Fetch(
                    "unexpected rsync fallback".into(),
                ))
            }
        }
        let discovery = crate::validation::from_tal::discover_root_ca_instance_from_tal_and_ta_der(
            &std::fs::read(fixture.join("tal/custom.tal")).unwrap(),
            &std::fs::read(fixture.join("ta/custom-ta.cer")).unwrap(),
            None,
        )
        .unwrap();
        let root = crate::validation::run_tree_from_tal::root_handle_from_trust_anchor(
            &discovery.trust_anchor,
            "serial-test".into(),
            None,
            &discovery.ca_instance,
        );
        let ca = crate::model::rc::ResourceCertificate::decode_der(
            &std::fs::read(fixture.join("cases/baseline-v1/repository/root/child.cer")).unwrap(),
        )
        .unwrap();
        let identity = crate::repository::storage::CaIdentity::from_spki(
            root.anchor_namespace,
            &ca.tbs.subject_public_key_info,
        );
        let http = crate::repository::fetch::http::BlockingHttpFetcher::new(
            crate::repository::fetch::http::HttpFetcherConfig {
                extra_root_certificates_pem: vec![
                    std::fs::read(fixture.join("certs/rrdp-ca.pem")).unwrap(),
                ],
                ..Default::default()
            },
        )
        .unwrap();
        let store = RocksStore::open(&tmp.path().join("serial-state")).unwrap();
        let policy = crate::validation::policy::Policy::default();
        let runner = crate::validation::tree_runner::Rpkiv1PublicationPointRunner {
            store: &store,
            policy: &policy,
            http_fetcher: &http,
            rsync_fetcher: &NoRsync,
            validation_time: time::OffsetDateTime::from_unix_timestamp(1788825600).unwrap(),
            timing: None,
            download_log: None,
            current_repo_index: None,
            repo_sync_runtime: None,
            parallel_phase2_config: None,
            parallel_roa_worker_pool: None,
            ccr_accumulator: None,
        };
        for _ in 0..2 {
            let tree = crate::validation::tree::run_tree_serial(
                root.clone(),
                &runner,
                &crate::validation::tree::TreeRunConfig {
                    build_ccr_accumulator: false,
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(tree.vrps.len(), 1);
            assert_eq!(tree.aspas.len(), 1);
            assert_eq!(
                store
                    .get_ca_manifest_history(&identity)
                    .unwrap()
                    .unwrap()
                    .generation,
                1
            );
        }
        let validation_time = time::OffsetDateTime::from_unix_timestamp(1788825600).unwrap();
        let single = crate::validation::from_tal::run_root_from_tal_url_once(
            &store,
            &policy,
            &format!("https://127.0.0.1:{port}/tal/custom.tal"),
            &http,
            &NoRsync,
            validation_time,
        )
        .unwrap();
        assert_eq!(
            single.run.publication_point_source,
            crate::validation::manifest::PublicationPointSource::Fresh
        );
        let uris = &discovery.ca_instance;
        let root_der = &discovery.trust_anchor.ta_certificate.raw_der;
        let direct = crate::validation::manifest::process_manifest_publication_point(
            &store,
            &root.anchor_namespace,
            &policy,
            &uris.manifest_rsync_uri,
            &uris.publication_point_rsync_uri,
            root_der,
            None,
            validation_time,
        )
        .unwrap();
        assert_eq!(
            direct.source,
            crate::validation::manifest::PublicationPointSource::Fresh
        );
        let fresh =
            crate::validation::manifest::process_manifest_publication_point_fresh_after_repo_sync(
                &store,
                &root.anchor_namespace,
                &uris.manifest_rsync_uri,
                &uris.publication_point_rsync_uri,
                root_der,
                None,
                validation_time,
                true,
                None,
            )
            .unwrap();
        assert_eq!(
            fresh.history_candidate.identity.anchor_namespace,
            root.anchor_namespace
        );
    }
    let db = tmp.path().join("state");
    let run = |name: &str, expected_vrps: u64, workers: usize, log: &str| {
        let out = tmp.path().join(name);
        std::fs::create_dir_all(&out).unwrap();
        crate::logging::configure(log, "json").unwrap();
        let input = TalInputSpec::from_file_path_with_ta(
            fixture.join("tal/custom.tal"),
            fixture.join("ta/custom-ta.cer"),
        );
        run_config(RunConfig {
            db_path: db.clone(),
            tal_inputs: vec![input],
            http_root_cert_paths: vec![fixture.join("certs/rrdp-ca.pem")],
            http_timeout_secs: 2,
            rsync_timeout_secs: 1,
            max_ca_depth: 64,
            validation_time: Some(time::OffsetDateTime::from_unix_timestamp(1788825600).unwrap()),
            summary_out_path: Some(out.join("summary.json")),
            ccr_out_path: Some(out.join("result.ccr")),
            vrps_csv_out_path: Some(out.join("vrps.csv")),
            vaps_csv_out_path: Some(out.join("vaps.csv")),
            report_json_path: Some(out.join("report.json")),
            analyze: true,
            analysis_out_path: Some(out.join("analysis")),
            parallel_phase2_config: ParallelPhase2Config {
                object_workers: workers,
                stage_workers: if workers > 1 { 2 } else { 0 },
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
        let summary: serde_json::Value =
            serde_json::from_slice(&std::fs::read(out.join("summary.json")).unwrap()).unwrap();
        assert_eq!(summary["vrps"], expected_vrps, "{summary}");
        let ccr = crate::ccr::decode_content_info(&std::fs::read(out.join("result.ccr")).unwrap())
            .unwrap();
        crate::ccr::verify_content_info(&ccr).unwrap();
        assert_eq!(
            crate::ccr::extract_vrp_rows(&ccr).unwrap().len(),
            expected_vrps as usize
        );
        (out, summary)
    };
    let (first, _) = run("snapshot", 1, 1, "info");
    let (second, _) = run("restart-off", 1, 8, "off");
    assert_eq!(
        std::fs::read(first.join("vrps.csv")).unwrap(),
        std::fs::read(second.join("vrps.csv")).unwrap()
    );
    let tal = crate::model::tal::Tal::decode_bytes(
        &std::fs::read(fixture.join("tal/custom.tal")).unwrap(),
    )
    .unwrap();
    let cert = crate::model::rc::ResourceCertificate::decode_der(
        &std::fs::read(fixture.join("cases/baseline-v1/repository/root/child.cer")).unwrap(),
    )
    .unwrap();
    let identity = crate::repository::storage::CaIdentity::from_spki(
        <sha2::Sha256 as sha2::Digest>::digest(&tal.subject_public_key_info_der).into(),
        &cert.tbs.subject_public_key_info,
    );
    let before = {
        let store = RocksStore::open(&db).unwrap();
        store
            .get_ca_manifest_history(&identity)
            .unwrap()
            .expect("runtime must persist freshness")
    };
    assert_eq!(before.manifest_number_be, vec![1]);
    std::fs::remove_file(&active).unwrap();
    std::os::unix::fs::symlink(fixture.join("cases/baseline-v2/http"), &active).unwrap();
    let (delta, _) = run("delta", 2, 8, "info");
    let stage: serde_json::Value =
        serde_json::from_slice(&std::fs::read(delta.join("stage-timing.json")).unwrap()).unwrap();
    assert!(
        stage["analysis_counts"]["rrdp_delta_ops_applied_total"]
            .as_u64()
            .unwrap_or(0)
            > 0,
        "delta transport was not applied"
    );
    let after = {
        let store = RocksStore::open(&db).unwrap();
        store.get_ca_manifest_history(&identity).unwrap().unwrap()
    };
    assert_eq!(after.manifest_number_be, vec![2]);
    // Use a fresh RRDP session to force fetching an older signed manifest.
    // The manifest guard must survive an otherwise legitimate transport reset.
    let rollback = tmp.path().join("rollback");
    std::fs::create_dir_all(rollback.join("rrdp")).unwrap();
    let old = fixture.join("cases/baseline-v1/http/rrdp");
    let snap = std::fs::read_to_string(old.join("snapshot.xml"))
        .unwrap()
        .replace(
            "11111111-2222-4333-8444-555555555555",
            "22222222-2222-4333-8444-555555555555",
        );
    let old_snap = std::fs::read(old.join("snapshot.xml")).unwrap();
    use sha2::Digest;
    let notification = std::fs::read_to_string(old.join("notification.xml"))
        .unwrap()
        .replace(
            "11111111-2222-4333-8444-555555555555",
            "22222222-2222-4333-8444-555555555555",
        )
        .replace(
            &hex::encode(sha2::Sha256::digest(&old_snap)),
            &hex::encode(sha2::Sha256::digest(snap.as_bytes())),
        );
    std::fs::write(rollback.join("rrdp/snapshot.xml"), snap).unwrap();
    std::fs::write(rollback.join("rrdp/notification.xml"), notification).unwrap();
    std::fs::remove_file(&active).unwrap();
    std::os::unix::fs::symlink(&rollback, &active).unwrap();
    let (rollback_out, rollback_summary) = run("rollback-rejected", 2, 8, "info");
    assert_eq!(rollback_summary["failed_fetch_cached"], 1);
    assert_eq!(
        std::fs::read(rollback_out.join("vrps.csv")).unwrap(),
        std::fs::read(delta.join("vrps.csv")).unwrap()
    );
    let report: serde_json::Value =
        serde_json::from_slice(&std::fs::read(rollback_out.join("report.json")).unwrap()).unwrap();
    assert!(
        report["publication_points"]
            .as_array()
            .unwrap()
            .iter()
            .any(|point| point["source"] == "failed_fetch_cached")
    );
    // The failed ancestor snapshot also replaces the mutable child objects
    // with the older repository. Parallel traversal must use only the durable
    // child result (two VRPs), without staging fresh child validation.
    use base64::Engine as _;
    let original_snapshot = std::fs::read_to_string(rollback.join("rrdp/snapshot.xml")).unwrap();
    let root_manifest =
        std::fs::read(fixture.join("cases/baseline-v1/repository/root/root.mft")).unwrap();
    let failed_snapshot = original_snapshot
        .replace(
            &base64::engine::general_purpose::STANDARD.encode(root_manifest),
            &base64::engine::general_purpose::STANDARD.encode(b"broken ancestor manifest"),
        )
        .replace(
            "22222222-2222-4333-8444-555555555555",
            "33333333-2222-4333-8444-555555555555",
        );
    assert_ne!(failed_snapshot, original_snapshot);
    let failed_notification = std::fs::read_to_string(rollback.join("rrdp/notification.xml"))
        .unwrap()
        .replace(
            &hex::encode(sha2::Sha256::digest(original_snapshot.as_bytes())),
            &hex::encode(sha2::Sha256::digest(failed_snapshot.as_bytes())),
        )
        .replace(
            "22222222-2222-4333-8444-555555555555",
            "33333333-2222-4333-8444-555555555555",
        );
    std::fs::write(rollback.join("rrdp/snapshot.xml"), failed_snapshot).unwrap();
    std::fs::write(rollback.join("rrdp/notification.xml"), failed_notification).unwrap();
    let (ancestor_out, ancestor_summary) = run("ancestor-failed-cache-only", 2, 8, "info");
    assert_eq!(ancestor_summary["failed_fetch_cached"], 2);
    assert_eq!(
        std::fs::read(ancestor_out.join("vrps.csv")).unwrap(),
        std::fs::read(delta.join("vrps.csv")).unwrap()
    );
    let report: serde_json::Value =
        serde_json::from_slice(&std::fs::read(ancestor_out.join("report.json")).unwrap()).unwrap();
    let points = report["publication_points"].as_array().unwrap();
    assert!(points.iter().all(|p| p["source"] == "failed_fetch_cached"));
    assert_eq!(
        points
            .iter()
            .filter(|p| p["repo_sync_phase"] == "cache_only")
            .count(),
        1
    );
    let store = RocksStore::open(&db).unwrap();
    assert_eq!(
        store.get_ca_manifest_history(&identity).unwrap(),
        Some(after)
    );
    crate::logging::configure("info", "text").unwrap();
}

#[test]
fn manifest_rename_alerts_follow_runtime_success_and_failed_candidates() {
    let tmp = tempfile::tempdir().unwrap();
    let fixture = tmp.path().join("fixture");
    let port = free_port();
    assert!(
        Command::new("python3")
            .args([
                "tests/support/generate_repository.py",
                "--rrdp-host",
                "127.0.0.1",
                "--rsync-host",
                "127.0.0.1",
                "--strict-names",
                "--rrdp-port",
                &port.to_string(),
                "--output"
            ])
            .arg(&fixture)
            .status()
            .unwrap()
            .success()
    );
    // Use the same signed adversarial publications as the real CLI test, but
    // run the library coordinator in-process to inspect its report and history.
    assert!(Command::new("python3").args(["-c", "import sys; from pathlib import Path; sys.path.insert(0, 'tests/support'); from test_manifest_history import create_cases; create_cases(Path(sys.argv[1]), int(sys.argv[2]))"])
        .arg(&fixture).arg(port.to_string()).status().unwrap().success());
    let active = tmp.path().join("active");
    std::os::unix::fs::symlink(fixture.join("history-cases/initial/http"), &active).unwrap();
    let mut server = ChildGuard(
        Command::new("python3")
            .arg("tests/support/serve_repository.py")
            .arg(&active)
            .arg(port.to_string())
            .arg(fixture.join("certs/rrdp-server.pem"))
            .arg(fixture.join("certs/rrdp-server.key"))
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let mut ready = String::new();
    BufReader::new(server.0.stdout.take().unwrap())
        .read_line(&mut ready)
        .unwrap();
    assert_eq!(ready.trim(), "ready");
    let tal = crate::model::tal::Tal::decode_bytes(
        &std::fs::read(fixture.join("tal/custom.tal")).unwrap(),
    )
    .unwrap();
    let ca = crate::model::rc::ResourceCertificate::decode_der(
        &std::fs::read(fixture.join("history-cases/initial/repository/root/child.cer")).unwrap(),
    )
    .unwrap();
    let identity = crate::repository::storage::CaIdentity::from_spki(
        <sha2::Sha256 as sha2::Digest>::digest(&tal.subject_public_key_info_der).into(),
        &ca.tbs.subject_public_key_info,
    );
    let db = tmp.path().join("state");
    let mut previous = None;
    for (name, accepted, renamed) in [
        ("initial", true, false),
        ("renamed", true, true),
        ("stale-rename", false, true),
        ("failed-file", false, true),
        ("retry", true, true),
    ] {
        std::fs::remove_file(&active).unwrap();
        std::os::unix::fs::symlink(
            fixture.join("history-cases").join(name).join("http"),
            &active,
        )
        .unwrap();
        let output = tmp.path().join(name);
        std::fs::create_dir_all(&output).unwrap();
        run_config(RunConfig {
            db_path: db.clone(),
            tal_inputs: vec![TalInputSpec::from_file_path_with_ta(
                fixture.join("tal/custom.tal"),
                fixture.join("ta/custom-ta.cer"),
            )],
            http_root_cert_paths: vec![fixture.join("certs/rrdp-ca.pem")],
            http_timeout_secs: 2,
            max_ca_depth: 64,
            rsync_timeout_secs: 1,
            validation_time: Some(time::OffsetDateTime::from_unix_timestamp(1780272000).unwrap()),
            summary_out_path: Some(output.join("summary.json")),
            report_json_path: Some(output.join("report.json")),
            ..Default::default()
        })
        .unwrap();
        let summary: serde_json::Value =
            serde_json::from_slice(&std::fs::read(output.join("summary.json")).unwrap()).unwrap();
        assert_eq!(summary["vrps"], u64::from(accepted), "{name}: {summary}");
        let report = std::fs::read_to_string(output.join("report.json")).unwrap();
        assert_eq!(
            report.contains("manifest filename changed"),
            renamed,
            "{name}: {report}"
        );
        if renamed {
            assert!(
                report.contains(if accepted {
                    "candidate_accepted=true"
                } else {
                    "candidate_accepted=false"
                }),
                "{name}: {report}"
            );
        }
        let current = RocksStore::open(&db)
            .unwrap()
            .get_ca_manifest_history(&identity)
            .unwrap()
            .unwrap();
        if accepted {
            assert_eq!(
                current.generation,
                previous
                    .as_ref()
                    .map_or(1, |h: &crate::repository::storage::CaManifestHistory| h
                        .generation
                        + 1)
            );
        } else {
            assert_eq!(
                Some(&current),
                previous.as_ref(),
                "failed candidate must not change history"
            );
        }
        previous = Some(current);
    }
}
