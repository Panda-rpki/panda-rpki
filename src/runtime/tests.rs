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
    let uri = "rsync://rpki-local-rsync:873/custom/child/child.mft";
    let before = {
        let store = RocksStore::open(&db).unwrap();
        store
            .get_manifest_anti_rollback_meta(uri)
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
        store.get_manifest_anti_rollback_meta(uri).unwrap().unwrap()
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
    run("rollback-rejected", 0, 8, "info");
    let store = RocksStore::open(&db).unwrap();
    assert_eq!(
        store.get_manifest_anti_rollback_meta(uri).unwrap(),
        Some(after)
    );
    crate::logging::configure("info", "text").unwrap();
}
