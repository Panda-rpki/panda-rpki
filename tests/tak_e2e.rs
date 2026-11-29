#[test]
fn signed_tak_rollover_survives_real_cli_restarts() {
    let status = std::process::Command::new("python3")
        .arg("tests/support/test_tak.py")
        .arg(env!("CARGO_BIN_EXE_panda-rpki"))
        .status()
        .expect("start TAK CLI driver");
    assert!(status.success(), "TAK E2E failed: {status}");
}

#[test]
fn original_historical_manifests_authenticate_tak_through_cli() {
    let status = std::process::Command::new("python3")
        .arg("tests/support/test_tak_historical.py")
        .arg(env!("CARGO_BIN_EXE_panda-rpki"))
        .status()
        .expect("start historical TAK driver");
    assert!(status.success(), "historical TAK E2E failed: {status}");
}

#[test]
fn tak_rollover_uses_verified_https_rrdp() {
    let status = std::process::Command::new("python3")
        .arg("tests/support/test_tak_rrdp.py")
        .arg(env!("CARGO_BIN_EXE_panda-rpki"))
        .status()
        .expect("start RRDP TAK driver");
    assert!(status.success(), "RRDP TAK E2E failed: {status}");
}

#[test]
fn mixed_anchor_modes_keep_independent_tak_state() {
    let status = std::process::Command::new("python3")
        .arg("tests/support/test_tak_multi.py")
        .arg(env!("CARGO_BIN_EXE_panda-rpki"))
        .status()
        .expect("start multi-anchor TAK driver");
    assert!(status.success(), "multi-anchor TAK E2E failed: {status}");
}

#[test]
fn signed_invalid_tak_cannot_change_trust_or_discard_current_payload() {
    let status = std::process::Command::new("python3")
        .arg("tests/support/test_tak_security.py")
        .arg(env!("CARGO_BIN_EXE_panda-rpki"))
        .status()
        .expect("start signed TAK security driver");
    assert!(status.success(), "signed TAK security E2E failed: {status}");
}

#[test]
fn operator_adjacent_constraints_survive_tak_key_acceptance() {
    let status = std::process::Command::new("python3")
        .arg("tests/support/test_tak_constraints.py")
        .arg(env!("CARGO_BIN_EXE_panda-rpki"))
        .status()
        .expect("start constrained TAK driver");
    assert!(status.success(), "constrained TAK E2E failed: {status}");
}

#[test]
fn final_audit_boundaries_hold_through_real_signed_cli_runs() {
    let status = std::process::Command::new("python3")
        .arg("tests/support/test_tak_audit.py")
        .arg(env!("CARGO_BIN_EXE_panda-rpki"))
        .status()
        .expect("start TAK final audit driver");
    assert!(status.success(), "TAK final audit E2E failed: {status}");
}
