#[test]
fn persisted_rrdp_desynchronization_and_ta_tiebreaker_are_end_to_end() {
    let status = std::process::Command::new("python3")
        .arg("tests/support/test_security_recovery.py")
        .arg(env!("CARGO_BIN_EXE_panda-rpki"))
        .status()
        .expect("start RRDP recovery and TA selection integration driver");
    assert!(status.success(), "security recovery E2E failed: {status}");
}
