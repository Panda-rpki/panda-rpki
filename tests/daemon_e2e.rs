#[test]
fn real_daemon_lifecycle() {
    let status = std::process::Command::new("python3")
        .arg("tests/support/test_daemon.py")
        .arg(env!("CARGO_BIN_EXE_panda-rpki"))
        .status()
        .expect("start daemon integration driver");
    assert!(status.success(), "real daemon integration failed: {status}");
}
