#[test]
fn manifest_rename_and_location_binding_survive_real_cli_restarts() {
    let status = std::process::Command::new("python3")
        .arg("tests/support/test_manifest_history.py")
        .arg(env!("CARGO_BIN_EXE_panda-rpki"))
        .status()
        .expect("start manifest history CLI driver");
    assert!(status.success(), "manifest history E2E failed: {status}");
}
