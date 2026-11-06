use std::process::Command;

#[test]
fn failed_command_reports_underlying_cause_and_nonzero_exit_status() {
    let backup = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_enyo"))
        .arg("xapple")
        .arg(backup.path())
        .arg("list")
        .env_remove("XAPPLE_PASSWORD")
        .env_remove("XAPPLE_KEY")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(error.contains("Read backup metadata"), "{error}");
    assert!(error.contains("Manifest.plist"), "{error}");
}
