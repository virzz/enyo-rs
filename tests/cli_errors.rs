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

#[test]
fn timestamp_rejects_invalid_batch_without_partial_stdout_or_panic() {
    for (args, expected) in [
        (vec!["0", "not-a-date"], "Invalid timestamp or datetime"),
        (vec!["-f", "%Q", "0"], "Invalid timestamp format"),
        (vec!["-f", "%Q"], "Invalid timestamp format"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_enyo"))
            .arg("timestamp")
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains(expected), "{stderr}");
        assert!(!stderr.contains("panicked"), "{stderr}");
    }
}

#[test]
fn timestamp_accepts_negative_epoch_seconds_and_formats_utc() {
    let output = Command::new(env!("CARGO_BIN_EXE_enyo"))
        .args(["timestamp", "-f", "%Y-%m-%d %H:%M:%S %:z", "-1"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        "1969-12-31 23:59:59 +00:00\n"
    );
}

#[test]
fn uuid_output_preserves_existing_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("uuids.txt");
    std::fs::write(&path, b"existing").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_enyo"))
        .args(["uuid", "-o"])
        .arg(&path)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(std::fs::read(&path).unwrap(), b"existing");
}

#[test]
fn help_and_version_succeed_on_stdout() {
    for (args, expected) in [
        (vec!["--help"], "Usage:"),
        (vec!["--version"], "enyo"),
        (vec!["timestamp", "--help"], "Print format"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_enyo"))
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{:?}", output.stderr);
        assert!(output.stderr.is_empty());
        assert!(String::from_utf8(output.stdout).unwrap().contains(expected));
    }
}

#[test]
fn invalid_arguments_remain_a_user_error_on_stderr() {
    let output = Command::new(env!("CARGO_BIN_EXE_enyo"))
        .args(["uuid", "-4", "-7"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8(output.stderr)
        .unwrap()
        .contains("cannot be used with"));
}
