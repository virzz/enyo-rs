use std::{fs, process::Command};

const ENYO: &str = env!("CARGO_BIN_EXE_enyo");

#[test]
fn embedded_llmapi_dispatches_version() {
    let output = Command::new(ENYO)
        .args(["llmapi", "version"])
        .output()
        .expect("run the embedded command");
    assert!(output.status.success(), "{:?}", output.stderr);
    assert!(String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .any(|line| line.starts_with("llmapi ")));
}

#[test]
fn embedded_llmapi_can_read_existing_yaml_configuration() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("llmapi.yaml");
    fs::write(
        &config,
        r#"server: "127.0.0.1:8080"
default: fixture
providers:
  fixture:
    type: openai-chat
    baseurl: https://example.invalid/v1
    apikey: fixture-key
"#,
    )
    .unwrap();
    let output = Command::new(ENYO)
        .args(["llmapi", "--config"])
        .arg(&config)
        .arg("list")
        .current_dir(dir.path())
        .output()
        .expect("list providers without contacting them");
    assert!(output.status.success(), "{:?}", output.stderr);
    let listing = String::from_utf8(output.stdout).unwrap();
    assert!(listing.contains("fixture"), "{listing}");
    assert!(!listing.contains("fixture-key"), "{listing}");
}
