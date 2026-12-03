//! CLI 退出码与标准输出约定（Homebrew 的 `shell_output` 要求 `--version` 退出码为 0）

use std::process::Command;

fn enyo() -> Command {
    Command::new(env!("CARGO_BIN_EXE_enyo"))
}

#[test]
fn version_exits_zero_and_prints_to_stdout() {
    let output = enyo()
        .arg("--version")
        .output()
        .expect("run enyo --version");

    assert!(
        output.status.success(),
        "--version 应退出码 0，实际 {:?}",
        output.status
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.starts_with("enyo "),
        "stdout 应是版本信息: {stdout:?}"
    );
    assert!(
        output.stderr.is_empty(),
        "stderr 应为空: {:?}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn help_exits_zero_and_prints_to_stdout() {
    let output = enyo().arg("--help").output().expect("run enyo --help");

    assert!(
        output.status.success(),
        "--help 应退出码 0，实际 {:?}",
        output.status
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Usage:"), "stdout 应包含用法说明");
    assert!(
        output.stderr.is_empty(),
        "stderr 应为空: {:?}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn no_arguments_prints_help() {
    let output = enyo().output().expect("run enyo");

    assert!(output.status.success(), "无参数应退出码 0");
    assert!(String::from_utf8_lossy(&output.stdout).contains("Usage:"));
}

#[test]
fn unknown_flag_is_a_user_error() {
    let output = enyo().arg("--not-a-flag").output().expect("run enyo");

    assert_eq!(
        output.status.code(),
        Some(1),
        "参数错误应按项目约定返回退出码 1"
    );
    assert!(!output.stderr.is_empty(), "参数错误应输出到 stderr");
    assert!(output.stdout.is_empty(), "参数错误不应输出到 stdout");
}

#[test]
fn subcommand_runs_and_exits_zero() {
    let output = enyo()
        .args(["uuid", "-4"])
        .output()
        .expect("run enyo uuid -4");

    assert!(output.status.success(), "enyo uuid -4 应退出码 0");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(stdout.trim().len(), 36, "应输出 36 字符的 UUID: {stdout:?}");
}
