//! CLI 退出码与输出流约定
//!
//! `--help` / `--version` 的成功路径由 `tests/cli_errors.rs` 覆盖，这里补充其余约定。

use std::process::Command;

fn enyo() -> Command {
    Command::new(env!("CARGO_BIN_EXE_enyo"))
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
fn subcommand_runs_on_stdout() {
    let output = enyo()
        .args(["uuid", "-4"])
        .output()
        .expect("run enyo uuid -4");

    assert!(output.status.success(), "enyo uuid -4 应退出码 0");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(stdout.trim().len(), 36, "应输出 36 字符的 UUID: {stdout:?}");
    assert!(output.stderr.is_empty());
}

#[test]
fn hex2bin_writes_exact_bytes_without_a_newline() {
    let output = enyo()
        .args(["basic", "hex2bin", "00ff415c"])
        .output()
        .expect("run enyo basic hex2bin");

    assert!(output.status.success(), "{:?}", output.stderr);
    assert_eq!(output.stdout, [0, 255, b'A', b'\\']);
}

#[test]
fn help_does_not_list_llmapi_as_a_builtin_command() {
    let output = enyo().arg("--help").output().expect("run enyo --help");

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 help");
    assert!(!stdout
        .lines()
        .any(|line| { line.split_whitespace().next() == Some("llmapi") }));
}
