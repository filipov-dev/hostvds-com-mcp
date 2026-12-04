//! Аргументы командной строки настоящим бинарником: удалённые флаги, справка и `call` без
//! учётных данных. Системное хранилище до этих ошибок не читается.

use std::process::{Command, Output, Stdio};

/// Запускает бинарник с пустым каталогом настроек и закрытым stdin.
fn run(args: &[&str]) -> Output {
    let dir = tempfile::tempdir().unwrap();
    Command::new(env!("CARGO_BIN_EXE_hostvds-com-mcp"))
        .args(args)
        .env("HOSTVDS_COM_MCP_CONFIG_DIR", dir.path())
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

#[test]
fn removed_options_are_explained() {
    for args in [
        &["serve", "--profile", "codex", "--allow-write"][..],
        &["serve", "--allow-destructive"][..],
        &["serve", "--toolsets", "servers"][..],
        &["call", "--toolsets", "servers"][..],
        &["connect", "codex", "--allow-write"][..],
    ] {
        let output = run(args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {stderr}");
        assert!(stderr.contains("hostvds-com-mcp ui"), "{args:?}: {stderr}");
        assert!(output.stdout.is_empty(), "{args:?}");
    }
}

#[test]
fn help_lists_the_commands() {
    let output = run(&["--help"]);
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    for command in ["serve", "auth", "connect", "call", "ui"] {
        assert!(stdout.contains(command), "{stdout}");
    }
    assert!(!stdout.contains("jq-worker"), "{stdout}");
}

#[test]
fn unknown_profile_names_are_rejected() {
    let output = run(&["call", "--profile", "../x"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(stderr.contains("profile"), "{stderr}");
}
