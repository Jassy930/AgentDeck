//! 实际 CLI 与 daemon，隔离 HOME，vendor 由 POSIX 脚本替代。
#![cfg(unix)]

mod support;

use agentdeck_protocol::MAX_HISTORY_LIST_LIMIT;
use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};
use std::time::SystemTime;
use support::{ADMIN_TIMEOUT, cli_command, run_command};

const THREAD: &str = "77777777-0000-4000-8000-000000000000";

fn write_vendor(path: &Path, script: &str) {
    fs::write(path, script).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn history(root: &Path, args: &[&str]) -> Output {
    let mut command = cli_command(&["history"]);
    command
        .args(args)
        .arg("--data-dir")
        .arg(root.join("data"))
        .env("HOME", root)
        .env("PATH", root)
        .env("AGENTDECK_CODEX_BIN", root.join("codex"))
        .env("VENDOR_CALLS", root.join("vendor-calls"));
    run_command(command, ADMIN_TIMEOUT).unwrap()
}

#[test]
fn unsupported_mutations_exit_with_exact_codes_without_history_or_vendor() {
    if std::env::var_os("AGENTDECK_DAEMON_BIN").is_none() {
        return; // verify-offline-tests.sh binds the current daemon.
    }
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    for vendor in ["claude", "codex"] {
        write_vendor(
            &root.join(vendor),
            "#!/bin/sh\necho called >> \"$VENDOR_CALLS\"\nexit 97\n",
        );
    }
    // A catalogue scan would block opening this transcript.
    let project = root.join(".claude/projects/-tmp-project");
    fs::create_dir_all(&project).unwrap();
    assert!(
        Command::new("mkfifo")
            .arg(project.join(format!("{THREAD}.jsonl")))
            .status()
            .unwrap()
            .success()
    );

    for (agent, op, code) in [
        ("claude-code", "archive", "cc-archive-not-supported"),
        ("claude-code", "unarchive", "cc-unarchive-not-supported"),
        ("codex", "archive", "codex-archive-not-supported"),
        ("codex", "unarchive", "codex-unarchive-not-supported"),
        ("codex", "rename", "codex-rename-not-supported"),
    ] {
        let mut args = vec![op, THREAD, "--agent", agent];
        if op == "rename" {
            args.push("new title");
        }
        let out = history(root, &args);
        assert_eq!(out.status.code(), Some(3), "{agent} {op}: {out:?}");
        let reply: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(reply["error"]["code"], code, "{reply}");
        assert!(
            !root.join("vendor-calls").exists(),
            "{agent} {op} started a vendor"
        );
    }
}

#[test]
fn rename_resumes_known_thread_beyond_list_limit_in_its_recorded_cwd() {
    if std::env::var_os("AGENTDECK_DAEMON_BIN").is_none() {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let cwd = root.canonicalize().unwrap().join("old-project.app");
    fs::create_dir(&cwd).unwrap();
    let project = root
        .join(".claude/projects")
        .join(cwd.to_str().unwrap().replace(['/', '.'], "-"));
    fs::create_dir_all(&project).unwrap();
    let target = project.join(format!("{THREAD}.jsonl"));
    fs::write(
        &target,
        json!({"type":"user", "cwd":cwd, "message":{"content":"old"}}).to_string(),
    )
    .unwrap();
    fs::File::options()
        .write(true)
        .open(target)
        .unwrap()
        .set_modified(SystemTime::UNIX_EPOCH)
        .unwrap();
    for i in 0..MAX_HISTORY_LIST_LIMIT {
        fs::write(
            project.join(format!("00000000-0000-4000-8000-{i:012}.jsonl")),
            "{}\n",
        )
        .unwrap();
    }
    write_vendor(
        &root.join("claude"),
        "#!/bin/sh\nprintf '%s\\n' \"$PWD\" \"$@\" >> \"$VENDOR_CALLS\"\n",
    );
    let out = history(
        root,
        &["rename", THREAD, "new title", "--agent", "claude-code"],
    );
    assert!(out.status.success(), "{out:?}");
    let reply: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(reply["kind"], "ack");
    let calls = fs::read_to_string(root.join("vendor-calls")).unwrap();
    assert_eq!(
        calls.lines().collect::<Vec<_>>(),
        [
            cwd.to_str().unwrap(),
            "--print",
            "--resume",
            THREAD,
            "-n",
            "new title",
            "--output-format",
            "stream-json",
            "--input-format",
            "stream-json",
            "--verbose",
        ]
    );
}
