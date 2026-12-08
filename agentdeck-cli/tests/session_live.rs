//! Actual CLI → current daemon → deterministic Codex fixture. No real vendor I/O.
// Every scenario installs the POSIX shell fixture and checks Unix process ownership.
// Native pipe/EOF/timeout coverage for Windows lives in src/transport.rs.
#![cfg(unix)]

#[path = "session_live/controls.rs"]
mod controls;
mod support;
use support::live::jsonl;

use agentdeck_protocol::{ClientCommand, SessionId, TurnId};
use std::path::Path;
use std::process::Command;
use std::time::Duration;
use support::live::{LiveCli, four_turn_scenario, session_start, temp_root};

fn fixture_command(root: &Path, args: &[&str]) -> Command {
    use std::os::unix::fs::PermissionsExt;
    let bin = root.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let codex = bin.join("codex");
    std::fs::write(&codex, include_str!("fixtures/codex-live.sh")).unwrap();
    std::fs::set_permissions(&codex, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut command = support::cli_command(args);
    let inherited_path = std::env::var_os("PATH").unwrap_or_default();
    let paths = std::iter::once(bin).chain(std::env::split_paths(&inherited_path));
    command
        .env("AGENTDECK_CODEX_BIN", &codex)
        .env("HOME", root)
        .env("AGENTDECK_HC_BRIDGE", "0")
        .env("PATH", std::env::join_paths(paths).unwrap())
        .env(
            "AGENTDECK_FIXTURE_VERSION",
            include_str!("../../protocol/CODEX_VERSION.txt").trim(),
        )
        .arg("--data-dir")
        .arg(root);
    command
}

fn daemon_bound() -> bool {
    if std::env::var_os("AGENTDECK_DAEMON_BIN").is_some() {
        return true;
    }
    eprintln!(
        "SKIP: bind AGENTDECK_DAEMON_BIN to the current checkout; verify-offline-tests.sh does this"
    );
    false
}

#[test]
fn cli_live_reuses_child_streams_cancels_recovers_and_records() {
    if !daemon_bound() {
        return;
    }
    let root = temp_root("cli-live-offline");
    four_turn_scenario(
        fixture_command(&root, &["session", "live"]),
        &root,
        Duration::from_secs(20),
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn cli_live_duplicate_id_preserves_the_record_and_its_diagnostic_references() {
    if !daemon_bound() {
        return;
    }
    let root = temp_root("cli-live-duplicate");
    let calls = root.join("vendor-calls");
    let live = || {
        let mut command = fixture_command(&root, &["session", "live"]);
        command
            .env("AGENTDECK_FIXTURE_INVOCATIONS", &calls)
            .env("AGENTDECK_HC_BRIDGE", "0");
        LiveCli::spawn(command, Duration::from_secs(20))
    };
    let finish_turn = |cli: &mut LiveCli| loop {
        let event = cli.next();
        match event["type"].as_str().unwrap() {
            "turnFinished" => {
                assert_eq!(event["outcome"], "succeeded");
                break;
            }
            "error" | "sessionClosed" => panic!("unexpected event: {event}"),
            _ => {}
        }
    };
    let sid = "cli-live-m0";
    let mut first = live();
    first.send(session_start(&root));
    finish_turn(&mut first);
    let cancel = ClientCommand::TurnCancel {
        session_id: SessionId(sid.into()),
        turn_id: TurnId("turn-1".into()),
    };
    first.send(cancel.clone());
    let error = first.next();
    assert_eq!(error["error"]["code"], "turn-not-active");
    let reference = error["error"]["diagnosticRef"].as_str().unwrap();
    for _ in 0..20 {
        first.send(cancel.clone());
        assert_eq!(first.next()["error"]["code"], "turn-not-active");
    }
    assert_eq!(first.finish().code(), Some(5)); // The requested cancellations failed.
    assert!(
        first
            .events
            .iter()
            .any(|e| e["type"] == "sessionClosed" && e["outcome"] == "closed")
    );
    let record_path = root.join(format!("runs/{sid}.jsonl"));
    let original = std::fs::read_to_string(&record_path).unwrap();
    let record: Vec<serde_json::Value> = original
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    for kind in ["runHeader", "runFooter"] {
        assert_eq!(record.iter().filter(|row| row["kind"] == kind).count(), 1);
    }
    let original_calls = std::fs::read_to_string(&calls).unwrap();
    assert!(original_calls.contains("app-server --listen stdio://"));

    let run_diagnostics = || {
        std::fs::read_to_string(root.join("diagnostic.log"))
            .unwrap()
            .lines()
            .map(|s| serde_json::from_str::<serde_json::Value>(s).unwrap())
            .filter(|row| row["runId"] == sid)
            .collect::<Vec<_>>()
    };
    let original_diagnostics = run_diagnostics();
    // A fresh daemon must reject either adapter before even running its version probe.
    std::fs::copy(root.join("bin/codex"), root.join("bin/claude")).unwrap();
    let mut cc_start = serde_json::to_value(session_start(&root)).unwrap();
    cc_start["agentKind"] = "claude_code".into();
    cc_start["vendorOptions"] =
        serde_json::json!({"agentKind":"claude_code","permissionMode":"default"});
    for command in [
        session_start(&root),
        serde_json::from_value(cc_start).unwrap(),
    ] {
        let mut duplicate = live();
        duplicate.send(command);
        duplicate.send(cancel.clone());
        assert_eq!(duplicate.finish().code(), Some(5));
        assert_eq!(
            duplicate
                .events
                .iter()
                .filter(|e| e.get("type").is_some())
                .count(),
            1
        );
        let error = &duplicate.events[0]["error"];
        assert_eq!(error["code"], "session-already-exists");
        assert!(error["message"].as_str().unwrap().contains("new sessionId"));
        assert!(error["diagnosticRef"].is_null());
        assert_eq!(std::fs::read_to_string(&calls).unwrap(), original_calls);
        assert_eq!(std::fs::read_to_string(&record_path).unwrap(), original);
        assert_eq!(run_diagnostics(), original_diagnostics);
    }

    let ClientCommand::SessionStart(mut start) = session_start(&root) else {
        unreachable!()
    };
    start.session_id = SessionId("fresh-id".into());
    let mut fresh = live();
    fresh.send(ClientCommand::SessionStart(start));
    finish_turn(&mut fresh);
    assert!(fresh.finish().success());
    assert_eq!(fresh.events.last().unwrap()["outcome"], "closed");
    let report = fixture_command(&root, &["diagnostics", "report", "--ref", reference])
        .output()
        .unwrap();
    assert!(
        report.status.success(),
        "{}",
        String::from_utf8_lossy(&report.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&report.stdout).unwrap();
    let matches = report["matches"].as_array().unwrap();
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0]["code"], "turn-not-active");
    assert_eq!(matches[0]["runId"], sid);
    assert_eq!(format!("{sid}:{}", matches[0]["eventSeq"]), reference);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn cli_live_eof_closes_session_and_record_failure_is_nonterminal() {
    assert_record_failure_is_nonterminal(true);
}

#[test]
fn cli_history_version_mismatch_warns_and_preserves_stdout() {
    if !daemon_bound() {
        return;
    }
    for version in ["codex-cli 0.145.0", "codex-cli 99.0.0"] {
        let root = temp_root("cli-history-version-mismatch");
        let output = fixture_command(&root, &["history", "list", "--agent", "codex"])
            .env("AGENTDECK_FIXTURE_VERSION", version)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let reply: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(reply, serde_json::json!({"kind": "list", "value": []}));
        let stderr = String::from_utf8(output.stderr).unwrap();
        for detail in [
            version,
            include_str!("../../protocol/CODEX_VERSION.txt").trim(),
            "已继续读取历史",
            &root
                .join("bin/codex")
                .canonicalize()
                .unwrap()
                .display()
                .to_string(),
        ] {
            assert!(stderr.contains(detail), "missing {detail}: {stderr}");
        }
        assert!(
            stderr.contains("warning [codex-version-unverified]"),
            "{stderr}"
        );
        std::fs::remove_dir_all(root).unwrap();
    }
}

#[test]
fn cli_history_verified_version_is_quiet_and_rpc_failures_still_fail() {
    if !daemon_bound() {
        return;
    }
    let root = temp_root("cli-history-warning-errors");
    let success = fixture_command(&root, &["history", "list", "--agent", "codex"])
        .output()
        .unwrap();
    assert!(
        success.status.success(),
        "{}",
        String::from_utf8_lossy(&success.stderr)
    );
    assert!(!String::from_utf8_lossy(&success.stderr).contains("warning ["));

    let failure = fixture_command(&root, &["history", "list", "--agent", "codex"])
        .env("AGENTDECK_FIXTURE_VERSION", "codex-cli 99.0.0")
        .env("AGENTDECK_FIXTURE_HISTORY_ERROR", "1")
        .output()
        .unwrap();
    assert!(!failure.status.success());
    let reply: serde_json::Value = serde_json::from_slice(&failure.stdout).unwrap();
    assert_eq!(reply["error"]["code"], "codex-protocol-error");
    let message = reply["error"]["message"].as_str().unwrap();
    assert!(message.contains("thread/list"), "{message}");
    assert!(message.contains("codex-cli 99.0.0"), "{message}");
    assert!(message.contains("-32601"), "{message}");
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn cli_live_unwritable_diagnostics_omit_reference_and_preserve_session() {
    assert_record_failure_is_nonterminal(false);
}

#[test]
fn cli_live_failed_version_probe_stops_before_fallback_and_omits_unwritten_diagnostic() {
    use std::os::unix::fs::PermissionsExt;
    if !daemon_bound() {
        return;
    }
    let root = temp_root("cli-live-version-probe-failure");
    std::fs::create_dir(root.join("diagnostic.log")).unwrap();
    let mut command = fixture_command(&root, &["session", "live"]);
    let fallback_bin = root.join("fallback-bin");
    std::fs::create_dir(&fallback_bin).unwrap();
    let fallback = fallback_bin.join("codex");
    std::fs::write(
        &fallback,
        r#"#!/bin/sh
printf 'called\n' >> "$AGENTDECK_FIXTURE_FALLBACK_MARKER"
if [ "$1" = --version ]; then
  printf '%s\n' "$AGENTDECK_FIXTURE_VERSION"
  exit 0
fi
exit 98
"#,
    )
    .unwrap();
    std::fs::set_permissions(&fallback, std::fs::Permissions::from_mode(0o700)).unwrap();
    let marker = root.join("fallback-invoked");
    command
        .env("AGENTDECK_FIXTURE_VERSION_ERROR", "1")
        .env("AGENTDECK_FIXTURE_FALLBACK_MARKER", &marker)
        .env(
            "PATH",
            std::env::join_paths([root.join("bin"), fallback_bin]).unwrap(),
        );
    let mut cli = LiveCli::spawn(command, Duration::from_secs(20));
    cli.send(session_start(&root));
    loop {
        let event = cli.next();
        assert_ne!(
            event["type"], "sessionStarted",
            "failed probe must not start"
        );
        if event["type"] == "sessionClosed" {
            assert_eq!(event["outcome"], "failed");
            assert_eq!(event["error"]["code"], "codex-version-probe-failed");
            assert!(event["error"]["diagnosticRef"].is_null());
            break;
        }
    }
    assert!(!cli.finish().success());
    assert!(
        !marker.exists(),
        "a failed probe must not try another binary"
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn cli_live_failed_start_with_unwritable_diagnostics_has_no_reference() {
    if !daemon_bound() {
        return;
    }
    let root = temp_root("cli-live-start-diagnostic-failure");
    std::fs::create_dir(root.join("diagnostic.log")).unwrap();
    let mut command = fixture_command(&root, &["session", "live"]);
    command.env("AGENTDECK_FIXTURE_START_ERROR", "1");
    let mut cli = LiveCli::spawn(command, Duration::from_secs(20));
    cli.send(session_start(&root));
    loop {
        let event = cli.next();
        assert_ne!(
            event["type"], "sessionStarted",
            "failed handshake must not start"
        );
        if event["type"] == "sessionClosed" {
            assert_eq!(event["outcome"], "failed");
            assert_eq!(event["error"]["code"], "codex-protocol-error");
            assert!(event["error"]["diagnosticRef"].is_null());
            break;
        }
    }
    assert!(!cli.finish().success());
    std::fs::remove_dir_all(root).unwrap();
}

fn assert_record_failure_is_nonterminal(diagnostics_writable: bool) {
    if !daemon_bound() {
        return;
    }
    let root = temp_root("cli-live-record-failure");
    std::fs::write(root.join("runs"), "cannot create a record directory here").unwrap();
    if !diagnostics_writable {
        std::fs::create_dir(root.join("diagnostic.log")).unwrap();
    }
    let mut cli = LiveCli::spawn(
        fixture_command(&root, &["session", "live"]),
        Duration::from_secs(20),
    );
    cli.send(session_start(&root));
    loop {
        let event = cli.next();
        assert_ne!(
            event["type"], "sessionClosed",
            "session failed before turn: {event}"
        );
        if event["type"] == "turnFinished" {
            assert_eq!(event["outcome"], "succeeded");
            break;
        }
    }
    assert!(cli.finish().success());
    assert_eq!(cli.events.last().unwrap()["type"], "sessionClosed");
    let warning = cli
        .events
        .iter()
        .find(|v| v["error"]["code"] == "record_write_failed")
        .unwrap();
    if diagnostics_writable {
        let reference = warning["error"]["diagnosticRef"]
            .as_str()
            .unwrap_or_else(|| {
                panic!(
                    "missing diagnostic reference: root={}, log_is_directory={}, warning={warning}",
                    root.display(),
                    root.join("diagnostic.log").is_dir()
                )
            });
        let (run_id, sequence) = reference.rsplit_once(':').unwrap();
        let diagnostics = std::fs::read_to_string(root.join("diagnostic.log")).unwrap();
        assert!(
            diagnostics
                .lines()
                .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
                .any(|event| event["runId"] == run_id
                    && event["eventSeq"] == sequence.parse::<u64>().unwrap())
        );
    } else {
        assert!(warning["error"]["diagnosticRef"].is_null());
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn cli_live_disconnect_reaps_daemon_and_child_and_closes_record_once() {
    if !daemon_bound() {
        return;
    }
    for (cause, exit_code) in [("eof", 0), ("invalid", 3), ("sigint", 130)] {
        let root = temp_root(cause);
        let pid_file = root.join("pids");
        let mut command = fixture_command(&root, &["session", "live"]);
        command
            .env("AGENTDECK_FIXTURE_PID_FILE", &pid_file)
            .env("AGENTDECK_FIXTURE_HOLD_TURN", "1");
        if cause == "sigint" {
            // Within the daemon's interrupt deadline, beyond the old CLI shutdown timeout.
            command.env("AGENTDECK_FIXTURE_INTERRUPT_DELAY", "6");
        }
        let mut cli = LiveCli::spawn(command, Duration::from_secs(15));
        cli.send(session_start(&root));
        let item = cli.next_event("agentItem");
        assert_eq!(item["state"], "streaming");
        let status = match cause {
            "eof" => cli.finish(),
            "invalid" => {
                cli.send_raw("not json");
                cli.wait_for_exit()
            }
            "sigint" => {
                cli.interrupt_group();
                cli.wait_for_exit()
            }
            _ => unreachable!(),
        };
        assert_eq!(status.code(), Some(exit_code), "{cause}: {:?}", cli.events);
        let pids = std::fs::read_to_string(pid_file).unwrap();
        let (daemon, child) = pids.trim().split_once(' ').unwrap();
        let child: i32 = child.parse().unwrap();
        for pid in [daemon.parse().unwrap(), child, -child] {
            assert_eq!(
                unsafe { libc::kill(pid, 0) },
                -1,
                "{cause}: PID/group {pid} survived"
            );
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::ESRCH)
            );
        }

        let records: Vec<_> = std::fs::read_dir(root.join("runs")).unwrap().collect();
        assert_eq!(records.len(), 1);
        let rows = jsonl(&records[0].as_ref().unwrap().path());
        assert_eq!(rows.first().unwrap()["kind"], "runHeader");
        assert_eq!(rows.last().unwrap()["kind"], "runFooter");
        assert_eq!(
            rows.iter().filter(|row| row["kind"] == "runFooter").count(),
            1
        );
        let events: Vec<_> = rows
            .iter()
            .filter(|row| row.get("type").is_some())
            .collect();
        assert_eq!(
            events,
            cli.events
                .iter()
                .filter(|row| row.get("type").is_some())
                .collect::<Vec<_>>()
        );
        assert_eq!(
            events
                .iter()
                .filter(|row| row["type"] == "sessionClosed")
                .count(),
            1
        );
        assert_eq!(events.last().unwrap()["type"], "sessionClosed");
        assert_eq!(events.last().unwrap()["outcome"], "closed");
        std::fs::remove_dir_all(root).unwrap();
    }
}

#[test]
fn one_shot_record_warning_does_not_replace_turn_terminal() {
    if !daemon_bound() {
        return;
    }
    let root = temp_root("cli-run-record-failure");
    std::fs::write(root.join("runs"), "blocked").unwrap();
    let command = fixture_command(
        &root,
        &[
            "session",
            "run",
            "--agent",
            "codex",
            "--cwd",
            root.to_str().unwrap(),
            "--prompt",
            "hello",
        ],
    );
    let output = support::run_command(command, Duration::from_secs(20)).unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let events: Vec<serde_json::Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(
        events
            .iter()
            .any(|v| v["error"]["code"] == "record_write_failed")
    );
    assert_eq!(events.last().unwrap()["type"], "turnFinished");
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn cli_live_record_append_and_close_failure_preserve_lifecycle() {
    if !daemon_bound() {
        return;
    }
    let root = temp_root("cli-live-append-failure");
    let mut cli = LiveCli::spawn(
        fixture_command(&root, &["session", "live"]),
        Duration::from_secs(20),
    );
    cli.send(session_start(&root));
    loop {
        let event = cli.next();
        assert_ne!(event["type"], "sessionClosed", "{event}");
        if event["type"] == "turnFinished" {
            break;
        }
    }
    let record = std::fs::read_dir(root.join("runs"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    std::fs::rename(&record, root.join("saved-record.jsonl")).unwrap();
    std::fs::create_dir(&record).unwrap();
    cli.send(ClientCommand::TurnStart {
        session_id: SessionId("cli-live-m0".into()),
        turn_id: TurnId("turn-2".into()),
        prompt: "hello again".into(),
        images: Vec::new(),
    });
    loop {
        let event = cli.next();
        assert_ne!(event["type"], "sessionClosed", "{event}");
        if event["type"] == "turnFinished" {
            assert_eq!(event["outcome"], "succeeded");
            break;
        }
    }
    assert!(cli.finish().success());
    let closed = cli.events.last().unwrap();
    assert_eq!(closed["type"], "sessionClosed");
    assert_eq!(closed["outcome"], "closed");
    assert_eq!(
        cli.events[cli.events.len() - 2]["error"]["code"],
        "record_write_failed"
    );
    assert_eq!(
        cli.events
            .iter()
            .filter(|v| v["error"]["code"] == "record_write_failed")
            .count(),
        2
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn cli_live_closed_stdout_still_finishes_record_and_reaps_child() {
    if !daemon_bound() {
        return;
    }
    let root = temp_root("cli-live-stdout-closed");
    let mut cli = LiveCli::spawn_with_output_limit(
        fixture_command(&root, &["session", "live"]),
        Duration::from_secs(10),
        1,
    );
    cli.send(session_start(&root));
    assert_eq!(cli.next()["type"], "sessionStarted");
    assert_eq!(
        cli.finish().code(),
        Some(4),
        "broken stdout is a transport error, not a panic"
    );
    let record = std::fs::read_dir(root.join("runs"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let lines: Vec<serde_json::Value> = std::fs::read_to_string(record)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines.last().unwrap()["kind"], "runFooter");
    assert_eq!(lines[lines.len() - 2]["type"], "sessionClosed");
    assert_eq!(lines[lines.len() - 2]["outcome"], "closed");
    let diagnostics = std::fs::read_to_string(root.join("diagnostic.log")).unwrap();
    let cleanup = diagnostics
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .find(|event| event["event"] == "codex_cleanup_completed")
        .unwrap();
    let detail: serde_json::Value =
        serde_json::from_str(cleanup["detail"].as_str().unwrap()).unwrap();
    assert_eq!(detail["childWaited"], true);
    assert_eq!(detail["processGroupGone"], true);
    let pid = detail["childPid"].as_i64().unwrap() as i32;
    for target in [pid, -pid] {
        assert_eq!(unsafe { libc::kill(target, 0) }, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH)
        );
    }
    std::fs::remove_dir_all(root).unwrap();
}
