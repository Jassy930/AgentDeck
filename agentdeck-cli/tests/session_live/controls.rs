use super::{LiveCli, daemon_bound, fixture_command, jsonl, session_start, temp_root};
use serde_json::{Value, json};
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

fn decide(cli: &mut LiveCli, request_id: &Value, decision: &str, persist: bool) {
    cli.send_raw(
        &json!({
            "command": "actionDecision", "sessionId": "cli-live-m0",
            "decision": {"requestId": request_id, "decision": decision, "persist": persist}
        })
        .to_string(),
    );
}

fn control(cli: &mut LiveCli, agent: &str, control: Value) {
    cli.send_raw(
        &json!({
            "command": "vendorControl", "sessionId": "cli-live-m0",
            "payload": {"agentKind": agent, "control": control}
        })
        .to_string(),
    );
}

fn expect_error(cli: &mut LiveCli, code: &str) -> Value {
    let event = cli.next_event("error");
    assert_eq!(event["sessionId"], "cli-live-m0");
    assert_eq!(event["error"]["code"], code, "{event}");
    event["error"].clone()
}

#[test]
fn cc_decisions_retry_by_request_id_and_permission_mode() {
    if !daemon_bound() {
        return;
    }
    let root = temp_root("cc-controls");
    let command = fixture_command(&root, &["session", "live"]);
    let claude = root.join("bin/claude");
    std::fs::write(&claude, include_str!("../fixtures/cc-controls.sh")).unwrap();
    std::fs::set_permissions(claude, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut cli = LiveCli::spawn(command, Duration::from_secs(15));
    cli.send_raw(
        &json!({
            "command": "sessionStart", "agentKind": "claude_code", "sessionId": "cli-live-m0",
            "cwd": root, "vendorOptions": {"agentKind":"claude_code","permissionMode":"default"},
            "initialTurn": {"turnId": "t1", "prompt": "request both permissions"}
        })
        .to_string(),
    );
    let first = cli.next_event("actionRequest");
    let second = cli.next_event("actionRequest");
    let persistable = &first["request"];
    let once = &second["request"];
    assert_eq!(persistable["vendor"]["canPersist"], true);
    assert_eq!(once["vendor"]["canPersist"], false);
    assert_eq!(persistable["requestId"], "persistable");
    assert_eq!(once["requestId"], "once");

    decide(&mut cli, &once["requestId"], "approve", true);
    let error = expect_error(&mut cli, "cc-decision-persist-not-supported");
    assert!(error["message"].as_str().unwrap().contains("persist=false"));
    decide(&mut cli, &once["requestId"], "deny", false);
    decide(&mut cli, &persistable["requestId"], "approve", true);
    assert_eq!(cli.next_event("turnFinished")["outcome"], "succeeded");
    let answers = jsonl(&root.join("decisions.jsonl"));
    assert_eq!(answers.len(), 2);
    assert_eq!(answers[0]["response"]["request_id"], once["requestId"]);
    assert_eq!(answers[0]["response"]["response"]["behavior"], "deny");
    assert_eq!(
        answers[1]["response"]["request_id"],
        persistable["requestId"]
    );
    assert_eq!(
        answers[1]["response"]["response"],
        json!({
            "behavior": "allow", "updatedInput": {"command":"ls"},
            "updatedPermissions": [{"type":"setMode","mode":"acceptEdits","destination":"session"}]
        })
    );

    control(
        &mut cli,
        "claude_code",
        json!({"kind":"updatePermissionMode","payload":"plan"}),
    );
    let panel = cli.next_event("vendorPanelEvent");
    assert_eq!(panel["sessionId"], "cli-live-m0");
    assert_eq!(
        panel["payload"],
        json!({
            "agentKind":"claude_code","event":{"kind":"permissionModeChanged","mode":"plan"}
        })
    );
    control(
        &mut cli,
        "claude_code",
        json!({"kind":"updateOutputStyle","payload":{"name":"plain"}}),
    );
    expect_error(&mut cli, "cc-vendor-control-not-supported");
    assert_eq!(cli.finish().code(), Some(5));
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn codex_refuses_session_controls_and_action_decisions() {
    if !daemon_bound() {
        return;
    }
    let root = temp_root("codex-controls");
    let mut cli = LiveCli::spawn(
        fixture_command(&root, &["session", "live"]),
        Duration::from_secs(15),
    );
    cli.send(session_start(&root));
    cli.next_event("turnFinished");
    control(
        &mut cli,
        "codex",
        json!({"kind":"updateReasoningEffort","payload":"medium"}),
    );
    expect_error(&mut cli, "codex-vendor-control-requires-new-turn");
    control(
        &mut cli,
        "claude_code",
        json!({"kind":"updatePermissionMode","payload":"plan"}),
    );
    expect_error(&mut cli, "wrong-vendor");
    decide(&mut cli, &json!("no-approval"), "approve", false);
    expect_error(&mut cli, "action-decision-not-supported");
    assert_eq!(cli.finish().code(), Some(5));
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn final_error_carries_only_the_reference_that_was_written() {
    if !daemon_bound() {
        return;
    }
    for writable in [true, false] {
        let root = temp_root("final-error");
        if !writable {
            std::fs::create_dir(root.join("diagnostic.log")).unwrap();
        }
        let mut cli = LiveCli::spawn(
            fixture_command(&root, &["session", "live"]),
            Duration::from_secs(15),
        );
        cli.send(session_start(&root));
        cli.next_event("turnFinished");
        cli.send_raw(r#"{"command":"turnCancel","sessionId":"cli-live-m0","turnId":"turn-1"}"#);
        let raw = expect_error(&mut cli, "turn-not-active");
        assert_eq!(cli.finish().code(), Some(5));
        let last = cli.events.last().unwrap();
        assert!(last.get("type").is_none(), "{last}");
        let error = &last["error"];
        assert_eq!(error["code"], raw["code"]);
        assert_eq!(error["message"], raw["message"]);
        if writable {
            let reference = raw["diagnosticRef"].as_str().unwrap();
            assert_eq!(error["diagnosticRef"], reference);
            let (run, seq) = reference.rsplit_once(':').unwrap();
            let seq: u64 = seq.parse().unwrap();
            assert!(
                jsonl(&root.join("diagnostic.log"))
                    .iter()
                    .any(|row| row["runId"] == run && row["eventSeq"] == seq)
            );
        } else {
            assert!(raw["diagnosticRef"].is_null());
            assert!(error.get("diagnosticRef").is_none());
        }
        std::fs::remove_dir_all(root).unwrap();
    }
}
