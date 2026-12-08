//! Claude Code session owner — one long-lived `claude --print
//! --input-format stream-json --output-format stream-json
//! --permission-prompt-tool stdio` child per AgentDeck session.
//!
//! The owner task is the only holder of the child's stdin/stdout. It
//! serializes client commands and CC output in one `select!` loop:
//!
//!   - turn start  → `{"type":"user",...}` line + `TurnStarted`
//!   - turn cancel → `control_request{subtype:"interrupt"}`; CC answers
//!     with a `result(error_during_execution)` that becomes `canceled`
//!   - approval    → `control_request{subtype:"can_use_tool"}` from CC
//!     becomes `ActionRequest`; the decision goes back as
//!     `control_response{behavior:"allow"|"deny"}`
//!   - permission mode → `control_request{subtype:"set_permission_mode"}`
//!   - close       → stdin EOF, drain stdout, reap child and process group,
//!     then report `AgentSessionExit` (RuntimeHub emits `SessionClosed`)
//!
//! Wire shapes verified against `claude` 2.1.304 (2026-10-20); see
//! `docs/plans/2026-10-20-cc-interactive-session-design.md`.

use crate::agent::{AgentEventSender, AgentSessionExit};
use crate::claude_code::translate::{ClaudeCodeTranslator, PermissionRoute};
use crate::process::Child;
use agentdeck_protocol::{
    ActionDecision, ActionDecisionKind, AgentKind, ClaudeCodePermissionMode, ImageAttachment,
    InitialTurn, ProtocolError, ServerEvent, SessionId, SessionOutcome, ThreadId, TurnId,
    TurnNextState, TurnOutcome,
};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::ChildStdin;
use tokio::sync::{mpsc, oneshot};

/// How long a closing session may take to flush stdout and exit before
/// the owner kills its process group.
const CLOSE_GRACE: Duration = Duration::from_secs(10);
const STDERR_TAIL_BYTES: usize = 4096;

pub(crate) type Reply = oneshot::Sender<Result<(), ProtocolError>>;

pub(crate) enum SessionCommand {
    StartTurn {
        turn_id: TurnId,
        prompt: String,
        images: Vec<ImageAttachment>,
        reply: Reply,
    },
    CancelTurn {
        turn_id: TurnId,
        reply: Reply,
    },
    Decision {
        decision: ActionDecision,
        reply: Reply,
    },
    SetPermissionMode {
        mode: ClaudeCodePermissionMode,
        reply: Reply,
    },
    Close {
        reply: Reply,
    },
}

pub(crate) struct OwnerStart {
    pub session_id: SessionId,
    pub thread_id: ThreadId,
    pub permission_mode: ClaudeCodePermissionMode,
    pub initial_turn: Option<InitialTurn>,
}

/// Spawn the owner task for an already-spawned child (stdin/stdout/stderr
/// piped). Tests drive this with a fake child.
pub(crate) fn spawn_owner(
    mut child: Child,
    start: OwnerStart,
    events: AgentEventSender,
    exit: oneshot::Sender<AgentSessionExit>,
) -> Result<(mpsc::Sender<SessionCommand>, tokio::task::AbortHandle), ProtocolError> {
    let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
        return Err(error(
            "cc-spawn-failed",
            "claude child is missing stdio pipes",
        ));
    };
    let stderr_tail = child.stderr.take().map(|mut stderr| {
        tokio::spawn(async move {
            let mut buf = Vec::new();
            let _ = stderr.read_to_end(&mut buf).await;
            let start = buf.len().saturating_sub(STDERR_TAIL_BYTES);
            String::from_utf8_lossy(&buf[start..]).trim().to_string()
        })
    });
    let (commands_tx, commands) = mpsc::channel(16);
    let mut translator = ClaudeCodeTranslator::new(start.session_id.clone(), start.permission_mode);
    translator.set_thread_id(start.thread_id.clone());
    let owner = Owner {
        session_id: start.session_id,
        thread_id: start.thread_id,
        stdin: Some(stdin),
        translator,
        events,
        active_turn: None,
        cancel_requested: false,
        pending: HashMap::new(),
        pending_modes: HashMap::new(),
        next_control_id: 0,
    };
    let task = tokio::spawn(owner.run(
        child,
        BufReader::new(stdout),
        stderr_tail,
        commands,
        start.initial_turn,
        exit,
    ));
    Ok((commands_tx, task.abort_handle()))
}

struct Owner {
    session_id: SessionId,
    thread_id: ThreadId,
    stdin: Option<ChildStdin>,
    translator: ClaudeCodeTranslator,
    events: AgentEventSender,
    active_turn: Option<TurnId>,
    cancel_requested: bool,
    /// Open `can_use_tool` prompts keyed by control request id.
    pending: HashMap<String, PermissionRoute>,
    /// Our `set_permission_mode` requests awaiting CC's answer.
    pending_modes: HashMap<String, ClaudeCodePermissionMode>,
    next_control_id: u64,
}

impl Owner {
    async fn run(
        mut self,
        mut child: Child,
        stdout: BufReader<tokio::process::ChildStdout>,
        mut stderr_tail: Option<tokio::task::JoinHandle<String>>,
        mut commands: mpsc::Receiver<SessionCommand>,
        initial_turn: Option<InitialTurn>,
        exit: oneshot::Sender<AgentSessionExit>,
    ) {
        // `Child::id()` becomes None once an unexpected exit has been reaped.
        let process_group_id = child.id();
        let mut lines = stdout.lines();
        let mut closing = false;
        let mut failure = self
            .send_control(json!({"subtype": "initialize"}))
            .await
            .err();
        if failure.is_none()
            && let Some(turn) = initial_turn
        {
            failure = self
                .begin_turn(turn.turn_id, turn.prompt, turn.images)
                .await
                .err();
        }

        // Live phase: commands and CC output interleave.
        while failure.is_none() && !closing {
            tokio::select! {
                command = commands.recv() => match command {
                    Some(SessionCommand::Close { reply }) => {
                        let _ = reply.send(Ok(()));
                        closing = true;
                    }
                    Some(command) => self.handle_command(command).await,
                    // Every sender dropped: the adapter forgot this session.
                    None => closing = true,
                },
                line = lines.next_line() => match line {
                    Ok(Some(line)) => self.handle_line(&line).await,
                    Ok(None) => failure = Some(self.exited_error(&mut child, &mut stderr_tail).await),
                    Err(e) => failure = Some(error("cc-stdout-read-failed", format!("read claude stdout: {e}"))),
                },
            }
        }

        // Shutdown phase: interrupt a running turn, close stdin and keep
        // draining stdout so CC never blocks on a full pipe while exiting.
        if closing && self.active_turn.is_some() && !self.cancel_requested {
            self.cancel_requested = true;
            let _ = self.send_control(json!({"subtype": "interrupt"})).await;
        }
        self.stdin = None;
        let drained = tokio::time::timeout(CLOSE_GRACE, async {
            loop {
                tokio::select! {
                    command = commands.recv(), if !commands.is_closed() => {
                        if let Some(command) = command {
                            reject(command, "session-closing", "session is closing");
                        }
                    }
                    line = lines.next_line() => match line {
                        Ok(Some(line)) => self.handle_line(&line).await,
                        _ => break,
                    },
                }
            }
        })
        .await
        .is_ok();
        let cleanup_confirmed = reap(&mut child, process_group_id, drained).await;
        if !cleanup_confirmed {
            failure = Some(error(
                "cc-cleanup-failed",
                "could not confirm claude child and process group exit",
            ));
        }

        if let Some(turn_id) = self.active_turn.take() {
            let (outcome, turn_error) = if closing && failure.is_none() {
                (TurnOutcome::Canceled, None)
            } else {
                (TurnOutcome::Failed, failure.clone())
            };
            self.emit(self.turn_finished(turn_id, outcome, TurnNextState::Closing, turn_error))
                .await;
        }
        commands.close();
        while let Ok(command) = commands.try_recv() {
            reject(command, "session-closing", "session is closing");
        }
        let _ = exit.send(AgentSessionExit {
            thread_id: Some(self.thread_id.clone()),
            outcome: if failure.is_some() {
                SessionOutcome::Failed
            } else {
                SessionOutcome::Closed
            },
            error: failure,
            cleanup_confirmed,
        });
    }

    async fn handle_command(&mut self, command: SessionCommand) {
        match command {
            SessionCommand::StartTurn {
                turn_id,
                prompt,
                images,
                reply,
            } => {
                let _ = reply.send(self.begin_turn(turn_id, prompt, images).await);
            }
            SessionCommand::CancelTurn { turn_id, reply } => {
                let result = if self.active_turn.as_ref() != Some(&turn_id) {
                    Err(error(
                        "turn-not-active",
                        format!("turn {} is not running", turn_id.0),
                    ))
                } else if self.cancel_requested {
                    Ok(())
                } else {
                    self.cancel_requested = true;
                    self.send_control(json!({"subtype": "interrupt"}))
                        .await
                        .map(drop)
                };
                let _ = reply.send(result);
            }
            SessionCommand::Decision { decision, reply } => {
                let _ = reply.send(self.answer_permission(decision).await);
            }
            SessionCommand::SetPermissionMode { mode, reply } => {
                let result = self
                    .send_control(json!({
                        "subtype": "set_permission_mode",
                        "mode": super::adapter::permission_mode_to_cli(mode),
                    }))
                    .await
                    .map(|request_id| {
                        self.pending_modes.insert(request_id, mode);
                    });
                let _ = reply.send(result);
            }
            SessionCommand::Close { .. } => unreachable!("close is handled by the run loop"),
        }
    }

    async fn begin_turn(
        &mut self,
        turn_id: TurnId,
        prompt: String,
        images: Vec<ImageAttachment>,
    ) -> Result<(), ProtocolError> {
        if let Some(active) = &self.active_turn {
            return Err(error(
                "turn-already-running",
                format!("turn {} is still running", active.0),
            ));
        }
        self.write_line(&json!({
            "type": "user",
            "message": {"role": "user", "content": user_content(prompt, &images)},
        }))
        .await?;
        self.translator.set_turn_id(turn_id.clone());
        self.active_turn = Some(turn_id.clone());
        self.cancel_requested = false;
        self.emit(ServerEvent::TurnStarted {
            session_id: self.session_id.clone(),
            thread_id: self.thread_id.clone(),
            agent_kind: AgentKind::ClaudeCode,
            turn_id,
        })
        .await;
        Ok(())
    }

    async fn answer_permission(&mut self, decision: ActionDecision) -> Result<(), ProtocolError> {
        let Some(route) = self.pending.get(&decision.request_id) else {
            return Err(error(
                "cc-decision-no-route",
                format!("no pending permission for request {}", decision.request_id),
            ));
        };
        if decision.persist && route.suggestions.is_empty() {
            return Err(error(
                "cc-decision-persist-not-supported",
                format!(
                    "request {} has no permission suggestions; retry with persist=false",
                    decision.request_id
                ),
            ));
        }
        let response = match decision.decision {
            ActionDecisionKind::Approve => {
                let mut allow = json!({"behavior": "allow", "updatedInput": route.input});
                // AskUserQuestion reads the user's picks from updatedInput.answers.
                if let (Some(answers), Some(object)) =
                    (decision.answers, allow["updatedInput"].as_object_mut())
                {
                    object.insert("answers".into(), json!(answers));
                }
                if decision.persist {
                    allow["updatedPermissions"] = json!(route.suggestions);
                }
                allow
            }
            ActionDecisionKind::Deny => {
                let message = decision
                    .message
                    .filter(|message| !message.trim().is_empty())
                    .unwrap_or_else(|| "Denied by the user in AgentDeck".into());
                json!({"behavior": "deny", "message": message})
            }
        };
        self.write_line(&json!({
            "type": "control_response",
            "response": {
                "subtype": "success",
                "request_id": route.request_id,
                "response": response,
            },
        }))
        .await?;
        self.pending.remove(&decision.request_id);
        Ok(())
    }

    async fn handle_line(&mut self, line: &str) {
        let out = self.translator.translate_line(line);
        let parsed = serde_json::from_str::<Value>(line).unwrap_or(Value::Null);
        let request_id = parsed.get("request_id").and_then(Value::as_str);
        match parsed.get("type").and_then(Value::as_str) {
            _ if out.permission_route_hint.is_some() => {
                let route = out.permission_route_hint.expect("checked above");
                self.pending.insert(route.request_id.clone(), route);
            }
            Some("control_cancel_request") => {
                // 只回报确实挂着的请求：代理会记住先到的撤销，直到对应请求事件到达。
                if let Some(request_id) = request_id
                    && self.pending.remove(request_id).is_some()
                {
                    crate::runtime::hc_bridge::action_withdrawn(&self.session_id, request_id);
                }
            }
            Some("control_response") => self.handle_control_response(&parsed["response"]).await,
            Some("control_request") => {
                // We register no hooks or SDK MCP servers, so any other
                // inbound control request is unexpected; answer so CC never
                // waits on us forever.
                let _ = self
                    .write_line(&json!({
                        "type": "control_response",
                        "response": {
                            "subtype": "error",
                            "request_id": request_id,
                            "error": "unsupported control request",
                        },
                    }))
                    .await;
            }
            _ => {}
        }
        for mut event in out.events {
            if let ServerEvent::TurnFinished {
                outcome,
                error: turn_error,
                ..
            } = &mut event
            {
                // A result without a running turn has no caller to report to.
                if self.active_turn.take().is_none() {
                    continue;
                }
                if self.cancel_requested {
                    *outcome = TurnOutcome::Canceled;
                    *turn_error = None;
                }
                self.cancel_requested = false;
                self.pending.clear();
            }
            self.emit(event).await;
        }
    }

    /// Write one control request; returns its id so the caller can match
    /// CC's `control_response`.
    async fn send_control(&mut self, request: Value) -> Result<String, ProtocolError> {
        self.next_control_id += 1;
        let request_id = format!("agentdeck-{}", self.next_control_id);
        self.write_line(&json!({
            "type": "control_request",
            "request_id": request_id,
            "request": request,
        }))
        .await?;
        Ok(request_id)
    }

    /// CC answers `set_permission_mode` asynchronously. The client command was
    /// already acknowledged (RuntimeHub handles it inline), so the outcome is
    /// published as an event: the mode change, or a session error.
    async fn handle_control_response(&mut self, response: &Value) {
        let Some(mode) = response
            .get("request_id")
            .and_then(Value::as_str)
            .and_then(|id| self.pending_modes.remove(id))
        else {
            return;
        };
        if response.get("subtype").and_then(Value::as_str) == Some("success") {
            if let Some(event) = self.translator.observe_permission_mode(mode) {
                self.emit(event).await;
            }
            return;
        }
        let reason = response
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("claude rejected the permission mode");
        self.emit(ServerEvent::Error {
            session_id: Some(self.session_id.clone()),
            error: error("cc-permission-mode-rejected", reason),
        })
        .await;
    }

    async fn write_line(&mut self, value: &Value) -> Result<(), ProtocolError> {
        let Some(stdin) = self.stdin.as_mut() else {
            return Err(error("session-closing", "claude stdin is already closed"));
        };
        let mut line = value.to_string();
        line.push('\n');
        let write = async {
            stdin.write_all(line.as_bytes()).await?;
            stdin.flush().await
        };
        write
            .await
            .map_err(|e| error("cc-stdin-write-failed", format!("write claude stdin: {e}")))
    }

    async fn emit(&self, event: ServerEvent) {
        let _ = self.events.send(event).await;
    }

    fn turn_finished(
        &self,
        turn_id: TurnId,
        outcome: TurnOutcome,
        next_state: TurnNextState,
        error: Option<ProtocolError>,
    ) -> ServerEvent {
        ServerEvent::TurnFinished {
            session_id: self.session_id.clone(),
            thread_id: self.thread_id.clone(),
            agent_kind: AgentKind::ClaudeCode,
            turn_id,
            outcome,
            next_state,
            summary: None,
            error,
        }
    }

    async fn exited_error(
        &self,
        child: &mut Child,
        stderr_tail: &mut Option<tokio::task::JoinHandle<String>>,
    ) -> ProtocolError {
        let status = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
        let mut message = match status {
            Ok(Ok(status)) => format!("claude exited unexpectedly ({status})"),
            _ => "claude closed stdout unexpectedly".to_string(),
        };
        if let Some(tail) = stderr_tail.take()
            && let Ok(Ok(tail)) = tokio::time::timeout(Duration::from_secs(1), tail).await
            && !tail.is_empty()
        {
            message.push_str(": ");
            message.push_str(&tail);
        }
        error("cc-process-exited", message)
    }
}

/// Wait for the child (killing its process group if it would not exit in
/// time) and sweep any orphans left in the group. True once both are gone.
#[cfg(unix)]
async fn reap(child: &mut Child, process_group_id: Option<u32>, exited_gracefully: bool) -> bool {
    if !exited_gracefully
        || tokio::time::timeout(Duration::from_secs(2), child.wait())
            .await
            .is_err()
    {
        if let Some(pid) = process_group_id {
            let _ = kill_group(pid);
        }
        let _ = child.start_kill();
    }
    let reaped = tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .is_ok_and(|status| status.is_ok());
    let group_gone = if let Some(pid) = process_group_id {
        // Tool subprocesses (e.g. a backgrounded Bash) may outlive claude.
        kill_group(pid).is_ok() && confirm_group_exit(pid).await
    } else {
        false
    };
    reaped && group_gone
}

#[cfg(windows)]
async fn reap(child: &mut Child, _process_group_id: Option<u32>, exited_gracefully: bool) -> bool {
    if exited_gracefully {
        let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
    }
    child
        .terminate_tree_and_wait(Duration::from_secs(5))
        .await
        .is_ok()
}

fn reject(command: SessionCommand, code: &str, message: &str) {
    let reply = match command {
        SessionCommand::StartTurn { reply, .. }
        | SessionCommand::CancelTurn { reply, .. }
        | SessionCommand::Decision { reply, .. }
        | SessionCommand::SetPermissionMode { reply, .. }
        | SessionCommand::Close { reply } => reply,
    };
    let _ = reply.send(Err(error(code, message)));
}

/// stream-json 用户消息内容：纯文字保持字符串，带图时改成 content block 数组。
fn user_content(prompt: String, images: &[ImageAttachment]) -> Value {
    if images.is_empty() {
        return json!(prompt);
    }
    let mut blocks = Vec::new();
    if !prompt.trim().is_empty() {
        blocks.push(json!({"type": "text", "text": prompt}));
    }
    blocks.extend(images.iter().map(|image| {
        json!({
            "type": "image",
            "source": {"type": "base64", "media_type": image.media_type, "data": image.data},
        })
    }));
    Value::Array(blocks)
}

fn error(code: &str, message: impl Into<String>) -> ProtocolError {
    ProtocolError {
        code: code.into(),
        message: message.into(),
        diagnostic_ref: None,
    }
}

#[cfg(unix)]
fn kill_group(pid: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    if unsafe { libc_kill(-(pid as i32), SIGKILL) } != 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(ESRCH) {
            return Err(error);
        }
    }
    Ok(())
}

#[cfg(unix)]
async fn confirm_group_exit(pid: u32) -> bool {
    #[cfg(unix)]
    return tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if unsafe { libc_kill(-(pid as i32), 0) } != 0 {
                match std::io::Error::last_os_error().raw_os_error() {
                    Some(ESRCH) => return true,
                    // Darwin may report EPERM while only zombies remain.
                    Some(EPERM) => {}
                    _ => return false,
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or(false);
}

#[cfg(unix)]
const SIGKILL: i32 = 9;
#[cfg(unix)]
const ESRCH: i32 = 3;
#[cfg(unix)]
const EPERM: i32 = 1;
#[cfg(unix)]
unsafe extern "C" {
    #[link_name = "kill"]
    fn libc_kill(pid: i32, sig: i32) -> i32;
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentdeck_protocol::{AgentItem, AgentItemState};
    use std::process::Stdio;

    fn fake_claude_command(fail: bool) -> tokio::process::Command {
        let mut command = tokio::process::Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "claude_code::session::tests::native_claude_fixture",
                "--nocapture",
            ])
            .env(
                "AGENTDECK_FAKE_CLAUDE",
                if fail { "fail" } else { "normal" },
            );
        #[cfg(unix)]
        command.process_group(0);
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        command
    }

    #[test]
    fn native_claude_fixture() {
        use std::io::{BufRead, Write};
        let Ok(mode) = std::env::var("AGENTDECK_FAKE_CLAUDE") else {
            return;
        };
        let emit = |value: Value| {
            println!("{value}");
            std::io::stdout().flush().unwrap();
        };
        let finish = |text: &str| {
            emit(
                json!({"type":"assistant", "session_id":"thread-x", "message":{"id":"m", "content":[{"type":"text", "text":text}]}}),
            );
            emit(
                json!({"type":"result", "subtype":"success", "is_error":false, "session_id":"thread-x"}),
            );
        };
        for (index, line) in std::io::stdin().lock().lines().enumerate() {
            let value: Value = serde_json::from_str(&line.unwrap()).unwrap();
            if mode == "fail" {
                if index == 1 {
                    eprintln!("boom");
                    std::process::exit(3);
                }
                continue;
            }
            match value["type"].as_str() {
                Some("control_request") => match value["request"]["subtype"].as_str() {
                    Some("interrupt") => emit(
                        json!({"type":"result", "subtype":"error_during_execution", "is_error":true, "session_id":"thread-x"}),
                    ),
                    Some("initialize" | "set_permission_mode") => {
                        let denied = value["request"]["mode"] == "bypassPermissions";
                        emit(
                            json!({"type":"control_response", "response":{"subtype": if denied { "error" } else { "success" }, "request_id":value["request_id"], "response":{}, "error":if denied { "not launched with bypass" } else { "" }}}),
                        );
                    }
                    _ => {}
                },
                Some("control_response") => finish(if value["response"]["request_id"] == "ask-1" {
                    "got blue"
                } else {
                    "approved"
                }),
                Some("user") => match value["message"]["content"].as_str().unwrap_or("") {
                    "slow" => {}
                    "approve" => emit(
                        json!({"type":"control_request", "request_id":"perm-1", "request":{"subtype":"can_use_tool", "tool_name":"Bash", "input":{"command":"ls"}, "permission_suggestions":[]}}),
                    ),
                    "ask-me" => emit(
                        json!({"type":"control_request", "request_id":"ask-1", "request":{"subtype":"can_use_tool", "tool_name":"AskUserQuestion", "input":{"questions":[{"question":"color", "options":[{"label":"blue"}]}]}}}),
                    ),
                    _ => finish("hi"),
                },
                _ => {}
            }
        }
        std::process::exit(0);
    }

    async fn next(events: &mut mpsc::Receiver<ServerEvent>) -> ServerEvent {
        tokio::time::timeout(Duration::from_secs(5), events.recv())
            .await
            .expect("event within 5s")
            .expect("events channel open")
    }

    async fn call(
        commands: &mpsc::Sender<SessionCommand>,
        command: impl FnOnce(Reply) -> SessionCommand,
    ) -> Result<(), ProtocolError> {
        let (reply, answer) = oneshot::channel();
        commands.send(command(reply)).await.expect("owner alive");
        answer.await.expect("owner replies")
    }

    fn turn(id: &str) -> TurnId {
        TurnId(id.into())
    }

    #[test]
    fn user_content_keeps_plain_text_and_adds_image_blocks() {
        assert_eq!(user_content("hi".into(), &[]), json!("hi"));
        let png = ImageAttachment {
            media_type: "image/png".into(),
            data: "AAAA".into(),
        };
        assert_eq!(
            user_content("看图".into(), std::slice::from_ref(&png)),
            json!([
                {"type": "text", "text": "看图"},
                {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "AAAA"}},
            ])
        );
        assert_eq!(user_content(" ".into(), &[png])[0]["type"], "image");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn reaped_child_still_cleans_its_background_process_group() {
        let mut child = tokio::process::Command::new("sh")
            .args(["-c", "sleep 60 </dev/null >/dev/null 2>&1 & exit 3"])
            .process_group(0)
            .spawn()
            .expect("spawn fake claude with a background tool");
        let pid = child.id().unwrap();
        child.wait().await.expect("reap direct child");
        assert!(child.id().is_none());
        assert_eq!(unsafe { libc_kill(-(pid as i32), 0) }, 0);

        let cleaned = reap(&mut child, Some(pid), true).await;
        let group_gone = unsafe { libc_kill(-(pid as i32), 0) } != 0
            && std::io::Error::last_os_error().raw_os_error() == Some(ESRCH);
        let _ = kill_group(pid);
        assert!(cleaned, "cleanup must confirm the full process group exit");
        assert!(group_gone, "background tool outlived cleanup confirmation");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn missing_process_group_id_prevents_cleanup_confirmation() {
        let mut child = tokio::process::Command::new("sh")
            .args(["-c", "exit 0"])
            .process_group(0)
            .spawn()
            .expect("spawn fake claude");
        assert!(!reap(&mut child, None, true).await);
    }

    #[tokio::test]
    async fn one_child_serves_turns_approvals_cancel_and_close() {
        let child =
            crate::process::spawn(&mut fake_claude_command(false)).expect("spawn fake claude");
        let (events_tx, mut events) = mpsc::channel(64);
        let (exit_tx, exit_rx) = oneshot::channel();
        let (commands, _abort) = spawn_owner(
            child,
            OwnerStart {
                session_id: SessionId("s".into()),
                thread_id: ThreadId("thread-x".into()),
                permission_mode: ClaudeCodePermissionMode::Default,
                initial_turn: Some(InitialTurn {
                    turn_id: turn("t1"),
                    prompt: "hello".into(),
                    images: Vec::new(),
                }),
            },
            events_tx,
            exit_tx,
        )
        .expect("owner starts");

        // Turn 1 comes from the initial prompt.
        assert!(
            matches!(next(&mut events).await, ServerEvent::TurnStarted { turn_id, .. } if turn_id == turn("t1"))
        );
        assert!(
            matches!(next(&mut events).await, ServerEvent::AgentItem { item: AgentItem::AssistantMessage { text, .. }, state: AgentItemState::Completed, .. } if text == "hi")
        );
        assert!(
            matches!(next(&mut events).await, ServerEvent::TurnFinished { turn_id, outcome: TurnOutcome::Succeeded, next_state: TurnNextState::Ready, .. } if turn_id == turn("t1"))
        );

        // Turn 2 on the same child asks for approval.
        call(&commands, |reply| SessionCommand::StartTurn {
            turn_id: turn("t2"),
            prompt: "approve".into(),
            images: Vec::new(),
            reply,
        })
        .await
        .expect("second turn accepted");
        assert!(
            matches!(next(&mut events).await, ServerEvent::TurnStarted { turn_id, .. } if turn_id == turn("t2"))
        );
        let ServerEvent::ActionRequest { request, .. } = next(&mut events).await else {
            panic!("expected ActionRequest");
        };
        assert_eq!(request.request_id, "perm-1");
        let unknown = ActionDecision {
            request_id: "nope".into(),
            decision: ActionDecisionKind::Approve,
            persist: false,
            message: None,
            answers: None,
        };
        assert_eq!(
            call(&commands, |reply| SessionCommand::Decision {
                decision: unknown,
                reply
            })
            .await
            .unwrap_err()
            .code,
            "cc-decision-no-route"
        );
        let approve = ActionDecision {
            request_id: "perm-1".into(),
            decision: ActionDecisionKind::Approve,
            persist: false,
            message: None,
            answers: None,
        };
        call(&commands, |reply| SessionCommand::Decision {
            decision: approve,
            reply,
        })
        .await
        .expect("decision routed");
        assert!(
            matches!(next(&mut events).await, ServerEvent::AgentItem { item: AgentItem::AssistantMessage { text, .. }, .. } if text == "approved")
        );
        assert!(
            matches!(next(&mut events).await, ServerEvent::TurnFinished { turn_id, outcome: TurnOutcome::Succeeded, .. } if turn_id == turn("t2"))
        );

        // Turn 3 runs until interrupted; a concurrent turn is refused.
        call(&commands, |reply| SessionCommand::StartTurn {
            turn_id: turn("t3"),
            prompt: "slow".into(),
            images: Vec::new(),
            reply,
        })
        .await
        .expect("third turn accepted");
        assert!(
            matches!(next(&mut events).await, ServerEvent::TurnStarted { turn_id, .. } if turn_id == turn("t3"))
        );
        assert_eq!(
            call(&commands, |reply| SessionCommand::StartTurn {
                turn_id: turn("t4"),
                prompt: "x".into(),
                images: Vec::new(),
                reply
            })
            .await
            .unwrap_err()
            .code,
            "turn-already-running"
        );
        call(&commands, |reply| SessionCommand::CancelTurn {
            turn_id: turn("t3"),
            reply,
        })
        .await
        .expect("interrupt sent");
        assert!(
            matches!(next(&mut events).await, ServerEvent::TurnFinished { turn_id, outcome: TurnOutcome::Canceled, next_state: TurnNextState::Ready, error: None, .. } if turn_id == turn("t3"))
        );

        call(&commands, |reply| SessionCommand::Close { reply })
            .await
            .expect("close accepted");
        let exit = tokio::time::timeout(Duration::from_secs(15), exit_rx)
            .await
            .expect("owner exits")
            .expect("exit reported");
        assert!(matches!(exit.outcome, SessionOutcome::Closed));
        assert!(exit.error.is_none());
        assert!(exit.cleanup_confirmed);
        assert_eq!(exit.thread_id, Some(ThreadId("thread-x".into())));
    }

    #[tokio::test]
    async fn permission_mode_changes_follow_claude_answers() {
        let (events_tx, mut events) = mpsc::channel(64);
        let (exit_tx, _exit_rx) = oneshot::channel();
        let (commands, _abort) = spawn_owner(
            crate::process::spawn(&mut fake_claude_command(false)).expect("spawn fake claude"),
            OwnerStart {
                session_id: SessionId("s".into()),
                thread_id: ThreadId("thread-x".into()),
                permission_mode: ClaudeCodePermissionMode::Default,
                initial_turn: None,
            },
            events_tx,
            exit_tx,
        )
        .expect("owner starts");

        for mode in [
            ClaudeCodePermissionMode::Plan,
            ClaudeCodePermissionMode::BypassPermissions,
        ] {
            call(&commands, |reply| SessionCommand::SetPermissionMode {
                mode,
                reply,
            })
            .await
            .expect("request written");
        }
        assert!(matches!(
            next(&mut events).await,
            ServerEvent::VendorPanelEvent {
                payload: agentdeck_protocol::VendorPanelPayload::ClaudeCode(
                    agentdeck_protocol::ClaudeCodeVendorPanelEvent::PermissionModeChanged {
                        mode: ClaudeCodePermissionMode::Plan
                    }
                ),
                ..
            }
        ));
        assert!(matches!(
            next(&mut events).await,
            ServerEvent::Error { error, .. } if error.code == "cc-permission-mode-rejected"
        ));
    }

    #[tokio::test]
    async fn answers_ride_in_updated_input() {
        let (events_tx, mut events) = mpsc::channel(64);
        let (exit_tx, _exit_rx) = oneshot::channel();
        let (commands, _abort) = spawn_owner(
            crate::process::spawn(&mut fake_claude_command(false)).expect("spawn fake claude"),
            OwnerStart {
                session_id: SessionId("s".into()),
                thread_id: ThreadId("thread-x".into()),
                permission_mode: ClaudeCodePermissionMode::Default,
                initial_turn: Some(InitialTurn {
                    turn_id: turn("t1"),
                    prompt: "ask-me".into(),
                    images: Vec::new(),
                }),
            },
            events_tx,
            exit_tx,
        )
        .expect("owner starts");
        assert!(matches!(
            next(&mut events).await,
            ServerEvent::TurnStarted { .. }
        ));
        assert!(matches!(
            next(&mut events).await,
            ServerEvent::ActionRequest { .. }
        ));
        let answer = ActionDecision {
            request_id: "ask-1".into(),
            decision: ActionDecisionKind::Approve,
            persist: false,
            message: None,
            answers: Some([("color".to_string(), "blue".to_string())].into()),
        };
        call(&commands, |reply| SessionCommand::Decision {
            decision: answer,
            reply,
        })
        .await
        .expect("answer routed");
        assert!(matches!(
            next(&mut events).await,
            ServerEvent::AgentItem { item: AgentItem::AssistantMessage { text, .. }, .. } if text == "got blue"
        ));
    }

    #[tokio::test]
    async fn unexpected_child_exit_fails_the_running_turn_and_session() {
        let (events_tx, mut events) = mpsc::channel(64);
        let (exit_tx, exit_rx) = oneshot::channel();
        let _owner = spawn_owner(
            crate::process::spawn(&mut fake_claude_command(true)).expect("spawn"),
            OwnerStart {
                session_id: SessionId("s".into()),
                thread_id: ThreadId("thread-x".into()),
                permission_mode: ClaudeCodePermissionMode::Default,
                initial_turn: Some(InitialTurn {
                    turn_id: turn("t1"),
                    prompt: "hello".into(),
                    images: Vec::new(),
                }),
            },
            events_tx,
            exit_tx,
        )
        .expect("owner starts");
        assert!(matches!(
            next(&mut events).await,
            ServerEvent::TurnStarted { .. }
        ));
        let ServerEvent::TurnFinished {
            outcome: TurnOutcome::Failed,
            next_state: TurnNextState::Closing,
            error: Some(error),
            ..
        } = next(&mut events).await
        else {
            panic!("expected failed closing turn");
        };
        assert_eq!(error.code, "cc-process-exited");
        assert!(
            error.message.contains("boom"),
            "stderr tail in {}",
            error.message
        );
        let exit = tokio::time::timeout(Duration::from_secs(15), exit_rx)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(exit.outcome, SessionOutcome::Failed));
        assert!(exit.cleanup_confirmed);
    }
}
