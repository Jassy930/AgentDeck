//! Routes incoming session requests to the appropriate adapter by
//! AgentKind, and holds per-session locks (K2: same sessionId cannot
//! run concurrent turns; agentKind is immutable per session).

use super::hc_bridge::HcBridge;
use crate::agent::{AgentEventSender, AgentSessionHandle, DynAgent};
use crate::diag::{self, DiagnosticEvent};
use crate::record::{RunRecord, RunRecordOpenError};
use agentdeck_protocol::{
    ActionDecision, AgentKind, HistoryReply, HistoryRequest, HistoryResponse, ImageAttachment,
    ProtocolError, SessionCapabilities, SessionId, SessionStart, ThreadId, TurnId,
    VendorControlPayload, effective_history_list_limit, valid_turn_input,
};
use std::collections::{BTreeMap, HashMap};
#[cfg(unix)]
use std::io;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::{Mutex, watch};
use tokio::task::JoinSet;

/// CLI 安装和更新要下载安装包，给足时间；桌面端等待上限需大于它。
const AGENT_SETUP_TIMEOUT: Duration = Duration::from_secs(600);

/// Leave two seconds below the hub's 32-second request deadline so a hung
/// source cannot discard items already returned by another source.
const HISTORY_SOURCE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy)]
enum AgentSetupAction {
    Install,
    Update,
}

impl AgentSetupAction {
    fn label(self) -> &'static str {
        match self {
            Self::Install => "安装",
            Self::Update => "更新",
        }
    }

    fn failed(self, message: impl Into<String>) -> ProtocolError {
        ProtocolError {
            code: match self {
                Self::Install => "agent-install-failed",
                Self::Update => "agent-update-failed",
            }
            .into(),
            message: message.into(),
            diagnostic_ref: None,
        }
    }
}

async fn run_agent_setup(
    mut command: Command,
    mut cancel: watch::Receiver<bool>,
    timeout: Duration,
    action: AgentSetupAction,
) -> Result<String, ProtocolError> {
    let label = action.label();
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    command.process_group(0);
    let mut child = crate::process::spawn(&mut command)
        .map_err(|error| action.failed(format!("无法启动{label}命令：{error}")))?;
    #[cfg(unix)]
    let pid = child.id().expect("newly spawned updater has a pid");
    let mut stdout = child.stdout.take().expect("updater stdout is piped");
    let mut stderr = child.stderr.take().expect("updater stderr is piped");
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let result = tokio::select! {
        biased;
        _ = cancel.wait_for(|cancelled| *cancelled) => Err(format!("{label}已取消")),
        _ = tokio::time::sleep(timeout) => Err(format!("{label}超过 {}s 未完成", timeout.as_secs())),
        result = async {
            // Keep draining both pipes while the direct process runs. On Windows,
            // a launcher exit starts the job grace period even if descendants
            // still hold pipe writers, so EOF cannot postpone tree cleanup.
            tokio::try_join!(
                async {
                    let status = child.wait().await
                        .map_err(|error| format!("等待{label}命令失败：{error}"))?;
                    #[cfg(windows)]
                    child.wait_for_tree_empty(Duration::from_secs(1)).await
                        .map_err(|error| format!("{label}命令退出后未确认进程树清空，未确认完成：{error}"))?;
                    Ok::<_, String>(status)
                },
                async {
                    stdout.read_to_end(&mut out).await
                        .map_err(|error| format!("读取{label}输出失败：{error}"))
                },
                async {
                    stderr.read_to_end(&mut err).await
                        .map_err(|error| format!("读取{label}错误输出失败：{error}"))
                },
            )
        } => result.map(|(status, _, _)| status),
    };
    let status = match result {
        Ok(status) => status,
        Err(message) => {
            // 包管理器会再启动安装脚本；只杀 CLI 会留下仍在写文件的后代。
            #[cfg(unix)]
            let cleanup = async {
                signal_update_group(pid, 9)?;
                if child.id().is_some() {
                    child.start_kill()?;
                }
                child.wait().await?;
                while signal_update_group(pid, 0)? {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Ok::<_, io::Error>(())
            };
            #[cfg(windows)]
            let cleanup = child.terminate_tree_and_wait(Duration::from_secs(1));
            return Err(action.failed(
                match tokio::time::timeout(Duration::from_secs(1), cleanup).await {
                    Ok(Ok(())) => format!("{message}，已终止"),
                    Ok(Err(error)) => format!("{message}；{label}进程清理失败：{error}"),
                    Err(_) => format!("{message}；{label}进程清理超时"),
                },
            ));
        }
    };
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out),
        String::from_utf8_lossy(&err)
    )
    .trim()
    .to_string();
    if status.success() {
        Ok(text)
    } else {
        Err(action.failed(format!("{label}失败（{status}）：{text}")))
    }
}

#[cfg(unix)]
fn signal_update_group(pid: u32, signal: i32) -> io::Result<bool> {
    unsafe extern "C" {
        #[link_name = "kill"]
        fn kill_group(pid: i32, signal: i32) -> i32;
    }
    if unsafe { kill_group(-(pid as i32), signal) } == 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(3) {
        Ok(false)
    } else if signal == 0 && error.raw_os_error() == Some(1) {
        // Darwin 在进程组只剩僵尸进程时返回 EPERM，仍须等待系统回收。
        Ok(true)
    } else {
        Err(error)
    }
}

/// Routes by AgentKind; holds per-session ownership to enforce K2.
pub struct AgentRouter {
    agents: BTreeMap<AgentKind, DynAgent>,
    sessions: Arc<Mutex<HashMap<SessionId, AgentKind>>>,
    pub(super) records: Mutex<HashMap<SessionId, RunRecord>>,
}

impl AgentRouter {
    pub fn new() -> Self {
        Self {
            agents: BTreeMap::new(),
            sessions: Arc::new(Mutex::new(HashMap::new())),
            records: Mutex::new(HashMap::new()),
        }
    }

    pub fn register(&mut self, agent: DynAgent) {
        let kind = agent.kind();
        self.agents.insert(kind, agent);
    }

    pub fn list_agents(&self) -> Vec<AgentKind> {
        self.agents.keys().copied().collect()
    }

    pub fn capabilities(&self, kind: AgentKind) -> Option<SessionCapabilities> {
        self.agents.get(&kind).map(|a| a.capabilities())
    }

    /// `AgentUpdate`：跑 CLI 自更新命令，返回合并后的输出；非零退出或超时即失败。
    pub async fn update_agent(
        &self,
        kind: AgentKind,
        cancel: watch::Receiver<bool>,
    ) -> Result<String, ProtocolError> {
        self.setup_agent(kind, cancel, AgentSetupAction::Update)
            .await
    }

    pub async fn install_agent(
        &self,
        kind: AgentKind,
        cancel: watch::Receiver<bool>,
    ) -> Result<String, ProtocolError> {
        self.setup_agent(kind, cancel, AgentSetupAction::Install)
            .await
    }

    async fn setup_agent(
        &self,
        kind: AgentKind,
        mut cancel: watch::Receiver<bool>,
        action: AgentSetupAction,
    ) -> Result<String, ProtocolError> {
        let agent = self.agents.get(&kind).ok_or_else(|| ProtocolError {
            code: "agent-not-registered".into(),
            message: format!("no adapter registered for agentKind={kind:?}"),
            diagnostic_ref: None,
        })?;
        let command = tokio::select! {
            biased;
            _ = cancel.wait_for(|cancelled| *cancelled) => return Err(action.failed(format!("{}已取消", action.label()))),
            command = async {
                match action {
                    AgentSetupAction::Install => agent.install_command().await,
                    AgentSetupAction::Update => agent.update_command().await,
                }
            } => command?,
        };
        run_agent_setup(command, cancel, AGENT_SETUP_TIMEOUT, action).await
    }

    /// `AgentCapabilities` 查询：agent_version 换成实际安装版本。
    pub async fn detected_capabilities(&self, kind: AgentKind) -> Option<SessionCapabilities> {
        let agent = self.agents.get(&kind)?;
        let mut caps = agent.capabilities();
        caps.agent_version = agent.detected_version().await;
        Some(caps)
    }

    pub async fn start_session(
        &self,
        start: SessionStart,
        events: AgentEventSender,
    ) -> Result<AgentSessionHandle, ProtocolError> {
        self.start_session_with_bridge(start, events, None).await
    }

    pub(super) async fn start_session_with_bridge(
        &self,
        start: SessionStart,
        events: AgentEventSender,
        bridge: Option<&HcBridge>,
    ) -> Result<AgentSessionHandle, ProtocolError> {
        validate_session_start(&start)?;
        let session_id = start.session_id.clone();
        let agent_kind = start.agent_kind;
        let agent = self.agents.get(&agent_kind).ok_or_else(|| ProtocolError {
            code: "agent-not-registered".into(),
            message: format!("no adapter registered for agentKind={agent_kind:?}"),
            diagnostic_ref: None,
        })?;

        // Register the client-owned ID before vendor I/O so TurnCancel and
        // SessionClose can route while the adapter is still initializing.
        {
            let mut sessions = self.sessions.lock().await;
            if sessions.contains_key(&session_id) {
                return Err(duplicate_session_error(&session_id));
            }
            sessions.insert(session_id.clone(), agent_kind);
        }

        match RunRecord::open(
            session_id.0.clone(),
            agent_kind,
            || agent.capabilities().agent_version,
            &start.cwd,
        ) {
            Ok(record) => {
                self.records.lock().await.insert(session_id.clone(), record);
            }
            Err(RunRecordOpenError::AlreadyExists) => {
                self.unregister_session(&session_id).await;
                return Err(duplicate_session_error(&session_id));
            }
            Err(RunRecordOpenError::WriteFailed(reason)) => {
                let _ = events.send(record_warning(&session_id, reason)).await;
            }
        }
        let attached = match bridge {
            Some(bridge) => bridge.attach(&start).await,
            None => false,
        };
        match agent.start_session(start, events).await {
            Ok(handle) => Ok(handle),
            Err(error) => {
                if let (Some(bridge), true) = (bridge, attached) {
                    bridge.detach(&session_id);
                }
                self.unregister_session(&session_id).await;
                // The writer must consume queued startup events and the hub's
                // failure event before it closes this record during drain.
                Err(error)
            }
        }
    }

    pub async fn start_turn(
        &self,
        session_id: &SessionId,
        turn_id: TurnId,
        prompt: String,
        images: Vec<ImageAttachment>,
    ) -> Result<(), ProtocolError> {
        if !valid_turn_input(&prompt, &images) {
            return Err(ProtocolError {
                code: "invalid-turn".into(),
                message: "a turn needs text or images, and images must be png/jpeg/gif/webp".into(),
                diagnostic_ref: None,
            });
        }
        let kind = self.lookup_session(session_id).await?;
        self.agents
            .get(&kind)
            .expect("registered session must retain its adapter")
            .start_turn(session_id, turn_id, prompt, images)
            .await
    }

    pub async fn cancel_turn(
        &self,
        session_id: &SessionId,
        turn_id: &TurnId,
    ) -> Result<(), ProtocolError> {
        let kind = self.lookup_session(session_id).await?;
        self.agents
            .get(&kind)
            .expect("registered session must retain its adapter")
            .cancel_turn(session_id, turn_id)
            .await
    }

    pub async fn close_session(&self, session_id: &SessionId) -> Result<(), ProtocolError> {
        let kind = self.lookup_session(session_id).await?;
        self.agents
            .get(&kind)
            .expect("registered session must retain its adapter")
            .close_session(session_id)
            .await
    }

    /// Remove a terminal session from the routing table. RuntimeHub calls
    /// this only after the owner reports that process cleanup and `wait`
    /// completed, immediately before publishing `SessionClosed`.
    pub async fn unregister_session(&self, session_id: &SessionId) {
        self.sessions.lock().await.remove(session_id);
    }

    /// Notify the owning adapter while RuntimeHub holds its session-admission
    /// gate. The Hub enqueues the old terminal before releasing that gate, so
    /// replacement starts cannot race the adapter-local slot transition.
    pub async fn session_retired(
        &self,
        agent_kind: AgentKind,
        session_id: &SessionId,
        cleanup_confirmed: bool,
    ) {
        if let Some(agent) = self.agents.get(&agent_kind) {
            agent.session_retired(session_id, cleanup_confirmed).await;
        }
    }

    pub async fn continue_thread(
        &self,
        thread_id: ThreadId,
        agent_kind: AgentKind,
        cwd: std::path::PathBuf,
        prompt: String,
        events: AgentEventSender,
    ) -> Result<AgentSessionHandle, ProtocolError> {
        let agent = self.agents.get(&agent_kind).ok_or_else(|| ProtocolError {
            code: "agent-not-registered".into(),
            message: format!("no adapter registered for agentKind={:?}", agent_kind),
            diagnostic_ref: None,
        })?;
        let handle = agent
            .continue_thread(thread_id, cwd, prompt, events)
            .await?;
        self.sessions
            .lock()
            .await
            .insert(handle.session_id.clone(), handle.agent_kind);
        Ok(handle)
    }

    pub async fn submit_decision(
        &self,
        session_id: &SessionId,
        decision: ActionDecision,
    ) -> Result<(), ProtocolError> {
        let kind = self.lookup_session(session_id).await?;
        self.agents
            .get(&kind)
            .unwrap()
            .submit_decision(session_id, decision)
            .await
    }

    pub async fn submit_vendor_control(
        &self,
        session_id: &SessionId,
        payload: VendorControlPayload,
    ) -> Result<(), ProtocolError> {
        let kind = self.lookup_session(session_id).await?;
        self.agents
            .get(&kind)
            .unwrap()
            .submit_vendor_control(session_id, payload)
            .await
    }

    pub async fn cancel(&self, session_id: &SessionId) -> Result<(), ProtocolError> {
        let kind = self.lookup_session(session_id).await?;
        self.agents.get(&kind).unwrap().cancel(session_id).await?;
        self.unregister_session(session_id).await;
        Ok(())
    }

    /// Route a `HistoryRequest` to the matching adapter. For `List` with
    /// `agent_kind = None` we fan out to every registered adapter and
    /// merge the resulting `HistoryListItem`s (newest first by
    /// `last_active_ms`). A single adapter's failure during cross-agent
    /// list does NOT block the others — surfacing partial results is
    /// preferable to surfacing zero. An empty router and an all-sources
    /// failure are reported explicitly instead of masquerading as an empty
    /// history. Read / Archive / Unarchive / Rename always carry an explicit
    /// `agent_kind` and route to one adapter.
    ///
    /// Added by Task 4C — Phase 4 finalization.
    pub async fn handle_history(
        &self,
        request: HistoryRequest,
    ) -> Result<HistoryReply, ProtocolError> {
        let agent_kind = match &request {
            HistoryRequest::List {
                agent_kind: Some(k),
                ..
            } => *k,
            HistoryRequest::List {
                agent_kind: None, ..
            } => {
                return self.handle_history_cross_agent(request).await;
            }
            HistoryRequest::Read { agent_kind, .. }
            | HistoryRequest::Archive { agent_kind, .. }
            | HistoryRequest::Unarchive { agent_kind, .. }
            | HistoryRequest::Rename { agent_kind, .. } => *agent_kind,
        };
        let agent = self.agents.get(&agent_kind).ok_or_else(|| ProtocolError {
            code: "agent-not-registered".into(),
            message: format!("no adapter registered for agentKind={:?}", agent_kind),
            diagnostic_ref: None,
        })?;
        agent.handle_history(request).await
    }

    /// Fan-out helper for cross-agent `List`. Queries every registered
    /// adapter with the agent-specific `List` (cwd_filter preserved),
    /// merges items, and sorts newest-first. Per-adapter errors and
    /// wrong-variant responses are recorded as failed sources. If at least
    /// one source succeeds, the caller gets its best-effort result; if every
    /// source fails, the caller gets one deterministic aggregate error.
    async fn handle_history_cross_agent(
        &self,
        request: HistoryRequest,
    ) -> Result<HistoryReply, ProtocolError> {
        self.handle_history_cross_agent_with_timeout(request, HISTORY_SOURCE_TIMEOUT)
            .await
    }

    async fn handle_history_cross_agent_with_timeout(
        &self,
        request: HistoryRequest,
        source_timeout: Duration,
    ) -> Result<HistoryReply, ProtocolError> {
        let (cwd_filter, limit) = match &request {
            HistoryRequest::List {
                cwd_filter, limit, ..
            } => (cwd_filter.clone(), *limit),
            _ => unreachable!("handle_history_cross_agent only called for List"),
        };

        if self.agents.is_empty() {
            return Err(ProtocolError {
                code: "history-no-sources".into(),
                message: "no history sources are registered".into(),
                diagnostic_ref: None,
            });
        }

        let mut pending = JoinSet::new();
        for (kind, agent) in &self.agents {
            let kind = *kind;
            let agent = Arc::clone(agent);
            let source_deadline = tokio::time::Instant::now() + source_timeout;
            let req = HistoryRequest::List {
                request_id: None,
                agent_kind: Some(kind),
                cwd_filter: cwd_filter.clone(),
                limit,
            };
            pending.spawn(async move {
                let result =
                    match tokio::time::timeout_at(source_deadline, agent.handle_history(req)).await
                    {
                        Ok(result) => result,
                        Err(_) => Err(ProtocolError {
                            code: "history-source-timeout".into(),
                            message: format!(
                                "history source {} exceeded the {source_timeout:?} router deadline",
                                kind.as_str()
                            ),
                            diagnostic_ref: None,
                        }),
                    };
                (kind, result)
            });
        }

        let mut all = Vec::new();
        let mut warnings = Vec::new();
        let mut successful_sources = Vec::new();
        let mut failed_sources = Vec::new();
        let mut task_failures = Vec::new();
        while let Some(joined) = pending.join_next().await {
            let (kind, result) = match joined {
                Ok(result) => result,
                Err(error) => {
                    task_failures.push(format!("adapter task failed: {error}"));
                    continue;
                }
            };
            match result {
                Ok(HistoryReply {
                    response: HistoryResponse::List(items),
                    warnings: source_warnings,
                }) => {
                    successful_sources.push(kind);
                    all.extend(items);
                    warnings.extend(source_warnings);
                }
                Ok(HistoryReply { response, .. }) => {
                    let response_kind = match response {
                        HistoryResponse::Read(_) => "read",
                        HistoryResponse::Ack => "ack",
                        HistoryResponse::List(_) => unreachable!("List handled above"),
                    };
                    failed_sources.push((
                        kind,
                        ProtocolError {
                            code: "history-source-invalid-response".into(),
                            message: format!(
                                "history source {} returned {response_kind} for a list request",
                                kind.as_str()
                            ),
                            diagnostic_ref: None,
                        },
                    ));
                }
                Err(error) => failed_sources.push((kind, error)),
            }
        }

        if successful_sources.is_empty() {
            failed_sources.sort_by_key(|(kind, _)| *kind);
            let failures = failed_sources
                .iter()
                .map(|(kind, error)| format!("{}={}: {}", kind.as_str(), error.code, error.message))
                .chain(task_failures)
                .collect::<Vec<_>>()
                .join(", ");
            return Err(ProtocolError {
                code: "history-all-sources-failed".into(),
                message: format!("all registered history sources failed ({failures})"),
                diagnostic_ref: None,
            });
        }

        all.sort_by_key(|item| std::cmp::Reverse(item.last_active_ms));
        all.truncate(effective_history_list_limit(limit));
        warnings.sort_by_key(|warning| warning.agent_kind);
        Ok(HistoryReply {
            response: HistoryResponse::List(all),
            warnings,
        })
    }

    async fn lookup_session(&self, sid: &SessionId) -> Result<AgentKind, ProtocolError> {
        self.sessions
            .lock()
            .await
            .get(sid)
            .copied()
            .ok_or_else(|| ProtocolError {
                code: "session-not-found".into(),
                message: format!("session {:?} unknown to router", sid),
                diagnostic_ref: None,
            })
    }
}

pub(super) const SESSION_ALREADY_EXISTS: &str = "session-already-exists";

pub(super) fn duplicate_session_error(session_id: &SessionId) -> ProtocolError {
    ProtocolError {
        code: SESSION_ALREADY_EXISTS.into(),
        message: format!(
            "sessionId {:?} is already used; choose a new sessionId",
            session_id.0
        ),
        diagnostic_ref: None,
    }
}

pub(super) fn record_warning(
    session_id: &SessionId,
    reason: String,
) -> agentdeck_protocol::ServerEvent {
    let diagnostic_ref = diag::log_session(
        &session_id.0,
        DiagnosticEvent::new("record_write_failed")
            .level("warning")
            .detail(reason),
    );
    agentdeck_protocol::ServerEvent::Error {
        session_id: Some(session_id.clone()),
        error: ProtocolError {
            code: "record_write_failed".into(),
            message: "run record could not be written; the session can continue".into(),
            diagnostic_ref,
        },
    }
}

fn validate_session_start(start: &SessionStart) -> Result<(), ProtocolError> {
    if start.session_id.0.trim().is_empty() {
        return Err(ProtocolError {
            code: "invalid-session".into(),
            message: "sessionId must be non-empty".into(),
            diagnostic_ref: None,
        });
    }
    if start
        .resume_thread_id
        .as_ref()
        .is_some_and(|thread_id| thread_id.0.trim().is_empty())
    {
        return Err(ProtocolError {
            code: "invalid-thread".into(),
            message: "resumeThreadId must be non-empty when provided".into(),
            diagnostic_ref: None,
        });
    }
    if let Some(initial_turn) = &start.initial_turn
        && (initial_turn.turn_id.0.trim().is_empty()
            || !valid_turn_input(&initial_turn.prompt, &initial_turn.images))
    {
        return Err(ProtocolError {
            code: "invalid-turn".into(),
            message: "initialTurn.turnId and prompt must be non-empty".into(),
            diagnostic_ref: None,
        });
    }
    let vendor_matches = matches!(
        (start.agent_kind, &start.vendor_options),
        (
            AgentKind::Codex,
            agentdeck_protocol::VendorSessionOptions::Codex(_)
        ) | (
            AgentKind::ClaudeCode,
            agentdeck_protocol::VendorSessionOptions::ClaudeCode(_)
        )
    );
    if !vendor_matches {
        return Err(ProtocolError {
            code: "wrong-vendor".into(),
            message: "agentKind must match vendorOptions.agentKind".into(),
            diagnostic_ref: None,
        });
    }
    Ok(())
}

impl Default for AgentRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for AgentRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentRouter")
            .field("agent_kinds", &self.agents.keys().collect::<Vec<_>>())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::{Agent, AgentEventSender, AgentSessionHandle};
    use agentdeck_protocol::{
        ClaudeCodePermissionMode, ClaudeCodeSessionOptions, CodexApprovalPolicy,
        CodexReasoningEffort, CodexSandboxMode, CodexSessionOptions, HistoryListItem, InitialTurn,
        RuntimeOptions, VendorCapabilities, VendorSessionOptions,
    };

    enum HistoryBehavior {
        Immediate(Vec<HistoryListItem>),
        Pending,
    }

    struct HistoryOnlyAgent {
        kind: AgentKind,
        behavior: HistoryBehavior,
    }

    #[async_trait::async_trait]
    impl Agent for HistoryOnlyAgent {
        fn kind(&self) -> AgentKind {
            self.kind
        }

        fn capabilities(&self) -> SessionCapabilities {
            SessionCapabilities {
                agent_kind: self.kind,
                agent_version: "history-timeout-stub".into(),
                features: Default::default(),
                vendor: match self.kind {
                    AgentKind::Codex => VendorCapabilities::Codex(Default::default()),
                    AgentKind::ClaudeCode => VendorCapabilities::ClaudeCode(Default::default()),
                },
            }
        }

        async fn start_session(
            &self,
            _: SessionStart,
            _: AgentEventSender,
        ) -> Result<AgentSessionHandle, ProtocolError> {
            unimplemented!("history-only test stub")
        }

        async fn continue_thread(
            &self,
            _: ThreadId,
            _: std::path::PathBuf,
            _: String,
            _: AgentEventSender,
        ) -> Result<AgentSessionHandle, ProtocolError> {
            unimplemented!("history-only test stub")
        }

        async fn submit_decision(
            &self,
            _: &SessionId,
            _: ActionDecision,
        ) -> Result<(), ProtocolError> {
            Ok(())
        }

        async fn submit_vendor_control(
            &self,
            _: &SessionId,
            _: VendorControlPayload,
        ) -> Result<(), ProtocolError> {
            Ok(())
        }

        async fn cancel(&self, _: &SessionId) -> Result<(), ProtocolError> {
            Ok(())
        }

        async fn install_command(&self) -> Result<tokio::process::Command, ProtocolError> {
            #[cfg(unix)]
            let script = match self.kind {
                AgentKind::Codex => "echo installed",
                AgentKind::ClaudeCode => "echo install-boom >&2; exit 4",
            };
            #[cfg(windows)]
            let script = match self.kind {
                AgentKind::Codex => "echo installed",
                AgentKind::ClaudeCode => "echo install-boom 1>&2 & exit /b 4",
            };
            #[cfg(unix)]
            let mut command = tokio::process::Command::new("/bin/sh");
            #[cfg(unix)]
            command.args(["-c", script]);
            #[cfg(windows)]
            let mut command = tokio::process::Command::new("cmd.exe");
            #[cfg(windows)]
            command.args(["/D", "/C", script]);
            Ok(command)
        }

        async fn update_command(&self) -> Result<tokio::process::Command, ProtocolError> {
            #[cfg(unix)]
            let script = match self.kind {
                AgentKind::Codex => "echo updated",
                AgentKind::ClaudeCode => "echo boom >&2; exit 3",
            };
            #[cfg(windows)]
            let script = match self.kind {
                AgentKind::Codex => "echo updated",
                AgentKind::ClaudeCode => "echo boom 1>&2 & exit /b 3",
            };
            #[cfg(unix)]
            let mut command = tokio::process::Command::new("/bin/sh");
            #[cfg(unix)]
            command.args(["-c", script]);
            #[cfg(windows)]
            let mut command = tokio::process::Command::new("cmd.exe");
            #[cfg(windows)]
            command.args(["/D", "/C", script]);
            Ok(command)
        }

        async fn handle_history(&self, _: HistoryRequest) -> Result<HistoryReply, ProtocolError> {
            match &self.behavior {
                HistoryBehavior::Immediate(items) => {
                    Ok(HistoryResponse::List(items.clone()).into())
                }
                HistoryBehavior::Pending => std::future::pending().await,
            }
        }
    }

    fn history_item(kind: AgentKind, thread_id: &str) -> HistoryListItem {
        HistoryListItem {
            thread_id: ThreadId(thread_id.into()),
            agent_kind: kind,
            title: Some("available source".into()),
            cwd: "/tmp/history-timeout-test".into(),
            last_active_ms: 42,
            archived: false,
        }
    }

    fn cross_agent_request() -> HistoryRequest {
        HistoryRequest::List {
            request_id: None,
            agent_kind: None,
            cwd_filter: None,
            limit: None,
        }
    }

    #[tokio::test]
    async fn update_agent_reports_output_or_failure_with_stderr() {
        let mut router = AgentRouter::new();
        for kind in [AgentKind::Codex, AgentKind::ClaudeCode] {
            router.register(Arc::new(HistoryOnlyAgent {
                kind,
                behavior: HistoryBehavior::Pending,
            }));
        }
        let (_cancel_tx, cancel) = watch::channel(false);
        assert_eq!(
            router
                .update_agent(AgentKind::Codex, cancel.clone())
                .await
                .unwrap(),
            "updated"
        );
        let error = router
            .update_agent(AgentKind::ClaudeCode, cancel)
            .await
            .unwrap_err();
        assert_eq!(error.code, "agent-update-failed");
        assert!(error.message.contains("boom"), "{}", error.message);

        let (_cancel_tx, cancel) = watch::channel(false);
        assert_eq!(
            router
                .install_agent(AgentKind::Codex, cancel.clone())
                .await
                .unwrap(),
            "installed"
        );
        let error = router
            .install_agent(AgentKind::ClaudeCode, cancel)
            .await
            .unwrap_err();
        assert_eq!(error.code, "agent-install-failed");
        assert!(error.message.contains("install-boom"), "{}", error.message);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn official_install_commands_report_installer_and_download_failures() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("agent-install-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let curl = dir.join("curl");
        std::fs::write(
            &curl,
            r#"#!/bin/sh
[ "$1" = '-fsSL' ] && [ "$2" = "$EXPECTED_INSTALL_URL" ] || exit 9
if [ "$2" = 'https://chatgpt.com/codex/install.sh' ]; then
  [ "$CODEX_NON_INTERACTIVE" = 1 ] || exit 11
fi
case "$INSTALL_RESULT" in
  success) printf 'echo installed\n' ;;
  installer-failed) printf 'echo installer-failed >&2; exit 17\n' ;;
  download-failed) echo download-failed >&2; exit 22 ;;
esac
"#,
        )
        .unwrap();
        std::fs::set_permissions(&curl, std::fs::Permissions::from_mode(0o755)).unwrap();

        let adapters: [(DynAgent, &str); 2] = [
            (
                Arc::new(crate::codex::adapter::CodexAdapter::new_for_test()),
                "https://chatgpt.com/codex/install.sh",
            ),
            (
                Arc::new(crate::claude_code::adapter::ClaudeCodeAdapter::new_for_test()),
                "https://claude.ai/install.sh",
            ),
        ];
        for (adapter, url) in adapters {
            for result in ["success", "installer-failed", "download-failed"] {
                let mut command = adapter.install_command().await.unwrap();
                if adapter.kind() == AgentKind::ClaudeCode {
                    assert!(
                        !command
                            .as_std()
                            .get_envs()
                            .any(|(key, _)| key == "CODEX_NON_INTERACTIVE")
                    );
                }
                command
                    .env("PATH", format!("{}:/usr/bin:/bin", dir.display()))
                    .env("EXPECTED_INSTALL_URL", url)
                    .env("INSTALL_RESULT", result);
                let (_cancel_tx, cancel) = watch::channel(false);
                let output = run_agent_setup(
                    command,
                    cancel,
                    Duration::from_secs(2),
                    AgentSetupAction::Install,
                )
                .await;
                if result == "success" {
                    assert_eq!(output.unwrap(), "installed");
                } else {
                    let error = output.unwrap_err();
                    assert_eq!(error.code, "agent-install-failed");
                    assert!(error.message.contains(result), "{}", error.message);
                }
            }
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn update_group_probe_waits_for_zombie_reaping() {
        use std::os::unix::process::CommandExt;

        let mut child = std::process::Command::new("/bin/sleep")
            .arg("10")
            .process_group(0)
            .spawn()
            .unwrap();
        let pid = child.id();
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        // 保留未回收的子进程，让 Darwin 的 zombie-only 进程组状态稳定可测。
        let mut signal_result = signal_update_group(pid, 9);
        while signal_result.is_ok() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
            signal_result = signal_update_group(pid, 9);
        }
        let probe_result = signal_update_group(pid, 0);
        child.wait().unwrap();

        assert_eq!(signal_result.unwrap_err().raw_os_error(), Some(1));
        assert!(probe_result.unwrap());
        assert!(!signal_update_group(pid, 0).unwrap());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn update_timeout_reaps_updater_and_its_children() {
        let marker = std::env::temp_dir().join(format!("update-timeout-{}", uuid::Uuid::new_v4()));
        let mut command = Command::new("/bin/sh");
        command.args([
            "-c",
            "(sleep 0.3; echo survived > \"$1\") & wait",
            "updater",
        ]);
        command.arg(&marker);
        let (_cancel_tx, cancel) = watch::channel(false);
        let error = run_agent_setup(
            command,
            cancel,
            Duration::from_millis(50),
            AgentSetupAction::Update,
        )
        .await
        .unwrap_err();
        assert!(error.message.ends_with("已终止"), "{}", error.message);
        tokio::time::sleep(Duration::from_millis(350)).await;
        assert!(!marker.exists(), "an updater child survived its timeout");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn update_cancellation_reaps_the_windows_installer_tree() {
        use crate::process::test_fixture;
        let dir = test_fixture::directory();
        let command = test_fixture::fixture_command("root-stay", &dir).into();
        let (cancel_tx, cancel) = watch::channel(false);
        let run = tokio::spawn(run_agent_setup(
            command,
            cancel,
            Duration::from_secs(30),
            AgentSetupAction::Update,
        ));
        // Trigger cancellation only after two descendant generations exist.
        let descendants = test_fixture::descendants(&dir).await;
        cancel_tx.send(true).unwrap();
        let error = run.await.unwrap().unwrap_err();
        assert!(error.message.ends_with("已终止"), "{}", error.message);
        for pid in descendants {
            test_fixture::assert_exited(pid);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn setup_drains_large_stdout_and_stderr_before_reporting_completion() {
        use crate::process::test_fixture;
        let dir = test_fixture::directory();
        let command = test_fixture::fixture_command("emit", &dir).into();
        let (_cancel_tx, cancel) = watch::channel(false);
        let output = run_agent_setup(
            command,
            cancel,
            Duration::from_secs(15),
            AgentSetupAction::Install,
        )
        .await
        .unwrap();
        assert!(output.contains("fixture stdout"));
        assert!(output.contains("fixture stderr"));
        assert!(output.len() > 262_144);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn setup_does_not_report_success_for_a_live_background_installer() {
        use crate::process::test_fixture;
        let dir = test_fixture::directory();
        let command = test_fixture::fixture_command("root-exit", &dir).into();
        let (_cancel_tx, cancel) = watch::channel(false);
        let error = run_agent_setup(
            command,
            cancel,
            Duration::from_secs(15),
            AgentSetupAction::Install,
        )
        .await
        .unwrap_err();
        assert!(error.message.contains("未确认完成"), "{}", error.message);
        for name in ["root-exit.pid", "branch.pid", "leaf.pid"] {
            if let Ok(pid) = std::fs::read_to_string(dir.join(name)) {
                test_fixture::assert_exited(pid.parse().unwrap());
            }
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn cross_agent_history_keeps_success_when_other_source_times_out() {
        let mut router = AgentRouter::new();
        router.register(Arc::new(HistoryOnlyAgent {
            kind: AgentKind::Codex,
            behavior: HistoryBehavior::Immediate(vec![history_item(
                AgentKind::Codex,
                "ready-thread",
            )]),
        }));
        router.register(Arc::new(HistoryOnlyAgent {
            kind: AgentKind::ClaudeCode,
            behavior: HistoryBehavior::Pending,
        }));

        let response = tokio::time::timeout(
            Duration::from_millis(250),
            router.handle_history_cross_agent_with_timeout(
                cross_agent_request(),
                Duration::from_millis(20),
            ),
        )
        .await
        .expect("router must not wait for the hub deadline")
        .expect("one successful source must preserve its result");

        let HistoryResponse::List(items) = response.response else {
            panic!("expected list response");
        };
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].thread_id, ThreadId("ready-thread".into()));
    }

    #[tokio::test]
    async fn cross_agent_history_aggregates_all_source_timeouts() {
        let mut router = AgentRouter::new();
        for kind in [AgentKind::ClaudeCode, AgentKind::Codex] {
            router.register(Arc::new(HistoryOnlyAgent {
                kind,
                behavior: HistoryBehavior::Pending,
            }));
        }

        let error = tokio::time::timeout(
            Duration::from_millis(250),
            router.handle_history_cross_agent_with_timeout(
                cross_agent_request(),
                Duration::from_millis(20),
            ),
        )
        .await
        .expect("router must bound every pending source")
        .expect_err("all timed-out sources must produce one aggregate error");

        assert_eq!(error.code, "history-all-sources-failed");
        assert!(error.message.contains("codex=history-source-timeout:"));
        assert!(
            error
                .message
                .contains("claude_code=history-source-timeout:")
        );
        assert!(
            error
                .message
                .contains("history source codex exceeded the 20ms router deadline")
        );
    }

    #[derive(Debug, PartialEq, Eq)]
    enum LifecycleCall {
        Start(SessionId),
        TurnStart(SessionId, TurnId, String),
        TurnCancel(SessionId, TurnId),
        SessionClose(SessionId),
    }

    struct LifecycleAgent {
        calls: Arc<std::sync::Mutex<Vec<LifecycleCall>>>,
        fail_start: bool,
    }

    #[async_trait::async_trait]
    impl Agent for LifecycleAgent {
        fn kind(&self) -> AgentKind {
            AgentKind::Codex
        }

        fn capabilities(&self) -> SessionCapabilities {
            SessionCapabilities {
                agent_kind: AgentKind::Codex,
                agent_version: "lifecycle-router-stub".into(),
                features: Default::default(),
                vendor: VendorCapabilities::Codex(Default::default()),
            }
        }

        async fn start_session(
            &self,
            start: SessionStart,
            _: AgentEventSender,
        ) -> Result<AgentSessionHandle, ProtocolError> {
            self.calls
                .lock()
                .unwrap()
                .push(LifecycleCall::Start(start.session_id.clone()));
            if self.fail_start {
                return Err(ProtocolError {
                    code: "stub-start-failed".into(),
                    message: "stub start failed".into(),
                    diagnostic_ref: None,
                });
            }

            let pump = tokio::spawn(std::future::pending::<()>());
            let abort_handle = pump.abort_handle();
            pump.abort();
            Ok(AgentSessionHandle {
                session_id: start.session_id,
                thread_id: Some(ThreadId("router-thread".into())),
                agent_kind: AgentKind::Codex,
                abort_handle,
                exit: None,
            })
        }

        async fn continue_thread(
            &self,
            _: ThreadId,
            _: std::path::PathBuf,
            _: String,
            _: AgentEventSender,
        ) -> Result<AgentSessionHandle, ProtocolError> {
            unimplemented!("legacy continue is outside lifecycle router tests")
        }

        async fn start_turn(
            &self,
            session_id: &SessionId,
            turn_id: TurnId,
            prompt: String,
            _images: Vec<ImageAttachment>,
        ) -> Result<(), ProtocolError> {
            self.calls.lock().unwrap().push(LifecycleCall::TurnStart(
                session_id.clone(),
                turn_id,
                prompt,
            ));
            Ok(())
        }

        async fn cancel_turn(
            &self,
            session_id: &SessionId,
            turn_id: &TurnId,
        ) -> Result<(), ProtocolError> {
            self.calls.lock().unwrap().push(LifecycleCall::TurnCancel(
                session_id.clone(),
                turn_id.clone(),
            ));
            Ok(())
        }

        async fn close_session(&self, session_id: &SessionId) -> Result<(), ProtocolError> {
            self.calls
                .lock()
                .unwrap()
                .push(LifecycleCall::SessionClose(session_id.clone()));
            Ok(())
        }

        async fn submit_decision(
            &self,
            _: &SessionId,
            _: ActionDecision,
        ) -> Result<(), ProtocolError> {
            Ok(())
        }

        async fn submit_vendor_control(
            &self,
            _: &SessionId,
            _: VendorControlPayload,
        ) -> Result<(), ProtocolError> {
            Ok(())
        }

        async fn cancel(&self, _: &SessionId) -> Result<(), ProtocolError> {
            Ok(())
        }
    }

    fn lifecycle_start(session_id: &str) -> SessionStart {
        SessionStart {
            session_id: SessionId(session_id.into()),
            agent_kind: AgentKind::Codex,
            cwd: "/tmp".into(),
            resume_thread_id: None,
            initial_turn: None,
            vendor_options: VendorSessionOptions::Codex(CodexSessionOptions {
                approval_policy: CodexApprovalPolicy::Never,
                sandbox: CodexSandboxMode::ReadOnly,
                persist_approval: false,
                reasoning_effort: CodexReasoningEffort::Medium,
                mcp_overrides: vec![],
            }),
            runtime_options: RuntimeOptions::default(),
        }
    }

    #[tokio::test]
    async fn lifecycle_commands_route_by_client_session_id() {
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut router = AgentRouter::new();
        router.register(Arc::new(LifecycleAgent {
            calls: Arc::clone(&calls),
            fail_start: false,
        }));
        let (events, _events_rx) = tokio::sync::mpsc::channel(8);
        let session_id = SessionId("client-session".into());
        let turn_id = TurnId("client-turn".into());

        router
            .start_session(lifecycle_start(&session_id.0), events)
            .await
            .expect("stub session starts");
        router
            .start_turn(&session_id, turn_id.clone(), "hello".into(), Vec::new())
            .await
            .expect("turn routes");
        router
            .cancel_turn(&session_id, &turn_id)
            .await
            .expect("cancel routes");
        router
            .close_session(&session_id)
            .await
            .expect("close routes");

        assert_eq!(
            *calls.lock().unwrap(),
            vec![
                LifecycleCall::Start(session_id.clone()),
                LifecycleCall::TurnStart(session_id.clone(), turn_id.clone(), "hello".into()),
                LifecycleCall::TurnCancel(session_id.clone(), turn_id),
                LifecycleCall::SessionClose(session_id),
            ]
        );
    }

    #[tokio::test]
    async fn duplicate_session_id_is_rejected_before_second_adapter_start() {
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut router = AgentRouter::new();
        router.register(Arc::new(LifecycleAgent {
            calls: Arc::clone(&calls),
            fail_start: false,
        }));
        let (events, _events_rx) = tokio::sync::mpsc::channel(8);

        router
            .start_session(lifecycle_start("duplicate"), events.clone())
            .await
            .expect("first start succeeds");
        let error = match router
            .start_session(lifecycle_start("duplicate"), events)
            .await
        {
            Ok(_) => panic!("duplicate client session id must be rejected"),
            Err(error) => error,
        };

        assert_eq!(error.code, "session-already-exists");
        assert_eq!(
            *calls.lock().unwrap(),
            vec![LifecycleCall::Start(SessionId("duplicate".into()))]
        );
    }

    #[tokio::test]
    async fn rejects_invalid_caller_owned_start_fields_before_adapter_start() {
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut router = AgentRouter::new();
        router.register(Arc::new(LifecycleAgent {
            calls: Arc::clone(&calls),
            fail_start: false,
        }));
        let (events, _events_rx) = tokio::sync::mpsc::channel(8);

        let mut cases = Vec::new();

        let mut empty_session = lifecycle_start(" ");
        empty_session.initial_turn = Some(InitialTurn {
            turn_id: TurnId("turn-1".into()),
            prompt: "hello".into(),
            images: Vec::new(),
        });
        cases.push((empty_session, "invalid-session"));

        let mut empty_thread = lifecycle_start("session-thread");
        empty_thread.resume_thread_id = Some(ThreadId(" ".into()));
        cases.push((empty_thread, "invalid-thread"));

        let mut empty_turn_id = lifecycle_start("session-turn-id");
        empty_turn_id.initial_turn = Some(InitialTurn {
            turn_id: TurnId(" ".into()),
            prompt: "hello".into(),
            images: Vec::new(),
        });
        cases.push((empty_turn_id, "invalid-turn"));

        let mut empty_prompt = lifecycle_start("session-prompt");
        empty_prompt.initial_turn = Some(InitialTurn {
            turn_id: TurnId("turn-1".into()),
            prompt: " ".into(),
            images: Vec::new(),
        });
        cases.push((empty_prompt, "invalid-turn"));

        let mut wrong_vendor = lifecycle_start("session-vendor");
        wrong_vendor.vendor_options = VendorSessionOptions::ClaudeCode(ClaudeCodeSessionOptions {
            permission_mode: ClaudeCodePermissionMode::BypassPermissions,
            model: None,
            effort: None,
            hooks: vec![],
            output_style: None,
            allowed_tools: None,
            disallowed_tools: None,
            mcp_config_path: None,
            plugin_dirs: vec![],
            worktree: None,
            session_name: None,
            session_id: None,
        });
        cases.push((wrong_vendor, "wrong-vendor"));

        for (start, expected_code) in cases {
            let error = match router.start_session(start, events.clone()).await {
                Err(error) => error,
                Ok(_) => panic!("invalid start must be rejected by the shared router"),
            };
            assert_eq!(error.code, expected_code);
        }
        assert!(
            calls.lock().unwrap().is_empty(),
            "invalid starts must not reach vendor adapters"
        );
    }

    #[tokio::test]
    async fn failed_start_removes_pre_registered_client_session_id() {
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut router = AgentRouter::new();
        router.register(Arc::new(LifecycleAgent {
            calls,
            fail_start: true,
        }));
        let (events, _events_rx) = tokio::sync::mpsc::channel(8);
        let session_id = SessionId("failed-start".into());

        let error = match router
            .start_session(lifecycle_start(&session_id.0), events)
            .await
        {
            Ok(_) => panic!("stub start must fail"),
            Err(error) => error,
        };
        assert_eq!(error.code, "stub-start-failed");

        let route_error = router
            .start_turn(
                &session_id,
                TurnId("late-turn".into()),
                "nope".into(),
                Vec::new(),
            )
            .await
            .expect_err("failed start must not leave a routable session");
        assert_eq!(route_error.code, "session-not-found");
    }
}
