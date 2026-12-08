//! Layer A — neutral event trunk. Types here must NEVER contain
//! vendor names (Codex/OpenAI/Anthropic/Claude). Enforced by
//! `neutrality_tests.rs`.

// Populated in tasks T1.5, T1.6, T1.7, T1.8.

use crate::capabilities::SessionCapabilities;
use crate::vendor::claude_code::ClaudeCodeSessionOptions;
use crate::vendor::codex::CodexSessionOptions;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

pub const DEFAULT_HISTORY_LIST_LIMIT: usize = 500;
pub const MAX_HISTORY_LIST_LIMIT: usize = 2_000;

pub fn effective_history_list_limit(limit: Option<usize>) -> usize {
    limit
        .unwrap_or(DEFAULT_HISTORY_LIST_LIMIT)
        .clamp(1, MAX_HISTORY_LIST_LIMIT)
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum AgentKind {
    Codex,
    ClaudeCode,
}

impl AgentKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            AgentKind::Codex => "codex",
            AgentKind::ClaudeCode => "claude_code",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RuntimeOptions {
    /// daemon-level idle timeout for the spawned adapter process; 0 = no timeout
    #[serde(default)]
    pub idle_timeout_secs: u32,
    /// adapter log verbosity passthrough
    pub log_verbosity: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "agentKind", rename_all = "camelCase", deny_unknown_fields)]
pub enum VendorSessionOptions {
    #[serde(rename = "codex")]
    Codex(CodexSessionOptions),
    #[serde(rename = "claude_code")]
    ClaudeCode(ClaudeCodeSessionOptions),
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SessionStart {
    pub session_id: SessionId,
    pub agent_kind: AgentKind,
    pub cwd: PathBuf,
    pub resume_thread_id: Option<ThreadId>,
    pub initial_turn: Option<InitialTurn>,
    pub vendor_options: VendorSessionOptions,
    #[serde(default)]
    pub runtime_options: RuntimeOptions,
}

// ── T1.6: SessionId / ThreadId / AgentItem / ServerEvent ────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct SessionId(pub String);

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct ThreadId(pub String);

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct TurnId(pub String);

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InitialTurn {
    pub turn_id: TurnId,
    pub prompt: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub images: Vec<ImageAttachment>,
}

/// 随一轮发送的图片，base64 内联：远端机器经 ssh 连接，本地路径传过去没用。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ImageAttachment {
    /// `SUPPORTED_IMAGE_TYPES` 之一。
    pub media_type: String,
    /// 标准 base64（无 data: 前缀）。
    pub data: String,
}

/// 两家 vendor 都接受的图片格式。
pub const SUPPORTED_IMAGE_TYPES: [&str; 4] = ["image/png", "image/jpeg", "image/gif", "image/webp"];

/// 一轮至少要有文字或图片，图片格式必须受支持。
pub fn valid_turn_input(prompt: &str, images: &[ImageAttachment]) -> bool {
    (!prompt.trim().is_empty() || !images.is_empty())
        && images.iter().all(|image| {
            SUPPORTED_IMAGE_TYPES.contains(&image.media_type.as_str()) && !image.data.is_empty()
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum TurnOutcome {
    Succeeded,
    Failed,
    Canceled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum TurnNextState {
    Ready,
    Closing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum SessionOutcome {
    Closed,
    Failed,
}

/// `vendor_extensions` key on a `UserMessage` the CLI injected rather than
/// the user typed (command output, notifications, context). Values:
/// `output` / `error` / `notification` / `context`. Clients fold these.
pub const CONTEXT_KIND_KEY: &str = "contextKind";

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AgentItemMeta {
    /// Vendor-specific extension fields. Allowed in main trunk because
    /// the keys carry no vendor name; consumers must opt-in.
    #[serde(default)]
    pub vendor_extensions: BTreeMap<String, serde_json::Value>,
}

/// 外部投递的用户轮的来源。只表示终端宿主“声称”的来源，不是认证；内容按不可信处理。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MessageOrigin {
    pub kind: MessageOriginKind,
    /// 发送方地址，如 `t4` 或 `machine/t7`（`agent` 时有）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// 发送方名字（有则带）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

impl MessageOrigin {
    /// 界面与代理终端摘要共用的短标记，如“来自 t4 ext”。
    pub fn label(&self) -> String {
        match self.kind {
            MessageOriginKind::Agent => {
                let from: Vec<&str> = [self.address.as_deref(), self.name.as_deref()]
                    .into_iter()
                    .flatten()
                    .collect();
                format!("来自 {}", from.join(" "))
            }
            MessageOriginKind::Notice => "hc 通知".into(),
            MessageOriginKind::External => "外部输入".into(),
        }
    }

    /// 把外部输入包成送给 agent 的正文（格式见 `docs/plans/2026-12-07-hc-proxy-phase1-design.md`
    /// “评审修复”）：首尾行带同一个随机 `id`，正文逐字保留；`note` 是第 2 行的单行提示。
    /// 历史回放保留这段原文，客户端用 [`Self::unwrap_external`] 还原来源。
    pub fn wrap_external(&self, id: &str, via: &str, note: &str, body: &str) -> String {
        let clean = |value: &str| -> String {
            value
                .chars()
                .map(|c| match c {
                    '"' | '<' | '>' | '&' => '?',
                    c if c.is_control() => '?',
                    c => c,
                })
                .collect()
        };
        let kind = match self.kind {
            MessageOriginKind::Agent => "agent",
            MessageOriginKind::Notice => "notice",
            MessageOriginKind::External => "external",
        };
        let id = clean(id);
        let mut attrs = format!("id=\"{id}\" via=\"{}\" kind=\"{kind}\"", clean(via));
        for (key, value) in [("from", &self.address), ("name", &self.name)] {
            if let Some(value) = value {
                attrs.push_str(&format!(" {key}=\"{}\"", clean(value)));
            }
        }
        let note = note.replace(['\r', '\n'], " ");
        format!(
            "<{EXTERNAL_INPUT_TAG} {attrs}>\n{note}\n{body}\n</{EXTERNAL_INPUT_TAG} id=\"{id}\">"
        )
    }

    /// 还原 [`Self::wrap_external`] 的结果：返回来源与正文。首尾 `id` 不一致或不是完整包装时返回 `None`。
    pub fn unwrap_external(text: &str) -> Option<(MessageOrigin, &str)> {
        let rest = text
            .trim_end()
            .strip_prefix('<')?
            .strip_prefix(EXTERNAL_INPUT_TAG)?
            .strip_prefix(' ')?;
        let (attrs, rest) = rest.split_once(">\n")?;
        let attrs = format!(" {attrs}");
        let attr = |key: &str| -> Option<String> {
            let needle = format!(" {key}=\"");
            let start = attrs.find(&needle)? + needle.len();
            let len = attrs[start..].find('"')?;
            Some(attrs[start..start + len].to_string())
        };
        let id = attr("id")?;
        let (_note, rest) = rest.split_once('\n')?;
        let body = rest.strip_suffix(format!("</{EXTERNAL_INPUT_TAG} id=\"{id}\">").as_str())?;
        let body = body.strip_suffix('\n').unwrap_or(body);
        let kind = match attr("kind")?.as_str() {
            "agent" => MessageOriginKind::Agent,
            "notice" => MessageOriginKind::Notice,
            "external" => MessageOriginKind::External,
            _ => return None,
        };
        let origin = MessageOrigin {
            kind,
            address: attr("from"),
            name: attr("name"),
        };
        Some((origin, body))
    }
}

/// 外部输入包装的标签名，见 [`MessageOrigin::wrap_external`]。
pub const EXTERNAL_INPUT_TAG: &str = "agentdeck-external-input";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum MessageOriginKind {
    /// 另一个 agent 署名发来的消息。
    Agent,
    /// 终端宿主自己的通知（子终端退出、等待确认等）。
    Notice,
    /// 未署名的输入：人或未设身份的进程。
    External,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub enum AgentItem {
    UserMessage {
        text: String,
        /// 用户随消息发送的图片（历史回放时由 vendor 记录内联带出）。
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        images: Vec<ImageAttachment>,
        /// 不是本客户端输入、而是从会话外投递进来的用户轮；缺省即本地输入。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        origin: Option<MessageOrigin>,
        #[serde(default)]
        meta: AgentItemMeta,
    },
    AssistantMessage {
        text: String,
        #[serde(default)]
        meta: AgentItemMeta,
    },
    Reasoning {
        text: String,
        #[serde(default)]
        meta: AgentItemMeta,
    },
    Shell {
        command: String,
        status: ShellStatus,
        #[serde(rename = "exitCode")]
        exit_code: Option<i32>,
        #[serde(rename = "durationMs")]
        duration_ms: Option<u64>,
        #[serde(default)]
        meta: AgentItemMeta,
    },
    Diff {
        files: Vec<DiffFile>,
        #[serde(default)]
        meta: AgentItemMeta,
    },
    Plan {
        steps: Vec<PlanStep>,
        #[serde(default)]
        meta: AgentItemMeta,
    },
    ImageReference {
        #[serde(rename = "savedPath")]
        saved_path: Option<PathBuf>,
        #[serde(rename = "originalPath")]
        original_path: Option<PathBuf>,
        #[serde(default)]
        meta: AgentItemMeta,
    },
    ToolCall {
        name: String,
        args: serde_json::Value,
        result: Option<serde_json::Value>,
        #[serde(default)]
        meta: AgentItemMeta,
    },
    Raw {
        #[serde(rename = "rawKind")]
        raw_kind: String,
        #[serde(rename = "rawPayload")]
        raw_payload: String,
        #[serde(default)]
        meta: AgentItemMeta,
    },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum ShellStatus {
    Running,
    Completed,
    Failed,
    Canceled,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DiffFile {
    pub path: PathBuf,
    pub status: DiffStatus,
    pub patch: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum DiffStatus {
    Added,
    Modified,
    Deleted,
    Renamed,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PlanStep {
    pub title: String,
    pub status: PlanStepStatus,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum PlanStepStatus {
    Pending,
    InProgress,
    Done,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TurnSummary {
    pub total_input_tokens: Option<u64>,
    pub total_output_tokens: Option<u64>,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProtocolError {
    pub code: String,
    pub message: String,
    pub diagnostic_ref: Option<String>,
}

// ── T1.7: ActionKind / ActionRequestVendor / ActionRequest / ActionDecision ──

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum ActionKind {
    ExecuteCommand,
    EditFiles,
    GrantExtraPermission,
    /// The agent finished planning and asks to start executing the plan.
    ApprovePlan,
    /// The agent asks the user to pick answers; see `ActionRequest.questions`.
    AnswerQuestions,
}

/// One multiple-choice question the agent asks the user.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserQuestion {
    pub question: String,
    /// Short chip label for the question.
    #[serde(default)]
    pub header: Option<String>,
    pub options: Vec<UserQuestionOption>,
    #[serde(default)]
    pub multi_select: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UserQuestionOption {
    pub label: String,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "agentKind", rename_all = "camelCase", deny_unknown_fields)]
pub enum ActionRequestVendor {
    #[serde(rename = "codex")]
    Codex {
        #[serde(rename = "approvalPolicyAtDecision")]
        approval_policy_at_decision: crate::vendor::codex::CodexApprovalPolicy,
        #[serde(rename = "sandboxAtDecision")]
        sandbox_at_decision: crate::vendor::codex::CodexSandboxMode,
        #[serde(rename = "canPersist")]
        can_persist: bool,
    },
    #[serde(rename = "claude_code")]
    ClaudeCode {
        #[serde(rename = "permissionModeAtDecision")]
        permission_mode_at_decision: crate::vendor::claude_code::ClaudeCodePermissionMode,
        #[serde(rename = "toolName")]
        tool_name: String,
        /// CC offered permission suggestions, so an approval can be persisted.
        #[serde(rename = "canPersist", default)]
        can_persist: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ActionRequest {
    pub request_id: String,
    pub kind: ActionKind,
    pub summary: String,
    /// Full content to review: command text, patch, file content or plan
    /// markdown. Not truncated; clients clip for display.
    #[serde(default)]
    pub detail: Option<String>,
    /// Present for `AnswerQuestions`.
    #[serde(default)]
    pub questions: Option<Vec<UserQuestion>>,
    pub vendor: ActionRequestVendor,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ActionDecision {
    pub request_id: String,
    pub decision: ActionDecisionKind,
    pub persist: bool,
    /// Feedback for the agent on deny (e.g. how to revise a plan).
    #[serde(default)]
    pub message: Option<String>,
    /// For `AnswerQuestions` approvals: question text → answer. Multi-select
    /// answers join the chosen labels with ", ".
    #[serde(default)]
    pub answers: Option<std::collections::BTreeMap<String, String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum ActionDecisionKind {
    Approve,
    Deny,
}

// ── T1.7: VendorControlPayload / VendorPanelPayload (real typed) ─────────────

use crate::vendor::claude_code::{ClaudeCodeVendorControl, ClaudeCodeVendorPanelEvent};
use crate::vendor::codex::{CodexVendorControl, CodexVendorPanelEvent};

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "agentKind",
    content = "control",
    rename_all = "camelCase",
    deny_unknown_fields
)]
pub enum VendorControlPayload {
    #[serde(rename = "codex")]
    Codex(CodexVendorControl),
    #[serde(rename = "claude_code")]
    ClaudeCode(ClaudeCodeVendorControl),
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "agentKind",
    content = "event",
    rename_all = "camelCase",
    deny_unknown_fields
)]
pub enum VendorPanelPayload {
    #[serde(rename = "codex")]
    Codex(CodexVendorPanelEvent),
    #[serde(rename = "claude_code")]
    ClaudeCode(ClaudeCodeVendorPanelEvent),
}

// ── T1.8: HistoryRequest / HistoryListItem / HistoryReadResponse / HistoryTurn ─

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "op", rename_all = "camelCase", deny_unknown_fields)]
pub enum HistoryRequest {
    List {
        #[serde(rename = "requestId", default, skip_serializing_if = "Option::is_none")]
        request_id: Option<String>,
        #[serde(rename = "agentKind")]
        agent_kind: Option<AgentKind>,
        #[serde(rename = "cwdFilter")]
        cwd_filter: Option<PathBuf>,
        #[serde(default)]
        limit: Option<usize>,
    },
    Read {
        #[serde(rename = "requestId", default, skip_serializing_if = "Option::is_none")]
        request_id: Option<String>,
        #[serde(rename = "threadId")]
        thread_id: ThreadId,
        #[serde(rename = "agentKind")]
        agent_kind: AgentKind,
    },
    Archive {
        #[serde(rename = "requestId", default, skip_serializing_if = "Option::is_none")]
        request_id: Option<String>,
        #[serde(rename = "threadId")]
        thread_id: ThreadId,
        #[serde(rename = "agentKind")]
        agent_kind: AgentKind,
    },
    Unarchive {
        #[serde(rename = "requestId", default, skip_serializing_if = "Option::is_none")]
        request_id: Option<String>,
        #[serde(rename = "threadId")]
        thread_id: ThreadId,
        #[serde(rename = "agentKind")]
        agent_kind: AgentKind,
    },
    Rename {
        #[serde(rename = "requestId", default, skip_serializing_if = "Option::is_none")]
        request_id: Option<String>,
        #[serde(rename = "threadId")]
        thread_id: ThreadId,
        #[serde(rename = "agentKind")]
        agent_kind: AgentKind,
        title: String,
    },
}

impl HistoryRequest {
    /// Correlates a history admin reply with the request that produced it.
    /// Legacy peers may omit this field, so callers must continue to handle
    /// `None` while transitioning to request-scoped replies.
    pub fn request_id(&self) -> Option<&str> {
        match self {
            Self::List { request_id, .. }
            | Self::Read { request_id, .. }
            | Self::Archive { request_id, .. }
            | Self::Unarchive { request_id, .. }
            | Self::Rename { request_id, .. } => request_id.as_deref(),
        }
    }

    /// Returns the same request payload with a correlation id attached.
    pub fn with_request_id(mut self, request_id: impl Into<String>) -> Self {
        let request_id = Some(request_id.into());
        match &mut self {
            Self::List {
                request_id: slot, ..
            }
            | Self::Read {
                request_id: slot, ..
            }
            | Self::Archive {
                request_id: slot, ..
            }
            | Self::Unarchive {
                request_id: slot, ..
            }
            | Self::Rename {
                request_id: slot, ..
            } => *slot = request_id,
        }
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HistoryListItem {
    pub thread_id: ThreadId,
    pub agent_kind: AgentKind,
    pub title: Option<String>,
    pub cwd: PathBuf,
    /// epoch milliseconds supplied by the adapter as a recency key. Used for
    /// ordering and local date grouping; zero means the adapter has no value.
    pub last_active_ms: u64,
    pub archived: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HistoryReadResponse {
    pub thread_id: ThreadId,
    pub agent_kind: AgentKind,
    pub turns: Vec<HistoryTurn>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HistoryTurn {
    pub items: Vec<AgentItem>,
}

/// Discriminated response envelope for any `HistoryRequest` variant.
///
/// - `List`            → `HistoryResponse::List(Vec<HistoryListItem>)`
/// - `Read`            → `HistoryResponse::Read(HistoryReadResponse)`
/// - `Archive` /
///   `Unarchive` /
///   `Rename`          → `HistoryResponse::Ack` (success-only)
///
/// Added by Task 4C — Phase 4 finalization. Previously the daemon
/// surfaced history results only as a side-channel JSON dump; the
/// router now needs a typed return value to merge cross-agent List
/// results from multiple adapters.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(
    tag = "kind",
    content = "value",
    rename_all = "camelCase",
    deny_unknown_fields
)]
pub enum HistoryResponse {
    List(Vec<HistoryListItem>),
    Read(HistoryReadResponse),
    /// Archive / Unarchive / Rename success — body intentionally empty.
    Ack,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HistoryWarning {
    pub agent_kind: AgentKind,
    pub code: String,
    pub message: String,
}

/// Success content projected from an admin reply; transport metadata is ignored.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct HistoryReply {
    pub response: HistoryResponse,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<HistoryWarning>,
}

impl From<HistoryResponse> for HistoryReply {
    fn from(response: HistoryResponse) -> Self {
        Self {
            response,
            warnings: Vec::new(),
        }
    }
}

// ── ClientCommand — all v7 client-to-server commands ────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "command", rename_all = "camelCase", deny_unknown_fields)]
pub enum ClientCommand {
    Ping,
    Selfcheck,
    SessionStart(SessionStart),
    TurnStart {
        #[serde(rename = "sessionId")]
        session_id: SessionId,
        #[serde(rename = "turnId")]
        turn_id: TurnId,
        prompt: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        images: Vec<ImageAttachment>,
    },
    TurnCancel {
        #[serde(rename = "sessionId")]
        session_id: SessionId,
        #[serde(rename = "turnId")]
        turn_id: TurnId,
    },
    SessionClose {
        #[serde(rename = "sessionId")]
        session_id: SessionId,
    },
    ActionDecision {
        #[serde(rename = "sessionId")]
        session_id: SessionId,
        decision: ActionDecision,
    },
    VendorControl {
        #[serde(rename = "sessionId")]
        session_id: SessionId,
        payload: VendorControlPayload,
    },
    History(HistoryRequest),
    ProtocolSchema,
    ProtocolVersion,
    AgentList,
    AgentCapabilities {
        #[serde(rename = "agentKind")]
        agent_kind: AgentKind,
    },
    /// 用 agent CLI 自带的更新命令升级 daemon 所在机器上的 CLI。
    AgentUpdate {
        #[serde(rename = "agentKind")]
        agent_kind: AgentKind,
    },
    AgentInstall {
        #[serde(rename = "agentKind")]
        agent_kind: AgentKind,
    },
    /// daemon 所在机器上终端宿主里的 agent 终端；没有终端宿主时回空列表。
    TerminalList,
    /// 只读取一个终端当前的屏幕文本。
    TerminalRead {
        terminal: String,
    },
}

/// 终端宿主（如 herdr-core）里的一个 agent 终端，只读展示用。
/// `app` / `state` / `kind` 是程序自己上报的原词，不翻译。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TerminalInfo {
    /// 宿主内地址，如 `t5`；其他机器上的为 `machine/t7`。
    pub address: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub app: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub cwd: Option<PathBuf>,
    /// 能识别出的 agent。
    #[serde(default)]
    pub agent_kind: Option<AgentKind>,
    /// 映射到该 agent 的历史会话时给出，客户端可用 History Read 显示结构化记录。
    #[serde(default)]
    pub thread_id: Option<ThreadId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum AgentItemState {
    Streaming,
    Completed,
}

// ServerEvent — main trunk
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "camelCase", deny_unknown_fields)]
pub enum ServerEvent {
    SessionStarted {
        #[serde(rename = "sessionId")]
        session_id: SessionId,
        #[serde(rename = "threadId")]
        thread_id: Option<ThreadId>,
        #[serde(rename = "agentKind")]
        agent_kind: AgentKind,
    },
    SessionCapabilities {
        #[serde(rename = "sessionId")]
        session_id: SessionId,
        #[serde(rename = "agentKind")]
        agent_kind: AgentKind,
        capabilities: SessionCapabilities,
    },
    AgentItem {
        #[serde(rename = "sessionId")]
        session_id: SessionId,
        #[serde(rename = "threadId")]
        thread_id: ThreadId,
        #[serde(rename = "agentKind")]
        agent_kind: AgentKind,
        #[serde(rename = "turnId")]
        turn_id: TurnId,
        #[serde(rename = "itemId")]
        item_id: String,
        state: AgentItemState,
        item: AgentItem,
    },
    ActionRequest {
        #[serde(rename = "sessionId")]
        session_id: SessionId,
        #[serde(rename = "threadId")]
        thread_id: ThreadId,
        #[serde(rename = "agentKind")]
        agent_kind: AgentKind,
        request: ActionRequest,
    },
    TurnStarted {
        #[serde(rename = "sessionId")]
        session_id: SessionId,
        #[serde(rename = "threadId")]
        thread_id: ThreadId,
        #[serde(rename = "agentKind")]
        agent_kind: AgentKind,
        #[serde(rename = "turnId")]
        turn_id: TurnId,
    },
    TurnFinished {
        #[serde(rename = "sessionId")]
        session_id: SessionId,
        #[serde(rename = "threadId")]
        thread_id: ThreadId,
        #[serde(rename = "agentKind")]
        agent_kind: AgentKind,
        #[serde(rename = "turnId")]
        turn_id: TurnId,
        outcome: TurnOutcome,
        #[serde(rename = "nextState")]
        next_state: TurnNextState,
        summary: Option<TurnSummary>,
        error: Option<ProtocolError>,
    },
    SessionClosed {
        #[serde(rename = "sessionId")]
        session_id: SessionId,
        #[serde(rename = "threadId")]
        thread_id: Option<ThreadId>,
        #[serde(rename = "agentKind")]
        agent_kind: AgentKind,
        outcome: SessionOutcome,
        error: Option<ProtocolError>,
    },
    /// Legacy Claude Code-only terminal. Codex M0 uses `TurnFinished`.
    TurnComplete {
        #[serde(rename = "sessionId")]
        session_id: SessionId,
        #[serde(rename = "threadId")]
        thread_id: ThreadId,
        #[serde(rename = "agentKind")]
        agent_kind: AgentKind,
        summary: TurnSummary,
    },
    Error {
        #[serde(rename = "sessionId")]
        session_id: Option<SessionId>,
        error: ProtocolError,
    },
    // Layer B forwarders — filled in T1.7
    VendorControl {
        #[serde(rename = "sessionId")]
        session_id: SessionId,
        #[serde(rename = "agentKind")]
        agent_kind: AgentKind,
        payload: VendorControlPayload,
    },
    VendorPanelEvent {
        #[serde(rename = "sessionId")]
        session_id: SessionId,
        #[serde(rename = "agentKind")]
        agent_kind: AgentKind,
        payload: VendorPanelPayload,
    },
}
