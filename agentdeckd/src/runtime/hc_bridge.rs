//! hc 代理（C′ 第一阶段）：让 AgentDeck 会话在 herdr-core（`hc`）网络里可寻址。
//!
//! 每个 Claude Code 会话配一个代理终端，里面跑 `agentdeckd bridge`：
//!
//! ```text
//! 其他 hc agent ──hc send──▶ 代理终端（bridge：raw 模式 + bracketed paste）
//!                               │ 本地 Unix socket（0600，目录 0700）
//!                               ▼
//!                       agentdeckd（本模块）──TurnStart──▶ CC 会话
//!                               │ OSC 7501 状态 + 文本摘要
//!                               ▼
//!                         hc wait / hc read / hc get
//! ```
//!
//! - CC 子进程环境注入 `HC_TERMINAL_ID=<代理>`，它执行的 `hc send/run` 以代理身份进行。
//! - 外来消息每会话 FIFO，turn 结束后作为带 origin 的用户轮投递，不做中途注入。
//! - 状态：有待决审批报 blocked（permission/question），turn 运行或有排队报 working，否则 idle；
//!   排队消息投递前先报 idle 再报 working，让 hc 的 turn 计数与投递一一对应。
//! - 信封只是 hc 声称的来源，不是认证；注入内容按不可信处理。
//!
//! 设计与实测见 `docs/plans/2026-12-07-hc-proxy-phase1-design.md`。

// 非 Unix 平台不接入（`HcBridge::start` 返回 None），IO 部分只在 Unix 上用到。
#![cfg_attr(not(unix), allow(dead_code, unused_imports, unused_mut))]

use crate::runtime::router::AgentRouter;
use agentdeck_protocol::{
    ActionKind, AgentItem, AgentItemMeta, AgentItemState, AgentKind, MessageOrigin,
    MessageOriginKind, ServerEvent, SessionId, SessionStart, TurnId, TurnNextState,
};
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, Weak};
use std::time::Duration;
use tokio::sync::mpsc;

/// 代理终端上报的 `status.app`。
pub const APP: &str = "agentdeck";
/// 代理终端的标签键，值是 AgentDeck sessionId。
pub const SESSION_LABEL: &str = "agentdeck.session";
/// 设为 `0` 关闭代理（例如不想让会话出现在 hc 网络里）。
pub const DISABLE_ENV: &str = "AGENTDECK_HC_BRIDGE";

const HC_TIMEOUT: Duration = Duration::from_secs(5);
const SUMMARY_CHARS: usize = 300;

// ── 纯逻辑：信封解析 ─────────────────────────────────────────────────────────

/// 解析 hc 信封：`<hc from="t4 ext">…</hc>` 是 agent 消息，不带 `from` 的 `<hc>…</hc>`
/// 是 hc 自己的通知。返回来源和正文；不是信封返回 `None`。
pub fn parse_envelope(text: &str) -> Option<(MessageOrigin, &str)> {
    let rest = text.trim().strip_prefix("<hc")?;
    let (attrs, rest) = rest.split_once('>')?;
    if !(attrs.is_empty() || attrs.starts_with(' ')) {
        return None;
    }
    let body = rest.strip_suffix("</hc>")?.trim();
    let origin = match attr(attrs, "from") {
        Some(from) => {
            let (address, name) = match from.split_once(' ') {
                Some((address, name)) => (address, Some(name.to_string())),
                None => (from, None),
            };
            MessageOrigin {
                kind: MessageOriginKind::Agent,
                address: Some(address.to_string()),
                name,
            }
        }
        None => MessageOrigin {
            kind: MessageOriginKind::Notice,
            address: None,
            name: None,
        },
    };
    Some((origin, body))
}

fn attr<'a>(attrs: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!(" {key}=\"");
    let start = attrs.find(&needle)? + needle.len();
    let len = attrs[start..].find('"')?;
    Some(&attrs[start..start + len])
}

/// 代理收到的一条输入：信封按信封解析，裸文本是未署名的外部输入。
fn classify(text: &str) -> (MessageOrigin, String) {
    match parse_envelope(text) {
        Some((origin, body)) => (origin, body.to_string()),
        None => (
            MessageOrigin {
                kind: MessageOriginKind::External,
                address: None,
                name: None,
            },
            text.trim().to_string(),
        ),
    }
}

// ── 纯逻辑：终端输入切分（bridge 侧）───────────────────────────────────────

const PASTE_START: &[u8] = b"\x1b[200~";
const PASTE_END: &[u8] = b"\x1b[201~";

/// 把 raw 模式下读到的字节切成消息：bracketed paste 内的回车属于正文，
/// 粘贴外的回车结束一条消息（hc send 是“粘贴 + 回车”）。
#[derive(Default)]
pub struct InputParser {
    raw: Vec<u8>,
    text: Vec<u8>,
    in_paste: bool,
}

impl InputParser {
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<String> {
        self.raw.extend_from_slice(bytes);
        let mut out = Vec::new();
        let mut i = 0;
        while i < self.raw.len() {
            let rest = &self.raw[i..];
            if rest[0] == 0x1b {
                if rest.starts_with(PASTE_START) {
                    self.in_paste = true;
                    i += PASTE_START.len();
                    continue;
                }
                if rest.starts_with(PASTE_END) {
                    self.in_paste = false;
                    i += PASTE_END.len();
                    continue;
                }
                if PASTE_START.starts_with(rest) || PASTE_END.starts_with(rest) {
                    break; // 标记被拆在两次 read 之间，等下一段。
                }
            }
            let byte = rest[0];
            i += 1;
            match byte {
                b'\r' | b'\n' if !self.in_paste => {
                    let text =
                        String::from_utf8_lossy(&std::mem::take(&mut self.text)).into_owned();
                    if !text.trim().is_empty() {
                        out.push(text);
                    }
                }
                b'\r' => {
                    if self.raw.get(i) != Some(&b'\n') {
                        self.text.push(b'\n');
                    }
                }
                // attach 进来的人手敲：退格删一个字符，其余控制字符丢弃。
                0x7f | 0x08 if !self.in_paste => {
                    let text = String::from_utf8_lossy(&self.text).into_owned();
                    let mut chars = text.chars();
                    chars.next_back();
                    self.text = chars.as_str().as_bytes().to_vec();
                }
                b'\n' | b'\t' => self.text.push(byte),
                byte if byte < 0x20 => {}
                byte => self.text.push(byte),
            }
        }
        self.raw.drain(..i);
        out
    }
}

// ── 纯逻辑：代理状态机（daemon 侧）─────────────────────────────────────────

#[derive(Debug, Clone, PartialEq)]
pub struct Inbound {
    /// 原文（含信封）原样交给 agent：它需要看到 `from` 才知道回给谁。
    pub text: String,
    pub origin: MessageOrigin,
    /// 去掉信封的正文，用于界面显示。
    pub body: String,
}

#[derive(Debug)]
pub enum Effect {
    /// 发给 bridge 的一行 JSON。
    Send(String),
    /// 以这个 turnId 投递一轮。
    Deliver(TurnId, String),
    /// 紧跟当前事件发给客户端的事件（投递轮的用户消息）。
    Emit(ServerEvent),
}

#[derive(Default)]
pub struct ProxyState {
    queue: VecDeque<Inbound>,
    /// 会话已起来，可以接收 turn。
    ready: bool,
    running: bool,
    delivering: Option<(TurnId, Inbound)>,
    /// 待决 ActionRequest：(requestId, 是否提问)。
    actions: Vec<(String, bool)>,
    /// 已处理的 bridge 消息数；bridge 只采纳 `seen` 等于它已发送数的状态。
    seen: u64,
    next_turn: u64,
    reported: Option<(&'static str, Option<&'static str>, u64)>,
}

impl ProxyState {
    /// `busy`：会话带首轮启动，等首轮结束再投递。
    pub fn new(busy: bool) -> Self {
        Self {
            running: busy,
            ..Self::default()
        }
    }

    pub fn queued(&self) -> usize {
        self.queue.len()
    }

    /// bridge 刚连上：无条件报一次当前状态。
    pub fn hello(&mut self) -> Vec<Effect> {
        self.reported = None;
        let mut out = Vec::new();
        self.settle(&mut out);
        out
    }

    pub fn message(&mut self, text: &str) -> Vec<Effect> {
        self.seen += 1;
        let (origin, body) = classify(text);
        self.queue.push_back(Inbound {
            text: text.trim().to_string(),
            origin,
            body,
        });
        let mut out = Vec::new();
        self.settle(&mut out);
        out
    }

    pub fn decided(&mut self, request_id: &str) -> Vec<Effect> {
        self.actions.retain(|(id, _)| id != request_id);
        let mut out = Vec::new();
        self.settle(&mut out);
        out
    }

    /// 投递失败：会话正忙（客户端抢先开了一轮）就放回队首等下一次空闲，否则丢弃。
    pub fn delivery_failed(&mut self, busy: bool, reason: &str) -> Vec<Effect> {
        let mut out = Vec::new();
        if let Some((_, inbound)) = self.delivering.take() {
            if busy {
                self.queue.push_front(inbound);
            } else {
                out.push(print(format!(
                    "× 投递失败（{reason}）：{}",
                    clip(&inbound.body)
                )));
            }
        }
        self.settle(&mut out);
        out
    }

    pub fn prompt(&mut self, prompt: &str) -> Vec<Effect> {
        vec![print(format!("› {}", clip(prompt)))]
    }

    pub fn event(&mut self, event: &ServerEvent) -> Vec<Effect> {
        let mut out = Vec::new();
        match event {
            ServerEvent::SessionStarted { .. } => self.ready = true,
            ServerEvent::TurnStarted {
                session_id,
                thread_id,
                agent_kind,
                turn_id,
            } => {
                self.ready = true;
                self.running = true;
                if self
                    .delivering
                    .as_ref()
                    .is_some_and(|(id, _)| id == turn_id)
                {
                    let (_, inbound) = self.delivering.take().expect("checked above");
                    out.push(print(format!(
                        "› [{}] {}",
                        inbound.origin.label(),
                        clip(&inbound.body)
                    )));
                    out.push(Effect::Emit(ServerEvent::AgentItem {
                        session_id: session_id.clone(),
                        thread_id: thread_id.clone(),
                        agent_kind: *agent_kind,
                        turn_id: turn_id.clone(),
                        item_id: format!("{}-user", turn_id.0),
                        state: AgentItemState::Completed,
                        item: AgentItem::UserMessage {
                            text: inbound.body,
                            images: Vec::new(),
                            origin: Some(inbound.origin),
                            meta: AgentItemMeta::default(),
                        },
                    }));
                }
            }
            ServerEvent::ActionRequest { request, .. } => {
                let question = matches!(request.kind, ActionKind::AnswerQuestions);
                self.actions.push((request.request_id.clone(), question));
                out.push(print(format!("! 等待确认：{}", clip(&request.summary))));
            }
            ServerEvent::AgentItem {
                item: AgentItem::AssistantMessage { text, .. },
                state: AgentItemState::Completed,
                ..
            } => out.push(print(format!("  {}", clip(text)))),
            ServerEvent::TurnFinished {
                outcome,
                next_state,
                ..
            } => {
                self.running = false;
                self.actions.clear();
                out.push(print(format!("· 本轮结束（{outcome:?}）")));
                if *next_state == TurnNextState::Closing {
                    self.ready = false;
                } else if !self.queue.is_empty() && self.delivering.is_none() {
                    // 先让 hc 看到这一轮结束（turn +1），再开始投递下一条。
                    self.report_as("idle", None, &mut out);
                }
            }
            _ => return out,
        }
        self.settle(&mut out);
        out
    }

    fn status(&self) -> (&'static str, Option<&'static str>) {
        if let Some((_, question)) = self.actions.first() {
            let kind = if *question { "question" } else { "permission" };
            ("blocked", Some(kind))
        } else if self.running || self.delivering.is_some() || !self.queue.is_empty() {
            ("working", None)
        } else {
            ("idle", None)
        }
    }

    fn settle(&mut self, out: &mut Vec<Effect>) {
        if self.ready
            && !self.running
            && self.delivering.is_none()
            && self.actions.is_empty()
            && let Some(inbound) = self.queue.pop_front()
        {
            self.next_turn += 1;
            let turn_id = TurnId(format!("hc-{}", self.next_turn));
            out.push(Effect::Deliver(turn_id.clone(), inbound.text.clone()));
            self.delivering = Some((turn_id, inbound));
        }
        let (state, kind) = self.status();
        self.report_as(state, kind, out);
    }

    fn report_as(
        &mut self,
        state: &'static str,
        kind: Option<&'static str>,
        out: &mut Vec<Effect>,
    ) {
        let now = (state, kind, self.seen);
        if self.reported != Some(now) {
            self.reported = Some(now);
            out.push(Effect::Send(
                json!({"state": state, "kind": kind, "seen": self.seen}).to_string(),
            ));
        }
    }
}

fn print(line: String) -> Effect {
    Effect::Send(json!({ "print": line }).to_string())
}

fn clip(text: &str) -> String {
    let line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    match line.char_indices().nth(SUMMARY_CHARS) {
        Some((at, _)) => format!("{}…", &line[..at]),
        None => line,
    }
}

// ── daemon 侧 IO：代理终端、本地 IPC ─────────────────────────────────────────

/// sessionId → 代理终端地址，供 CC adapter 注入 `HC_TERMINAL_ID`。
/// ponytail: 进程级表，避免为一个环境变量改 Agent trait；需要按会话传更多运行参数时再改签名。
static TERMINALS: LazyLock<Mutex<HashMap<SessionId, String>>> = LazyLock::new(Default::default);

/// 这个会话的代理终端地址（没有代理时为 `None`）。
pub fn proxy_terminal(session_id: &SessionId) -> Option<String> {
    TERMINALS.lock().unwrap().get(session_id).cloned()
}

struct Proxy {
    address: String,
    cwd: PathBuf,
    state: ProxyState,
    tx: Option<mpsc::UnboundedSender<String>>,
}

struct Inner {
    dir: PathBuf,
    socket: PathBuf,
    router: Arc<AgentRouter>,
    proxies: Mutex<HashMap<SessionId, Proxy>>,
    /// socket 已绑定。首个需要代理的会话才绑定：hc 可能在 daemon 启动后才装上。
    listening: Mutex<bool>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// 一个 daemon 进程一份；`None` 表示不接入 hc（被关闭或非 Unix）。
#[derive(Clone)]
pub struct HcBridge {
    inner: Arc<Inner>,
}

impl HcBridge {
    /// 未被 [`DISABLE_ENV`] 关闭时返回实例。此时不碰 hc 也不建 socket：每次会话启动时
    /// 再探测 hc，首次需要时才绑定，所以装完 hc 不必重启 daemon。
    pub fn start(router: Arc<AgentRouter>) -> Option<Self> {
        if cfg!(not(unix)) || std::env::var_os(DISABLE_ENV).is_some_and(|value| value == "0") {
            // ponytail: Windows 没有 Unix socket 与 raw 模式实现；需要时用 named pipe 补。
            return None;
        }
        let dir = std::env::temp_dir().join(format!("agentdeck-hc-{}", std::process::id()));
        Some(Self {
            inner: Arc::new(Inner {
                socket: dir.join("bridge.sock"),
                dir,
                router,
                proxies: Mutex::new(HashMap::new()),
                listening: Mutex::new(false),
            }),
        })
    }

    /// hc 可用且 socket 已在监听（必要时现在绑定）。
    fn ready(&self) -> bool {
        if !crate::platform::executable_available("hc") {
            return false;
        }
        let mut listening = self.inner.listening.lock().unwrap();
        if !*listening {
            #[cfg(unix)]
            match self.bind() {
                Ok(()) => *listening = true,
                Err(error) => {
                    crate::diag::log("hc_bridge_unavailable", &format!("bind socket: {error}"))
                }
            }
        }
        *listening
    }

    #[cfg(unix)]
    fn bind(&self) -> std::io::Result<()> {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let inner = &self.inner;
        let _ = std::fs::remove_dir_all(&inner.dir);
        std::fs::DirBuilder::new().mode(0o700).create(&inner.dir)?;
        let listener = tokio::net::UnixListener::bind(&inner.socket)?;
        std::fs::set_permissions(&inner.socket, std::fs::Permissions::from_mode(0o600))?;
        let weak = Arc::downgrade(inner);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                if weak.strong_count() == 0 {
                    break;
                }
                tokio::spawn(serve(weak.clone(), stream));
            }
        });
        Ok(())
    }

    pub fn socket_path(&self) -> &Path {
        &self.inner.socket
    }

    /// 会话启动前调用：Claude Code 会话起一个代理终端。失败只记诊断，会话照常启动。
    pub async fn attach(&self, start: &SessionStart) {
        if start.agent_kind != AgentKind::ClaudeCode || !self.ready() {
            return;
        }
        match self.spawn_proxy(start).await {
            Ok(address) => {
                crate::diag::log(
                    "hc_bridge_attach",
                    &format!("session {} proxy {address}", start.session_id.0),
                );
                TERMINALS
                    .lock()
                    .unwrap()
                    .insert(start.session_id.clone(), address.clone());
                self.inner.proxies.lock().unwrap().insert(
                    start.session_id.clone(),
                    Proxy {
                        address,
                        cwd: start.cwd.clone(),
                        state: ProxyState::new(start.initial_turn.is_some()),
                        tx: None,
                    },
                );
            }
            Err(error) => crate::diag::log("hc_bridge_attach_failed", &error),
        }
    }

    async fn spawn_proxy(&self, start: &SessionStart) -> Result<String, String> {
        let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
        let mut command = tokio::process::Command::new(crate::platform::executable("hc"));
        command
            .args([
                "run",
                "--bg",
                "--json",
                "--rm",
                "--no-parent",
                "--no-notify",
            ])
            .arg("--label")
            .arg(format!("{SESSION_LABEL}={}", start.session_id.0))
            .arg("--cwd")
            .arg(&start.cwd)
            .arg("--")
            .arg(exe)
            .args(["bridge", "--session", &start.session_id.0, "--socket"])
            .arg(&self.inner.socket)
            // 代理不继承 daemon 所在终端的身份，也不当它的子终端。
            .env_remove("HC_TERMINAL_ID")
            .env_remove("HC_SCOPE")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        let output = tokio::time::timeout(HC_TIMEOUT, command.output())
            .await
            .map_err(|_| "hc run 超时".to_string())?
            .map_err(|e| format!("启动 hc 失败：{e}"))?;
        let reply: Value = serde_json::from_slice(&output.stdout).unwrap_or_default();
        match reply["address"].as_str() {
            Some(address) if output.status.success() => Ok(address.to_string()),
            _ => Err(format!(
                "hc run 失败（{}）：{}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            )),
        }
    }

    /// 会话结束（或没起来）：断开 bridge，代理终端随之退出并被 hc 删除（`--rm`）。
    pub fn detach(&self, session_id: &SessionId) {
        TERMINALS.lock().unwrap().remove(session_id);
        if let Some(proxy) = self.inner.proxies.lock().unwrap().remove(session_id) {
            crate::diag::log(
                "hc_bridge_detach",
                &format!("session {} proxy {}", session_id.0, proxy.address),
            );
        }
    }

    /// 写给客户端之前过一遍每个会话事件；返回需要紧跟其后发出的事件。
    pub fn observe(&self, event: &ServerEvent) -> Vec<ServerEvent> {
        let session_id = match event {
            ServerEvent::SessionClosed { session_id, .. } => {
                self.detach(session_id);
                return Vec::new();
            }
            ServerEvent::SessionStarted { session_id, .. }
            | ServerEvent::TurnStarted { session_id, .. }
            | ServerEvent::TurnFinished { session_id, .. }
            | ServerEvent::ActionRequest { session_id, .. }
            | ServerEvent::AgentItem { session_id, .. } => session_id,
            _ => return Vec::new(),
        };
        self.inner
            .update(session_id, &mut |state| state.event(event))
    }

    /// 客户端对审批/提问做了决定。
    pub fn decided(&self, session_id: &SessionId, request_id: &str) {
        self.inner
            .update(session_id, &mut |state| state.decided(request_id));
    }

    /// 客户端自己发起的一轮：只在代理终端打印摘要。
    pub fn prompt(&self, session_id: &SessionId, prompt: &str) {
        self.inner
            .update(session_id, &mut |state| state.prompt(prompt));
    }
}

impl Inner {
    /// 在锁内更新一个会话的状态并执行副作用；返回要发给客户端的事件。
    fn update(
        self: &Arc<Self>,
        session_id: &SessionId,
        step: &mut dyn FnMut(&mut ProxyState) -> Vec<Effect>,
    ) -> Vec<ServerEvent> {
        let mut proxies = self.proxies.lock().unwrap();
        let Some(proxy) = proxies.get_mut(session_id) else {
            return Vec::new();
        };
        let mut emitted = Vec::new();
        for effect in step(&mut proxy.state) {
            match effect {
                Effect::Send(line) => {
                    if let Some(tx) = &proxy.tx {
                        let _ = tx.send(line);
                    }
                }
                Effect::Deliver(turn_id, prompt) => {
                    let inner = Arc::clone(self);
                    let session_id = session_id.clone();
                    tokio::spawn(async move {
                        let result = inner
                            .router
                            .start_turn(&session_id, turn_id, prompt, Vec::new())
                            .await;
                        if let Err(error) = result {
                            let busy = error.code == "turn-already-running";
                            inner.update(&session_id, &mut |state| {
                                state.delivery_failed(busy, &error.code)
                            });
                        }
                    });
                }
                Effect::Emit(event) => emitted.push(event),
            }
        }
        emitted
    }
}

/// 一条 bridge 连接：首行 `{"hello": sessionId}`，之后 bridge 发 `{"message": 原文}`，
/// daemon 发状态和摘要。未知会话直接断开，bridge 随即退出。
#[cfg(unix)]
async fn serve(weak: Weak<Inner>, stream: tokio::net::UnixStream) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let (read, mut write) = stream.into_split();
    let mut lines = BufReader::new(read).lines();
    let Ok(Ok(Some(hello))) = tokio::time::timeout(HC_TIMEOUT, lines.next_line()).await else {
        return;
    };
    let Some(session_id) = serde_json::from_str::<Value>(&hello)
        .ok()
        .and_then(|v| v["hello"].as_str().map(|s| SessionId(s.to_string())))
    else {
        return;
    };
    let (tx, mut rx) = mpsc::unbounded_channel();
    {
        let Some(inner) = weak.upgrade() else { return };
        let header = {
            let mut proxies = inner.proxies.lock().unwrap();
            let Some(proxy) = proxies.get_mut(&session_id) else {
                return;
            };
            proxy.tx = Some(tx);
            format!(
                "AgentDeck 会话 {}（Claude Code）\n目录 {}\n消息会在当前一轮结束后作为用户轮投递。",
                session_id.0,
                proxy.cwd.display()
            )
        };
        inner.update(&session_id, &mut |state| {
            let mut out = vec![print(header.clone())];
            out.extend(state.hello());
            out
        });
    }
    loop {
        tokio::select! {
            line = rx.recv() => match line {
                Some(line) => {
                    if write.write_all(format!("{line}\n").as_bytes()).await.is_err() {
                        break;
                    }
                }
                None => break, // 会话已 detach。
            },
            input = lines.next_line() => match input {
                Ok(Some(line)) => {
                    let Some(text) = serde_json::from_str::<Value>(&line)
                        .ok()
                        .and_then(|v| v["message"].as_str().map(str::to_string))
                    else {
                        continue;
                    };
                    let Some(inner) = weak.upgrade() else { break };
                    inner.update(&session_id, &mut |state| state.message(&text));
                }
                _ => break, // bridge 退出（终端被关）：会话继续，只是不再可寻址。
            },
        }
    }
}

// ── bridge 子命令：在代理终端里运行 ─────────────────────────────────────────

#[cfg(unix)]
fn out(bytes: &[u8]) {
    use std::io::Write;
    let mut stdout = std::io::stdout().lock();
    let _ = stdout.write_all(bytes);
    let _ = stdout.flush();
}

#[cfg(unix)]
fn osc(state: &str, kind: Option<&str>) {
    let kind = kind.map(|k| format!(":kind={k}")).unwrap_or_default();
    out(format!("\x1b]7501;state={state}:app={APP}{kind}\x1b\\").as_bytes());
}

/// `agentdeckd bridge --session <id> --socket <path>`。daemon 断开时退出。
#[cfg(unix)]
pub fn run_bridge(session: &str, socket: &Path) -> std::process::ExitCode {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicU64, Ordering};

    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let stream = loop {
        match UnixStream::connect(socket) {
            Ok(stream) => break stream,
            Err(error) if std::time::Instant::now() >= deadline => {
                eprintln!("agentdeckd bridge: 连不上 AgentDeck daemon：{error}");
                return std::process::ExitCode::from(1);
            }
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    };
    // raw：整段读入粘贴内容，不受行规程的长度上限、回显和回车转换影响。
    let _ = std::process::Command::new("stty")
        .args(["raw", "-echo"])
        .stdin(std::process::Stdio::inherit())
        .status();
    out(b"\x1b[?2004h");

    let mut writer = match stream.try_clone() {
        Ok(writer) => writer,
        Err(_) => return std::process::ExitCode::from(1),
    };
    if writeln!(writer, "{}", json!({ "hello": session })).is_err() {
        return std::process::ExitCode::from(1);
    }
    let sent = Arc::new(AtomicU64::new(0));
    {
        let sent = Arc::clone(&sent);
        std::thread::spawn(move || {
            for line in BufReader::new(stream).lines() {
                let Ok(line) = line else { break };
                let Ok(message) = serde_json::from_str::<Value>(&line) else {
                    continue;
                };
                if let Some(text) = message["print"].as_str() {
                    out(format!("{}\r\n", text.replace('\n', "\r\n")).as_bytes());
                }
                // 只采纳 daemon 处理完全部已发消息后的状态，免得旧的 idle 盖掉刚报的 working。
                if let Some(state) = message["state"].as_str()
                    && message["seen"].as_u64() == Some(sent.load(Ordering::SeqCst))
                {
                    osc(state, message["kind"].as_str());
                }
            }
            std::process::exit(0);
        });
    }
    let mut parser = InputParser::default();
    let mut stdin = std::io::stdin().lock();
    let mut buf = [0u8; 8192];
    loop {
        let n = match stdin.read(&mut buf) {
            Ok(0) | Err(_) => return std::process::ExitCode::SUCCESS,
            Ok(n) => n,
        };
        for message in parser.feed(&buf[..n]) {
            sent.fetch_add(1, Ordering::SeqCst);
            // 立刻报 working：否则 hc send 要白等约 5 秒并回 started:false。
            osc("working", None);
            if writeln!(writer, "{}", json!({ "message": message })).is_err() {
                return std::process::ExitCode::from(1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentdeck_protocol::{
        ActionRequest, ActionRequestVendor, ClaudeCodePermissionMode, ThreadId, TurnOutcome,
    };

    fn sid() -> SessionId {
        SessionId("s".into())
    }

    fn started(turn: &str) -> ServerEvent {
        ServerEvent::TurnStarted {
            session_id: sid(),
            thread_id: ThreadId("th".into()),
            agent_kind: AgentKind::ClaudeCode,
            turn_id: TurnId(turn.into()),
        }
    }

    fn finished(turn: &str) -> ServerEvent {
        ServerEvent::TurnFinished {
            session_id: sid(),
            thread_id: ThreadId("th".into()),
            agent_kind: AgentKind::ClaudeCode,
            turn_id: TurnId(turn.into()),
            outcome: TurnOutcome::Succeeded,
            next_state: TurnNextState::Ready,
            summary: None,
            error: None,
        }
    }

    fn action(id: &str, kind: ActionKind) -> ServerEvent {
        ServerEvent::ActionRequest {
            session_id: sid(),
            thread_id: ThreadId("th".into()),
            agent_kind: AgentKind::ClaudeCode,
            request: ActionRequest {
                request_id: id.into(),
                kind,
                summary: "Bash: ls".into(),
                detail: None,
                questions: None,
                vendor: ActionRequestVendor::ClaudeCode {
                    permission_mode_at_decision: ClaudeCodePermissionMode::Default,
                    tool_name: "Bash".into(),
                    can_persist: false,
                },
            },
        }
    }

    /// 只看状态和投递，忽略摘要打印。
    fn states(effects: &[Effect]) -> Vec<String> {
        effects
            .iter()
            .filter_map(|effect| match effect {
                Effect::Send(line) => {
                    let v: Value = serde_json::from_str(line).unwrap();
                    let state = v["state"].as_str()?;
                    Some(match v["kind"].as_str() {
                        Some(kind) => format!("{state}:{kind}@{}", v["seen"]),
                        None => format!("{state}@{}", v["seen"]),
                    })
                }
                Effect::Deliver(turn, _) => Some(format!("deliver {}", turn.0)),
                Effect::Emit(_) => Some("emit".into()),
            })
            .collect()
    }

    #[test]
    fn envelope_kinds() {
        let (origin, body) = parse_envelope(r#"<hc from="t4 ext">hi there</hc>"#).unwrap();
        assert_eq!(origin.kind, MessageOriginKind::Agent);
        assert_eq!(origin.address.as_deref(), Some("t4"));
        assert_eq!(origin.name.as_deref(), Some("ext"));
        assert_eq!(body, "hi there");

        let (origin, _) =
            parse_envelope(r#"<hc from="t3 lead" reach="hc send t3 …">x</hc>"#).unwrap();
        assert_eq!(origin.name.as_deref(), Some("lead"));
        let (origin, _) = parse_envelope(r#"<hc from="dt/t7">x</hc>"#).unwrap();
        assert_eq!(
            (origin.address.as_deref(), origin.name),
            (Some("dt/t7"), None)
        );

        let (origin, body) =
            parse_envelope("<hc>t8 kid3 exited (exit 5). Last lines:\nkid3\nRead: hc read t8</hc>")
                .unwrap();
        assert_eq!(origin.kind, MessageOriginKind::Notice);
        assert!(body.starts_with("t8 kid3 exited"));

        assert!(parse_envelope("plain text").is_none());
        assert!(parse_envelope("<hcx>no</hcx>").is_none());
        assert!(parse_envelope("<hc from=\"t1\">unterminated").is_none());
        assert_eq!(classify("hello").0.kind, MessageOriginKind::External);
    }

    #[test]
    fn parser_splits_pastes_and_keeps_inner_newlines() {
        let mut p = InputParser::default();
        // hc send：粘贴与回车分两次到达；正文里的换行属于消息。
        assert!(p.feed(b"\x1b[200~line1\nline2\rline3").is_empty());
        assert!(p.feed(b"\x1b[20").is_empty()); // 标记被拆开
        assert_eq!(p.feed(b"1~\r"), vec!["line1\nline2\nline3"]);
        // 人手敲：退格、回车结束，空行忽略。
        assert_eq!(p.feed("ab\x7fc\r\r".as_bytes()), vec!["ac"]);
        // 两条连在一次 read 里。
        assert_eq!(
            p.feed(b"\x1b[200~a\x1b[201~\r\x1b[200~b\x1b[201~\r"),
            vec!["a", "b"]
        );
        assert_eq!(p.feed("中文\x7f字\r".as_bytes()), vec!["中字"]);
    }

    #[test]
    fn idle_message_delivers_immediately_with_origin() {
        let mut s = ProxyState::new(false);
        assert_eq!(states(&s.hello()), ["idle@0"]);
        s.event(&ServerEvent::SessionStarted {
            session_id: sid(),
            thread_id: None,
            agent_kind: AgentKind::ClaudeCode,
        });
        let effects = s.message(r#"<hc from="t4 ext">do it</hc>"#);
        assert_eq!(states(&effects), ["deliver hc-1", "working@1"]);
        assert!(matches!(&effects[0], Effect::Deliver(_, text) if text.starts_with("<hc from")));
        let effects = s.event(&started("hc-1"));
        let Some(Effect::Emit(ServerEvent::AgentItem { item, .. })) =
            effects.iter().find(|e| matches!(e, Effect::Emit(_)))
        else {
            panic!("no user message: {effects:?}");
        };
        let AgentItem::UserMessage { text, origin, .. } = item else {
            panic!()
        };
        assert_eq!(text, "do it");
        assert_eq!(origin.as_ref().unwrap().address.as_deref(), Some("t4"));
        assert_eq!(states(&s.event(&finished("hc-1"))), ["idle@1"]);
    }

    #[test]
    fn busy_messages_queue_and_each_delivery_gets_its_own_turn() {
        let mut s = ProxyState::new(true); // 首轮在跑
        s.hello();
        s.event(&started("t0"));
        assert_eq!(states(&s.message("a")), ["working@1"]);
        assert_eq!(states(&s.message("b")), ["working@2"]);
        assert_eq!(s.queued(), 2);
        // 首轮结束：先 idle（hc turn +1），再投递 a。
        assert_eq!(
            states(&s.event(&finished("t0"))),
            ["idle@2", "deliver hc-1", "working@2"]
        );
        s.event(&started("hc-1"));
        assert_eq!(
            states(&s.event(&finished("hc-1"))),
            ["idle@2", "deliver hc-2", "working@2"]
        );
        s.event(&started("hc-2"));
        assert_eq!(states(&s.event(&finished("hc-2"))), ["idle@2"]);
    }

    #[test]
    fn pending_actions_block_with_kind_and_hold_delivery() {
        let mut s = ProxyState::new(false);
        s.hello();
        s.event(&started("t1"));
        assert_eq!(
            states(&s.event(&action("r1", ActionKind::ExecuteCommand))),
            ["blocked:permission@0"]
        );
        assert_eq!(states(&s.message("x")), ["blocked:permission@1"]);
        assert_eq!(states(&s.decided("r1")), ["working@1"]);
        assert_eq!(
            states(&s.event(&action("r2", ActionKind::AnswerQuestions))),
            ["blocked:question@1"]
        );
        // turn 结束清掉待决审批，排队消息照常投递。
        assert_eq!(
            states(&s.event(&finished("t1"))),
            ["idle@1", "deliver hc-1", "working@1"]
        );
    }

    #[test]
    fn busy_delivery_failure_requeues_otherwise_drops() {
        let mut s = ProxyState::new(false);
        s.ready = true;
        s.hello();
        s.message("a");
        // 客户端抢先开了一轮：放回队首，等那一轮结束。
        s.event(&started("desktop"));
        s.delivery_failed(true, "turn-already-running");
        assert_eq!(s.queued(), 1);
        assert_eq!(
            states(&s.event(&finished("desktop"))),
            ["idle@1", "deliver hc-2", "working@1"]
        );
        assert_eq!(
            states(&s.delivery_failed(false, "session-not-found")),
            ["idle@1"]
        );
        assert_eq!(s.queued(), 0);
    }
}
