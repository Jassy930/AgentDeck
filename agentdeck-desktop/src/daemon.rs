//! 桌面端的 typed local client：每台机器维持一个常驻 `agentdeckd` 子进程，
//! 所有请求复用它的 JSONL stdin/stdout。历史请求按 K11 生成唯一 requestId，
//! daemon 并发处理、乱序返回，读线程按 requestId 分发；进程退出后下次请求重连。
//!
//! 每个请求都带目标机器：`None` 是本机，`Some(host)` 经 `ssh <host>` 在远端
//! login shell 里启动 `agentdeckd`，stdio 协议不变，鉴权与加密交给 SSH 密钥。
//!
//! 会话生命周期命令在同一连接确认协议后写入，不等待运行回复；daemon 推回的
//! `ServerEvent` 进 `Client::events()` 通道；连接断开时逐会话推 `daemon-disconnected`。
//!
//! 所有函数都是阻塞的，调用方必须放到 GPUI 的 background executor 上。

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsStr;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use agentdeck_protocol::{
    AgentItem, AgentKind, ClientCommand, HistoryListItem, HistoryReply, HistoryRequest,
    HistoryResponse, HistoryTurn, HistoryWarning, MessageOrigin, ProtocolError, ServerEvent,
    SessionCapabilities, SessionId, ThreadId,
};

/// 连接断开时推给事件消费者的错误码；每条错误只影响该连接上的一个会话。
pub const DISCONNECTED: &str = "daemon-disconnected";

/// 与 CLI 一致的显式覆盖入口：一旦设置就必须指向绝对路径的可执行文件，不回退。
const DAEMON_BIN_ENV: &str = "AGENTDECK_DAEMON_BIN";

pub type Result<T> = std::result::Result<T, String>;

fn next_history_request_id() -> String {
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    format!(
        "desktop-history-{}-{}",
        std::process::id(),
        NEXT_ID.fetch_add(1, Ordering::Relaxed)
    )
}

fn is_exec(path: &Path) -> bool {
    #[cfg(windows)]
    if !path
        .extension()
        .and_then(OsStr::to_str)
        .is_some_and(|extension| extension.eq_ignore_ascii_case("exe"))
    {
        return false;
    }
    let Ok(metadata) = std::fs::metadata(path) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o111 == 0 {
            return false;
        }
    }
    true
}

/// 定位 daemon：显式覆盖优先，其次是 `.app` bundle 内与本可执行文件同目录的
/// `agentdeckd`，最后才是开发期的 workspace 构建产物。
fn locate_daemon() -> Result<PathBuf> {
    if let Some(value) = std::env::var_os(DAEMON_BIN_ENV) {
        let path = PathBuf::from(value);
        if !path.is_absolute() || !is_exec(&path) {
            return Err(format!(
                "{DAEMON_BIN_ENV} 必须指向可执行的绝对路径：{}",
                path.display()
            ));
        }
        return Ok(path);
    }

    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(sibling) = sibling_daemon(&exe) {
            return Ok(sibling);
        }
    }
    candidates.push(PathBuf::from("target/debug").join(crate::platform::DAEMON_EXE));
    candidates.push(PathBuf::from("target/release").join(crate::platform::DAEMON_EXE));

    candidates
        .into_iter()
        .find(|path| is_exec(path))
        .ok_or_else(|| "未找到 agentdeckd（构建：cargo build -p agentdeckd）".to_string())
}

fn sibling_daemon(executable: &Path) -> Option<PathBuf> {
    let path = executable.parent()?.join(crate::platform::DAEMON_EXE);
    is_exec(&path).then_some(path)
}

/// 进程守卫：无论成功、失败还是提前返回都回收子进程。
struct DaemonChild(Child);

impl DaemonChild {
    fn finish(&mut self, timeout: Duration) -> Result<()> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = self
                .0
                .try_wait()
                .map_err(|source| format!("等待 agentdeckd 退出失败：{source}"))?
            {
                return if status.success() {
                    Ok(())
                } else {
                    Err(format!("agentdeckd 异常退出：{status}"))
                };
            }
            if Instant::now() >= deadline {
                let _ = self.0.kill();
                let _ = self.0.wait();
                return Err("agentdeckd 回复后未及时退出，已终止进程".to_string());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for DaemonChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// ControlMaster 让断线重连免去完整握手；ServerAlive 让对端休眠/断网时 ssh
/// 约 45 秒内退出，读线程据此让等待者失败，而不是永远挂起。
#[cfg(not(windows))]
pub(crate) const SSH_OPTIONS: &[&str] = &[
    "-T",
    "-o",
    "BatchMode=yes",
    "-o",
    "ControlMaster=auto",
    "-o",
    "ControlPath=~/.ssh/agentdeck-%C",
    "-o",
    "ControlPersist=60",
    "-o",
    "ServerAliveInterval=15",
    "-o",
    "ServerAliveCountMax=3",
];

// Windows OpenSSH 没有 Unix ControlMaster socket；保留非交互与断线检测。
#[cfg(windows)]
pub(crate) const SSH_OPTIONS: &[&str] = &[
    "-T",
    "-o",
    "BatchMode=yes",
    "-o",
    "ServerAliveInterval=15",
    "-o",
    "ServerAliveCountMax=3",
];

/// 远端找不到 agentdeckd 时写到 stderr 的标记；自己输出而不是匹配 shell 的本地化报错。
pub const DAEMON_MISSING: &str = "agentdeckd-missing";

/// 远端走 login shell：非交互 ssh 的 PATH 通常不含 `codex` / `claude` / `agentdeckd`；
/// 另补上一键安装的目录 `~/.local/bin`，它不一定在 login PATH 里。
fn remote_args(host: &str) -> Vec<String> {
    let launch = format!(
        "bash -lc 'PATH=\"$HOME/.local/bin:$PATH\"; command -v agentdeckd >/dev/null || {{ echo {DAEMON_MISSING} >&2; exit 127; }}; exec agentdeckd'"
    );
    SSH_OPTIONS
        .iter()
        .map(|s| s.to_string())
        .chain(["--".into(), host.into(), launch])
        .collect()
}

/// 界面输入的主机名是信任边界：只接受 ssh 目标形态，拒绝空白和以 `-` 开头的值。
pub fn validate_host(host: &str) -> Result<()> {
    if host.is_empty() || host.starts_with('-') || host.chars().any(char::is_whitespace) {
        return Err(format!("无效的主机名：{host:?}"));
    }
    Ok(())
}

fn build_command(host: Option<&str>) -> Result<Command> {
    match host {
        Some(host) => {
            validate_host(host)?;
            let mut command = daemon_command("ssh");
            command.args(remote_args(host));
            Ok(command)
        }
        None => {
            let mut command = daemon_command(locate_daemon()?);
            if let Some(home) = crate::platform::home_dir() {
                let old_path = std::env::var_os("PATH").unwrap_or_default();
                let paths = std::iter::once(PathBuf::from(home).join(".local/bin"))
                    .chain(std::env::split_paths(&old_path));
                let path = std::env::join_paths(paths)
                    .map_err(|error| format!("准备 CLI 安装目录失败：{error}"))?;
                command.env("PATH", path);
            }
            Ok(command)
        }
    }
}

fn daemon_command(program: impl AsRef<OsStr>) -> Command {
    let mut command = crate::platform::command(program);
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // GCD workers block SIGCHLD. Inheriting that mask prevents Tokio in the
        // daemon from observing child exits; reset only in the forked child.
        unsafe {
            command.pre_exec(|| {
                let mut mask = std::mem::zeroed();
                if libc::sigemptyset(&mut mask) != 0
                    || libc::sigprocmask(libc::SIG_SETMASK, &mask, std::ptr::null_mut()) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    command
}

/// 回复对应的等待者：history 按 requestId、agentCapabilities / agentInstall / agentUpdate 按 agentKind
/// （daemon 并发处理、可能乱序返回）；其余 admin reply 按 reply 名先进先出。
fn reply_key(value: &serde_json::Value) -> Option<String> {
    match value.get("reply")?.as_str()? {
        "history" => Some(format!("history:{}", value.get("requestId")?.as_str()?)),
        reply @ ("agentCapabilities" | "agentInstall" | "agentUpdate") => {
            Some(format!("{reply}:{}", value.get("agentKind")?.as_str()?))
        }
        "terminalRead" => Some(format!("terminalRead:{}", value.get("terminal")?.as_str()?)),
        reply => Some(reply.to_string()),
    }
}

/// daemon 回复里的 `error` 直接交给用户，不重试。
fn reply_result(value: serde_json::Value) -> Result<serde_json::Value> {
    if let Some(error) = value.get("error").filter(|error| !error.is_null()) {
        let message = error
            .get("message")
            .and_then(|message| message.as_str())
            .unwrap_or("daemon 返回未知错误");
        let code = error.get("code").and_then(|code| code.as_str());
        return Err(match code {
            Some(code) => format!("{message}（{code}）"),
            None => message.to_string(),
        });
    }
    Ok(value)
}

/// 客户端兜底：daemon 自己的历史超时是 32 秒，超过这里说明管道已不通。
const REQUEST_TIMEOUT: Duration = Duration::from_secs(40);
/// CLI 安装和更新要下载安装包；比 daemon 侧 600s 上限略长，让 daemon 先报超时。
const UPDATE_TIMEOUT: Duration = Duration::from_secs(620);

type Reply = io::Result<Result<serde_json::Value>>;
type Pending = Mutex<HashMap<String, VecDeque<mpsc::Sender<Reply>>>>;

/// 一台机器一条常驻连接：一个 `agentdeckd`（远端即一条 ssh 会话）服务该机器的
/// 全部请求。读线程只持有 stdout 与等待表，不持有 `Connection`，丢弃连接即回收进程。
struct Connection {
    stdin: Mutex<Option<ChildStdin>>,
    pending: Arc<Pending>,
    alive: Arc<AtomicBool>,
    child: Mutex<Option<DaemonChild>>,
    sessions: Arc<Mutex<HashSet<SessionId>>>,
}

/// 一次机器连接的身份；后台任务持有它，避免移除后排队的请求重新连接同名机器。
#[derive(Clone)]
pub struct Client {
    inner: Arc<ClientInner>,
}

struct ClientInner {
    host: Option<String>,
    state: Mutex<ClientState>,
    /// 读线程推 daemon 事件；重连后新读线程拿同一个 Sender。
    events: (
        async_channel::Sender<ServerEvent>,
        async_channel::Receiver<ServerEvent>,
    ),
}

#[derive(Default)]
struct ClientState {
    disconnected: bool,
    connection: Option<Arc<Connection>>,
}

impl Connection {
    fn spawn(
        mut command: Command,
        events: async_channel::Sender<ServerEvent>,
    ) -> io::Result<Arc<Self>> {
        let child = command.spawn().map_err(|source| {
            io::Error::new(source.kind(), format!("启动 agentdeckd 失败：{source}"))
        })?;
        let mut child = DaemonChild(child);
        let stderr = drain_stderr(&mut child.0);
        let stdin = child
            .0
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("agentdeckd stdin 不可用"))?;
        let stdout = child
            .0
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("agentdeckd stdout 不可用"))?;
        let pending = Arc::<Pending>::default();
        let alive = Arc::new(AtomicBool::new(true));
        let sessions = Arc::new(Mutex::new(HashSet::new()));
        {
            let (pending, alive) = (Arc::clone(&pending), Arc::clone(&alive));
            let sessions = Arc::clone(&sessions);
            std::thread::spawn(move || {
                read_replies(stdout, stderr, &pending, &alive, &events, &sessions)
            });
        }
        Ok(Arc::new(Self {
            stdin: Mutex::new(Some(stdin)),
            pending,
            alive,
            child: Mutex::new(Some(child)),
            sessions,
        }))
    }

    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    fn close(&self, kind: io::ErrorKind, message: &str) {
        {
            let mut pending = self.pending.lock().unwrap();
            self.alive.store(false, Ordering::Release);
            for waiter in pending.drain().flat_map(|(_, waiters)| waiters) {
                let _ = waiter.send(Err(io::Error::new(kind, message.to_string())));
            }
        }
        self.stdin.lock().unwrap().take();
        if let Some(mut child) = self.child.lock().unwrap().take() {
            std::thread::spawn(move || {
                let _ = child.finish(Duration::from_secs(2));
            });
        }
    }

    fn write(&self, command: &ClientCommand) -> io::Result<()> {
        let mut line = serde_json::to_string(command).map_err(io::Error::other)?;
        line.push('\n');
        if let ClientCommand::SessionStart(start) = command {
            let mut sessions = self.sessions.lock().unwrap();
            if !self.is_alive() {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "机器连接已断开",
                ));
            }
            // 在写入前登记，避免 daemon 立即退出时遗漏这个会话的断线通知。
            sessions.insert(start.session_id.clone());
        }
        match self.stdin.lock().unwrap().as_mut() {
            Some(stdin) => stdin.write_all(line.as_bytes()),
            None => Err(io::Error::other("机器连接已断开")),
        }
        .map_err(|source| io::Error::new(source.kind(), format!("写入 agentdeckd 失败：{source}")))
    }

    fn request(&self, command: &ClientCommand, expected_reply: &str) -> Reply {
        let (command, key) = match command {
            ClientCommand::History(request) => {
                let id = next_history_request_id();
                let key = format!("history:{id}");
                (
                    ClientCommand::History(request.clone().with_request_id(id)),
                    key,
                )
            }
            ClientCommand::AgentCapabilities { agent_kind }
            | ClientCommand::AgentInstall { agent_kind }
            | ClientCommand::AgentUpdate { agent_kind } => (
                command.clone(),
                format!("{expected_reply}:{}", agent_kind.as_str()),
            ),
            // 并发读不同终端时按地址配对回复。
            ClientCommand::TerminalRead { terminal } => {
                (command.clone(), format!("{expected_reply}:{terminal}"))
            }
            command => (command.clone(), expected_reply.to_string()),
        };
        // 先登记再写入，回复不会早于等待者；登记与读线程判活在同一把锁下。
        let (tx, rx) = mpsc::channel();
        {
            let mut pending = self.pending.lock().unwrap();
            if !self.is_alive() {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "agentdeckd 连接已断开",
                ));
            }
            pending.entry(key).or_default().push_back(tx);
        }
        self.write(&command)?;
        let timeout = match command {
            ClientCommand::AgentInstall { .. } | ClientCommand::AgentUpdate { .. } => {
                UPDATE_TIMEOUT
            }
            _ => REQUEST_TIMEOUT,
        };
        match rx.recv_timeout(timeout) {
            Ok(reply) => reply,
            Err(mpsc::RecvTimeoutError::Timeout) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "agentdeckd {}s 内未返回 {expected_reply}，已断开连接",
                    timeout.as_secs()
                ),
            )),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "agentdeckd 连接已断开",
            )),
        }
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.close(io::ErrorKind::Other, "机器连接已断开");
    }
}

/// 读线程：把每条回复交给对应等待者；连接结束时让所有等待者带着原因失败。
fn read_replies(
    stdout: ChildStdout,
    stderr: mpsc::Receiver<String>,
    pending: &Pending,
    alive: &AtomicBool,
    events: &async_channel::Sender<ServerEvent>,
    sessions: &Mutex<HashSet<SessionId>>,
) {
    let mut lines = BufReader::new(stdout).lines();
    let failure = loop {
        let line = match lines.next() {
            Some(Ok(line)) => line,
            Some(Err(source)) => {
                break io::Error::new(source.kind(), format!("读取 agentdeckd 失败：{source}"));
            }
            None => {
                // ssh 认证/连接失败只在 stderr 里说明原因，带进错误信息方便排查。
                let detail = stderr
                    .recv_timeout(Duration::from_secs(1))
                    .unwrap_or_default();
                let detail = detail.trim();
                break io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    if detail.is_empty() {
                        "agentdeckd 已退出".to_string()
                    } else {
                        format!("agentdeckd 已退出：{detail}")
                    },
                );
            }
        };
        // daemon 服务的 stdout 只承载 JSONL。远端启动脚本可能夹带文本，跳过它以便继续接收回复。
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&line) else {
            continue;
        };
        let Some(key) = reply_key(&value) else {
            if let Ok(event) = serde_json::from_value::<ServerEvent>(value) {
                if let ServerEvent::SessionClosed { session_id, .. } = &event {
                    sessions.lock().unwrap().remove(session_id);
                }
                let _ = events.try_send(event);
            }
            continue;
        };
        let waiter = {
            let mut pending = pending.lock().unwrap();
            let waiter = pending.get_mut(&key).and_then(VecDeque::pop_front);
            if pending.get(&key).is_some_and(VecDeque::is_empty) {
                pending.remove(&key);
            }
            waiter
        };
        if let Some(waiter) = waiter {
            let _ = waiter.send(Ok(reply_result(value)));
        }
    };
    let mut pending = pending.lock().unwrap();
    alive.store(false, Ordering::Release);
    for waiter in pending.drain().flat_map(|(_, waiters)| waiters) {
        let _ = waiter.send(Err(io::Error::new(failure.kind(), failure.to_string())));
    }
    // 旧 reader 的 EOF 可能晚于重连；只能通知原连接持有的 sessionId。
    for session_id in sessions.lock().unwrap().drain() {
        let _ = events.try_send(ServerEvent::Error {
            session_id: Some(session_id),
            error: ProtocolError {
                code: DISCONNECTED.into(),
                message: failure.to_string(),
                diagnostic_ref: None,
            },
        });
    }
}

impl Client {
    pub fn new(host: Option<&str>) -> Self {
        Self {
            inner: Arc::new(ClientInner {
                host: host.map(str::to_string),
                state: Mutex::default(),
                events: async_channel::unbounded(),
            }),
        }
    }

    fn connection(&self) -> io::Result<Arc<Connection>> {
        let mut state = self.inner.state.lock().unwrap();
        if state.disconnected {
            return Err(io::Error::other("机器连接已断开"));
        }
        if let Some(connection) = state
            .connection
            .as_ref()
            .filter(|connection| connection.is_alive())
        {
            return Ok(Arc::clone(connection));
        }
        let command = build_command(self.inner.host.as_deref())
            .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;
        let connection = Connection::spawn(command, self.inner.events.0.clone())?;
        state.connection = Some(Arc::clone(&connection));
        Ok(connection)
    }

    /// 显式断开不可自动重连；重新添加同名机器会创建另一个 Client。
    pub fn disconnect(&self) {
        let connection = {
            let mut state = self.inner.state.lock().unwrap();
            state.disconnected = true;
            state.connection.take()
        };
        if let Some(connection) = connection {
            connection.close(io::ErrorKind::Other, "机器连接已断开");
        }
    }

    /// 关掉当前连接但允许重连；装完新 daemon 后用，下一次请求会启动新进程。
    pub fn reset(&self) {
        let connection = self.inner.state.lock().unwrap().connection.take();
        if let Some(connection) = connection {
            connection.close(io::ErrorKind::Other, "正在重新连接");
        }
    }

    /// 本机连接上 daemon 推回的会话事件；同一 Client 只应有一个消费者。
    pub fn events(&self) -> async_channel::Receiver<ServerEvent> {
        self.inner.events.1.clone()
    }

    /// 同一连接确认协议后发送；运行结果经 `events()` 回来，写失败视为断线。
    pub fn send(&self, command: &ClientCommand) -> Result<()> {
        let connection = self.connection().map_err(|error| error.to_string())?;
        self.require_current_protocol(&connection)?;
        connection.write(command).map_err(|error| {
            connection.close(error.kind(), &error.to_string());
            error.to_string()
        })
    }

    fn round_trip(
        &self,
        command: &ClientCommand,
        expected_reply: &str,
    ) -> Result<serde_json::Value> {
        retry_transport(|| {
            let connection = self.connection()?;
            self.request_once(&connection, command, expected_reply)
        })
    }

    fn request_once(
        &self,
        connection: &Connection,
        command: &ClientCommand,
        expected_reply: &str,
    ) -> Reply {
        let reply = connection.request(command, expected_reply);
        if let Err(error) = &reply {
            connection.close(error.kind(), &error.to_string());
            if self.inner.state.lock().unwrap().disconnected {
                return Err(io::Error::other("机器连接已断开"));
            }
        }
        reply
    }

    fn require_current_protocol(&self, connection: &Connection) -> Result<()> {
        let protocol = self
            .request_once(
                connection,
                &ClientCommand::ProtocolVersion,
                "protocolVersion",
            )
            .map_err(|error| error.to_string())??;
        if protocol["protocolVersion"].as_u64()
            != Some(u64::from(agentdeck_protocol::PROTOCOL_VERSION))
        {
            return Err("daemon 协议不支持此操作，请先更新或重装 agentdeckd".into());
        }
        Ok(())
    }
}

fn retry_transport(mut read: impl FnMut() -> Reply) -> Result<serde_json::Value> {
    let result = match read() {
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::Interrupted
                    | io::ErrorKind::WouldBlock
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::NotConnected
                    | io::ErrorKind::UnexpectedEof
            ) =>
        {
            std::thread::sleep(Duration::from_secs(1));
            read()
        }
        result => result,
    };
    result.map_err(|error| error.to_string())?
}

/// 后台排空 stderr，避免子进程写满管道阻塞；只保留尾部用于错误信息。
fn drain_stderr(child: &mut Child) -> mpsc::Receiver<String> {
    let (tx, rx) = mpsc::channel();
    if let Some(mut stderr) = child.stderr.take() {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stderr.read_to_end(&mut buf);
            let text = String::from_utf8_lossy(&buf);
            let tail: String = text.chars().rev().take(2000).collect();
            let _ = tx.send(tail.chars().rev().collect());
        });
    }
    rx
}

impl Client {
    /// daemon 当前注册的 agent；侧栏据此逐个查询历史，不硬编码 vendor。
    pub fn agent_list(&self) -> Result<Vec<AgentKind>> {
        let mut reply = self.round_trip(&ClientCommand::AgentList, "agentList")?;
        let agents = reply["agents"].take();
        serde_json::from_value(agents).map_err(|source| format!("解析 agent 列表失败：{source}"))
    }

    /// daemon 所在机器终端宿主里的 agent 终端；只对协议一致的 daemon 调用，
    /// 旧 daemon 不认识这条命令，只会等到超时。
    pub fn terminal_list(&self) -> Result<Vec<agentdeck_protocol::TerminalInfo>> {
        let mut reply = self.round_trip(&ClientCommand::TerminalList, "terminalList")?;
        serde_json::from_value(reply["terminals"].take())
            .map_err(|source| format!("解析终端列表失败：{source}"))
    }

    /// 一个终端当前的屏幕文本。
    pub fn terminal_read(&self, terminal: &str) -> Result<String> {
        let reply = self.round_trip(
            &ClientCommand::TerminalRead {
                terminal: terminal.to_string(),
            },
            "terminalRead",
        )?;
        Ok(reply["text"].as_str().unwrap_or_default().to_string())
    }

    pub fn agent_capabilities(&self, agent_kind: AgentKind) -> Result<SessionCapabilities> {
        let mut reply = self.round_trip(
            &ClientCommand::AgentCapabilities { agent_kind },
            "agentCapabilities",
        )?;
        serde_json::from_value(reply["capabilities"].take())
            .map_err(|source| format!("解析 agent 能力失败：{source}"))
    }

    /// 旧 daemon 没有自身版本字段，但 selfcheck 仍提供协议版本。
    pub fn daemon_info(&self) -> Result<(String, u64)> {
        let reply = self.round_trip(&ClientCommand::Selfcheck, "selfcheck")?;
        let protocol = reply["protocolVersion"]
            .as_u64()
            .ok_or_else(|| "selfcheck 回复缺少 protocolVersion".to_string())?;
        Ok((
            reply["version"].as_str().unwrap_or("unknown").into(),
            protocol,
        ))
    }

    /// 用 CLI 自带的更新命令升级该机器上的 agent，返回命令输出。
    pub fn agent_update(&self, agent_kind: AgentKind) -> Result<String> {
        self.agent_modify(&ClientCommand::AgentUpdate { agent_kind }, "agentUpdate")
    }

    pub fn agent_install(&self, agent_kind: AgentKind) -> Result<String> {
        self.agent_modify(&ClientCommand::AgentInstall { agent_kind }, "agentInstall")
    }

    fn agent_modify(&self, command: &ClientCommand, expected_reply: &str) -> Result<String> {
        // 重连可能换成旧 daemon；必须在执行写操作的同一连接上确认协议，且写操作不重放。
        let connection = self.connection().map_err(|error| error.to_string())?;
        self.require_current_protocol(&connection)?;
        let reply = self
            .request_once(&connection, command, expected_reply)
            .map_err(|error| error.to_string())??;
        Ok(reply["output"].as_str().unwrap_or_default().to_string())
    }

    fn history(&self, request: HistoryRequest) -> Result<HistoryReply> {
        decode_history(self.round_trip(&ClientCommand::History(request), "history")?)
    }

    pub fn history_list(
        &self,
        agent_kind: AgentKind,
        limit: usize,
    ) -> Result<(Vec<HistoryListItem>, Vec<HistoryWarning>)> {
        let reply = self.history(HistoryRequest::List {
            request_id: None,
            agent_kind: Some(agent_kind),
            cwd_filter: None,
            limit: Some(limit),
        })?;
        match reply.response {
            HistoryResponse::List(items) => Ok((items, reply.warnings)),
            other => Err(format!("历史列表返回了意外的响应：{other:?}")),
        }
    }

    pub fn history_read(
        &self,
        agent_kind: AgentKind,
        thread_id: ThreadId,
    ) -> Result<(Vec<HistoryTurn>, Vec<HistoryWarning>)> {
        let reply = self.history(HistoryRequest::Read {
            request_id: None,
            thread_id,
            agent_kind,
        })?;
        match reply.response {
            HistoryResponse::Read(mut response) => {
                restore_external_input(&mut response.turns);
                Ok((response.turns, reply.warnings))
            }
            other => Err(format!("历史读取返回了意外的响应：{other:?}")),
        }
    }
}

/// 历史回放里 hc 代理投递的外部输入是送给 agent 的包装原文（不带 `origin`），只在这个
/// 历史入口还原成来源 + 正文；实时流的本地输入保持原样。逐字粘贴进来的完整包装在历史里
/// 与真正的投递无法区分，同样会被还原（见设计文档“评审修复”的格式说明）。
fn restore_external_input(turns: &mut [HistoryTurn]) {
    for item in turns.iter_mut().flat_map(|turn| turn.items.iter_mut()) {
        if let AgentItem::UserMessage { text, origin, .. } = item
            && origin.is_none()
            && let Some((found, body)) = MessageOrigin::unwrap_external(text)
        {
            let body = body.to_string();
            *origin = Some(found);
            *text = body;
        }
    }
}

fn decode_history(reply: serde_json::Value) -> Result<HistoryReply> {
    serde_json::from_value(reply).map_err(|source| format!("解析历史响应失败：{source}"))
}

#[cfg(test)]
mod tests {
    use super::{next_history_request_id, reply_result};

    #[test]
    fn history_entry_restores_wrapped_external_input() {
        use agentdeck_protocol::{
            AgentItem, AgentItemMeta, HistoryTurn, MessageOrigin, MessageOriginKind,
        };
        let origin = MessageOrigin {
            kind: MessageOriginKind::Agent,
            address: Some("t4".into()),
            name: Some("ext".into()),
        };
        let user = |text: String| AgentItem::UserMessage {
            text,
            images: Vec::new(),
            origin: None,
            meta: AgentItemMeta::default(),
        };
        let mut turns = vec![HistoryTurn {
            items: vec![
                user(origin.wrap_external("abc", "hc", "note", "  do it")),
                user("plain".into()),
            ],
        }];
        super::restore_external_input(&mut turns);
        assert!(matches!(&turns[0].items[0],
            AgentItem::UserMessage { text, origin: Some(o), .. } if text == "  do it" && *o == origin));
        assert!(matches!(&turns[0].items[1],
            AgentItem::UserMessage { text, origin: None, .. } if text == "plain"));
    }

    #[test]
    fn transport_retry_recovers_once_and_stops_after_two_attempts() {
        for failures in 0..=2 {
            let mut calls = 0;
            let result = super::retry_transport(|| {
                calls += 1;
                if calls <= failures {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "daemon 提前退出",
                    ))
                } else {
                    Ok(Ok(
                        serde_json::json!({ "reply": "agentList", "agents": [] }),
                    ))
                }
            });
            assert_eq!(calls, (failures + 1).min(2));
            assert_eq!(result.is_ok(), failures < 2);
        }
    }

    #[test]
    fn daemon_errors_and_invalid_responses_are_not_retried() {
        for code in [
            "history-request-timeout",
            "codex-history-timeout",
            "codex-version-timeout",
            "codex-version-unsupported",
            "codex-history-decode-failed",
        ] {
            let raw = serde_json::json!({
                "reply": "history",
                "requestId": "current",
                "error": { "code": code, "message": "读取失败" }
            });
            let mut calls = 0;
            let result = super::retry_transport(|| {
                calls += 1;
                Ok(reply_result(raw.clone()))
            });
            assert_eq!(calls, 1);
            assert_eq!(result.unwrap_err(), format!("读取失败（{code}）"));
        }

        for kind in [
            std::io::ErrorKind::NotFound,
            std::io::ErrorKind::PermissionDenied,
            std::io::ErrorKind::InvalidInput,
            std::io::ErrorKind::InvalidData,
            std::io::ErrorKind::TimedOut,
        ] {
            let mut calls = 0;
            let result = super::retry_transport(|| {
                calls += 1;
                Err(std::io::Error::new(kind, "不可重试"))
            });
            assert_eq!(calls, 1);
            assert_eq!(result.unwrap_err(), "不可重试");
        }
    }

    #[cfg(unix)]
    #[test]
    fn daemon_does_not_inherit_blocked_child_exit_signals() {
        use std::os::unix::process::ExitStatusExt;
        const CHILD: &str = "AGENTDECK_TEST_CHILD_SIGNAL_MASK";
        if std::env::var_os(CHILD).is_some() {
            let mut mask = unsafe { std::mem::zeroed() };
            assert_eq!(
                unsafe { libc::sigprocmask(libc::SIG_SETMASK, std::ptr::null(), &mut mask) },
                0
            );
            assert_eq!(unsafe { libc::sigismember(&mask, libc::SIGCHLD) }, 0);
            return;
        }
        let mut mask = unsafe { std::mem::zeroed() };
        let mut saved = unsafe { std::mem::zeroed() };
        unsafe {
            libc::sigemptyset(&mut mask);
            libc::sigaddset(&mut mask, libc::SIGCHLD);
            assert_eq!(libc::pthread_sigmask(libc::SIG_BLOCK, &mask, &mut saved), 0);
        }
        let child = super::daemon_command(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "daemon::tests::daemon_does_not_inherit_blocked_child_exit_signals",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .stderr(std::process::Stdio::piped())
            .spawn();
        assert_eq!(
            unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &saved, std::ptr::null_mut()) },
            0
        );
        let output = child.unwrap().wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "child status {:?}: {}{}",
            output.status.signal(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[cfg(unix)]
    #[test]
    fn daemon_finish_waits_for_exit_and_reaps_on_timeout() {
        use super::DaemonChild;
        use std::os::unix::process::ExitStatusExt;
        use std::process::Command;
        use std::time::Duration;

        for (script, expected_code) in [("sleep 0.05; exit 0", 0), ("exit 7", 7)] {
            let mut child = DaemonChild(
                Command::new("/bin/sh")
                    .args(["-c", script])
                    .spawn()
                    .unwrap(),
            );
            let result = child.finish(Duration::from_secs(2));
            assert_eq!(result.is_ok(), expected_code == 0);
            assert_eq!(
                child.0.try_wait().unwrap().unwrap().code(),
                Some(expected_code)
            );
        }

        let mut child = DaemonChild(
            Command::new("/bin/sh")
                .args(["-c", "exec /bin/sleep 10"])
                .spawn()
                .unwrap(),
        );
        assert!(child.finish(Duration::from_millis(50)).is_err());
        assert_eq!(child.0.try_wait().unwrap().unwrap().signal(), Some(9));
    }

    #[test]
    fn remote_runs_daemon_in_login_shell_without_prompting() {
        let args = super::remote_args("dt");
        assert_eq!(args[0], "-T");
        assert!(args.contains(&"BatchMode=yes".to_string()));
        assert_eq!(args[args.len() - 2], "dt");
        let launch = &args[args.len() - 1];
        assert!(launch.starts_with("bash -lc '") && launch.ends_with("exec agentdeckd'"));
        assert!(launch.contains("$HOME/.local/bin") && launch.contains(super::DAEMON_MISSING));
    }

    #[cfg(unix)]
    #[test]
    fn remote_prefers_the_daemon_installed_in_local_bin() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(next_history_request_id());
        let old = root.join("old-bin");
        let installed = root.join(".local/bin");
        for (dir, version) in [(&old, "old"), (&installed, "installed")] {
            std::fs::create_dir_all(dir).unwrap();
            let path = dir.join("agentdeckd");
            std::fs::write(&path, format!("#!/bin/sh\necho {version}\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let args = super::remote_args("dt");
        let script = args
            .last()
            .unwrap()
            .strip_prefix("bash -lc '")
            .unwrap()
            .strip_suffix('\'')
            .unwrap();
        let output = std::process::Command::new("/bin/sh")
            .args(["-c", script])
            .env("HOME", &root)
            .env("PATH", &old)
            .output()
            .unwrap();
        std::fs::remove_dir_all(root).unwrap();
        assert!(output.status.success());
        assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "installed");
    }

    #[cfg(unix)]
    #[test]
    fn local_daemon_inherits_local_bin_and_existing_path() {
        const CHILD: &str = "AGENTDECK_TEST_LOCAL_PATH";
        if std::env::var_os(CHILD).is_some() {
            let output = super::build_command(None)
                .unwrap()
                .args(["-c", "printf '%s' \"$PATH\""])
                .output()
                .unwrap();
            assert!(output.status.success());
            assert_eq!(
                String::from_utf8_lossy(&output.stdout),
                "/tmp/agentdeck-gui-home/.local/bin:/original/bin:/usr/bin"
            );
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "daemon::tests::local_daemon_inherits_local_bin_and_existing_path",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env("HOME", "/tmp/agentdeck-gui-home")
            .env("PATH", "/original/bin:/usr/bin")
            .env(super::DAEMON_BIN_ENV, "/bin/sh")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn hosts_that_could_be_parsed_as_options_are_rejected() {
        for bad in ["", "-oProxyCommand=x", "dt extra", "a\tb"] {
            assert!(super::validate_host(bad).is_err(), "{bad:?}");
        }
        for good in ["dt", "jassy@192.168.1.20", "dt.local"] {
            assert!(super::validate_host(good).is_ok(), "{good:?}");
        }
    }

    #[cfg(unix)]
    fn fake_daemon(script: &str) -> std::sync::Arc<super::Connection> {
        let mut command = super::daemon_command("/bin/sh");
        command.args(["-c", script]);
        super::Connection::spawn(command, async_channel::unbounded().0).unwrap()
    }

    fn fake_client(connection: &std::sync::Arc<super::Connection>) -> super::Client {
        // 意外重连也不能执行真实 ssh。
        let client = super::Client::new(Some("-offline-test"));
        client.inner.state.lock().unwrap().connection = Some(connection.clone());
        client
    }

    fn start_session(id: &str) -> agentdeck_protocol::ClientCommand {
        use agentdeck_protocol::*;
        ClientCommand::SessionStart(SessionStart {
            session_id: SessionId(id.into()),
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
        })
    }

    /// 生命周期命令只写不等回复；daemon 推回的事件进通道，连接结束再推一条断开。
    #[test]
    fn sent_commands_reach_the_daemon_and_events_flow_back() {
        let client = super::Client::new(Some("-offline-test"));
        let command = native_fixture("session");
        let connection = super::Connection::spawn(command, client.inner.events.0.clone()).unwrap();
        client.inner.state.lock().unwrap().connection = Some(connection);
        let events = client.events();

        client.send(&start_session("s")).unwrap();
        assert!(matches!(
            events.recv_blocking().unwrap(),
            agentdeck_protocol::ServerEvent::TurnStarted { turn_id, .. } if turn_id.0 == "t1"
        ));
        assert!(matches!(
            events.recv_blocking().unwrap(),
            agentdeck_protocol::ServerEvent::Error { session_id: Some(session_id), error }
                if session_id.0 == "s" && error.code == super::DISCONNECTED
        ));
    }

    fn native_fixture(mode: &str) -> std::process::Command {
        let mut command = super::daemon_command(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "daemon::tests::native_pipe_fixture",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("AGENTDECK_DESKTOP_PIPE_FIXTURE", mode);
        command
    }

    #[test]
    fn native_pipe_fixture() {
        use std::io::{BufRead, Write};
        let Ok(mode) = std::env::var("AGENTDECK_DESKTOP_PIPE_FIXTURE") else {
            return;
        };
        println!(); // libtest 的前缀不是 IPC；真实 fixture 回复从新行开始。
        for line in std::io::stdin().lock().lines() {
            let request: serde_json::Value = serde_json::from_str(&line.unwrap()).unwrap();
            if mode == "noisy" {
                println!("remote shell startup message");
            }
            let reply = match request["command"].as_str().unwrap() {
                "protocolVersion" => {
                    serde_json::json!({"reply":"protocolVersion", "protocolVersion":agentdeck_protocol::PROTOCOL_VERSION})
                }
                "sessionStart" => {
                    println!(
                        "{}",
                        serde_json::json!({"type":"turnStarted","sessionId":"s","threadId":"t","agentKind":"claude_code","turnId":"t1"})
                    );
                    std::io::stdout().flush().unwrap();
                    std::process::exit(0);
                }
                "agentList" => serde_json::json!({"reply":"agentList", "agents":[]}),
                "history" => {
                    serde_json::json!({"reply":"history", "requestId":request["requestId"]})
                }
                _ => panic!("unexpected fixture request {request}"),
            };
            println!("{reply}");
            std::io::stdout().flush().unwrap();
            assert!(matches!(mode.as_str(), "session" | "requests" | "noisy"));
        }
        std::process::exit(0);
    }

    #[test]
    fn non_json_text_does_not_consume_a_pending_history_reply() {
        let connection =
            super::Connection::spawn(native_fixture("noisy"), async_channel::unbounded().0)
                .unwrap();
        let reply = connection
            .request(&list_request(), "history")
            .unwrap()
            .unwrap();
        assert_eq!(reply["reply"], "history");
    }

    #[test]
    fn native_executable_routes_requests_and_disconnects_without_a_shell() {
        let connection =
            super::Connection::spawn(native_fixture("requests"), async_channel::unbounded().0)
                .unwrap();
        let client = fake_client(&connection);
        assert!(client.agent_list().unwrap().is_empty());
        let first = connection
            .request(&list_request(), "history")
            .unwrap()
            .unwrap();
        let second = connection
            .request(&list_request(), "history")
            .unwrap()
            .unwrap();
        assert_ne!(first["requestId"], second["requestId"]);
        client.disconnect();
        assert!(!connection.is_alive());
        assert!(connection.child.lock().unwrap().is_none());
        assert_eq!(client.agent_list().unwrap_err(), "机器连接已断开");
    }

    #[test]
    fn packaged_daemon_uses_platform_executable_name() {
        let dir = std::env::temp_dir().join(next_history_request_id());
        std::fs::create_dir_all(&dir).unwrap();
        let executable = dir.join(if cfg!(windows) {
            "AgentDeck.exe"
        } else {
            "AgentDeck"
        });
        assert!(super::sibling_daemon(&executable).is_none());
        let daemon = dir.join(crate::platform::DAEMON_EXE);
        std::fs::write(&daemon, "fixture").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&daemon, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        assert_eq!(super::sibling_daemon(&executable), Some(daemon));
        #[cfg(windows)]
        {
            let shim = dir.join("agentdeckd.cmd");
            std::fs::write(&shim, "@echo off").unwrap();
            assert!(!super::is_exec(&shim));
            assert!(
                super::SSH_OPTIONS
                    .iter()
                    .all(|arg| !arg.starts_with("Control"))
            );
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn delayed_disconnect_only_targets_sessions_on_the_old_connection() {
        let gate = std::env::temp_dir().join(next_history_request_id());
        let client = super::Client::new(Some("-offline-test"));
        let events = client.events();
        let script = r#"while read -r line; do
            case "$line" in *protocolVersion*) printf '{"reply":"protocolVersion","protocolVersion":%s}\n' "$TEST_PROTOCOL_VERSION"; continue;; esac
            id=$(printf %s "$line" | sed -n 's/.*"sessionId":"\([^"]*\)".*/\1/p')
            printf '{"type":"sessionStarted","sessionId":"%s","agentKind":"codex"}\n' "$id"
        done
        while [ -n "$EXIT_GATE" ] && [ ! -f "$EXIT_GATE" ]; do sleep 0.01; done"#;
        let mut command = super::daemon_command("/bin/sh");
        command.env(
            "TEST_PROTOCOL_VERSION",
            agentdeck_protocol::PROTOCOL_VERSION.to_string(),
        );
        command.args(["-c", script]).env("EXIT_GATE", &gate);
        let old = super::Connection::spawn(command, client.inner.events.0.clone()).unwrap();
        client.inner.state.lock().unwrap().connection = Some(old);
        for id in ["old-a", "old-b"] {
            client.send(&start_session(id)).unwrap();
            wait_until(|| !events.is_empty());
            assert!(matches!(
                events.try_recv().unwrap(),
                super::ServerEvent::SessionStarted { session_id, .. } if session_id.0 == id
            ));
        }
        client.reset();

        let mut command = super::daemon_command("/bin/sh");
        command.env(
            "TEST_PROTOCOL_VERSION",
            agentdeck_protocol::PROTOCOL_VERSION.to_string(),
        );
        command.args(["-c", script]).env_remove("EXIT_GATE");
        let replacement = super::Connection::spawn(command, client.inner.events.0.clone()).unwrap();
        client.inner.state.lock().unwrap().connection = Some(replacement.clone());
        client.send(&start_session("new")).unwrap();
        wait_until(|| !events.is_empty());
        assert!(matches!(
            events.try_recv().unwrap(),
            super::ServerEvent::SessionStarted { session_id, .. } if session_id.0 == "new"
        ));

        std::fs::write(&gate, []).unwrap();
        wait_until(|| events.len() == 2);
        let mut disconnected = Vec::new();
        for _ in 0..2 {
            let super::ServerEvent::Error {
                session_id: Some(id),
                error,
            } = events.try_recv().unwrap()
            else {
                panic!("expected a session-scoped disconnect");
            };
            assert_eq!(error.code, super::DISCONNECTED);
            disconnected.push(id.0);
        }
        disconnected.sort();
        assert_eq!(disconnected, ["old-a", "old-b"]);
        assert!(replacement.is_alive());
        client.disconnect();
        std::fs::remove_file(gate).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn closed_sessions_are_removed_from_disconnect_notifications() {
        let client = super::Client::new(Some("-offline-test"));
        let events = client.events();
        let mut command = super::daemon_command("/bin/sh");
        command.env(
            "TEST_PROTOCOL_VERSION",
            agentdeck_protocol::PROTOCOL_VERSION.to_string(),
        );
        command.args(["-c", r#"read -r line
            printf '{"reply":"protocolVersion","protocolVersion":%s}\n' "$TEST_PROTOCOL_VERSION"
            read -r line
            echo '{"type":"sessionClosed","sessionId":"s","threadId":"t","agentKind":"codex","outcome":"closed"}'
            cat >/dev/null"#]);
        let connection = super::Connection::spawn(command, client.inner.events.0.clone()).unwrap();
        client.inner.state.lock().unwrap().connection = Some(connection.clone());
        client.send(&start_session("s")).unwrap();
        wait_until(|| !events.is_empty());
        assert!(matches!(
            events.try_recv().unwrap(),
            super::ServerEvent::SessionClosed { .. }
        ));
        assert!(connection.sessions.lock().unwrap().is_empty());
        client.disconnect();
    }

    fn wait_until(mut condition: impl FnMut() -> bool) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while !condition() {
            assert!(std::time::Instant::now() < deadline, "condition timed out");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    #[cfg(unix)]
    #[test]
    fn disconnect_cancels_pending_and_delayed_requests_and_reaps_the_child() {
        let connection = fake_daemon("while read -r line; do :; done");
        let pid = connection.child.lock().unwrap().as_ref().unwrap().0.id();
        let client = fake_client(&connection);
        let (tx, rx) = std::sync::mpsc::channel();
        let requests: Vec<_> = (0..2)
            .map(|_| {
                let client = client.clone();
                let tx = tx.clone();
                std::thread::spawn(move || {
                    tx.send(client.round_trip(&list_request(), "history"))
                        .unwrap();
                })
            })
            .collect();
        wait_until(|| connection.pending.lock().unwrap().len() == 2);
        client.disconnect();
        for _ in 0..2 {
            assert_eq!(
                rx.recv_timeout(std::time::Duration::from_secs(1))
                    .unwrap()
                    .unwrap_err(),
                "机器连接已断开"
            );
        }
        for request in requests {
            request.join().unwrap();
        }
        assert_eq!(client.agent_list().unwrap_err(), "机器连接已断开");
        assert!(connection.pending.lock().unwrap().is_empty());
        assert!(connection.stdin.lock().unwrap().is_none());
        assert!(connection.child.lock().unwrap().is_none());
        wait_until(|| unsafe { libc::kill(pid as libc::pid_t, 0) } != 0);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH)
        );
    }

    #[cfg(unix)]
    #[test]
    fn disconnect_during_retry_does_not_reconnect_or_touch_a_new_client() {
        let connection = fake_daemon("read -r line; exit 1");
        let client = fake_client(&connection);
        let old = client.clone();
        let request = std::thread::spawn(move || old.agent_list());
        wait_until(|| connection.child.lock().unwrap().is_none());
        client.disconnect();

        let replacement_connection =
            fake_daemon(r#"while read -r line; do echo '{"reply":"agentList","agents":[]}'; done"#);
        let replacement = fake_client(&replacement_connection);
        assert!(replacement.agent_list().unwrap().is_empty());
        assert_eq!(request.join().unwrap().unwrap_err(), "机器连接已断开");
        assert!(replacement.agent_list().unwrap().is_empty());
        assert!(client.inner.state.lock().unwrap().connection.is_none());
        replacement.disconnect();
    }

    fn list_request() -> agentdeck_protocol::ClientCommand {
        agentdeck_protocol::ClientCommand::History(agentdeck_protocol::HistoryRequest::List {
            request_id: None,
            agent_kind: None,
            cwd_filter: None,
            limit: None,
        })
    }

    #[cfg(unix)]
    #[test]
    fn early_exit_surfaces_stderr_in_the_error() {
        let connection = fake_daemon("read l; echo 'Permission denied (publickey)' >&2; exit 255");
        let error = connection
            .request(&agentdeck_protocol::ClientCommand::AgentList, "agentList")
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
        assert!(error.to_string().contains("Permission denied (publickey)"));
        assert!(!connection.is_alive());
        let error = connection.request(&list_request(), "history").unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::NotConnected);
    }

    /// 一条连接上的并发请求各自拿到自己 requestId 的回复，即使 daemon 乱序返回。
    #[cfg(unix)]
    #[test]
    fn concurrent_requests_share_one_connection() {
        // 读两条后倒序回复，再按行回显 agentList。
        let connection = fake_daemon(
            r#"id() { printf %s "$1" | sed -n 's/.*"requestId":"\([^"]*\)".*/\1/p'; }
            read -r a; read -r b
            for l in "$b" "$a"; do printf '{"reply":"history","requestId":"%s"}\n' "$(id "$l")"; done
            while read -r l; do echo '{"reply":"agentList","agents":[]}'; done"#,
        );
        let handles: Vec<_> = (0..2)
            .map(|_| {
                let connection = std::sync::Arc::clone(&connection);
                std::thread::spawn(move || {
                    connection
                        .request(&list_request(), "history")
                        .unwrap()
                        .unwrap()
                })
            })
            .collect();
        let ids: Vec<String> = handles
            .into_iter()
            .map(|handle| {
                handle.join().unwrap()["requestId"]
                    .as_str()
                    .unwrap()
                    .to_string()
            })
            .collect();
        assert_ne!(ids[0], ids[1]);
        for _ in 0..2 {
            let reply = connection
                .request(&agentdeck_protocol::ClientCommand::AgentList, "agentList")
                .unwrap()
                .unwrap();
            assert_eq!(reply["reply"], "agentList");
        }
        assert!(connection.is_alive());
        assert!(connection.pending.lock().unwrap().is_empty());
    }

    /// 两个 agent 的能力查询并发发出、daemon 乱序返回，各自拿到完整的 typed capabilities。
    #[cfg(unix)]
    #[test]
    fn agent_capabilities_are_routed_by_agent_kind() {
        let connection = fake_daemon(
            r#"read -r a; read -r b
            for l in "$b" "$a"; do
              k=$(printf %s "$l" | sed -n 's/.*"agentKind":"\([^"]*\)".*/\1/p')
              case "$k" in
                codex) vendor='{"agentKind":"codex","sandboxModes":["read-only"],"persistenceSupported":false,"reasoningEffortLevels":["medium"]}' ;;
                claude_code) vendor='{"agentKind":"claude_code","permissionModes":["default"],"outputStyles":[],"hooksSupported":[],"cliVersion":"1.0"}' ;;
              esac
              printf '{"reply":"agentCapabilities","agentKind":"%s","capabilities":{"agentKind":"%s","agentVersion":"%s 1.0","features":["streamingMessages"],"vendor":%s}}\n' "$k" "$k" "$k" "$vendor"
            done
            cat >/dev/null"#,
        );
        let client = std::sync::Arc::new(fake_client(&connection));
        let handles: Vec<_> = [super::AgentKind::Codex, super::AgentKind::ClaudeCode]
            .into_iter()
            .map(|kind| {
                let client = std::sync::Arc::clone(&client);
                std::thread::spawn(move || (kind, client.agent_capabilities(kind).unwrap()))
            })
            .collect();
        for handle in handles {
            let (kind, capabilities) = handle.join().unwrap();
            assert_eq!(capabilities.agent_kind, kind);
            assert_eq!(capabilities.agent_version, format!("{} 1.0", kind.as_str()));
            assert!(
                capabilities
                    .features
                    .contains(&agentdeck_protocol::CapabilityId::StreamingMessages)
            );
            assert!(matches!(
                (kind, capabilities.vendor),
                (
                    super::AgentKind::Codex,
                    agentdeck_protocol::VendorCapabilities::Codex(_)
                ) | (
                    super::AgentKind::ClaudeCode,
                    agentdeck_protocol::VendorCapabilities::ClaudeCode(_)
                )
            ));
        }
    }

    #[cfg(unix)]
    #[test]
    fn interaction_rejects_old_protocol_on_the_connection_that_would_send() {
        let connection = fake_daemon(
            r#"written=false
            while read -r line; do
                case "$line" in
                    *protocolVersion*) echo '{"reply":"protocolVersion","protocolVersion":7}' ;;
                    *agentList*) printf '{"reply":"agentList","agents":[],"written":%s}\n' "$written" ;;
                    *) written=true ;;
                esac
            done"#,
        );
        let client = fake_client(&connection);
        let approval = super::ClientCommand::ActionDecision {
            session_id: super::SessionId("old".into()),
            decision: agentdeck_protocol::ActionDecision {
                request_id: "approval".into(),
                decision: agentdeck_protocol::ActionDecisionKind::Deny,
                persist: false,
                message: Some("修改计划".into()),
                answers: None,
            },
        };
        for command in [start_session("new"), approval] {
            assert!(
                client
                    .send(&command)
                    .unwrap_err()
                    .contains("请先更新或重装")
            );
        }
        let reply = client
            .round_trip(&super::ClientCommand::AgentList, "agentList")
            .unwrap();
        assert_eq!(reply["written"], false, "no interaction reaches v7");
        assert!(connection.is_alive(), "read-only requests remain available");
    }

    #[cfg(unix)]
    #[test]
    fn agent_install_and_update_reject_old_protocol_without_sending_writes() {
        let connection = fake_daemon(
            r#"agents='[]'
            while read -r line; do
              case "$line" in
                *protocolVersion*) echo '{"reply":"protocolVersion","protocolVersion":6}' ;;
                *agentUpdate*) agents='["codex"]'; echo '{"reply":"agentUpdate","agentKind":"codex","output":"unexpected update"}' ;;
                *agentInstall*) agents='["codex"]'; echo '{"reply":"agentInstall","agentKind":"codex","output":"unexpected install"}' ;;
                *agentList*) printf '{"reply":"agentList","agents":%s}\n' "$agents" ;;
              esac
            done"#,
        );
        let client = fake_client(&connection);
        for action in [super::Client::agent_install, super::Client::agent_update] {
            assert!(
                action(&client, super::AgentKind::Codex)
                    .unwrap_err()
                    .contains("请先更新或重装")
            );
        }
        assert!(client.agent_list().unwrap().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn agent_install_and_update_do_not_retry_a_lost_reply() {
        for action in [super::Client::agent_install, super::Client::agent_update] {
            let connection = fake_daemon(&format!(
                r#"while read -r line; do
              case "$line" in
                *protocolVersion*) echo '{{"reply":"protocolVersion","protocolVersion":{}}}' ;;
                *agentUpdate*|*agentInstall*) echo operation-connection-lost >&2; exit 1 ;;
              esac
            done"#,
                agentdeck_protocol::PROTOCOL_VERSION,
            ));
            let client = fake_client(&connection);
            let error = action(&client, super::AgentKind::Codex).unwrap_err();
            // fake_client 的重连地址无效；若重试，这里会变成主机校验错误。
            assert!(error.contains("operation-connection-lost"), "{error}");
            assert!(!connection.is_alive());
        }
    }

    #[test]
    fn history_request_ids_are_unique() {
        let first = next_history_request_id();
        let second = next_history_request_id();
        assert_ne!(first, second);
        assert!(first.starts_with(&format!("desktop-history-{}-", std::process::id())));
    }

    /// 读线程按 key 分发：history 按 requestId，agentCapabilities 按 agentKind，其余按 reply 名；事件和缺 requestId 的
    /// history 回复不会被任何等待者认领。
    #[test]
    fn replies_are_routed_by_request_id_or_reply_name() {
        let key = |raw: &str| super::reply_key(&serde_json::from_str(raw).unwrap());
        assert_eq!(
            key(r#"{"type":"turnStarted","sessionId":"s","turnId":"t"}"#),
            None
        );
        assert_eq!(
            key(r#"{"reply":"agentList","agents":["codex"]}"#).as_deref(),
            Some("agentList")
        );
        assert_eq!(
            key(r#"{"reply":"agentCapabilities","agentKind":"codex","capabilities":{}}"#)
                .as_deref(),
            Some("agentCapabilities:codex")
        );
        for reply in ["agentInstall", "agentUpdate"] {
            assert_eq!(
                key(&format!(
                    r#"{{"reply":"{reply}","agentKind":"codex","output":"ok"}}"#
                )),
                Some(format!("{reply}:codex"))
            );
        }
        assert_eq!(
            key(
                r#"{"reply":"history","requestId":"current","response":{"kind":"list","value":[]}}"#
            )
            .as_deref(),
            Some("history:current")
        );
        assert_eq!(
            key(r#"{"reply":"history","error":{"code":"history-timeout","message":"超时"}}"#),
            None
        );
    }

    #[test]
    fn history_success_keeps_warnings_and_accepts_extra_envelope_fields() {
        let warning = serde_json::json!({
            "agentKind": "codex",
            "code": "codex-version-unverified",
            "message": "版本未经验证\n路径：/Applications/Codex.app/Contents/Resources/codex\n实际：codex-cli 0.154.0\n已验证：codex-cli 0.155.0-alpha.9.2",
        });
        let mut reply = serde_json::json!({
            "reply": "history",
            "requestId": "current",
            "durationMs": 12,
            "response": { "kind": "list", "value": [] },
            "warnings": [warning.clone()],
        });
        let payload = reply_result(reply.clone()).unwrap();
        let decoded = super::decode_history(payload).unwrap();
        assert!(matches!(
            decoded.response,
            agentdeck_protocol::HistoryResponse::List(_)
        ));
        assert_eq!(decoded.warnings.len(), 1);
        assert_eq!(decoded.warnings[0].message, warning["message"]);

        reply.as_object_mut().unwrap().remove("warnings");
        assert!(super::decode_history(reply).unwrap().warnings.is_empty());
    }

    #[test]
    fn reply_result_surfaces_daemon_errors_with_their_code() {
        let message = "Codex 版本尚未验证\n路径：/Applications/ChatGPT.app/Contents/Resources/codex\n实际：codex-cli 0.154.0\n支持：codex-cli 0.155.0-alpha.16\n请检查 AgentDeck 更新，或指定受支持的 Codex 路径后重试";
        let failed = serde_json::json!({
            "reply": "history",
            "requestId": "current",
            "error": { "code": "codex-version-unsupported", "message": message },
            "warnings": [{
                "agentKind": "codex", "code": "codex-version-unverified", "message": "warning"
            }],
        });
        assert_eq!(
            reply_result(failed).expect_err("error reply"),
            format!("{message}（codex-version-unsupported）")
        );
    }
}
