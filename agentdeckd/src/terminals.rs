//! 终端宿主（herdr-core 的 `hc`）只读接入：列出 agent 终端、读屏幕文本。
//!
//! 没装 `hc` 时列表为空，其余功能不受影响。终端 argv（可能含完整 prompt）
//! 与屏幕文本只回给客户端，不写日志。设计见
//! `docs/plans/2026-12-07-herdr-terminals-readonly-design.md`。

use agentdeck_protocol::{AgentKind, ProtocolError, TerminalInfo, ThreadId};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

/// 明显短于桌面 40 秒的请求超时：hc 卡住时 daemon 先回错误，连接不受影响。
const HC_TIMEOUT: Duration = Duration::from_secs(5);

fn failure(message: impl Into<String>) -> ProtocolError {
    ProtocolError {
        code: "terminal-host-failed".into(),
        message: message.into(),
        diagnostic_ref: None,
    }
}

/// 本机的 hc 程序，与桌面机器页同一套规则（[`crate::hc_locate`]：候选顺序、`--version` 判定、
/// `HC_INSTALL_DIR`、登录 shell PATH）。探测要起进程，放到阻塞线程；结果缓存 [`LOCATE_TTL`]，
/// 只读终端列表被轮询时不必每次都探测。
pub async fn hc_executable() -> Option<PathBuf> {
    static CACHE: Mutex<Option<(Instant, Option<PathBuf>)>> = Mutex::new(None);
    if let Some((at, found)) = &*CACHE.lock().unwrap()
        && at.elapsed() < LOCATE_TTL
    {
        return found.clone();
    }
    let home = crate::platform::home_dir().unwrap_or_default();
    let probe = tokio::task::spawn_blocking(move || {
        crate::hc_locate::find(&home, &probe_command).map(|found| found.path)
    });
    // 兜底：每个探测各有 5 秒上限，整体再限一次，不让发现拖住会话启动。
    let found = tokio::time::timeout(LOCATE_TIMEOUT, probe)
        .await
        .ok()
        .and_then(Result::ok)
        .flatten();
    *CACHE.lock().unwrap() = Some((Instant::now(), found.clone()));
    found
}

const LOCATE_TTL: Duration = Duration::from_secs(30);
const LOCATE_TIMEOUT: Duration = Duration::from_secs(10);

fn probe_command(program: &std::ffi::OsStr) -> std::process::Command {
    #[allow(unused_mut)]
    let mut command = std::process::Command::new(program);
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut command, 0x0800_0000); // CREATE_NO_WINDOW
    command
}

fn hc(exe: &Path, args: &[&str], stdin: Stdio) -> Result<crate::process::Child, ProtocolError> {
    let mut command = tokio::process::Command::new(exe);
    command
        .args(args)
        .stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    crate::process::spawn(&mut command).map_err(|error| failure(format!("启动 hc 失败：{error}")))
}

/// 当前 agent 终端；没装 hc 时为空。
pub async fn list() -> Result<Vec<TerminalInfo>, ProtocolError> {
    let Some(exe) = hc_executable().await else {
        return Ok(Vec::new());
    };
    let result = tokio::time::timeout(HC_TIMEOUT, list_via_connect(&exe))
        .await
        .map_err(|_| failure("hc 列表超时"))??;
    Ok(parse_terminals(
        &result,
        crate::claude_code::history::live_session_id,
    ))
}

/// `hc connect` 一次取全量（`hc ls --json` 不带 labels、status.kind 和前台进程）。
async fn list_via_connect(exe: &Path) -> Result<Value, ProtocolError> {
    let mut child = hc(exe, &["connect"], Stdio::piped())?;
    let mut stdin = child.stdin.take().ok_or_else(|| failure("hc 没有 stdin"))?;
    stdin
        .write_all(
            concat!(
                r#"{"jsonrpc":"2.0","id":1,"method":"hello","params":{"generation":1}}"#,
                "\n",
                r#"{"jsonrpc":"2.0","id":2,"method":"terminal.list","params":{}}"#,
                "\n"
            )
            .as_bytes(),
        )
        .await
        .map_err(|error| failure(format!("写入 hc 失败：{error}")))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| failure("hc 没有 stdout"))?;
    let mut lines = BufReader::new(stdout).lines();
    // 读到 id=2 就结束，不依赖 hc 在 stdin 关闭后自行退出；child 随 drop 被杀。
    while let Some(line) = lines
        .next_line()
        .await
        .map_err(|error| failure(format!("读取 hc 失败：{error}")))?
    {
        let Ok(mut reply) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        if reply["id"] != 2 {
            continue;
        }
        if let Some(message) = reply["error"]["message"].as_str() {
            return Err(failure(format!("hc terminal.list 失败：{message}")));
        }
        return Ok(reply["result"].take());
    }
    Err(failure("hc 在返回终端列表前退出"))
}

/// 一个终端当前的屏幕文本。
pub async fn read(terminal: &str) -> Result<String, ProtocolError> {
    let exe = hc_executable()
        .await
        .ok_or_else(|| failure("这台机器上没有 hc"))?;
    tokio::time::timeout(HC_TIMEOUT, async {
        let mut child = hc(&exe, &["read", terminal, "--json"], Stdio::null())?;
        let mut out = Vec::new();
        if let Some(mut stdout) = child.stdout.take() {
            stdout
                .read_to_end(&mut out)
                .await
                .map_err(|error| failure(format!("读取 hc 失败：{error}")))?;
        }
        let status = child
            .wait()
            .await
            .map_err(|error| failure(format!("等待 hc 失败：{error}")))?;
        let reply: Value = serde_json::from_slice(&out).unwrap_or_default();
        match reply["text"].as_str() {
            Some(text) if status.success() => Ok(text.to_string()),
            _ => Err(failure(reply["error"]["message"].as_str().map_or_else(
                || format!("hc read 失败（{status}）"),
                str::to_string,
            ))),
        }
    })
    .await
    .map_err(|_| failure("hc read 超时"))?
}

/// 只留上报过状态（OSC 7501）的程序，即 agent；普通 shell 没有 status。
/// `claude_session` 按前台 pid 查 CC 的当前 session id。
pub fn parse_terminals(
    result: &Value,
    claude_session: impl Fn(u32) -> Option<String>,
) -> Vec<TerminalInfo> {
    let text = |value: &Value| value.as_str().filter(|s| !s.is_empty()).map(str::to_string);
    let terminals = result["terminals"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    terminals
        .iter()
        .filter_map(|terminal| {
            let status = &terminal["status"];
            let app = text(&status["app"])?;
            let address = text(&terminal["address"])?;
            let labels = &terminal["labels"];
            // AgentDeck 会话自己的 hc 代理终端：会话已在侧栏里，不重复列出。
            if !labels[crate::runtime::hc_bridge::SESSION_LABEL].is_null() {
                return None;
            }
            let foreground = &terminal["foreground"];
            let agent_kind = match app.as_str() {
                "claude-code" => Some(AgentKind::ClaudeCode),
                "codex" => Some(AgentKind::Codex),
                _ => None,
            };
            // 其他机器的终端（machine/t7）历史不在这台机器上，不映射。
            let thread_id = agent_kind
                .filter(|_| !address.contains('/'))
                .and_then(|kind| thread_id(kind, labels, foreground, &claude_session));
            Some(TerminalInfo {
                title: text(&labels["where"]).or_else(|| text(&terminal["name"])),
                state: text(&status["state"]),
                kind: text(&status["kind"]),
                cwd: text(&foreground["cwd"])
                    .or_else(|| text(&terminal["cwd"]))
                    .map(PathBuf::from),
                address,
                app: Some(app),
                agent_kind,
                thread_id,
            })
        })
        .collect()
}

/// pid 文件反映正在跑的进程，优先于可能过时的 `alma.session` 标签。
fn thread_id(
    kind: AgentKind,
    labels: &Value,
    foreground: &Value,
    claude_session: &impl Fn(u32) -> Option<String>,
) -> Option<ThreadId> {
    let label = |prefix: &str| {
        labels["alma.session"]
            .as_str()
            .and_then(|value| value.strip_prefix(prefix))
            .filter(|id| !id.is_empty())
            .map(str::to_string)
    };
    match kind {
        AgentKind::ClaudeCode => foreground["pid"]
            .as_u64()
            .and_then(|pid| u32::try_from(pid).ok())
            .and_then(claude_session)
            .or_else(|| label("claude:id:")),
        AgentKind::Codex => label("codex:id:"),
    }
    .map(ThreadId)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn terminal(address: &str, status: Value, labels: Value, pid: u32) -> Value {
        json!({
            "address": address,
            "cwd": "/start",
            "name": null,
            "status": status,
            "labels": labels,
            "foreground": {"pid": pid, "cwd": "/now", "argv": ["x"], "name": "x"},
        })
    }

    #[test]
    fn lists_only_reporting_programs_and_maps_threads() {
        let result = json!({"terminals": [
            terminal("t1", json!(null), json!({"where": "shell"}), 1),
            terminal("t2", json!({}), json!({}), 2),
            // pid 文件优先于过时的标签。
            terminal(
                "t3",
                json!({"app": "claude-code", "state": "blocked", "kind": "permission"}),
                json!({"where": "p / leader", "alma.session": "claude:id:old"}),
                3,
            ),
            terminal(
                "t4",
                json!({"app": "claude-code", "state": "done"}),
                json!({"alma.session": "claude:id:label"}),
                4,
            ),
            terminal(
                "t5",
                json!({"app": "codex", "state": "idle"}),
                json!({"alma.session": "codex:id:cx"}),
                5,
            ),
            // 标签的 vendor 与 app 不符时不映射。
            terminal(
                "t6",
                json!({"app": "codex", "state": "idle"}),
                json!({"alma.session": "claude:id:wrong"}),
                6,
            ),
            terminal("t7", json!({"app": "antigravity", "state": "done"}), json!({}), 7),
            terminal("dt/t8", json!({"app": "claude-code", "state": "working"}), json!({}), 3),
            // AgentDeck 会话自己的 hc 代理终端不列出。
            terminal(
                "t9",
                json!({"app": "agentdeck", "state": "idle"}),
                json!({"agentdeck.session": "s1"}),
                9,
            ),
        ]});
        let terminals = parse_terminals(&result, |pid| (pid == 3).then(|| "live".to_string()));
        let summary: Vec<_> = terminals
            .iter()
            .map(|t| {
                (
                    t.address.as_str(),
                    t.agent_kind,
                    t.thread_id.as_ref().map(|id| id.0.as_str()),
                )
            })
            .collect();
        assert_eq!(
            summary,
            [
                ("t3", Some(AgentKind::ClaudeCode), Some("live")),
                ("t4", Some(AgentKind::ClaudeCode), Some("label")),
                ("t5", Some(AgentKind::Codex), Some("cx")),
                ("t6", Some(AgentKind::Codex), None),
                ("t7", None, None),
                ("dt/t8", Some(AgentKind::ClaudeCode), None),
            ]
        );
        let t3 = &terminals[0];
        assert_eq!(t3.title.as_deref(), Some("p / leader"));
        assert_eq!(t3.state.as_deref(), Some("blocked"));
        assert_eq!(t3.kind.as_deref(), Some("permission"));
        assert_eq!(t3.cwd, Some(PathBuf::from("/now")));
        assert_eq!(terminals[3].title, None);
    }
}
