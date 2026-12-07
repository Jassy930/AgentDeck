//! 终端宿主（herdr-core 的 `hc`）只读接入：列出 agent 终端、读屏幕文本。
//!
//! 没装 `hc` 时列表为空，其余功能不受影响。终端 argv（可能含完整 prompt）
//! 与屏幕文本只回给客户端，不写日志。设计见
//! `docs/plans/2026-12-07-herdr-terminals-readonly-design.md`。

use agentdeck_protocol::{AgentKind, ProtocolError, TerminalInfo, ThreadId};
use serde_json::Value;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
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

/// 本机的 hc 程序，与桌面机器页（`agentdeck-desktop/src/hc_install.rs` 的 `detect`）同一套规则：
/// Herdr 设置里的 `core` 路径优先，再按目录顺序找 `herdr-core` / `hc`（PATH，然后是常见安装目录）。
/// 桌面那边另会读登录 shell 的 PATH；daemon 由桌面启动，继承的 PATH 已前置 `~/.local/bin`。
pub fn hc_executable() -> Option<PathBuf> {
    let env_path = |key: &str| {
        std::env::var_os(key)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    };
    let home = crate::platform::home_dir().unwrap_or_default();
    let config = env_path("HERDR_APP_HOME").unwrap_or_else(|| {
        env_path("XDG_CONFIG_HOME")
            .unwrap_or_else(|| home.join(".config"))
            .join("herdr-app")
    });
    let configured = std::fs::read(config.join("settings.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .and_then(|settings| settings["core"].as_str().map(PathBuf::from))
        .map(|setting| match setting.strip_prefix("~") {
            Ok(rel) => home.join(rel),
            Err(_) => config.join(setting),
        });
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|path| std::env::split_paths(&path).collect())
        .unwrap_or_default();
    #[cfg(unix)]
    dirs.extend([
        home.join(".local/bin"),
        PathBuf::from("/opt/homebrew/bin"),
        PathBuf::from("/usr/local/bin"),
        home.join(".local/share/mise/shims"),
        home.join(".nix-profile/bin"),
        home.join(".cargo/bin"),
    ]);
    #[cfg(target_os = "macos")]
    dirs.push(home.join(".local/share/herdr-core/current/Contents/MacOS"));
    #[cfg(windows)]
    dirs.extend(env_path("LOCALAPPDATA").map(|p| p.join("Programs/herdr-core")));
    let exe = |name: &str| format!("{name}{}", std::env::consts::EXE_SUFFIX);
    configured
        .into_iter()
        .chain(
            dirs.iter()
                .filter(|dir| !dir.as_os_str().is_empty())
                .flat_map(|dir| ["herdr-core", "hc"].map(|name| dir.join(exe(name)))),
        )
        .find(|path| path.is_file())
}

fn hc(args: &[&str], stdin: Stdio) -> Result<crate::process::Child, ProtocolError> {
    let exe = hc_executable().ok_or_else(|| failure("这台机器上没有 hc"))?;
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
    if hc_executable().is_none() {
        return Ok(Vec::new());
    }
    let result = tokio::time::timeout(HC_TIMEOUT, list_via_connect())
        .await
        .map_err(|_| failure("hc 列表超时"))??;
    Ok(parse_terminals(
        &result,
        crate::claude_code::history::live_session_id,
    ))
}

/// `hc connect` 一次取全量（`hc ls --json` 不带 labels、status.kind 和前台进程）。
async fn list_via_connect() -> Result<Value, ProtocolError> {
    let mut child = hc(&["connect"], Stdio::piped())?;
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
    if hc_executable().is_none() {
        return Err(failure("这台机器上没有 hc"));
    }
    tokio::time::timeout(HC_TIMEOUT, async {
        let mut child = hc(&["read", terminal, "--json"], Stdio::null())?;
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
