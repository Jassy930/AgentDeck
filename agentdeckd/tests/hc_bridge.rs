//! hc 代理（C′ 第一阶段）离线验收：真实 `agentdeckd` + fake `claude` + 临时 hc core。
//!
//! 设计第 7.5 节的验收 1–5（含 3a、3b）和“排队投递后 turn 计数与投递对齐”。
//! fake `claude` 就是本测试二进制（`fake_claude` 入口），按消息内容决定行为：
//! `WORK n` 忙 n 秒、`BLOCK` 请求审批、`ASK` 提问、`RUN <sh>` 在 CC 的环境里执行命令。
//!
//! 安全：清掉 `HC_TERMINAL_ID` / `HC_SCOPE` / `HC_TERMINAL_SOCKET`，换独立的 `HC_SESSION`
//! 与 `/tmp` 下的 XDG 目录；动手前确认 core 是空的，否则中止，不碰用户正在运行的终端。
//! 没装 hc 时跳过（降级测试不需要 hc，总会运行）。
#![cfg(unix)]

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const FAKE_ENV: &str = "AGENTDECK_FAKE_CLAUDE_HC";

/// fake claude 本体：只在被 wrapper 以 `FAKE_ENV` 调起时工作。
#[test]
fn fake_claude() {
    if std::env::var_os(FAKE_ENV).is_none() {
        return;
    }
    let emit = |value: Value| {
        println!("{value}");
        std::io::stdout().flush().unwrap();
    };
    let finish = |text: &str| {
        emit(
            json!({"type":"assistant","session_id":"thread-hc","message":{"id":"m","content":[{"type":"text","text":text}]}}),
        );
        emit(
            json!({"type":"result","subtype":"success","is_error":false,"session_id":"thread-hc"}),
        );
    };
    for line in std::io::stdin().lock().lines() {
        let Ok(value) = serde_json::from_str::<Value>(&line.unwrap()) else {
            continue;
        };
        match value["type"].as_str() {
            Some("control_request") => match value["request"]["subtype"].as_str() {
                Some("interrupt") => emit(
                    json!({"type":"result","subtype":"error_during_execution","is_error":true,"session_id":"thread-hc"}),
                ),
                _ => emit(
                    json!({"type":"control_response","response":{"subtype":"success","request_id":value["request_id"],"response":{}}}),
                ),
            },
            Some("control_response") => finish("decided"),
            Some("user") => {
                let text = value["message"]["content"]
                    .as_str()
                    .unwrap_or("")
                    .to_string();
                if let Some(rest) = text.split("WORK ").nth(1) {
                    let secs: f64 = rest.split_whitespace().next().unwrap().parse().unwrap();
                    std::thread::sleep(Duration::from_secs_f64(secs));
                    finish("worked");
                } else if text.contains("BLOCK") {
                    emit(
                        json!({"type":"control_request","request_id":"perm-1","request":{"subtype":"can_use_tool","tool_name":"Bash","input":{"command":"ls"},"permission_suggestions":[]}}),
                    );
                } else if text.contains("ASK") {
                    emit(
                        json!({"type":"control_request","request_id":"ask-1","request":{"subtype":"can_use_tool","tool_name":"AskUserQuestion","input":{"questions":[{"question":"color","options":[{"label":"blue"}]}]}}}),
                    );
                } else if let Some(cmd) = text.strip_prefix("RUN ") {
                    let out = Command::new("sh").arg("-c").arg(cmd).output().unwrap();
                    finish(&format!(
                        "ran: {}",
                        String::from_utf8_lossy(&out.stdout).trim()
                    ));
                } else {
                    finish("ok");
                }
            }
            _ => {}
        }
    }
    std::process::exit(0);
}

/// 临时目录里放一个 `claude` wrapper：版本与登录探测直接回答，其余转给 `fake_claude`。
fn fake_bin(dir: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let script = format!(
        "#!/bin/sh\ncase \"$1\" in\n  --version) echo '2.1.336 (Claude Code)'; exit 0;;\n  auth) [ -n \"$AGENTDECK_FAKE_LOGGED_OUT\" ] && exit 1; echo '{{\"loggedIn\":true,\"authMethod\":\"oauth_token\",\"apiProvider\":\"firstParty\"}}'; exit 0;;\nesac\n{FAKE_ENV}=1 exec '{}' fake_claude --exact --nocapture --test-threads=1\n",
        std::env::current_exe().unwrap().display()
    );
    let claude = bin.join("claude");
    std::fs::write(&claude, script).unwrap();
    std::fs::set_permissions(&claude, std::fs::Permissions::from_mode(0o755)).unwrap();
    bin
}

struct TempCore {
    dir: PathBuf,
    session: String,
    owned: bool,
}

impl TempCore {
    fn new(tag: &str) -> Self {
        // 短路径：macOS unix socket 路径有长度上限。
        let dir = PathBuf::from(format!("/tmp/ad{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for sub in ["run", "state", "config", "data", "work"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.join("run"), std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut core = TempCore {
            session: format!("agentdeck-{tag}-{}", std::process::id()),
            owned: false,
            dir,
        };
        let existing: Value = serde_json::from_str(&core.run(&["ls", "--json", "--all"])).unwrap();
        assert_eq!(
            existing["terminals"].as_array().map(Vec::len),
            Some(0),
            "temporary hc core is not empty; refusing to touch a real core"
        );
        core.owned = true;
        core
    }

    fn env(&self, command: &mut Command) {
        command
            .env_remove("HC_TERMINAL_ID")
            .env_remove("HC_SCOPE")
            .env_remove("HC_TERMINAL_SOCKET")
            .env_remove("AGENTDECK_HC_BRIDGE")
            .env("HC_SESSION", &self.session);
        for (key, sub) in [
            ("XDG_RUNTIME_DIR", "run"),
            ("XDG_STATE_HOME", "state"),
            ("XDG_CONFIG_HOME", "config"),
            ("XDG_DATA_HOME", "data"),
        ] {
            command.env(key, self.dir.join(sub));
        }
    }

    fn hc(&self, as_terminal: Option<&str>) -> Command {
        let mut command = Command::new("hc");
        self.env(&mut command);
        if let Some(terminal) = as_terminal {
            command.env("HC_TERMINAL_ID", terminal);
        }
        command
    }

    fn run(&self, args: &[&str]) -> String {
        let output = self.hc(None).args(args).output().expect("run hc");
        assert!(output.status.success(), "hc {args:?} failed: {output:?}");
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    fn get(&self, terminal: &str) -> Value {
        serde_json::from_str(&self.run(&["get", terminal, "--json"])).unwrap()
    }
}

impl Drop for TempCore {
    fn drop(&mut self) {
        if self.owned {
            let _ = self.hc(None).args(["server", "stop"]).output();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn hc_installed() -> bool {
    Command::new("hc").arg("--version").output().is_ok()
}

fn wait_until<T>(what: &str, timeout: Duration, mut probe: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(value) = probe() {
            return value;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

struct Daemon {
    child: Child,
    stdin: Option<ChildStdin>,
    events: mpsc::Receiver<Value>,
    seen: Vec<Value>,
}

impl Daemon {
    fn spawn(configure: impl FnOnce(&mut Command), data_dir: &Path) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_agentdeckd"));
        configure(&mut command);
        let mut child = command
            .arg("--data-dir")
            .arg(data_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn agentdeckd");
        let (tx, events) = mpsc::channel();
        let stdout = child.stdout.take().unwrap();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if let Ok(value) = serde_json::from_str::<Value>(&line) {
                    let _ = tx.send(value);
                }
            }
        });
        let stdin = child.stdin.take();
        Self {
            child,
            stdin,
            events,
            seen: Vec::new(),
        }
    }

    fn send(&mut self, command: Value) {
        writeln!(self.stdin.as_mut().unwrap(), "{command}").unwrap();
    }

    fn start_cc_session(&mut self, id: &str, cwd: &Path) {
        self.send(json!({
            "command": "sessionStart",
            "sessionId": id,
            "agentKind": "claude_code",
            "cwd": cwd,
            "resumeThreadId": null,
            "initialTurn": null,
            "vendorOptions": {"agentKind": "claude_code", "permissionMode": "default"},
        }));
        self.expect("SessionStarted", |e| e["type"] == "sessionStarted");
    }

    /// 等到满足条件的事件（之前收到的也算），返回它。
    fn expect(&mut self, what: &str, matches: impl Fn(&Value) -> bool) -> Value {
        if let Some(found) = self.seen.iter().find(|e| matches(e)) {
            return found.clone();
        }
        let deadline = Instant::now() + Duration::from_secs(40);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let event = self
                .events
                .recv_timeout(left)
                .unwrap_or_else(|_| panic!("timed out waiting for {what}; seen: {:#?}", self.seen));
            self.seen.push(event.clone());
            if matches(&event) {
                return event;
            }
        }
    }

    fn index_of(&self, matches: impl Fn(&Value) -> bool) -> usize {
        self.seen.iter().position(matches).expect("event present")
    }

    fn close(mut self) -> i32 {
        drop(self.stdin.take());
        let status = wait_until("daemon exit", Duration::from_secs(20), || {
            self.child.try_wait().unwrap()
        });
        status.code().unwrap_or(-1)
    }
}

fn turn_started(turn: &str) -> impl Fn(&Value) -> bool + '_ {
    move |e| e["type"] == "turnStarted" && e["turnId"] == turn
}

fn turn_finished(turn: &str) -> impl Fn(&Value) -> bool + '_ {
    move |e| e["type"] == "turnFinished" && e["turnId"] == turn
}

fn user_message(turn: &str) -> impl Fn(&Value) -> bool + '_ {
    move |e| e["type"] == "agentItem" && e["turnId"] == turn && e["item"]["kind"] == "userMessage"
}

#[test]
fn session_joins_hc_network_and_exchanges_messages() {
    if !hc_installed() {
        eprintln!("skip: hc not installed");
        return;
    }
    let core = TempCore::new("hb");
    let bin = fake_bin(&core.dir);
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let mut daemon = Daemon::spawn(
        |command| {
            core.env(command);
            command.env("PATH", &path);
        },
        &core.dir.join("agentdeck"),
    );
    let daemon_pid = daemon.child.id();
    daemon.start_cc_session("s1", &core.dir.join("work"));

    // 代理终端：带会话标签，bridge 连上后上报 app=agentdeck、idle。
    let proxy = wait_until("proxy terminal", Duration::from_secs(10), || {
        let list: Value = serde_json::from_str(&core.run(&["ls", "--json"])).ok()?;
        list["terminals"].as_array()?.first()?["address"]
            .as_str()
            .map(str::to_string)
    });
    let info = core.get(&proxy);
    assert_eq!(info["labels"]["agentdeck.session"], "s1", "{info}");
    assert_eq!(info["parent"], Value::Null);
    wait_until("proxy idle", Duration::from_secs(10), || {
        let status = core.get(&proxy)["status"].clone();
        (status["app"] == "agentdeck" && status["state"] == "idle").then_some(())
    });
    // 本地 IPC 只对本用户开放：目录 0700、socket 0600。
    {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("agentdeck-hc-{daemon_pid}"));
        let mode = |path: PathBuf| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(dir.clone()), 0o700);
        assert_eq!(mode(dir.join("bridge.sock")), 0o600);
    }

    // 一个上报过状态的外部 agent，用它的身份发消息才会带信封。
    let ext: Value = serde_json::from_str(&core.run(&[
        "run",
        "--bg",
        "--json",
        "--name",
        "ext",
        "--",
        "sh",
        "-c",
        r#"printf '\033]7501;state=idle:app=probe\033\\'; exec sleep 120"#,
    ]))
    .unwrap();
    let ext = ext["address"].as_str().unwrap().to_string();
    wait_until("ext reported", Duration::from_secs(10), || {
        (core.get(&ext)["status"]["app"] == "probe").then_some(())
    });

    // 1. hc send → 带 origin 的投递轮；代理立刻报 working，send 回 started:true（否则约 5 秒后回 false）。
    let out = core
        .hc(Some(&ext))
        .args(["send", "--json", &proxy, "hello one"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let reply: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(reply["started"], true, "{reply}");
    daemon.expect("hc-1 started", turn_started("hc-1"));
    let message = daemon.expect("hc-1 user message", user_message("hc-1"));
    assert_eq!(message["item"]["text"], "hello one", "{message}");
    assert_eq!(
        message["item"]["origin"],
        json!({"kind": "agent", "address": ext, "name": "ext"})
    );
    assert!(
        daemon.index_of(turn_started("hc-1")) < daemon.index_of(user_message("hc-1")),
        "user message must follow its TurnStarted"
    );
    daemon.expect("hc-1 finished", turn_finished("hc-1"));
    wait_until("idle after hc-1", Duration::from_secs(10), || {
        (core.get(&proxy)["status"]["state"] == "idle").then_some(())
    });

    // 2 + 3a + 对齐：忙时再发的消息排队，前一轮结束后才投递；每次投递 hc turn 各 +1。
    let turn_before = core.get(&proxy)["turn"].as_u64().unwrap();
    let send_wait = |text: &'static str| {
        let mut command = core.hc(Some(&ext));
        command.args(["send", "--wait", "--json", &proxy, text]);
        std::thread::spawn(move || {
            let out = command.output().unwrap();
            serde_json::from_slice::<Value>(&out.stdout).unwrap()
        })
    };
    let a = send_wait("WORK 3 A");
    daemon.expect("hc-2 started", turn_started("hc-2"));
    let b = send_wait("WORK 2 B");
    daemon.expect("hc-3 finished", turn_finished("hc-3"));
    assert!(
        daemon.index_of(turn_finished("hc-2")) < daemon.index_of(turn_started("hc-3")),
        "queued message must start only after the running turn finished"
    );
    let (a, b) = (a.join().unwrap(), b.join().unwrap());
    wait_until("idle after queue", Duration::from_secs(10), || {
        (core.get(&proxy)["status"]["state"] == "idle").then_some(())
    });
    let turn_after = core.get(&proxy)["turn"].as_u64().unwrap();
    assert_eq!(
        turn_after,
        turn_before + 2,
        "one hc turn per delivered message"
    );
    assert_eq!(a["wait"]["turn"], turn_before + 1, "{a}");
    // 3a（hc 0.1.23 实测）：忙时发出的 send --wait 在“当前这一轮”结束时返回，
    // 不是它自己那一轮；见设计文档。hc 语义变化时这条断言会提醒我们复核。
    assert_eq!(b["wait"]["turn"], turn_before + 1, "{b}");

    // 3. 待决审批：blocked + kind=permission；他人 send 被拒（exit 9）；决定后回到 idle。
    core.run(&["send", &proxy, "BLOCK"]);
    let request = daemon.expect("permission request", |e| e["type"] == "actionRequest");
    wait_until("blocked permission", Duration::from_secs(10), || {
        let status = core.get(&proxy)["status"].clone();
        (status["state"] == "blocked" && status["kind"] == "permission").then_some(())
    });
    let refused = core
        .hc(Some(&ext))
        .args(["send", &proxy, "should be refused"])
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(9), "{refused:?}");
    daemon.send(json!({
        "command": "actionDecision",
        "sessionId": "s1",
        "decision": {"requestId": request["request"]["requestId"], "decision": "approve", "persist": false},
    }));
    daemon.expect("hc-4 finished", turn_finished("hc-4"));
    // 提问：kind=question。
    core.run(&["send", &proxy, "ASK"]);
    let ask = daemon.expect("question", |e| {
        e["type"] == "actionRequest" && e["request"]["kind"] == "answerQuestions"
    });
    wait_until("blocked question", Duration::from_secs(10), || {
        let status = core.get(&proxy)["status"].clone();
        (status["state"] == "blocked" && status["kind"] == "question").then_some(())
    });
    daemon.send(json!({
        "command": "actionDecision",
        "sessionId": "s1",
        "decision": {"requestId": ask["request"]["requestId"], "decision": "deny", "persist": false},
    }));
    daemon.expect("hc-5 finished", turn_finished("hc-5"));
    // 裸文本（未署名）是 external。
    let plain = daemon.expect("hc-4 user message", user_message("hc-4"));
    assert_eq!(plain["item"]["origin"], json!({"kind": "external"}));

    // 4 + 3b：CC 带注入的 HC_TERMINAL_ID 起子终端 → parent 是代理；子终端退出的
    // note 作为 origin=notice 的用户轮投递回会话。
    core.run(&[
        "send",
        &proxy,
        "RUN hc run --bg --json --name kid -- sh -c 'echo kid-out; sleep 1; exit 3'",
    ]);
    daemon.expect("hc-6 finished", turn_finished("hc-6"));
    let ran = daemon.expect("RUN output", |e| {
        e["turnId"] == "hc-6" && e["item"]["kind"] == "assistantMessage"
    });
    let kid: Value = serde_json::from_str(
        ran["item"]["text"]
            .as_str()
            .unwrap()
            .trim_start_matches("ran: "),
    )
    .unwrap_or_else(|_| panic!("hc run output: {ran}"));
    assert_eq!(kid["parent"], proxy.as_str(), "{kid}");
    let note = daemon.expect("exit note", |e| {
        e["type"] == "agentItem"
            && e["item"]["kind"] == "userMessage"
            && e["item"]["origin"]["kind"] == "notice"
    });
    assert!(
        note["item"]["text"].as_str().unwrap().contains("kid"),
        "{note}"
    );

    // hc read 能看到代理打印的文本摘要。
    let screen = core.run(&["read", &proxy, "--json"]);
    assert!(
        screen.contains("来自 ") && screen.contains("hello one"),
        "{screen}"
    );

    // 5. daemon EOF → 会话关闭 → bridge 断开退出 → 代理终端被删除，socket 目录清掉。
    assert_eq!(daemon.close(), 0);
    wait_until("proxy removed", Duration::from_secs(10), || {
        let all = core.run(&["ls", "--all", "--json"]);
        (!all.contains(&format!("\"address\":\"{proxy}\""))).then_some(())
    });
    let socket_dir = std::env::temp_dir().join(format!("agentdeck-hc-{daemon_pid}"));
    assert!(!socket_dir.exists(), "{} left behind", socket_dir.display());
}

/// 没有 hc：会话照常启动，不注入 `HC_TERMINAL_ID`，不建 socket。CI 上也会运行。
#[test]
fn without_hc_session_runs_unchanged() {
    let dir = std::env::temp_dir().join(format!("adhb-nohc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("work")).unwrap();
    let bin = fake_bin(&dir);
    let mut daemon = Daemon::spawn(
        |command| {
            command
                .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
                .env("HC_TERMINAL_ID", "t-inherited")
                .env_remove("AGENTDECK_HC_BRIDGE");
        },
        &dir.join("agentdeck"),
    );
    let pid = daemon.child.id();
    daemon.start_cc_session("s1", &dir.join("work"));
    daemon.send(json!({
        "command": "turnStart", "sessionId": "s1", "turnId": "t1",
        "prompt": "RUN echo \"id=$HC_TERMINAL_ID\"",
    }));
    let ran = daemon.expect("RUN output", |e| {
        e["turnId"] == "t1" && e["item"]["kind"] == "assistantMessage"
    });
    // 没有代理时环境保持原样（继承来的值不被改写）。
    assert_eq!(ran["item"]["text"], "ran: id=t-inherited");
    assert!(
        !std::env::temp_dir()
            .join(format!("agentdeck-hc-{pid}"))
            .exists()
    );
    assert_eq!(daemon.close(), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

/// 会话没起来（这里是 CC 未登录）：已起的代理终端随 detach 退出并被删除，不残留。
#[test]
fn failed_session_start_leaves_no_proxy_terminal() {
    if !hc_installed() {
        eprintln!("skip: hc not installed");
        return;
    }
    let core = TempCore::new("hf");
    let bin = fake_bin(&core.dir);
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let mut daemon = Daemon::spawn(
        |command| {
            core.env(command);
            command
                .env("PATH", &path)
                .env("AGENTDECK_FAKE_LOGGED_OUT", "1");
        },
        &core.dir.join("agentdeck"),
    );
    daemon.send(json!({
        "command": "sessionStart",
        "sessionId": "s-fail",
        "agentKind": "claude_code",
        "cwd": core.dir.join("work"),
        "resumeThreadId": null,
        "initialTurn": null,
        "vendorOptions": {"agentKind": "claude_code", "permissionMode": "default"},
    }));
    daemon.expect("start error", |e| {
        e["type"] == "error" && e["error"]["code"] == "cc-not-authenticated"
    });
    wait_until("proxy terminal gone", Duration::from_secs(15), || {
        let all: Value = serde_json::from_str(&core.run(&["ls", "--all", "--json"])).ok()?;
        all["terminals"].as_array()?.is_empty().then_some(())
    });
    assert_eq!(daemon.close(), 0);
    // 代理确实起过，又随启动失败被回收（不是根本没起）。
    let log = std::fs::read_to_string(core.dir.join("agentdeck/diagnostic.log")).unwrap();
    assert!(
        log.contains("hc_bridge_attach\"") && log.contains("hc_bridge_detach"),
        "{log}"
    );
}
