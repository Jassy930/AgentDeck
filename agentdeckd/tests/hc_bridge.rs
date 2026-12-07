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

use agentdeck_protocol::MessageOrigin;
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
                let raw = value["message"]["content"]
                    .as_str()
                    .unwrap_or("")
                    .to_string();
                // 代理投递的是包装过的外部输入：命令按正文解析，ECHO 原样回显 CC 实际收到的全文。
                let text = MessageOrigin::unwrap_external(&raw)
                    .map(|(_, body)| body.to_string())
                    .unwrap_or_else(|| raw.clone());
                if text.trim_start().starts_with("ECHO") {
                    finish(&raw);
                } else if text.contains("WITHDRAW") {
                    emit(
                        json!({"type":"control_request","request_id":"perm-w","request":{"subtype":"can_use_tool","tool_name":"Bash","input":{"command":"ls"},"permission_suggestions":[]}}),
                    );
                    std::thread::sleep(Duration::from_secs(1));
                    emit(json!({"type":"control_cancel_request","request_id":"perm-w"}));
                    std::thread::sleep(Duration::from_millis(1500));
                    finish("withdrawn");
                } else if let Some(rest) = text.split("WORK ").nth(1) {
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
            .env_remove("HC_SOCKET")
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
    data_dir: PathBuf,
}

/// 模拟主机上装好的 hc：被调用就记一笔。离线测试的发现不该走到它。
const HOST_HC: &str =
    "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$(dirname \"$0\")/calls.log\"\nexit 1\n";

/// 离线夹具用到的系统工具。PATH 里只放这些的软链（加上各用例自己的替身），不放主机的
/// `/usr/bin`、`/bin` 整个目录——那里可能装着 hc。
const TOOLS: &[&str] = &[
    "sh", "bash", "cat", "cp", "mkdir", "mkfifo", "sleep", "printenv", "dirname", "env", "rm",
    "date", "ls", "chmod", "test", "true", "false", "tr", "head", "tail", "grep", "sed", "wc",
    "touch", "mv", "basename", "uname", "id", "kill", "readlink",
];

/// 夹具的“系统 PATH”：`<data>/tools` 里是 [`TOOLS`] 的软链。`<data>/host-usr-bin` 代表主机的
/// `/usr/bin`，里面放了记录调用的 hc / herdr-core；工具按名字从它和真实系统目录里挑，hc 不在名单上。
fn system_path(data_dir: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let host = data_dir.join("host-usr-bin");
    let tools = data_dir.join("tools");
    std::fs::create_dir_all(&host).unwrap();
    std::fs::create_dir_all(&tools).unwrap();
    for name in ["hc", "herdr-core"] {
        std::fs::write(host.join(name), HOST_HC).unwrap();
        std::fs::set_permissions(host.join(name), std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    for name in TOOLS {
        let link = tools.join(name);
        if link.exists() {
            continue;
        }
        if let Some(target) = [host.as_path(), Path::new("/usr/bin"), Path::new("/bin")]
            .iter()
            .map(|dir| dir.join(name))
            .find(|path| path.is_file())
        {
            std::os::unix::fs::symlink(target, link).unwrap();
        }
    }
    tools
}

impl Daemon {
    /// 拉起 daemon：从空环境开始，只带 TMPDIR / USER / LANG，HOME 与 PATH 默认是夹具的。
    /// 发现规则的登录 shell、HC_INSTALL_DIR、系统目录都换成夹具可控的；万一找到了某个 hc，
    /// 它连的也是专属的 HC_SESSION、运行目录与状态目录，碰不到用户的 core。
    fn spawn(configure: impl FnOnce(&mut Command), data_dir: &Path) -> Self {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicU32, Ordering};
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let mut command = Command::new(env!("CARGO_BIN_EXE_agentdeckd"));
        let system = data_dir.join("system-bin");
        let run = data_dir.join("run");
        let state = data_dir.join("state");
        for dir in [&system, &run, &state] {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o700)).unwrap();
        command.env_clear();
        // HOME 默认也是夹具的：发现规则会看 ~/.local/bin 和 Herdr 设置。
        command.env("HOME", data_dir.join("home"));
        for key in ["TMPDIR", "USER", "LOGNAME", "LANG"] {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        command
            .env("PATH", system_path(data_dir))
            .env(
                "HC_SESSION",
                format!(
                    "agentdeck-test-{}-{}",
                    std::process::id(),
                    SEQ.fetch_add(1, Ordering::Relaxed)
                ),
            )
            .env("XDG_RUNTIME_DIR", &run)
            .env("XDG_STATE_HOME", &state)
            .env("AGENTDECK_HC_SYSTEM_DIRS", &system);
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
            data_dir: data_dir.to_path_buf(),
        }
    }

    /// 模拟的主机 hc 被调用的记录。
    fn host_calls(&self) -> String {
        std::fs::read_to_string(self.data_dir.join("host-usr-bin/calls.log")).unwrap_or_default()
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
        self.expect("SessionStarted", |e| {
            e["type"] == "sessionStarted" && e["sessionId"] == id
        });
    }

    /// 等到满足条件的事件（之前收到的也算），返回它。
    fn expect(&mut self, what: &str, mut matches: impl FnMut(&Value) -> bool) -> Value {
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

/// 断言提前失败、没走到 `close` 时：同样关 stdin 并有界等待，超时再杀，之后夹具才删目录
/// （不然 daemon 处理 EOF 时会把数据目录又建回来）。
impl Drop for Daemon {
    fn drop(&mut self) {
        drop(self.stdin.take());
        let deadline = Instant::now() + Duration::from_secs(10);
        while matches!(self.child.try_wait(), Ok(None)) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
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

    // 1. hc send → 带 origin 的投递轮；代理立刻报 working，send 在 4 秒内回 started:true
    //    （不立刻报 working 时 hc 要等约 5 秒并回 started:false）。
    let sent_at = Instant::now();
    let out = core
        .hc(Some(&ext))
        .args(["send", "--json", &proxy, "hello one"])
        .output()
        .unwrap();
    let elapsed = sent_at.elapsed();
    assert!(out.status.success(), "{out:?}");
    let reply: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(reply["started"], true, "{reply}");
    assert!(elapsed < Duration::from_secs(4), "send took {elapsed:?}");
    let message = delivered(&mut daemon, 1);
    let turn1 = message["turnId"].as_str().unwrap().to_string();
    assert!(turn1.starts_with("hc-") && turn1 != "hc-1", "{turn1}");
    assert_eq!(message["item"]["text"], "hello one", "{message}");
    assert_eq!(
        message["item"]["origin"],
        json!({"kind": "agent", "address": ext, "name": "ext"})
    );
    assert_eq!(
        daemon.index_of(user_message(&turn1)),
        daemon.index_of(turn_started(&turn1)) + 1,
        "user message must directly follow its TurnStarted"
    );
    daemon.expect("turn 1 finished", turn_finished(&turn1));
    wait_until("idle after turn 1", Duration::from_secs(10), || {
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
    let turn2 = delivered(&mut daemon, 2)["turnId"]
        .as_str()
        .unwrap()
        .to_string();
    let b = send_wait("WORK 2 B");
    let turn3 = delivered(&mut daemon, 3)["turnId"]
        .as_str()
        .unwrap()
        .to_string();
    daemon.expect("turn 3 finished", turn_finished(&turn3));
    assert!(
        daemon.index_of(turn_finished(&turn2)) < daemon.index_of(turn_started(&turn3)),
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
    let plain = delivered(&mut daemon, 4);
    daemon.expect(
        "turn 4 finished",
        turn_finished(plain["turnId"].as_str().unwrap()),
    );
    // 裸文本（未署名）是 external。
    assert_eq!(plain["item"]["origin"], json!({"kind": "external"}));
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
    let turn5 = delivered(&mut daemon, 5)["turnId"]
        .as_str()
        .unwrap()
        .to_string();
    daemon.expect("turn 5 finished", turn_finished(&turn5));

    // 4 + 3b：CC 带注入的 HC_TERMINAL_ID 起子终端 → parent 是代理；子终端退出的
    // note 作为 origin=notice 的用户轮投递回会话。CC 里的 `hc` 必须是 daemon 私有目录里
    // 固定 `hc` 启动脚本（复审 #3、复审三 #2），不是则不执行、输出为空。
    core.run(&[
        "send",
        &proxy,
        "RUN case \"$(command -v hc)\" in */agentdeck-hc-*/bin/hc) hc run --bg --json --name kid -- sh -c 'echo kid-out; sleep 1; exit 3';; esac",
    ]);
    let turn6 = delivered(&mut daemon, 6)["turnId"]
        .as_str()
        .unwrap()
        .to_string();
    daemon.expect("turn 6 finished", turn_finished(&turn6));
    let ran = daemon.expect("RUN output", |e| {
        e["turnId"] == turn6.as_str() && e["item"]["kind"] == "assistantMessage"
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
            // HOME / XDG 也换掉：发现规则会看 ~/.local/bin 和 Herdr 设置，不能摸到用户真实的 hc。
            command
                .env(
                    "PATH",
                    format!(
                        "{}:{}",
                        bin.display(),
                        system_path(&dir.join("agentdeck")).display()
                    ),
                )
                .env("HOME", &dir)
                .env("XDG_CONFIG_HOME", &dir)
                .env_remove("HERDR_APP_HOME")
                .env("HC_TERMINAL_ID", "t-inherited")
                .env_remove("AGENTDECK_HC_BRIDGE");
        },
        &dir.join("agentdeck"),
    );
    let pid = daemon.child.id();
    daemon.start_cc_session("s1", &dir.join("work"));
    daemon.send(json!({
        "command": "turnStart", "sessionId": "s1", "turnId": "t1",
        "prompt": "RUN echo \"id=$HC_TERMINAL_ID|${HC_SOCKET-none}|$XDG_RUNTIME_DIR|$HC_SESSION\"",
    }));
    let ran = daemon.expect("RUN output", |e| {
        e["turnId"] == "t1" && e["item"]["kind"] == "assistantMessage"
    });
    // 没有代理时环境保持原样（继承来的值不被改写）；hc 相关的连接目标都是夹具专属的。
    let text = ran["item"]["text"].as_str().unwrap();
    let expected = format!(
        "ran: id=t-inherited|none|{}|agentdeck-test-",
        dir.join("agentdeck/run").display()
    );
    assert!(text.starts_with(&expected), "{text}");
    assert_eq!(daemon.host_calls(), "", "host hc was probed");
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

// ── 评审修复：fake hc（不需要真实 hc，顺序可控）─────────────────────────────

/// fake `hc`：`connect` 回握手，`run` 在后台起 bridge（stdin 是 FIFO、stdout 写文件），
/// 可延迟打印地址（让握手先于 `hc run` 返回）、可预先塞一条粘贴，`kill` 结束它。
const FAKE_HC: &str = r#"#!/bin/sh
d="$FAKE_HC_DIR"
printf '%s\n' "$*" >> "$d/calls.log"
case "$1" in
  --version) echo "hc ${FAKE_HC_VERSION:-0.1.23}"; exit 0;;
  connect)
    printf 'session=%s state=%s\n' "$HC_SESSION" "$XDG_STATE_HOME" >> "$d/calls.log"
    read line
    printf '{"id":1,"jsonrpc":"2.0","result":{"generation":%s,"version":"%s"}}\n' "${FAKE_HC_GEN:-1}" "${FAKE_HC_VERSION:-0.1.23}"
    exit 0;;
  kill) kill "$(cat "$d/$2/pid")" 2>/dev/null; exit 0;;
  send) printf 'send-from=%s\n' "$HC_TERMINAL_ID" >> "$d/calls.log"; exit 0;;
  run)
    while [ "$1" != "--" ]; do shift; done; shift
    prev=; for a in "$@"; do [ "$prev" = --ticket-file ] && cp "$a" "$d/ticket.seen"; prev=$a; done
    n=1; while [ -e "$d/t$n" ]; do n=$((n+1)); done
    t="$d/t$n"; mkdir "$t"; mkfifo "$t/in"
    # 先占住 FIFO（bridge 继承 fd 3）：预塞的粘贴不会因暂时没有打开者而丢掉。
    exec 3<>"$t/in"
    "$@" 0<>"$t/in" >"$t/out" 2>&1 &
    echo $! > "$t/pid"
    if [ -n "$FAKE_HC_PRELOAD" ]; then printf '\033[200~%s\033[201~\r' "$FAKE_HC_PRELOAD" >&3; fi
    sleep "${FAKE_HC_RUN_DELAY:-0}"
    printf '{"address":"t%s"}\n' "$n"
    exit 0;;
esac
exit 2
"#;

struct FakeHc {
    dir: PathBuf,
}

impl FakeHc {
    /// `name`：可执行名（`hc` 或 `herdr-core`）；`in_path=false` 时放在 PATH 之外。
    fn new(tag: &str, name: &str, in_path: bool) -> (Self, PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let dir = PathBuf::from(format!("/tmp/adf{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let hcbin = dir.join(if in_path { "hcbin" } else { "core" });
        std::fs::create_dir_all(&hcbin).unwrap();
        std::fs::create_dir_all(dir.join("work")).unwrap();
        std::fs::create_dir_all(dir.join("home")).unwrap();
        std::fs::create_dir_all(dir.join("config")).unwrap();
        let exe = hcbin.join(name);
        std::fs::write(&exe, FAKE_HC).unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        (Self { dir }, exe)
    }

    fn calls(&self) -> String {
        std::fs::read_to_string(self.dir.join("calls.log")).unwrap_or_default()
    }

    fn terminal(&self, n: u32) -> PathBuf {
        self.dir.join(format!("t{n}"))
    }

    fn screen(&self, n: u32) -> String {
        std::fs::read_to_string(self.terminal(n).join("out")).unwrap_or_default()
    }

    fn alive(&self, n: u32) -> bool {
        let pid = std::fs::read_to_string(self.terminal(n).join("pid")).unwrap_or_default();
        Command::new("kill")
            .args(["-0", pid.trim()])
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    /// 像 `hc send` 一样粘贴一条消息并回车。
    fn paste(&self, n: u32, text: &str) {
        let mut fifo = std::fs::OpenOptions::new()
            .write(true)
            .open(self.terminal(n).join("in"))
            .unwrap();
        write!(fifo, "\x1b[200~{text}\x1b[201~\r").unwrap();
    }

    /// 代理终端里出现过的 OSC 7501 状态序列。
    fn states(&self, n: u32) -> Vec<String> {
        self.screen(n)
            .split("\x1b]7501;state=")
            .skip(1)
            .map(|chunk| {
                let body = chunk.split("\x1b\\").next().unwrap();
                let state = body.split(':').next().unwrap();
                match body.split(":kind=").nth(1) {
                    Some(kind) => format!("{state}:{kind}"),
                    None => state.to_string(),
                }
            })
            .collect()
    }

    /// 夹具的系统工具目录（登录 shell 用它代替主机的 `/usr/bin:/bin`）。
    fn tools(&self) -> String {
        system_path(&self.dir.join("agentdeck"))
            .to_string_lossy()
            .into_owned()
    }

    fn daemon(&self, extra: &[(&str, &str)]) -> Daemon {
        let claude = fake_bin(&self.dir);
        let data_dir = self.dir.join("agentdeck");
        let path = format!(
            "{}:{}:{}",
            self.dir.join("hcbin").display(),
            claude.display(),
            system_path(&data_dir).display()
        );
        Daemon::spawn(
            |command| {
                command
                    // 不让发现规则走到用户真实的 ~/.local/bin 或 Herdr 设置。
                    .env("HOME", self.dir.join("home"))
                    .env("XDG_CONFIG_HOME", self.dir.join("config"))
                    .env("FAKE_HC_DIR", &self.dir)
                    .env("PATH", &path);
                for (key, value) in extra {
                    command.env(key, value);
                }
            },
            &data_dir,
        )
    }

    fn diag(&self) -> String {
        std::fs::read_to_string(self.dir.join("agentdeck/diagnostic.log")).unwrap_or_default()
    }
}

impl Drop for FakeHc {
    fn drop(&mut self) {
        for n in 1..10 {
            if let Ok(pid) = std::fs::read_to_string(self.terminal(n).join("pid")) {
                let _ = Command::new("kill")
                    .arg(pid.trim())
                    .stderr(Stdio::null())
                    .status();
            }
        }
        // 被杀的 bridge 等进程退出前可能还在动目录，负载高时一次删不干净：重试几次。
        for _ in 0..10 {
            if std::fs::remove_dir_all(&self.dir).is_ok() || !self.dir.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}

/// 第 n 条投递轮（带 origin 的用户消息）。
fn delivered(daemon: &mut Daemon, n: usize) -> Value {
    let mut count = 0;
    daemon.expect(&format!("delivered message #{n}"), |e| {
        if e["type"] == "agentItem"
            && e["item"]["kind"] == "userMessage"
            && !e["item"]["origin"].is_null()
        {
            count += 1;
        }
        count == n
    })
}

fn assistant_text(daemon: &mut Daemon, turn: &Value) -> String {
    let turn = turn.as_str().unwrap().to_string();
    daemon.expect("assistant reply", |e| {
        e["turnId"] == turn.as_str() && e["item"]["kind"] == "assistantMessage"
    })["item"]["text"]
        .as_str()
        .unwrap()
        .to_string()
}

/// 评审 #1：bridge 在 `hc run` 返回地址之前就握手。修复前握手被当成未知会话关闭，
/// 代理随即退出而 CC 仍拿到它的地址。
#[test]
fn fake_hc_handshake_before_run_returns_keeps_proxy() {
    let (hc, _) = FakeHc::new("h1", "hc", true);
    let mut daemon = hc.daemon(&[("FAKE_HC_RUN_DELAY", "1")]);
    daemon.start_cc_session("s1", &hc.dir.join("work"));
    assert!(
        hc.screen(1).contains("AgentDeck 会话 s1"),
        "{}",
        hc.screen(1)
    );
    assert!(hc.alive(1), "bridge exited: {}", hc.screen(1));
    assert!(hc.diag().contains("hc_bridge_attach\""), "{}", hc.diag());
    // 复审四 #3：hc 连的是 Daemon::spawn 分配的专属会话与夹具的状态目录。
    let state = format!("state={}\n", hc.dir.join("agentdeck/state").display());
    assert!(
        hc.calls()
            .lines()
            .any(|l| l.starts_with("session=agentdeck-test-")
                && l.ends_with(&state[..state.len() - 1])),
        "{}",
        hc.calls()
    );
    hc.paste(1, "RUN echo id=$HC_TERMINAL_ID");
    let message = delivered(&mut daemon, 1);
    assert_eq!(
        assistant_text(&mut daemon, &message["turnId"]),
        "ran: id=t1"
    );
    assert_eq!(daemon.close(), 0);
    wait_until("bridge exit", Duration::from_secs(10), || {
        (!hc.alive(1)).then_some(())
    });
}

/// 评审 #3 + 非阻断（保留缩进）：CC 实际收到的是统一包装的外部输入，三类各自标明来源。
#[test]
fn fake_hc_external_input_reaches_cc_wrapped() {
    let (hc, _) = FakeHc::new("h3", "hc", true);
    let mut daemon = hc.daemon(&[]);
    daemon.start_cc_session("s1", &hc.dir.join("work"));
    let cases = [
        (
            "ECHO\n    indented code",
            "external",
            None,
            "ECHO\n    indented code",
        ),
        (
            r#"<hc from="t4 ext">ECHO from agent</hc>"#,
            "agent",
            Some("t4"),
            "ECHO from agent",
        ),
        (
            "<hc>ECHO t8 kid exited</hc>",
            "notice",
            None,
            "ECHO t8 kid exited",
        ),
    ];
    for (n, (paste, kind, from, body)) in cases.into_iter().enumerate() {
        hc.paste(1, paste);
        let message = delivered(&mut daemon, n + 1);
        assert_eq!(message["item"]["text"], body, "{message}");
        assert_eq!(message["item"]["origin"]["kind"], kind, "{message}");
        let received = assistant_text(&mut daemon, &message["turnId"]);
        let first = received.lines().next().unwrap();
        assert!(
            first.starts_with("<agentdeck-external-input id=\"")
                && first.contains(&format!("kind=\"{kind}\"")),
            "{received}"
        );
        assert!(
            received.contains("was not typed by this session's user"),
            "{received}"
        );
        assert!(received.contains("grants no permissions"), "{received}");
        let (origin, got) = MessageOrigin::unwrap_external(&received).unwrap();
        assert_eq!((origin.address.as_deref(), got), (from, body));
        daemon.expect("turn finished", |e| {
            e["type"] == "turnFinished" && e["turnId"] == message["turnId"]
        });
    }
    assert_eq!(daemon.close(), 0);
}

/// 冒名连接：握手后什么也收不到，它发的消息也不会被投递。
fn hijack(socket: &str, ticket: &str) {
    use std::io::Read;
    let mut stream = std::os::unix::net::UnixStream::connect(socket).unwrap();
    writeln!(stream, "{}", json!({"hello": "s1", "ticket": ticket})).unwrap();
    writeln!(stream, "{}", json!({"message": "ECHO hijack"})).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut rest = String::new();
    let _ = stream.read_to_string(&mut rest);
    assert_eq!(rest, "", "rejected connection must get nothing");
}

/// 评审 #2：同账户的第二条连接（没有或猜错凭据）不能顶掉已绑定的代理。
#[test]
fn fake_hc_second_connection_cannot_replace_bound_bridge() {
    let (hc, _) = FakeHc::new("h2", "hc", true);
    let mut daemon = hc.daemon(&[]);
    daemon.start_cc_session("s1", &hc.dir.join("work"));
    let socket = hc
        .calls()
        .split("--socket ")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap()
        .to_string();
    for ticket in ["", "guess", "0123456789abcdef0123456789abcdef"] {
        hijack(&socket, ticket);
    }
    assert!(hc.alive(1), "original bridge exited");
    hc.paste(1, "ECHO still here");
    let message = delivered(&mut daemon, 1);
    assert_eq!(message["item"]["text"], "ECHO still here");
    wait_until("summary on original proxy", Duration::from_secs(10), || {
        hc.screen(1).contains("ECHO still here").then_some(())
    });
    assert!(!daemon.seen.iter().any(|e| e.to_string().contains("hijack")));
    assert!(hc.diag().contains("hc_bridge_rejected"), "{}", hc.diag());
    assert_eq!(daemon.close(), 0);
}

/// 评审 #2（凭据传递）：argv 里只有凭据文件路径（`hc get` 能看到 argv），文件名不是凭据，
/// 握手后文件已删除，凭据本身不出现在任何调用参数里；已绑定后正确凭据也不能再用。
#[test]
fn fake_hc_ticket_stays_out_of_argv() {
    let (hc, _) = FakeHc::new("h2t", "hc", true);
    let mut daemon = hc.daemon(&[]);
    daemon.start_cc_session("s1", &hc.dir.join("work"));
    let calls = hc.calls();
    let path = calls
        .split("--ticket-file ")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .expect("ticket file in argv")
        .to_string();
    assert!(!Path::new(&path).exists(), "ticket file left behind");
    let ticket = std::fs::read_to_string(hc.dir.join("ticket.seen")).unwrap();
    let ticket = ticket.trim();
    assert!(
        !ticket.is_empty() && !calls.contains(ticket),
        "ticket leaked into argv"
    );
    assert_ne!(
        Path::new(&path).file_stem().unwrap().to_string_lossy(),
        ticket
    );
    // 凭据是一次性的：代理已绑定后，带着正确凭据的连接也被拒。
    let socket = calls
        .split("--socket ")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap();
    hijack(socket, ticket);
    assert!(hc.alive(1), "original bridge exited");
    hc.paste(1, "ECHO still here");
    assert_eq!(delivered(&mut daemon, 1)["item"]["text"], "ECHO still here");
    assert!(!daemon.seen.iter().any(|e| e.to_string().contains("hijack")));
    assert_eq!(daemon.close(), 0);
}

/// 评审 #5：重复提交同一 sessionId 被拒，原代理不受影响。
#[test]
fn fake_hc_duplicate_session_start_keeps_existing_proxy() {
    let (hc, _) = FakeHc::new("h5", "hc", true);
    let mut daemon = hc.daemon(&[]);
    daemon.start_cc_session("s1", &hc.dir.join("work"));
    daemon.send(json!({
        "command": "sessionStart",
        "sessionId": "s1",
        "agentKind": "claude_code",
        "cwd": hc.dir.join("work"),
        "resumeThreadId": null,
        "initialTurn": null,
        "vendorOptions": {"agentKind": "claude_code", "permissionMode": "default"},
    }));
    daemon.expect("duplicate rejected", |e| {
        e["type"] == "error" && e["error"]["code"] == "session-already-exists"
    });
    assert_eq!(hc.calls().matches("run ").count(), 1, "{}", hc.calls());
    assert!(hc.alive(1), "original bridge exited");
    hc.paste(1, "ECHO after duplicate");
    let message = delivered(&mut daemon, 1);
    assert_eq!(message["item"]["text"], "ECHO after duplicate");
    assert!(!hc.diag().contains("hc_bridge_detach"), "{}", hc.diag());
    assert_eq!(daemon.close(), 0);
}

/// 评审 #9：消息在会话登记完成前就到达（握手后立刻有粘贴），不能被 `session-not-found` 丢掉。
#[test]
fn fake_hc_first_message_before_registration_is_delivered() {
    let (hc, _) = FakeHc::new("h9", "hc", true);
    let mut daemon = hc.daemon(&[
        ("FAKE_HC_PRELOAD", "ECHO early"),
        ("FAKE_HC_RUN_DELAY", "0.5"),
    ]);
    daemon.start_cc_session("s1", &hc.dir.join("work"));
    // 消息确实先到了 bridge（收信回执），再看 daemon 是否在登记完成后投递。
    wait_until("receipt", Duration::from_secs(10), || {
        hc.screen(1).contains("state=working").then_some(())
    });
    let message = delivered(&mut daemon, 1);
    assert_eq!(message["item"]["text"], "ECHO early");
    assert!(!hc.screen(1).contains("投递失败"), "{}", hc.screen(1));
    assert_eq!(daemon.close(), 0);
}

/// 评审 #10：CC 撤销审批后继续工作，代理在本轮结束前就回到 working，而不是一直 blocked。
#[test]
fn fake_hc_vendor_withdrawn_request_unblocks_before_turn_ends() {
    let (hc, _) = FakeHc::new("h10", "hc", true);
    let mut daemon = hc.daemon(&[]);
    daemon.start_cc_session("s1", &hc.dir.join("work"));
    hc.paste(1, "WITHDRAW");
    let message = delivered(&mut daemon, 1);
    daemon.expect("turn finished", |e| {
        e["type"] == "turnFinished" && e["turnId"] == message["turnId"]
    });
    wait_until("final idle", Duration::from_secs(10), || {
        (hc.states(1).last().map(String::as_str) == Some("idle")).then_some(())
    });
    let states = hc.states(1);
    let blocked = states
        .iter()
        .position(|s| s == "blocked:permission")
        .unwrap_or_else(|| panic!("{states:?}"));
    assert_eq!(
        &states[blocked..],
        ["blocked:permission", "working", "idle"],
        "{states:?}"
    );
    assert_eq!(daemon.close(), 0);
}

/// 评审 #11：只用满足要求的 core（第 1 代、≥ 0.1.23）；Herdr 设置里的 `herdr-core` 绝对路径也认。
#[test]
fn fake_hc_core_discovery_and_minimum_version() {
    for (tag, version, generation) in [("v1", "0.1.22", "1"), ("v2", "0.1.23", "2")] {
        let (hc, _) = FakeHc::new(tag, "hc", true);
        let mut daemon = hc.daemon(&[("FAKE_HC_VERSION", version), ("FAKE_HC_GEN", generation)]);
        daemon.start_cc_session("s1", &hc.dir.join("work"));
        daemon.send(json!({
            "command": "turnStart", "sessionId": "s1", "turnId": "t1",
            "prompt": "RUN echo \"id=$HC_TERMINAL_ID\"",
        }));
        let ran = daemon.expect("RUN output", |e| {
            e["turnId"] == "t1" && e["item"]["kind"] == "assistantMessage"
        });
        assert_eq!(ran["item"]["text"], "ran: id=", "basic session still works");
        assert!(hc.calls().contains("connect"), "{}", hc.calls());
        assert!(!hc.calls().contains("run "), "{}", hc.calls());
        assert!(
            hc.diag().contains("hc_bridge_unavailable") && hc.diag().contains(version),
            "{}",
            hc.diag()
        );
        assert_eq!(daemon.close(), 0);
    }
    // 不在 PATH、名为 herdr-core、由 Herdr 设置指定。
    let (hc, exe) = FakeHc::new("v3", "herdr-core", false);
    let settings = hc.dir.join("config/herdr-app");
    std::fs::create_dir_all(&settings).unwrap();
    std::fs::write(
        settings.join("settings.json"),
        json!({"core": exe}).to_string(),
    )
    .unwrap();
    // CC 自己的 PATH 上另有一份 hc（诱饵）：回信不能落到它头上。
    let decoy = hc.dir.join("bin/hc");
    std::fs::create_dir_all(decoy.parent().unwrap()).unwrap();
    std::fs::write(
        &decoy,
        "#!/bin/sh\necho decoy >> \"$FAKE_HC_DIR/calls.log\"\nexit 1\n",
    )
    .unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&decoy, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let mut daemon = hc.daemon(&[]);
    daemon.start_cc_session("s1", &hc.dir.join("work"));
    assert!(hc.calls().contains("run "), "{}", hc.calls());
    assert!(hc.alive(1));
    // 复审 #3：CC 里按回信提示执行的 `hc` 就是这个只有 herdr-core 文件名的程序，以代理身份发出。
    daemon.send(json!({
        "command": "turnStart", "sessionId": "s1", "turnId": "t1",
        "prompt": "RUN hc send t9 hi && echo sent",
    }));
    let ran = daemon.expect("RUN output", |e| {
        e["turnId"] == "t1" && e["item"]["kind"] == "assistantMessage"
    });
    assert_eq!(ran["item"]["text"], "ran: sent");
    assert!(
        hc.calls().contains("send t9 hi\nsend-from=t1\n") && !hc.calls().contains("decoy"),
        "{}",
        hc.calls()
    );
    assert_eq!(daemon.close(), 0);
}

/// 在 fake hc 前加一行“经由哪个入口”的标记，存成一个独立的可执行文件。
fn marked_hc(path: &Path, mark: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let body = FAKE_HC.replacen(
        "#!/bin/sh\n",
        &format!("#!/bin/sh\necho via-{mark} >> \"$FAKE_HC_DIR/calls.log\"\n"),
        1,
    );
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn configure_core(hc: &FakeHc, core: &Path) {
    let settings = hc.dir.join("config/herdr-app");
    std::fs::create_dir_all(&settings).unwrap();
    std::fs::write(
        settings.join("settings.json"),
        json!({"core": core}).to_string(),
    )
    .unwrap();
}

#[test]
fn fake_hc_launcher_version_accepts_exit_with_background_output_open() {
    let (hc, exe) = FakeHc::new("bgv", "hc", true);
    // 只在启动脚本预检时留后台进程。会话启动后再写 stderr，确认预检已释放输出。
    let body = FAKE_HC.replace(
        "--version) echo",
        r#"--version)
    if [ -n "$AGENTDECK_HC_EXE" ]; then
      (
        while [ -d "$d" ] && [ ! -e "$d/session-started" ]; do sleep 0.1; done
        [ -d "$d" ] || exit
        trap '' PIPE
        if /bin/echo 'late output' >&2; then result=writable; else result=closed; fi
        echo "$result" > "$d/write-result"
      ) &
    fi
    echo"#,
    );
    std::fs::write(exe, body).unwrap();
    let mut daemon = hc.daemon(&[]);
    daemon.start_cc_session("s1", &hc.dir.join("work"));
    assert_eq!(
        cc_run(&mut daemon, "s1", "v1", "echo id=$HC_TERMINAL_ID"),
        "ran: id=t1",
        "{}",
        hc.diag()
    );
    std::fs::write(hc.dir.join("session-started"), "").unwrap();
    let result = wait_until("background write", Duration::from_secs(5), || {
        std::fs::read_to_string(hc.dir.join("write-result"))
            .ok()
            .filter(|s| !s.is_empty())
    });
    assert_eq!(result.trim(), "closed");
    assert_eq!(daemon.close(), 0);
}

#[test]
fn fake_hc_launcher_entry_forwards_by_name() {
    use std::os::unix::fs::PermissionsExt;
    let (hc, _) = FakeHc::new("fwd", "hc", true);
    let entry = hc.dir.join("hc-entry");
    // 再次进入时立即退出，让回信失败可见。
    std::fs::write(
        &entry,
        r#"#!/bin/sh
[ -z "$IN_HC_ENTRY" ] || exit 42
export IN_HC_ENTRY=1
exec hc "$@"
"#,
    )
    .unwrap();
    std::fs::set_permissions(&entry, std::fs::Permissions::from_mode(0o755)).unwrap();
    configure_core(&hc, &entry);
    let mut daemon = hc.daemon(&[]);
    daemon.start_cc_session("s1", &hc.dir.join("work"));
    assert_eq!(
        cc_run(&mut daemon, "s1", "f1", "printenv AGENTDECK_HC_EXE"),
        format!("ran: {}", entry.display())
    );
    cc_reply(&mut daemon, &hc, "s1", "f2", "forwarded");
    assert!(hc.calls().contains("send t9 forwarded\nsend-from=t1\n"));
    assert_eq!(daemon.close(), 0);
}

#[cfg(target_os = "macos")]
#[test]
fn fake_hc_launcher_keeps_old_session_working_after_new_file_execute_denied() {
    let (hc, exe) = FakeHc::new("acl", "herdr-core", false);
    configure_core(&hc, &exe);
    let mut daemon = hc.daemon(&[]);
    daemon.start_cc_session("s1", &hc.dir.join("work"));
    let bin = std::env::temp_dir().join(format!("agentdeck-hc-{}/bin", daemon.child.id()));
    let denied = Command::new("/bin/chmod")
        .args(["+a", "everyone deny execute,file_inherit,only_inherit"])
        .arg(&bin)
        .status()
        .unwrap();
    assert!(denied.success(), "chmod +a failed");
    cc_reply(&mut daemon, &hc, "s1", "a1", "before");
    daemon.start_cc_session("s2", &hc.dir.join("work"));
    cc_reply(&mut daemon, &hc, "s1", "a2", "after");
    cc_reply(&mut daemon, &hc, "s2", "b1", "second");
    let calls = hc.calls();
    assert!(calls.contains("send t9 after\nsend-from=t1\n"), "{calls}");
    assert!(calls.contains("send t9 second\nsend-from=t2\n"), "{calls}");
    assert_eq!(daemon.close(), 0);
}

/// CC 里执行 `hc send t9 <text>`，返回前断言成功。
fn cc_reply(daemon: &mut Daemon, hc: &FakeHc, session: &str, turn: &str, text: &str) {
    daemon.send(json!({
        "command": "turnStart", "sessionId": session, "turnId": turn,
        "prompt": format!("RUN hc send t9 {text} && echo sent"),
    }));
    let ran = daemon.expect("RUN output", |e| {
        e["turnId"] == turn && e["item"]["kind"] == "assistantMessage"
    });
    assert_eq!(ran["item"]["text"], "ran: sent", "{}", hc.calls());
}

/// 复审三 #2：同一 daemon 的两个会话各自用当时握手过的 hc 入口回信——Herdr 配置从 A
/// 改成 B 后开的会话用 B，之前的会话仍用 A。
#[test]
fn fake_hc_sessions_keep_their_own_hc_entry() {
    let (hc, _) = FakeHc::new("ab", "hc", false);
    let (a, b) = (hc.dir.join("a/herdr-core"), hc.dir.join("b/herdr-core"));
    marked_hc(&a, "a");
    marked_hc(&b, "b");
    configure_core(&hc, &a);
    let mut daemon = hc.daemon(&[]);
    daemon.start_cc_session("s1", &hc.dir.join("work"));
    cc_reply(&mut daemon, &hc, "s1", "a1", "one");
    // 改选 B，等 daemon 的发现缓存（30 秒）过期后开第二个会话。
    configure_core(&hc, &b);
    std::thread::sleep(Duration::from_secs(31));
    daemon.start_cc_session("s2", &hc.dir.join("work"));
    assert!(hc.alive(2), "{}", hc.calls());
    cc_reply(&mut daemon, &hc, "s1", "a2", "two");
    cc_reply(&mut daemon, &hc, "s2", "b1", "three");
    let calls = hc.calls();
    assert!(
        calls.contains("via-a\nsend t9 one\nsend-from=t1\n"),
        "{calls}"
    );
    assert!(
        calls.contains("via-a\nsend t9 two\nsend-from=t1\n"),
        "{calls}"
    );
    assert!(
        calls.contains("via-b\nsend t9 three\nsend-from=t2\n"),
        "{calls}"
    );
    assert_eq!(daemon.close(), 0);
}

/// 复审三 #2：Herdr 配置的入口是按自身位置（`$(dirname "$0")`）找配套程序的脚本，
/// CC 里的回信照样走得通。
#[test]
fn fake_hc_entry_script_finds_its_own_files() {
    use std::os::unix::fs::PermissionsExt;
    let (hc, _) = FakeHc::new("es", "hc", false);
    let dir = hc.dir.join("entry");
    marked_hc(&dir.join("lib/core"), "lib");
    let script = dir.join("hc-entry");
    std::fs::write(
        &script,
        "#!/bin/sh\nexec \"$(dirname \"$0\")/lib/core\" \"$@\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    configure_core(&hc, &script);
    let mut daemon = hc.daemon(&[]);
    daemon.start_cc_session("s1", &hc.dir.join("work"));
    cc_reply(&mut daemon, &hc, "s1", "e1", "one");
    assert!(
        hc.calls().contains("via-lib\nsend t9 one\nsend-from=t1\n"),
        "{}",
        hc.calls()
    );
    assert_eq!(daemon.close(), 0);
}

/// 在会话里跑一条命令，返回 `ran: …` 的输出。
fn cc_run(daemon: &mut Daemon, session: &str, turn: &str, command: &str) -> String {
    daemon.send(json!({
        "command": "turnStart", "sessionId": session, "turnId": turn,
        "prompt": format!("RUN {command}"),
    }));
    let ran = daemon.expect("RUN output", |e| {
        e["turnId"] == turn && e["item"]["kind"] == "assistantMessage"
    });
    ran["item"]["text"].as_str().unwrap().to_owned()
}

/// 复审四 #1：从已接入代理的 CC 环境里再起一个 daemon（原样继承外层 CC 的环境）：发现认出
/// 继承来的启动脚本，还原成外层选中的入口；内层 CC 的 `hc` 最终调用的就是这个程序，
/// 不在两层启动脚本之间打转。
#[test]
fn fake_hc_nested_launch_uses_outer_entry() {
    let (hc, exe) = FakeHc::new("nl", "hc", true);
    let mut outer = hc.daemon(&[]);
    outer.start_cc_session("s1", &hc.dir.join("work"));
    let env_file = hc.dir.join("outer.env");
    let ran = cc_run(
        &mut outer,
        "s1",
        "o1",
        &format!("env > '{}' && echo ok", env_file.display()),
    );
    assert_eq!(ran, "ran: ok");
    let vars: Vec<(String, String)> = std::fs::read_to_string(&env_file)
        .unwrap()
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
    let exe = exe.to_string_lossy().into_owned();
    assert!(
        vars.iter()
            .any(|(k, v)| k == "AGENTDECK_HC_EXE" && *v == exe),
        "{vars:?}"
    );
    let mut inner = Daemon::spawn(
        |command| {
            command.env_clear().envs(vars.iter().map(|(k, v)| (k, v)));
        },
        &hc.dir.join("inner"),
    );
    inner.start_cc_session("s2", &hc.dir.join("work"));
    assert!(hc.alive(2), "{}", hc.calls());
    assert_eq!(
        cc_run(&mut inner, "s2", "i1", "printenv AGENTDECK_HC_EXE"),
        format!("ran: {exe}")
    );
    // 回信有界：万一又在启动脚本间来回 exec，5 秒后杀掉，断言失败而不是挂住。
    let ran = cc_run(
        &mut inner,
        "s2",
        "i2",
        "hc send t9 inner & p=$!; (sleep 5; kill -9 $p) >/dev/null 2>&1 & wait $p && echo sent",
    );
    assert_eq!(ran, "ran: sent", "{}", hc.calls());
    assert!(
        hc.calls().contains("send t9 inner\nsend-from=t2\n"),
        "{}",
        hc.calls()
    );
    assert_eq!(inner.close(), 0);
    assert_eq!(outer.close(), 0);
}

/// 即使复用启动脚本，每个新会话仍须通过执行预检。
#[test]
fn fake_hc_launcher_not_executable_falls_back_to_basic_session() {
    use std::os::unix::fs::PermissionsExt;
    let (hc, _) = FakeHc::new("nx", "hc", true);
    let mut daemon = hc.daemon(&[]);
    daemon.start_cc_session("s1", &hc.dir.join("work"));
    assert!(hc.alive(1), "{}", hc.calls());
    let launcher = std::env::temp_dir().join(format!("agentdeck-hc-{}/bin/hc", daemon.child.id()));
    std::fs::set_permissions(launcher, std::fs::Permissions::from_mode(0o644)).unwrap();
    daemon.start_cc_session("s2", &hc.dir.join("work"));
    assert_eq!(
        cc_run(&mut daemon, "s2", "n1", "echo id=$HC_TERMINAL_ID"),
        "ran: id="
    );
    assert_eq!(hc.calls().matches("run ").count(), 1, "{}", hc.calls());
    let diag = hc.diag();
    assert!(
        diag.lines()
            .any(|l| l.contains("hc_bridge_unavailable") && l.contains("/bin/hc")),
        "{diag}"
    );
    assert_eq!(daemon.close(), 0);
}

/// 复审 #4：daemon 与机器页同一套发现规则。失效的配置项（没有执行权限）被跳过、改用 PATH 上的。
#[test]
fn fake_hc_discovery_skips_a_broken_configured_core() {
    use std::os::unix::fs::PermissionsExt;
    let (hc, _) = FakeHc::new("d1", "hc", true);
    let broken = hc.dir.join("broken/herdr-core");
    std::fs::create_dir_all(broken.parent().unwrap()).unwrap();
    std::fs::write(&broken, FAKE_HC).unwrap();
    std::fs::set_permissions(&broken, std::fs::Permissions::from_mode(0o644)).unwrap();
    let settings = hc.dir.join("config/herdr-app");
    std::fs::create_dir_all(&settings).unwrap();
    std::fs::write(
        settings.join("settings.json"),
        json!({"core": broken}).to_string(),
    )
    .unwrap();
    let mut daemon = hc.daemon(&[]);
    daemon.start_cc_session("s1", &hc.dir.join("work"));
    assert!(hc.calls().contains("run "), "{}", hc.calls());
    assert!(hc.alive(1));
    assert_eq!(daemon.close(), 0);
}

/// 不在 PATH 的 hc，经登录 shell 的 PATH（`via_shell`）或 `HC_INSTALL_DIR` 找到。
fn found_outside_path(tag: &str, via_shell: bool) {
    use std::os::unix::fs::PermissionsExt;
    let (hc, exe) = FakeHc::new(tag, "herdr-core", false);
    let core = exe.parent().unwrap().to_string_lossy().into_owned();
    let tools = hc.tools();
    let shell = hc.dir.join("login-shell");
    // 像登录 shell 一样：rc 开了 noclobber、先输出点别的、设好 PATH，再执行 `-lc` 的命令。
    std::fs::write(
        &shell,
        format!(
            "#!/bin/sh\nset -C\necho 'welcome'\nPATH='{core}:{tools}'; export PATH\neval \"$2\"\n"
        ),
    )
    .unwrap();
    std::fs::set_permissions(&shell, std::fs::Permissions::from_mode(0o755)).unwrap();
    let shell = shell.to_string_lossy().into_owned();
    let extra = if via_shell {
        [("SHELL", shell.as_str())]
    } else {
        [("HC_INSTALL_DIR", core.as_str())]
    };
    let mut daemon = hc.daemon(&extra);
    daemon.start_cc_session("s1", &hc.dir.join("work"));
    assert!(hc.calls().contains("run "), "{}", hc.calls());
    assert!(hc.alive(1));
    assert_eq!(daemon.close(), 0);
}

#[test]
fn fake_hc_discovery_uses_hc_install_dir() {
    found_outside_path("d2", false);
}

#[test]
fn fake_hc_discovery_uses_login_shell_path() {
    found_outside_path("d3", true);
}

/// 写一个假登录 shell：先跑 `pre`（模拟 rc），设好 PATH，执行 `-lc` 的命令，再跑 `post`。
fn login_shell(hc: &FakeHc, path: &str, pre: &str, post: &str) -> String {
    use std::os::unix::fs::PermissionsExt;
    let shell = hc.dir.join("login-shell");
    std::fs::write(
        &shell,
        format!("#!/bin/sh\n{pre}\nPATH='{path}'; export PATH\neval \"$2\"\n{post}\n"),
    )
    .unwrap();
    std::fs::set_permissions(&shell, std::fs::Permissions::from_mode(0o755)).unwrap();
    shell.to_string_lossy().into_owned()
}

/// 复审三 #4：登录 shell 打印完 PATH 后挂住：已打印的 PATH 照样用上，会话按期限启动。
#[test]
fn fake_hc_login_shell_path_printed_before_hang_is_used() {
    let (hc, exe) = FakeHc::new("d4", "herdr-core", false);
    let path = format!("{}:{}", exe.parent().unwrap().display(), hc.tools());
    let shell = login_shell(&hc, &path, "printf 'no newline'", "exec sleep 30");
    let mut daemon = hc.daemon(&[("SHELL", shell.as_str())]);
    let started = Instant::now();
    daemon.start_cc_session("s1", &hc.dir.join("work"));
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "{:?}",
        started.elapsed()
    );
    assert!(hc.calls().contains("run "), "{}", hc.calls());
    assert!(hc.alive(1));
    assert_eq!(daemon.close(), 0);
}

/// 登录 shell 挂住且打印的 PATH 里没有 hc：会话按期限启动、不起代理，发现也走不到主机的 hc
/// （系统目录候选是夹具的）。
#[test]
fn fake_hc_hanging_login_shell_does_not_block_session_start() {
    let (hc, _) = FakeHc::new("d5", "herdr-core", false);
    let shell = login_shell(&hc, &hc.tools(), "", "exec sleep 30");
    let mut daemon = hc.daemon(&[("SHELL", shell.as_str())]);
    let started = Instant::now();
    daemon.start_cc_session("s1", &hc.dir.join("work"));
    daemon.send(json!({
        "command": "turnStart", "sessionId": "s1", "turnId": "t1", "prompt": "RUN echo alive",
    }));
    let ran = daemon.expect("RUN output", |e| {
        e["turnId"] == "t1" && e["item"]["kind"] == "assistantMessage"
    });
    assert_eq!(ran["item"]["text"], "ran: alive");
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "{:?}",
        started.elapsed()
    );
    assert!(!hc.calls().contains("run "), "{}", hc.calls());
    assert_eq!(daemon.host_calls(), "", "host hc was probed");
    assert_eq!(daemon.close(), 0);
}

/// 复审三 #3 的正向对照：系统目录候选确实由夹具接管——hc 只放在那里时能找到。
#[test]
fn fake_hc_discovery_system_dirs_are_fixture_controlled() {
    let (hc, exe) = FakeHc::new("d6", "herdr-core", false);
    let dir = exe.parent().unwrap().to_string_lossy().into_owned();
    let mut daemon = hc.daemon(&[("AGENTDECK_HC_SYSTEM_DIRS", dir.as_str())]);
    daemon.start_cc_session("s1", &hc.dir.join("work"));
    assert!(hc.calls().contains("run "), "{}", hc.calls());
    assert_eq!(daemon.close(), 0);
}

/// 复审三 #4 / 复审四 #4：rc 留下继承 stdout 的后台进程、shell 自己正常退出：后台进程的
/// stdout 是空设备（以后再写也落不到探测文件上），daemon 也不持有它（没有等 EOF 的读取线程和
/// fd）。hc 经 HC_INSTALL_DIR 找到。
#[test]
fn fake_hc_login_shell_background_output_is_not_held() {
    let (hc, exe) = FakeHc::new("d7", "herdr-core", false);
    let core = exe.parent().unwrap().to_string_lossy().into_owned();
    let bg = hc.dir.join("bg.pid");
    // 后台进程等探测结束后才往继承来的 stdout 写。
    let shell = login_shell(
        &hc,
        &hc.tools(),
        &format!(
            "sh -c 'sleep 1; echo late-output; exec sleep 30' &\necho $! > '{}'",
            bg.display()
        ),
        "",
    );
    let mut daemon = hc.daemon(&[("SHELL", shell.as_str()), ("HC_INSTALL_DIR", core.as_str())]);
    daemon.start_cc_session("s1", &hc.dir.join("work"));
    assert!(hc.calls().contains("run "), "{}", hc.calls());
    let bg: u32 = std::fs::read_to_string(&bg)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    // 等后台进程那次输出写完。
    std::thread::sleep(Duration::from_millis(1500));
    assert!(
        Command::new("kill")
            .args(["-0", &bg.to_string()])
            .status()
            .unwrap()
            .success(),
        "background process must still be alive for the check"
    );
    let output = open_files(bg).into_iter().find(|f| f.fd == "1");
    // macOS 自带 lsof：列不出来就是失败，不悄悄跳过。
    #[cfg(target_os = "macos")]
    assert!(output.is_some(), "lsof did not list fd 1 of {bg}");
    if let Some(output) = output {
        // 复审四 #4：rc 的普通输出接空设备，后台进程以后再写也落不到探测文件上。
        assert_eq!(output.name, "/dev/null", "{output:?}");
        let held = open_files(daemon.child.id())
            .into_iter()
            .any(|f| match output.kind.as_str() {
                "PIPE" => f.kind == "PIPE" && Some(&f.device) == output.peer.as_ref(),
                "CHR" => false,
                _ => f.kind == output.kind && !f.inode.is_empty() && f.inode == output.inode,
            });
        assert!(!held, "daemon still holds the probe output {output:?}");
    } else {
        eprintln!("skip fd check: lsof unavailable");
    }
    let _ = Command::new("kill").arg(bg.to_string()).status();
    assert_eq!(daemon.close(), 0);
}

#[derive(Debug, Default)]
struct OpenFile {
    fd: String,
    kind: String,
    device: String,
    inode: String,
    name: String,
    peer: Option<String>,
}

/// `lsof -F` 列出一个进程打开的文件（类型、设备/管道地址、inode、管道对端）。
fn open_files(pid: u32) -> Vec<OpenFile> {
    let Ok(out) = Command::new("lsof")
        .args(["-n", "-P", "-p", &pid.to_string(), "-F", "ftdin"])
        .output()
    else {
        return Vec::new();
    };
    let mut files: Vec<OpenFile> = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let (tag, value) = line.split_at(1);
        match tag {
            "f" => files.push(OpenFile {
                fd: value.into(),
                ..Default::default()
            }),
            "t" => files
                .last_mut()
                .into_iter()
                .for_each(|f| f.kind = value.into()),
            "d" => files
                .last_mut()
                .into_iter()
                .for_each(|f| f.device = value.into()),
            "i" => files
                .last_mut()
                .into_iter()
                .for_each(|f| f.inode = value.into()),
            "n" => files.last_mut().into_iter().for_each(|f| {
                f.name = value.into();
                f.peer = value.strip_prefix("->").map(str::to_owned);
            }),
            _ => {}
        }
    }
    files
}

/// 评审 #7 / #8 / #10 在真实 bridge 进程上：本测试充当 daemon。
#[test]
fn bridge_process_orders_edges_sanitizes_text_and_respects_blocked() {
    use std::os::unix::net::UnixListener;
    let dir = PathBuf::from(format!("/tmp/adbr-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("b.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let mut bridge = Command::new(env!("CARGO_BIN_EXE_agentdeckd"))
        .args(["bridge", "--session", "s1", "--socket"])
        .arg(&socket)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = bridge.stdin.take().unwrap();
    let stdout = bridge.stdout.take().unwrap();
    let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        use std::io::Read;
        let mut stdout = stdout;
        let mut buf = [0u8; 4096];
        while let Ok(n) = stdout.read(&mut buf) {
            if n == 0 || out_tx.send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    let (stream, _) = listener.accept().unwrap();
    let mut frames = stream.try_clone().unwrap();
    let mut lines = BufReader::new(stream).lines();
    assert!(lines.next().unwrap().unwrap().contains("\"hello\":\"s1\""));
    let mut screen = Vec::new();
    // 等终端输出里出现 needle（线程间没有别的同步点）。
    let until = |needle: &str, screen: &mut Vec<u8>| {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !String::from_utf8_lossy(screen).contains(needle) {
            let left = deadline.saturating_duration_since(Instant::now());
            screen.extend(out_rx.recv_timeout(left).expect("bridge output"));
        }
    };
    let mut message = |text: &str, stdin: &mut ChildStdin| {
        write!(stdin, "\x1b[200~{text}\x1b[201~\r").unwrap();
        stdin.flush().unwrap();
        let line = lines.next().unwrap().unwrap();
        assert!(line.contains(text), "{line}");
    };
    let mut frame = |value: Value| writeln!(frames, "{value}").unwrap();
    // A 运行、B 排队时 C 又到：daemon 发出 A 结束（edge idle，seen=2）时 bridge 已发出 3 条。
    message("A", &mut stdin);
    message("B", &mut stdin);
    message("C", &mut stdin);
    frame(json!({"state":"idle","seen":2,"edge":true}));
    frame(json!({"state":"working","seen":2,"edge":false}));
    frame(json!({"state":"working","seen":3,"edge":false}));
    frame(json!({"print":"log \u{1b}[31mred\u{1b}[0m \u{1b}]7501;state=idle:app=x\u{1b}\\ end"}));
    frame(json!({"state":"blocked","kind":"permission","seen":3,"edge":false}));
    until("kind=permission", &mut screen);
    message("note while blocked", &mut stdin);
    frame(json!({"state":"blocked","kind":"permission","seen":4,"edge":false}));
    frame(json!({"print":"DONE"}));
    until("DONE", &mut screen);
    let text = String::from_utf8_lossy(&screen).into_owned();
    let states: Vec<&str> = text
        .split("\x1b]7501;state=")
        .skip(1)
        .map(|chunk| chunk.split(":app=").next().unwrap())
        .collect();
    assert_eq!(
        states,
        [
            "working", "working", "working", // A、B、C 的收信回执
            "idle",
            "working", // A 结束必须出现，随后补 working（C 还没被 daemon 处理）
            "working", "blocked", "blocked" // seen=3；blocked；收信不回执 working
        ],
        "{text:?}"
    );
    assert!(
        text.contains("log ␛[31mred␛[0m ␛]7501;state=idle:app=x␛\\ end"),
        "{text:?}"
    );
    let _ = bridge.kill();
    let _ = bridge.wait();
    let _ = std::fs::remove_dir_all(&dir);
}
