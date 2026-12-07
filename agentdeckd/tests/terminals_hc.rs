//! 终端宿主只读接入的离线端到端测试：临时 hc core + 探针终端，经真实
//! `agentdeckd` stdin 发 `terminalList` / `terminalRead`。
//!
//! 安全：清掉 `HC_TERMINAL_ID` / `HC_SCOPE` / `HC_TERMINAL_SOCKET`（后者决定连哪个
//! core），换独立的 `HC_SESSION` 与 `/tmp` 下的 XDG 目录；动手前确认 core 是空的，
//! 否则中止，不碰用户正在运行的终端。没装 hc 时跳过。

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

struct TempCore {
    dir: PathBuf,
    session: String,
    /// 确认是空的临时 core 后才置位；未置位时 Drop 不发 `server stop`，
    /// 隔离失效连到真实 core 时不会把用户的终端停掉。
    owned: bool,
}

impl TempCore {
    fn hc(&self) -> Command {
        let mut command = Command::new("hc");
        self.env(&mut command);
        command
    }

    fn env(&self, command: &mut Command) {
        command
            .env_remove("HC_TERMINAL_ID")
            .env_remove("HC_SCOPE")
            .env_remove("HC_TERMINAL_SOCKET")
            .env_remove("HC_SOCKET")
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

    fn run(&self, args: &[&str]) -> String {
        let output = self.hc().args(args).output().expect("run hc");
        assert!(output.status.success(), "hc {args:?} failed: {output:?}");
        String::from_utf8_lossy(&output.stdout).into_owned()
    }
}

impl Drop for TempCore {
    fn drop(&mut self) {
        if self.owned {
            let _ = self.hc().args(["server", "stop"]).output();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn hc_installed() -> bool {
    Command::new("hc").arg("--version").output().is_ok()
}

fn wait_for(mut ready: impl FnMut() -> bool) {
    for _ in 0..50 {
        if ready() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    panic!("probe never became ready");
}

#[test]
fn daemon_lists_agent_terminals_and_reads_screens_from_hc() {
    if !hc_installed() {
        eprintln!("skip: hc not installed");
        return;
    }
    // 短路径：macOS unix socket 路径有长度上限。
    let dir = PathBuf::from(format!("/tmp/adhc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for sub in ["run", "state", "config", "data"] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.join("run"), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let mut core = TempCore {
        session: format!("agentdeck-test-{}", std::process::id()),
        owned: false,
        dir,
    };

    let existing: serde_json::Value =
        serde_json::from_str(&core.run(&["ls", "--json", "--all"])).unwrap();
    assert_eq!(
        existing["terminals"].as_array().map(Vec::len),
        Some(0),
        "temporary hc core is not empty; refusing to touch a real core"
    );
    core.owned = true;

    core.run(&[
        "run",
        "--bg",
        "--name",
        "probe",
        "--",
        "sh",
        "-c",
        r#"printf '\033]7501;state=blocked:app=claude-code:kind=permission\033\\'; echo probe-ready; exec sleep 60"#,
    ]);
    core.run(&[
        "run",
        "--bg",
        "--name",
        "plain",
        "--",
        "sh",
        "-c",
        "echo plain-shell; exec sleep 60",
    ]);
    core.run(&[
        "label",
        "probe",
        "alma.session=claude:id:probe-thread",
        "where=demo / probe",
    ]);
    wait_for(|| {
        core.run(&["read", "probe", "--json"])
            .contains("probe-ready")
    });

    let replies = daemon_round_trip(
        &core,
        &[
            r#"{"command":"terminalList"}"#,
            r#"{"command":"terminalRead","terminal":"probe"}"#,
        ],
        &core.dir.join("agentdeck"),
    );
    let list = replies
        .iter()
        .find(|reply| reply["reply"] == "terminalList")
        .expect("terminalList reply");
    assert!(list.get("error").is_none(), "{list}");
    let terminals = list["terminals"].as_array().unwrap();
    // 普通 shell 没有上报状态，不列出。
    assert_eq!(terminals.len(), 1, "{list}");
    let probe = &terminals[0];
    assert_eq!(probe["title"], "demo / probe");
    assert_eq!(probe["app"], "claude-code");
    assert_eq!(probe["state"], "blocked");
    assert_eq!(probe["kind"], "permission");
    assert_eq!(probe["agentKind"], "claude_code");
    assert_eq!(probe["threadId"], "probe-thread");
    assert!(
        probe["cwd"]
            .as_str()
            .is_some_and(|cwd| Path::new(cwd).is_absolute())
    );

    let read = replies
        .iter()
        .find(|reply| reply["reply"] == "terminalRead")
        .expect("terminalRead reply");
    assert_eq!(read["terminal"], "probe");
    assert!(
        read["text"].as_str().unwrap().contains("probe-ready"),
        "{read}"
    );
}

/// 把命令写进 daemon stdin，收齐同样数量的 admin 回复后关闭 stdin。
fn daemon_round_trip(
    core: &TempCore,
    commands: &[&str],
    data_dir: &Path,
) -> Vec<serde_json::Value> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_agentdeckd"));
    core.env(&mut command);
    let mut child = command
        .arg("--data-dir")
        .arg(data_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn agentdeckd");
    let mut stdin = child.stdin.take().unwrap();
    for line in commands {
        writeln!(stdin, "{line}").unwrap();
    }
    let mut replies = Vec::new();
    for line in BufReader::new(child.stdout.take().unwrap()).lines() {
        let value: serde_json::Value = serde_json::from_str(&line.unwrap()).unwrap();
        if value.get("reply").is_some() {
            replies.push(value);
        }
        if replies.len() == commands.len() {
            break;
        }
    }
    drop(stdin);
    let _ = child.wait();
    replies
}
