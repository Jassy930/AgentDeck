use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use semver::Version;
use serde_json::{Value, json};

use super::hc_locate::hc_version;
use super::{MIN_VERSION, checked, output, update_hint};
use crate::platform;

#[derive(Clone, Debug)]
pub struct MachineLink {
    id: String,
    pub name: String,
    pub state: String,
    pub version: Option<Version>,
}

pub(super) fn lookup(hc: &Path, host: &str) -> Result<Option<MachineLink>, String> {
    let raw = output(platform::command(hc).args(["machine", "ls", "--json"]))?;
    let list: Value =
        serde_json::from_str(&raw).map_err(|e| format!("无法读取 hc 机器登记：{e}"))?;
    let rows = list["machines"]
        .as_array()
        .ok_or("hc machine ls 回复缺少 machines")?;
    let Some(row) = rows.iter().find(|m| {
        m["target"] == host
            && m["via"] != true
            && (m["session"].is_null() || m["session"] == "default")
    }) else {
        return Ok(None);
    };
    let state = row["state"].as_str().ok_or("hc 机器登记缺少连接状态")?;
    Ok(Some(MachineLink {
        id: field(row, "id")?.into(),
        name: field(row, "name")?.into(),
        state: state.into(),
        version: if state == "connected" {
            Some(version(row)?)
        } else {
            None
        },
    }))
}

fn field<'a>(v: &'a Value, key: &str) -> Result<&'a str, String> {
    v[key].as_str().ok_or_else(|| format!("hc 回复缺少 {key}"))
}
fn version(v: &Value) -> Result<Version, String> {
    Version::parse(field(v, "version")?).map_err(|e| format!("无效的 hc 版本：{e}"))
}

fn quote(arg: &str) -> String {
    format!("'{}'", arg.replace('\'', "'\\''"))
}

// 使用和 hc machine add 一样的非交互 shell、PATH 和回退目录。
const PROBE: &str = r#"set -eu
p=$(command -v herdr-core) || p="$HOME/.local/bin/herdr-core"
if [ ! -e "$p" ]; then
    short=$(command -v hc) || exit 0
    case "$("$short" --version 2>/dev/null)" in "hc "*) echo "已有 $short；请先让 herdr-core 在 SSH 的 PATH 中指向同一安装" >&2; exit 1;; esac
    exit 0
fi
case "$p" in /*) ;; *) p="$PWD/$p";; esac
v=$("$p" --version)
real=$(realpath "$p")
d=$(dirname "$real")
w=no; if [ -w "$d" ] && [ -x "$d" ]; then w=yes; fi
printf '%s\n' "$p" "$v" "$real" "$w"
"#;

struct RemoteInstall {
    path: String,
    version: Version,
    hint: Option<&'static str>,
}

fn probe(ssh: &mut Command) -> Result<Option<RemoteInstall>, String> {
    let raw = output(ssh.arg(format!("sh -c {}", quote(PROBE))))?;
    if raw.is_empty() {
        return Ok(None);
    }
    let lines: Vec<_> = raw.lines().collect();
    let [path, raw_version, real, writable] = lines.as_slice() else {
        return Err(format!("无法识别远端安装位置：{raw}"));
    };
    if !path.starts_with('/') || !real.starts_with('/') {
        return Err("远端 hc 未返回绝对路径".into());
    }
    Ok(Some(RemoteInstall {
        path: path.to_string(),
        version: hc_version(raw_version)?,
        hint: update_hint(path, real, *writable == "yes"),
    }))
}

fn rpc(mut cmd: Command, method: &str, params: Value) -> Result<Value, String> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("启动 hc connect 失败：{e}"))?;
    let req = json!({"jsonrpc":"2.0","id":1,"method":method,"params":params});
    let sent = writeln!(child.stdin.take().unwrap(), "{req}");
    let raw = checked(
        child.wait_with_output().map_err(|e| e.to_string())?,
        cmd.get_program(),
    )?;
    sent.map_err(|e| e.to_string())?;
    let reply: Value =
        serde_json::from_str(&raw).map_err(|e| format!("无法读取 {method} 握手回复：{e}"))?;
    reply
        .get("result")
        .cloned()
        .ok_or_else(|| format!("{method} 失败：{}", reply["error"]))
}

fn local_connect(hc: &Path) -> Command {
    let mut cmd = platform::command(hc);
    cmd.arg("connect");
    cmd
}

fn remote_hello(mut ssh: Command, hc: &RemoteInstall) -> Result<Value, String> {
    ssh.arg(format!("{} connect", quote(&hc.path)));
    rpc(ssh, "hello", json!({}))
}

pub(super) fn join(
    hc: &Path,
    host: &str,
    ssh: impl Fn() -> Command,
) -> Result<MachineLink, String> {
    let record = lookup(hc, host)?;
    let before = probe(&mut ssh())?;
    let local = rpc(local_connect(hc), "hello", json!({}))?;
    if local["generation"] != 1 {
        return Err("本机 core 需要支持第 1 代协议".into());
    }

    let mut needs_copy = before.is_none();
    if let Some(old) = &before {
        let hello = remote_hello(ssh(), old)?;
        if let Some(link) = &record
            && field(&hello["core"], "id")? != link.id
        {
            return Err(format!(
                "SSH 目标回复的 core 与已登记的 {} 不同，请先核对 hc 机器登记",
                link.name
            ));
        }
        let running = version(&hello)?;
        let generation = hello["generation"]
            .as_u64()
            .ok_or("远端握手缺少 generation")?;
        needs_copy = generation != 1;
        if needs_copy
            && (generation > 1 || old.version >= version(&local)? || running >= version(&local)?)
        {
            return Err(format!(
                "远端 core {running} 的协议代际与本机不同，保留现有安装"
            ));
        }
        if (needs_copy || old.version < MIN_VERSION || running < MIN_VERSION)
            && let Some(hint) = old.hint
        {
            return Err(hint.into());
        }
    }
    if record.is_none() || needs_copy {
        let out = platform::command(hc)
            .args(["machine", "add", "--install", host, "--json"])
            .output()
            .map_err(|e| format!("无法加入 hc 网络：{e}"))?;
        // 已登记但丢失了二进制：官方可以复制成功，再在第二次握手返回 already_added。
        let already_added = String::from_utf8_lossy(&out.stderr)
            .lines()
            .filter_map(|s| serde_json::from_str::<Value>(s).ok())
            .any(|e| e["error"]["kind"] == "already_added");
        if !(already_added && record.is_some()) {
            checked(out, hc.as_os_str())?;
        }
    }
    let installed = probe(&mut ssh())?.ok_or("加入后远端仍找不到 herdr-core")?;
    let hello = remote_hello(ssh(), &installed)?;
    if hello["generation"] != 1 {
        return Err("远端 core 握手协议代际不匹配".into());
    }
    let core_id = field(&hello["core"], "id")?;
    let mut running = version(&hello)?;
    if installed.version < MIN_VERSION || running < MIN_VERSION {
        if let Some(hint) = installed.hint {
            return Err(hint.into());
        }
        output(ssh().arg(format!(
            "env -u HERDR_RELEASES_URL {} update --version {MIN_VERSION} --json",
            quote(&installed.path)
        )))?;
        let disk = output(ssh().arg(format!("{} --version", quote(&installed.path))))?;
        let hello = remote_hello(ssh(), &installed)?;
        running = version(&hello)?;
        if hc_version(&disk)? < MIN_VERSION
            || running < MIN_VERSION
            || hello["generation"] != 1
            || field(&hello["core"], "id")? != core_id
        {
            return Err(format!(
                "升级后远端磁盘为 {disk}、运行中的 core 为 {running}，需要第 1 代且至少 {MIN_VERSION}"
            ));
        }
    }

    let link = lookup(hc, host)?.ok_or("hc 未登记该 SSH 目标的默认 session")?;
    if link.id != core_id {
        return Err(format!("{} 的登记与远端实际回复的 core 不匹配", link.name));
    }
    if link.version.as_ref() == Some(&running) {
        return Ok(link);
    }
    // 按实际登记名重连；machine.connect 返回的 version 可能早于这次握手，再回读列表。
    rpc(
        local_connect(hc),
        "machine.connect",
        json!({"machine":link.name}),
    )?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let link = lookup(hc, host)?.ok_or("hc 机器登记已移除")?;
        if link.id != core_id {
            return Err(format!("{} 的登记与远端实际回复的 core 不匹配", link.name));
        }
        if link.version.as_ref() == Some(&running) {
            return Ok(link);
        }
        if Instant::now() >= deadline || !matches!(link.state.as_str(), "connecting" | "connected")
        {
            return Err(format!(
                "{} 已登记，连接状态 {}，尚未确认运行中的 core {running}",
                link.name, link.state
            ));
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}
