//! 找本机的 hc（herdr-core）。daemon 与桌面机器页共用这一份源文件（桌面经 `#[path]` 引入），
//! 两端按同一候选顺序、同一可执行性判定选出同一个程序。只依赖 std 与 semver，不引用 `crate::`。
//!
//! 顺序：Herdr 设置里的 core → PATH → 登录 shell 的 PATH（unix）→ 安装目录与常见目录。
//! 每个目录先试 `herdr-core` 再试 `hc`。候选必须是文件且 `--version` 输出 `hc <semver>`，
//! 否则跳过看下一个。取第一个通过的；最低版本、代际由调用方对选中项再判断，不因版本低改选别的。

use std::ffi::OsStr;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use semver::Version;

/// `--version` 与登录 shell 探测的上限：rc 文件卡住时不拖住调用方。
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct Found {
    /// 绝对路径（不解析软链：升级、回信都走用户的这个入口）。
    pub path: PathBuf,
    pub version: Version,
}

/// `new(program)` 造一个命令（桌面用它隐藏 Windows 控制台）；`home` 为用户主目录。
pub fn find(home: &Path, new: &dyn Fn(&OsStr) -> Command) -> Option<Found> {
    let env_path = |key: &str| {
        std::env::var_os(key)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    let config = env_path("HERDR_APP_HOME").unwrap_or_else(|| {
        env_path("XDG_CONFIG_HOME")
            .unwrap_or_else(|| home.join(".config"))
            .join("herdr-app")
    });
    if let Some(found) = configured_core(&config, home).and_then(|p| inspect(&p, new)) {
        return Some(found);
    }
    let in_dirs = |dirs: Vec<PathBuf>| {
        dirs.into_iter()
            .filter(|dir| !dir.as_os_str().is_empty())
            .find_map(|dir| {
                ["herdr-core", "hc"]
                    .into_iter()
                    .find_map(|name| inspect(&dir.join(exe(name)), new))
            })
    };
    let split = |path: &OsStr| std::env::split_paths(path).collect::<Vec<_>>();
    if let Some(found) = in_dirs(split(&std::env::var_os("PATH").unwrap_or_default())) {
        return Some(found);
    }
    #[cfg(unix)]
    if let Some(path) = env_path("SHELL")
        .and_then(|shell| run(new(shell.as_os_str()).args(["-lc", "printenv PATH"])))
        && let Some(found) = in_dirs(split(OsStr::new(&path)))
    {
        return Some(found);
    }
    let mut dirs: Vec<_> = install_dir(home).into_iter().collect();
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
    in_dirs(dirs)
}

/// 一个候选是否可用：是文件，且 `--version` 成功并输出 `hc <semver>`。
pub fn inspect(path: &Path, new: &dyn Fn(&OsStr) -> Command) -> Option<Found> {
    let path = std::path::absolute(path).ok()?;
    if !path.is_file() {
        return None;
    }
    let version = hc_version(&run(new(path.as_os_str()).arg("--version"))?).ok()?;
    Some(Found { path, version })
}

/// 官方安装脚本的目标目录：`HC_INSTALL_DIR`，否则 Windows 为 `%LOCALAPPDATA%\Programs\herdr-core`，
/// 其余为 `~/.local/bin`。
pub fn install_dir(home: &Path) -> Option<PathBuf> {
    std::env::var_os("HC_INSTALL_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            if cfg!(windows) {
                std::env::var_os("LOCALAPPDATA")
                    .filter(|v| !v.is_empty())
                    .map(|p| PathBuf::from(p).join("Programs/herdr-core"))
            } else {
                Some(home.join(".local/bin"))
            }
        })
        .and_then(|p| std::path::absolute(p).ok())
}

pub fn hc_version(raw: &str) -> Result<Version, String> {
    raw.trim()
        .strip_prefix("hc ")
        .and_then(|v| Version::parse(v).ok())
        .ok_or_else(|| format!("无法识别 hc 版本：{raw}"))
}

pub fn exe(name: &str) -> String {
    format!("{name}{}", std::env::consts::EXE_SUFFIX)
}

fn configured_core(config: &Path, home: &Path) -> Option<PathBuf> {
    let bytes = std::fs::read(config.join("settings.json")).ok()?;
    let settings: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let setting = Path::new(settings["core"].as_str()?);
    Some(if let Ok(rel) = setting.strip_prefix("~") {
        home.join(rel)
    } else {
        config.join(setting)
    })
}

/// 跑一条探测命令：stdin 置空，退出与读完输出都受同一期限约束（rc 文件留下的后台进程
/// 可能一直占着 stdout）；成功时返回去掉首尾空白的 stdout。
fn run(command: &mut Command) -> Option<String> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + PROBE_TIMEOUT;
    let mut stdout = child.stdout.take()?;
    let (tx, rx) = std::sync::mpsc::channel();
    // ponytail: 读不到 EOF 时这个线程会留到占着管道的进程退出为止；只在超时路径上发生。
    std::thread::spawn(move || {
        let mut out = String::new();
        let _ = stdout.read_to_string(&mut out);
        let _ = tx.send(out);
    });
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    let out = rx
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .ok()?;
    status.success().then(|| out.trim().to_owned())
}
