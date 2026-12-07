//! 机器页的 herdr-core 安装。保存用户的绝对入口，升级时仍通过同一个入口复核。
mod remote;
#[cfg(all(test, unix))]
mod tests;

use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use semver::Version;
use serde_json::Value;

use crate::platform;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Check,
    Install,
}

pub const MIN_VERSION: Version = Version::new(0, 1, 23);

#[derive(Debug, Clone)]
pub struct Installed {
    pub path: PathBuf,
    pub version: Version,
    pub update_hint: Option<&'static str>,
}

#[derive(Debug, Clone)]
pub enum Status {
    Local(Option<Installed>),
    Remote(Option<remote::MachineLink>),
}

pub fn check(host: Option<&str>) -> Result<Status, String> {
    let local = detect();
    match host {
        None => Ok(Status::Local(local)),
        Some(host) => {
            remote::lookup(&local.ok_or("请先在本机安装 hc")?.path, host).map(Status::Remote)
        }
    }
}

pub fn install(host: Option<&str>) -> Result<Status, String> {
    let local = detect();
    if let Some(host) = host {
        crate::daemon::validate_host(host)?;
        let local = require_local(local)?;
        return remote::join(&local.path, host, || crate::remotes::ssh(host))
            .map(|link| Status::Remote(Some(link)));
    }
    let installed = match local {
        Some(hc) if hc.version >= MIN_VERSION => hc,
        Some(hc) => {
            if let Some(hint) = hc.update_hint {
                return Err(hint.into());
            }
            output(
                platform::command(&hc.path)
                    .env_remove("HERDR_RELEASES_URL")
                    .args(["update", "--version", &MIN_VERSION.to_string(), "--json"]),
            )?;
            inspect(&hc.path)
                .ok_or_else(|| format!("升级后无法读取 {} 的版本", hc.path.display()))?
        }
        None => {
            let dir = install_dir().ok_or("无法确定 hc 安装目录")?;
            run_installer(&dir)?;
            let path = dir.join(exe("herdr-core"));
            inspect(&path).ok_or_else(|| format!("安装后无法读取 {} 的版本", path.display()))?
        }
    };
    if installed.version < MIN_VERSION {
        return Err(format!(
            "{} 仍为 hc {}，需要 {MIN_VERSION}",
            installed.path.display(),
            installed.version
        ));
    }
    Ok(Status::Local(Some(installed)))
}

fn require_local(local: Option<Installed>) -> Result<Installed, String> {
    let hc = local.ok_or("请先在本机安装 hc")?;
    if hc.version < MIN_VERSION {
        return Err(format!("请先将本机 hc {} 升级到 {MIN_VERSION}", hc.version));
    }
    Ok(hc)
}

fn checked(out: Output, program: &std::ffi::OsStr) -> Result<String, String> {
    if out.status.success() {
        return Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned());
    }
    let error = String::from_utf8_lossy(&out.stderr);
    Err(format!(
        "{}（{}）：{}",
        program.to_string_lossy(),
        out.status,
        error.trim()
    ))
}

fn output(cmd: &mut Command) -> Result<String, String> {
    let result = cmd
        .output()
        .map_err(|e| format!("启动 {} 失败：{e}", cmd.get_program().to_string_lossy()))?;
    checked(result, cmd.get_program())
}

fn exe(name: &str) -> String {
    format!("{name}{}", env::consts::EXE_SUFFIX)
}

fn env_path(key: &str) -> Option<PathBuf> {
    env::var_os(key)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn install_dir() -> Option<PathBuf> {
    env_path("HC_INSTALL_DIR")
        .or_else(|| {
            if cfg!(windows) {
                env_path("LOCALAPPDATA").map(|p| p.join("Programs/herdr-core"))
            } else {
                platform::home_dir().map(|p| p.join(".local/bin"))
            }
        })
        .and_then(|p| std::path::absolute(p).ok())
}

fn configured_core(config: &Path, home: &Path) -> Option<PathBuf> {
    let bytes = std::fs::read(config.join("settings.json")).ok()?;
    let settings: Value = serde_json::from_slice(&bytes).ok()?;
    let setting = Path::new(settings["core"].as_str()?);
    Some(if let Ok(rel) = setting.strip_prefix("~") {
        home.join(rel)
    } else {
        config.join(setting)
    })
}

fn detect() -> Option<Installed> {
    let home = platform::home_dir().unwrap_or_default();
    let config = env_path("HERDR_APP_HOME").unwrap_or_else(|| {
        env_path("XDG_CONFIG_HOME")
            .unwrap_or_else(|| home.join(".config"))
            .join("herdr-app")
    });
    if let Some(found) = configured_core(&config, &home).and_then(|p| inspect(&p)) {
        return Some(found);
    }
    let in_dirs = |dirs: Vec<PathBuf>| {
        dirs.into_iter().find_map(|dir| {
            ["herdr-core", "hc"]
                .into_iter()
                .find_map(|name| inspect(&dir.join(exe(name))))
        })
    };
    if let Some(found) =
        in_dirs(env::split_paths(&env::var_os("PATH").unwrap_or_default()).collect())
    {
        return Some(found);
    }
    #[cfg(unix)]
    if let Some(path) = env_path("SHELL")
        .and_then(|shell| output(platform::command(shell).args(["-lc", "printenv PATH"])).ok())
        && let Some(found) = in_dirs(env::split_paths(&path).collect())
    {
        return Some(found);
    }
    let mut dirs: Vec<_> = install_dir().into_iter().collect();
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

fn hc_version(raw: &str) -> Result<Version, String> {
    raw.trim()
        .strip_prefix("hc ")
        .and_then(|v| Version::parse(v).ok())
        .ok_or_else(|| format!("无法识别 hc 版本：{raw}"))
}

fn inspect(path: &Path) -> Option<Installed> {
    let path = std::path::absolute(path).ok()?;
    if !path.is_file() {
        return None;
    }
    let version = hc_version(&output(platform::command(&path).arg("--version")).ok()?).ok()?;
    let resolved = path.canonicalize().ok()?;
    let hint = update_hint(
        &path.to_string_lossy(),
        &resolved.to_string_lossy(),
        replaceable(&resolved),
    );
    Some(Installed {
        path,
        version,
        update_hint: hint,
    })
}

// 与 hc 的 installed_by_path 一致：归属按实体路径，替换权限看父目录。
fn update_hint(entry: &str, path: &str, writable: bool) -> Option<&'static str> {
    if entry.contains("/mise/shims/") || path.contains("/mise/installs/") {
        Some("mise upgrade herdr-core")
    } else if path.contains("/Cellar/") {
        Some("brew upgrade herdr-core")
    } else if path.contains("/nix/store/") {
        Some("update it in your Nix configuration")
    } else if !writable {
        Some("update herdr-core the way it was installed (package manager, or sudo)")
    } else {
        None
    }
}

#[cfg(unix)]
fn replaceable(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    path.parent()
        .and_then(|p| std::ffi::CString::new(p.as_os_str().as_bytes()).ok())
        .is_some_and(|dir| unsafe { libc::access(dir.as_ptr(), libc::W_OK | libc::X_OK) == 0 })
}

#[cfg(windows)]
fn replaceable(_: &Path) -> bool {
    true
}

fn run_installer(dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    if unsafe { libc::geteuid() } == 0 {
        return Err("请使用普通账户安装 hc".into());
    }
    let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
    let file = if cfg!(windows) {
        "install.ps1"
    } else {
        "install.sh"
    };
    let script = tmp.path().join(file);
    output(
        platform::command(exe("curl"))
            .args(["-fsSL", "--max-time", "60", "-o"])
            .arg(&script)
            .arg(format!("https://releases.herdr.dev/core/{file}")),
    )?;
    #[cfg(windows)]
    let mut cmd = {
        let mut ps = platform::command("powershell.exe");
        ps.args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
            "if ((New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run AgentDeck as a normal user' }; & $env:AGENTDECK_HC_SCRIPT"])
            .env("AGENTDECK_HC_SCRIPT", &script);
        ps
    };
    #[cfg(unix)]
    let mut cmd = {
        let mut sh = platform::command("sh");
        sh.arg(&script);
        sh
    };
    output(
        cmd.env("HC_VERSION", MIN_VERSION.to_string())
            .env("HC_INSTALL_DIR", dir)
            .env_remove("HERDR_RELEASES_URL"),
    )?;
    Ok(())
}
