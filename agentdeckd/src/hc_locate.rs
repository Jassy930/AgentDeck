//! 找本机的 hc（herdr-core）。daemon 与桌面机器页共用这一份源文件（桌面经 `#[path]` 引入），
//! 两端按同一候选顺序、同一可执行性判定选出同一个程序。只依赖 std 与 semver，不引用 `crate::`。
//!
//! 顺序：Herdr 设置里的 core → PATH → 登录 shell 的 PATH（unix）→ 安装目录与常见目录。
//! 每个目录先试 `herdr-core` 再试 `hc`。候选必须是文件且 `--version` 输出 `hc <semver>`，
//! 否则跳过看下一个。取第一个通过的；最低版本、代际由调用方对选中项再判断，不因版本低改选别的。

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use semver::Version;

/// `--version` 与登录 shell 探测的上限：rc 文件卡住时不拖住调用方。
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// 只供测试隔离：替换系统目录候选（`/opt/homebrew/bin`、`/usr/local/bin`），
/// 让离线测试摸不到主机上装的 hc。产品不设置它。
pub const SYSTEM_DIRS_ENV: &str = "AGENTDECK_HC_SYSTEM_DIRS";

/// 登录 shell 输出里 PATH 的前一行：rc 文件自己的输出不会被当成 PATH。
const PATH_MARKER: &str = "__AGENTDECK_HC_PATH__";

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
    if let Some(path) = env_path("SHELL").and_then(|shell| login_path(&shell, new))
        && let Some(found) = in_dirs(split(OsStr::new(&path)))
    {
        return Some(found);
    }
    let mut dirs: Vec<_> = install_dir(home).into_iter().collect();
    #[cfg(unix)]
    dirs.push(home.join(".local/bin"));
    #[cfg(unix)]
    dirs.extend(match std::env::var_os(SYSTEM_DIRS_ENV) {
        Some(dirs) => split(&dirs),
        None => vec!["/opt/homebrew/bin".into(), "/usr/local/bin".into()],
    });
    #[cfg(unix)]
    dirs.extend([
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
    let (ok, out) = run(new(path.as_os_str()).arg("--version"))?;
    // 正常退出才算数，此时输出已写完：取第一行（不要求以换行结尾）。
    let line = out.lines().next().filter(|_| ok)?;
    let version = hc_version(line).ok()?;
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

/// 登录 shell 的 PATH：取标记行之后那一整行。shell 超时被杀、或 rc 文件留下的后台进程
/// 还占着输出时，已经打印出来的 PATH 照样能用。
#[cfg(unix)]
fn login_path(shell: &Path, new: &dyn Fn(&OsStr) -> Command) -> Option<String> {
    // 先补一个换行：rc 的输出若没以换行结尾，标记仍独占一行。
    let script = format!("echo; echo {PATH_MARKER}; printenv PATH");
    let (_, out) = run(new(shell.as_os_str()).arg("-lc").arg(script))?;
    let mut lines = complete_lines(&out).skip_while(|line| *line != PATH_MARKER);
    lines.next()?;
    lines
        .next()
        .filter(|path| !path.is_empty())
        .map(str::to_owned)
}

/// 以换行结束的完整行（去掉行尾 `\r\n` / `\n`）；最后一段没写完的不算。
fn complete_lines(out: &str) -> impl Iterator<Item = &str> {
    out.split_inclusive('\n')
        .filter_map(|line| line.strip_suffix('\n'))
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
}

/// 跑一条探测命令，期限内等它退出；返回（是否成功退出, 期间写出的 stdout）。
/// stdout 写进临时文件而不是管道：rc 文件留下的后台进程可能一直占着它，管道等不到 EOF；
/// 文件随时可读、读完即删，不留读取线程和 fd。
fn run(command: &mut Command) -> Option<(bool, String)> {
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEQ: AtomicU32 = AtomicU32::new(0);
    let path = std::env::temp_dir().join(format!(
        "agentdeck-hc-probe-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let file = options.open(&path).ok()?;
    let spawned = command
        .stdin(Stdio::null())
        .stdout(file)
        .stderr(Stdio::null())
        .spawn();
    // 子进程已继承输出文件；换掉命令里那份，本进程不再持有它。
    command.stdout(Stdio::null());
    let result = spawned.ok().map(|mut child| {
        let deadline = Instant::now() + PROBE_TIMEOUT;
        let ok = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status.success(),
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break false;
                }
            }
        };
        (ok, std::fs::read_to_string(&path).unwrap_or_default())
    });
    let _ = std::fs::remove_file(&path);
    result
}
