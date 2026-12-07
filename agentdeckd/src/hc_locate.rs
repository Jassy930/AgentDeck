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

/// 替换系统目录候选（`/opt/homebrew/bin`、`/usr/local/bin`），让离线测试摸不到主机上装的 hc。
/// 只有测试夹具设置它；正式构建的程序同样会读取（与改 PATH 或 Herdr 配置的效果相当）。
pub const SYSTEM_DIRS_ENV: &str = "AGENTDECK_HC_SYSTEM_DIRS";

/// daemon 给接入 hc 网络的 CC 进程注入的本会话 hc 入口（绝对路径），由私有 `bin/hc`
/// 启动脚本执行。
pub const HC_EXE_ENV: &str = "AGENTDECK_HC_EXE";

/// 启动脚本里的标记行：在已接入代理的 CC 环境里再起 AgentDeck 时，发现规则据此认出继承来的
/// 启动脚本，改用它背后的入口（[`HC_EXE_ENV`]），不把脚本本身当成 hc。
pub const LAUNCHER_MARK: &str = "# agentdeck-hc-launcher";

/// 登录 shell 把 PATH 写进这个变量指向的文件；shell 和 rc 的普通输出都丢掉。
#[cfg(unix)]
const PATH_FILE_ENV: &str = "AGENTDECK_HC_PATH_FILE";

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
    if is_launcher(&path) {
        // 继承来的 AgentDeck 启动脚本：换成外层会话选中的入口；那也是启动脚本（或没有）就跳过。
        let entry = std::env::var_os(HC_EXE_ENV).map(PathBuf::from)?;
        if !entry.is_absolute() || !entry.is_file() || is_launcher(&entry) {
            return None;
        }
        return inspect(&entry, new);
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

/// 文件开头带 [`LAUNCHER_MARK`]：AgentDeck 自己的 `hc` 启动脚本。
fn is_launcher(path: &Path) -> bool {
    use std::io::Read;
    let mut head = [0u8; 256];
    let n = std::fs::File::open(path)
        .and_then(|mut file| file.read(&mut head))
        .unwrap_or(0);
    String::from_utf8_lossy(&head[..n]).contains(LAUNCHER_MARK)
}

/// 登录 shell 的 PATH。shell 与 rc 的 stdout 接空设备（rc 留下的后台进程也就写不进来），
/// 只有 `printenv PATH` 追加进一个预先建好的 0600 空文件（追加：rc 开了 noclobber 时 `>`
/// 写不了已存在的文件）；shell 超时被杀时已写出的 PATH 照样能用。
#[cfg(unix)]
fn login_path(shell: &Path, new: &dyn Fn(&OsStr) -> Command) -> Option<String> {
    let (file, path) = probe_file()?;
    drop(file);
    let mut command = new(shell.as_os_str());
    command
        .arg("-lc")
        .arg(format!("printenv PATH >> \"${PATH_FILE_ENV}\""))
        .env(PATH_FILE_ENV, &path)
        .stdout(Stdio::null());
    if let Some(child) = spawn(&mut command) {
        finish(child);
    }
    let out = std::fs::read_to_string(&path).unwrap_or_default();
    let _ = std::fs::remove_file(&path);
    // 只认写完的一整行。
    out.strip_suffix('\n')
        .filter(|line| !line.is_empty() && !line.contains('\n'))
        .map(str::to_owned)
}

/// 新建一个只有本用户可读写的临时文件。
fn probe_file() -> Option<(std::fs::File, PathBuf)> {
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
    Some((options.open(&path).ok()?, path))
}

/// 启动命令（stdin、stderr 接空设备）。
fn spawn(command: &mut Command) -> Option<std::process::Child> {
    command
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()
}

/// 期限内等进程退出；超时杀掉。返回是否成功退出。
fn finish(mut child: std::process::Child) -> bool {
    let deadline = Instant::now() + PROBE_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

/// 跑一条探测命令；返回（是否成功退出, 写出的 stdout）。stdout 写进临时文件而不是管道
/// （占着管道的后台进程会让读取等不到 EOF）；子进程一起来就删掉文件名，只留本进程的读句柄。
fn run(command: &mut Command) -> Option<(bool, String)> {
    use std::io::Read;
    let (file, path) = probe_file()?;
    let reader = std::fs::File::open(&path);
    let child = spawn(command.stdout(file));
    let _ = std::fs::remove_file(&path);
    // 子进程已继承输出文件；换掉命令里那份，本进程不再持有写端。
    command.stdout(Stdio::null());
    let ok = finish(child?);
    // Windows 上子进程开着文件时删不掉名字，退出后再删一次。
    let _ = std::fs::remove_file(&path);
    let mut out = String::new();
    reader.ok()?.read_to_string(&mut out).ok()?;
    Some((ok, out))
}
