use super::*;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};

fn script(path: &Path, body: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, format!("#!/bin/sh\nset -eu\n{body}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn detection_and_local_upgrade_use_the_selected_absolute_entry() {
    const FIXTURE: &str = "AGENTDECK_TEST_HC_DIR";
    if let Some(dir) = std::env::var_os(FIXTURE).map(PathBuf::from) {
        let configured = dir.join("mine/hc tool");
        let managed = dir.join("Cellar/herdr-core/bin/herdr-core");
        let setting = dir.join("config/herdr-app/settings.json");
        let path_bin = dir.join("path");
        let default_bin = dir.join(".local/bin/herdr-core");
        fs::create_dir_all(setting.parent().unwrap()).unwrap();
        fs::create_dir_all(&path_bin).unwrap();
        fs::write(&setting, r#"{"core":"~/mine/hc tool"}"#).unwrap();
        script(
            &configured,
            r#"case "$*" in
            --version) printf 'hc '; cat "$HOME/version";;
            'update --version 0.1.23 --json') echo 0.1.23 > "$HOME/version";;
            *) exit 2;;
        esac"#,
        );
        fs::write(dir.join("version"), "0.1.22").unwrap();
        script(&path_bin.join("hc"), "echo 'another hc 9.0'");
        script(&managed, "test \"$*\" = --version; echo 'hc 0.1.20'");
        symlink(&managed, path_bin.join("herdr-core")).unwrap();
        script(&default_bin, "echo 'hc 0.1.24'");
        assert_eq!(detect().unwrap().path, configured);
        let Status::Local(Some(updated)) = install(None).unwrap() else {
            panic!("missing local hc")
        };
        assert_eq!(
            (updated.path, updated.version),
            (configured.clone(), MIN_VERSION)
        );
        fs::remove_file(configured).unwrap();
        assert_eq!(
            detect().unwrap().update_hint,
            Some("brew upgrade herdr-core")
        );
        assert_eq!(install(None).unwrap_err(), "brew upgrade herdr-core");
        fs::remove_file(path_bin.join("herdr-core")).unwrap();
        assert_eq!(detect().unwrap().path, default_bin);
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let result = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "hc_install::tests::detection_and_local_upgrade_use_the_selected_absolute_entry",
        ])
        .env_clear()
        .env(FIXTURE, dir.path())
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", dir.path().join("config"))
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", dir.path().join("path").display()),
        )
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stdout)
    );
}

// 本机假 hc 只接受官方 argv。SSH 替身在临时 HOME 中执行产品实际生成的 sh 命令。
struct Network {
    dir: tempfile::TempDir,
    entry: PathBuf,
}

const REMOTE_HC: &str = r#"
case "$*" in
  --version) printf 'hc '; cat "$HOME/disk";;
  connect) read -r req
    printf '{"result":{"core":{"id":"remote-id"},"generation":%s,"version":"%s"}}\n' "$(cat "$HOME/gen")" "$(cat "$HOME/running")";;
  'update --version 0.1.23 --json') echo "$0" >> "$HOME/updates"; echo 0.1.23 > "$HOME/disk"; echo 0.1.23 > "$HOME/running";;
  *) exit 33;;
esac
"#;
const LOCAL_HC: &str = r#"
cd "$(dirname "$0")"
echo "$*" >> calls
case "$*" in
  'machine ls --json')
    if [ -e registered ]; then
      printf '{"machines":[{"id":"remote-id","name":"lab-2","target":"me@lab","state":"%s","version":"%s"}]}\n' "$(cat state)" "$(cat running)"
    else
      echo '{"machines":[{"name":"lab","target":"me@lab","session":"other","version":"9.0.0","state":"connected"}]}'
    fi;;
  'machine add --install me@lab --json')
    cp template "bin dir/herdr-core"
    if [ -e fail_after_copy ]; then echo 'second handshake failed' >&2; exit 1; fi
    touch registered; echo connected > state; echo '{"name":"lab-2"}';;
  connect)
    read -r req
    case "$req" in
      *machine.connect*) echo "$req" >> reconnect; [ -e offline ] || echo connected > state; echo '{"result":{}}';;
      *hello*) echo '{"result":{"generation":1,"version":"0.1.23"}}';;
      *) exit 34;;
    esac;;
  *) exit 35;;
esac
"#;

impl Network {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let entry = root.join("bin dir/herdr-core");
        fs::create_dir(entry.parent().unwrap()).unwrap();
        script(&root.join("local-hc"), LOCAL_HC);
        script(&root.join("template"), REMOTE_HC);
        fs::write(root.join("disk"), "0.1.23\n").unwrap();
        fs::write(root.join("running"), "0.1.23\n").unwrap();
        fs::write(root.join("gen"), "1\n").unwrap();
        Self { dir, entry }
    }
    fn write(&self, file: &str, value: &str) {
        fs::write(self.dir.path().join(file), value).unwrap();
    }
    fn join(&self) -> Result<remote::MachineLink, String> {
        remote::join(&self.dir.path().join("local-hc"), "me@lab", || {
            let mut sh = Command::new("/bin/sh");
            sh.arg("-c").env_clear().env("HOME", self.dir.path()).env(
                "PATH",
                format!("{}:/usr/bin:/bin", self.entry.parent().unwrap().display()),
            );
            sh
        })
    }
}

#[test]
fn partial_copy_is_reprobed_and_registration_uses_target_and_session() {
    let net = Network::new();
    net.write("fail_after_copy", "");
    assert!(net.join().unwrap_err().contains("second handshake failed"));
    assert!(net.entry.is_file());
    fs::remove_file(net.dir.path().join("fail_after_copy")).unwrap();
    let link = net.join().unwrap();
    assert_eq!(link.name, "lab-2");
    assert_eq!(link.version, Some(MIN_VERSION));
    assert!(!net.dir.path().join("updates").exists());
}

#[test]
fn registered_old_core_upgrades_at_its_original_path_and_reconnects_by_name() {
    let net = Network::new();
    script(&net.entry, REMOTE_HC);
    net.write("registered", "");
    net.write("state", "unreachable");
    net.write("disk", "0.1.22\n");
    net.write("running", "0.1.22\n");
    assert_eq!(net.join().unwrap().version, Some(MIN_VERSION));
    let root = net.dir.path();
    assert_eq!(
        fs::read_to_string(root.join("updates")).unwrap().trim(),
        net.entry.to_str().unwrap()
    );
    assert!(
        fs::read_to_string(root.join("reconnect"))
            .unwrap()
            .contains(r#""machine":"lab-2""#)
    );
    assert!(
        !fs::read_to_string(root.join("calls"))
            .unwrap()
            .contains("machine add")
    );
}

#[test]
fn offline_cached_version_is_not_a_receipt_and_newer_cross_generation_is_preserved() {
    let net = Network::new();
    script(&net.entry, REMOTE_HC);
    net.write("registered", "");
    net.write("state", "unreachable");
    net.write("offline", "");
    assert!(net.join().unwrap_err().contains("尚未确认"));
    net.write("gen", "2");
    net.write("running", "0.2.0");
    assert!(net.join().unwrap_err().contains("协议代际"));
    assert!(!net.dir.path().join("updates").exists());
    assert!(
        !fs::read_to_string(net.dir.path().join("calls"))
            .unwrap()
            .contains("machine add")
    );
}

#[test]
fn managed_remote_only_returns_the_official_update_hint() {
    let net = Network::new();
    let managed = net.dir.path().join("Cellar/herdr-core/bin/herdr-core");
    script(&managed, REMOTE_HC);
    symlink(managed, &net.entry).unwrap();
    net.write("disk", "0.1.21");
    net.write("running", "0.1.21");
    assert_eq!(net.join().unwrap_err(), "brew upgrade herdr-core");
    assert!(!net.dir.path().join("updates").exists());
    assert!(
        !fs::read_to_string(net.dir.path().join("calls"))
            .unwrap()
            .contains("machine add")
    );
}
