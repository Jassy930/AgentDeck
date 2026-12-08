//! Run recording — AgentDeck-managed, never invasive to the user's repo.
//!
//! Eng premise 5 (the one the user insisted on): "留痕要留,但由 AgentDeck
//! 管理,绝不侵入用户 git". Records live in AgentDeck's OWN directory
//! (`~/Library/Application Support/AgentDeck/` on macOS,
//! `~/.local/share/AgentDeck/` on Linux, `%LOCALAPPDATA%\AgentDeck` on Windows), NEVER in the project tree
//! or git. The deprecated repo-native `.agentdeck/runs/*.json` approach is
//! gone.
//!
//! Eng E2 + premise 9: a write failure (disk full / permission) must NOT
//! block the session (the session matters more than the record) but MUST be
//! visible (a write that silently fails is exactly the "silent untrustworthy
//! persistence" the product exists to kill). `try_append` returns a result;
//! the caller surfaces failure as a visible IPC warning, then continues.
//!
//! Codex C-redact: shell output / diffs / errors can carry tokens. Records
//! pass through `redact` before write. This is best-effort pattern
//! redaction, not a security boundary — but it stops the obvious leaks
//! (sk-..., Bearer ..., AWS keys) from landing in a plaintext run log.

use std::ffi::OsStr;
use std::fs::{File, OpenOptions, create_dir_all};
use std::io::Write;
use std::path::{Path, PathBuf};

/// AgentDeck's own data directory. Never the project tree (premise 5).
#[cfg(not(test))]
pub fn app_data_dir() -> Option<PathBuf> {
    app_data_dir_with_local_root(
        std::env::var_os("AGENTDECK_DATA_DIR").as_deref(),
        std::env::var_os("AGENTDECK_PROFILE").as_deref(),
        crate::platform::home_dir()
            .as_deref()
            .map(std::path::Path::as_os_str),
        std::env::var_os("LOCALAPPDATA").as_deref(),
    )
}

#[cfg(test)]
pub fn app_data_dir() -> Option<PathBuf> {
    // Tokio test tasks share process-wide environment, so all unit-test I/O
    // uses one stable temporary root without changing HOME or data-dir env.
    static ROOT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    Some(
        ROOT.get_or_init(|| {
            std::env::temp_dir().join(format!(
                "agentdeckd-unit-tests-{}-{}",
                std::process::id(),
                uuid::Uuid::new_v4()
            ))
        })
        .clone(),
    )
}

pub fn app_data_dir_from(
    agentdeck_data_dir: Option<&OsStr>,
    agentdeck_profile: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Option<PathBuf> {
    app_data_dir_with_local_root(agentdeck_data_dir, agentdeck_profile, home, None)
}

fn app_data_dir_with_local_root(
    agentdeck_data_dir: Option<&OsStr>,
    agentdeck_profile: Option<&OsStr>,
    home: Option<&OsStr>,
    local_app_data: Option<&OsStr>,
) -> Option<PathBuf> {
    if let Some(root) = agentdeck_data_dir
        && !root.is_empty()
    {
        return Some(PathBuf::from(root));
    }
    let profile = agentdeck_profile
        .and_then(|p| p.to_str())
        .filter(|p| !p.is_empty())
        .unwrap_or("stable");
    let app_dir_name = match profile {
        "stable" => "AgentDeck",
        "dev" => "AgentDeck-Dev",
        _ => return None,
    };
    let mut p = if cfg!(windows) {
        local_app_data
            .filter(|root| !root.is_empty())
            .map(PathBuf::from)
            .or_else(|| home.map(|home| PathBuf::from(home).join(PLATFORM_DATA_ROOT)))?
    } else {
        PathBuf::from(home?).join(PLATFORM_DATA_ROOT)
    };
    p.push(app_dir_name);
    Some(p)
}

/// 相对用户主目录的数据根目录；Windows 生产环境优先 LOCALAPPDATA。
#[cfg(target_os = "macos")]
pub(crate) const PLATFORM_DATA_ROOT: &str = "Library/Application Support";
#[cfg(windows)]
pub(crate) const PLATFORM_DATA_ROOT: &str = "AppData/Local";
#[cfg(all(not(target_os = "macos"), not(windows)))]
pub(crate) const PLATFORM_DATA_ROOT: &str = ".local/share";

pub fn record_dir() -> Option<PathBuf> {
    let mut p = app_data_dir()?;
    p.push("runs");
    Some(p)
}

#[cfg(test)]
fn record_dir_from(
    agentdeck_data_dir: Option<&OsStr>,
    agentdeck_profile: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Option<PathBuf> {
    let mut p = app_data_dir_from(agentdeck_data_dir, agentdeck_profile, home)?;
    p.push("runs");
    Some(p)
}

/// Best-effort secret redaction (Codex C-redact). Pattern-based, not a
/// security guarantee — it catches the common shapes that must never sit in
/// a plaintext run log.
pub fn redact(s: &str) -> String {
    let s = redact_prefixed_secret_values(s);
    let s = redact_bearer_values(&s);
    let mut out = String::with_capacity(s.len());
    for token in s.split_inclusive(|c: char| c.is_whitespace()) {
        let trimmed = token.trim();
        let looks_secret = trimmed.starts_with("sk-")
            || trimmed.starts_with("Bearer ")
            || trimmed.starts_with("ghp_")
            || trimmed.starts_with("github_pat_")
            || trimmed.starts_with("AKIA")
            || (trimmed.len() > 32
                && trimmed
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                && trimmed.chars().any(|c| c.is_ascii_digit())
                && trimmed.chars().any(|c| c.is_ascii_uppercase())
                && trimmed.chars().any(|c| c.is_ascii_lowercase()));
        if looks_secret {
            let ws: String = token.chars().skip_while(|c| !c.is_whitespace()).collect();
            out.push_str("<REDACTED>");
            out.push_str(&ws);
        } else {
            out.push_str(token);
        }
    }
    out
}

fn redact_prefixed_secret_values(s: &str) -> String {
    let prefixes = ["sk-", "ghp_", "github_pat_", "AKIA"];
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    loop {
        let next = prefixes
            .iter()
            .filter_map(|prefix| rest.find(prefix).map(|idx| (idx, *prefix)))
            .min_by_key(|(idx, _)| *idx);
        let Some((idx, prefix)) = next else {
            out.push_str(rest);
            break;
        };
        let (before, after_start) = rest.split_at(idx);
        out.push_str(before);
        let token_end = after_start
            .char_indices()
            .find(|(_, c)| is_secret_delimiter(*c))
            .map(|(i, _)| i)
            .unwrap_or(after_start.len());
        if token_end >= prefix.len() {
            out.push_str("<REDACTED>");
            rest = &after_start[token_end..];
        } else {
            out.push_str(prefix);
            rest = &after_start[prefix.len()..];
        }
    }
    out
}

fn redact_bearer_values(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(idx) = rest.find("Bearer ") {
        let (before, after_marker) = rest.split_at(idx + "Bearer ".len());
        out.push_str(before);
        let token_end = after_marker
            .char_indices()
            .find(|(_, c)| is_secret_delimiter(*c))
            .map(|(i, _)| i)
            .unwrap_or(after_marker.len());
        if token_end > 0 {
            out.push_str("<REDACTED>");
            rest = &after_marker[token_end..];
        } else {
            rest = after_marker;
        }
    }
    out.push_str(rest);
    out
}

fn is_secret_delimiter(c: char) -> bool {
    c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '}' | ']' | ')')
}

/// Append one redacted JSONL line to today's run log. Returns the reason on
/// failure so the caller can surface a VISIBLE warning (E2) — never silent.
pub fn try_append(run_id: &str, line: &str) -> Result<(), String> {
    let path = record_path(run_id)?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    write_line(&mut file, &path, line)
}

fn record_path(run_id: &str) -> Result<PathBuf, String> {
    if Path::new(run_id).file_name() != Some(OsStr::new(run_id)) {
        return Err("runId must be a single file name".into());
    }
    let dir = record_dir().ok_or_else(|| "user data directory unavailable".to_string())?;
    create_dir_all(&dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    Ok(dir.join(format!("{run_id}.jsonl")))
}

fn write_line(file: &mut File, path: &Path, line: &str) -> Result<(), String> {
    file.write_all(format!("{}\n", redact(line)).as_bytes())
        .map_err(|e| format!("write {}: {e}", path.display()))
}

// ── v2 RunRecord ────────────────────────────────────────────────────────────
//
// Phase 3 / Task 3C: thin record helper for v2 `ServerEvent` streams.
// Stamps the producing adapter (Codex / ClaudeCode / …) at session
// start so a single run log can be replayed without ambiguity. Wraps
// the always-on `try_append` so the redactor still runs on every line.

use agentdeck_protocol::{AgentKind, ServerEvent};

/// One run = one session = one `runs/<runId>.jsonl` file. The header
/// line records `agentKind` + `agentVersion` + `cwd` + `startedAt` so
/// the file is self-describing.
pub struct RunRecord {
    run_id: String,
    agent_kind: AgentKind,
}

#[derive(Debug)]
pub enum RunRecordOpenError {
    AlreadyExists,
    WriteFailed(String),
}

impl RunRecord {
    /// Open a new run record. Writes a header line immediately so the
    /// file always carries adapter identity (even if no AgentItem ever
    /// arrives). The version probe can invoke the vendor, so defer it until
    /// this process owns the record.
    pub fn open(
        run_id: impl Into<String>,
        agent_kind: AgentKind,
        agent_version: impl FnOnce() -> String,
        cwd: &std::path::Path,
    ) -> Result<Self, RunRecordOpenError> {
        use RunRecordOpenError::{AlreadyExists, WriteFailed};
        let run_id = run_id.into();
        let path = record_path(&run_id).map_err(WriteFailed)?;
        let mut file = File::create_new(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists && path.is_file() {
                AlreadyExists
            } else {
                WriteFailed(format!("open {}: {e}", path.display()))
            }
        })?;
        let header = serde_json::json!({
            "kind": "runHeader",
            "schemaVersion": 2,
            "runId": run_id,
            "agentKind": agent_kind.as_str(),
            "agentVersion": agent_version(),
            "cwd": cwd,
            "startedAtMs": std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0),
        });
        write_line(&mut file, &path, &header.to_string()).map_err(WriteFailed)?;
        Ok(Self { run_id, agent_kind })
    }

    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    pub fn agent_kind(&self) -> AgentKind {
        self.agent_kind
    }

    /// Append one ServerEvent to the run log. Serialization failure
    /// (impossible for ServerEvent in practice) is mapped to a string
    /// error, consistent with `try_append`.
    pub fn append_event(&self, event: &ServerEvent) -> Result<(), String> {
        let line = serde_json::to_string(event)
            .map_err(|e| format!("ServerEvent serialize failed: {e}"))?;
        try_append(&self.run_id, &line)
    }

    /// Close the record by writing a footer line. Best-effort: a write
    /// failure here is logged via the returned error but doesn't poison
    /// the file (header + events are already on disk).
    pub fn close(self) -> Result<(), String> {
        let footer = serde_json::json!({
            "kind": "runFooter",
            "schemaVersion": 2,
            "runId": self.run_id,
            "agentKind": self.agent_kind.as_str(),
            "endedAtMs": std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0),
        });
        try_append(&self.run_id, &footer.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_id_cannot_escape_the_runs_directory() {
        for id in ["../outside", "/tmp/outside", "nested/run", ".", ""] {
            assert!(try_append(id, "{}").is_err());
        }
    }

    #[test]
    fn record_dir_is_app_support_not_project_tree() {
        // Premise 5: must be AgentDeck's own dir, never the cwd / repo.
        let d = record_dir_from(None, None, Some(OsStr::new("/Users/example"))).unwrap();
        let s = d.to_string_lossy();
        assert!(d.ends_with(PathBuf::from(PLATFORM_DATA_ROOT).join("AgentDeck/runs")));
        assert!(!s.contains(".agentdeck")); // deprecated repo-native path
    }

    #[test]
    fn unit_test_data_directory_is_stable_and_separate_from_user_settings() {
        let root = app_data_dir().unwrap();
        assert_eq!(app_data_dir(), Some(root.clone()));
        assert!(root.starts_with(std::env::temp_dir()));
        assert!(
            root.file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("agentdeckd-unit-tests-")
        );
        assert_ne!(
            Some(root.clone()),
            app_data_dir_from(
                std::env::var_os("AGENTDECK_DATA_DIR").as_deref(),
                std::env::var_os("AGENTDECK_PROFILE").as_deref(),
                std::env::var_os("HOME").as_deref(),
            )
        );
        assert_eq!(record_dir(), Some(root.join("runs")));
        assert_eq!(
            crate::diag::diagnostic_log_path(),
            Some(root.join("diagnostic.log"))
        );
    }

    #[test]
    fn record_dir_respects_agentdeck_data_dir_override() {
        let root = std::env::temp_dir().join(format!("agentdeck-test-{}", std::process::id()));
        let dir = record_dir_from(Some(root.as_os_str()), None, None).unwrap();

        assert!(dir.starts_with(&root));
        assert!(dir.ends_with("runs"));
    }

    #[test]
    fn app_data_dir_uses_dev_profile() {
        let home = std::ffi::OsStr::new("/Users/example");
        let dir = app_data_dir_from(None, Some(std::ffi::OsStr::new("dev")), Some(home)).unwrap();

        assert_eq!(
            dir,
            PathBuf::from(home)
                .join(PLATFORM_DATA_ROOT)
                .join("AgentDeck-Dev")
        );
    }

    #[test]
    fn app_data_dir_uses_stable_by_default() {
        let home = std::ffi::OsStr::new("/Users/example");
        let dir = app_data_dir_from(None, None, Some(home)).unwrap();

        assert_eq!(
            dir,
            PathBuf::from(home)
                .join(PLATFORM_DATA_ROOT)
                .join("AgentDeck")
        );
    }

    #[test]
    fn app_data_dir_override_wins_over_profile() {
        let override_dir = std::ffi::OsStr::new("/tmp/agentdeck-custom");
        let home = std::ffi::OsStr::new("/Users/example");
        let dir = app_data_dir_from(
            Some(override_dir),
            Some(std::ffi::OsStr::new("dev")),
            Some(home),
        )
        .unwrap();

        assert_eq!(dir.to_string_lossy(), "/tmp/agentdeck-custom");
    }

    #[test]
    fn app_data_dir_requires_home_without_an_override() {
        assert_eq!(app_data_dir_from(None, None, None), None);
    }

    #[cfg(windows)]
    #[test]
    fn windows_local_app_data_and_explicit_override_take_precedence() {
        let home = OsStr::new(r"C:\Users\example");
        let local = OsStr::new(r"D:\App Data");
        assert_eq!(
            app_data_dir_with_local_root(None, None, Some(home), Some(local)),
            Some(PathBuf::from(local).join("AgentDeck"))
        );
        assert_eq!(
            app_data_dir_with_local_root(None, Some(OsStr::new("dev")), None, Some(local)),
            Some(PathBuf::from(local).join("AgentDeck-Dev"))
        );
        assert_eq!(
            app_data_dir_with_local_root(
                Some(OsStr::new("isolated")),
                None,
                Some(home),
                Some(local)
            ),
            Some(PathBuf::from("isolated"))
        );
        assert_eq!(
            app_data_dir_with_local_root(None, None, Some(home), Some(OsStr::new(""))),
            Some(PathBuf::from(home).join("AppData/Local/AgentDeck"))
        );
    }

    #[test]
    fn redact_masks_api_keys_and_tokens() {
        let r = redact("running with sk-abc123DEF456ghi789jkl and Bearer xyzToken99");
        assert!(!r.contains("sk-abc123DEF456ghi789jkl"));
        assert!(r.contains("<REDACTED>"));
        // Bearer's value redacted; the word "Bearer" itself triggers on the
        // token start so the whole credential token is masked.
        assert!(!r.contains("xyzToken99"));
    }

    #[test]
    fn redact_masks_bearer_value_after_space() {
        let r = redact("Authorization: Bearer xyzToken99");
        assert!(!r.contains("xyzToken99"));
        assert!(r.contains("Bearer <REDACTED>") || r.contains("<REDACTED>"));
    }

    #[test]
    fn redact_masks_json_authorization_header() {
        let r = redact(r#"{"authorization":"Bearer xyzToken99"}"#);
        assert!(!r.contains("xyzToken99"));
    }

    #[test]
    fn redact_masks_json_api_key_value() {
        let r = redact(r#"{"token":"sk-agentdeck-selfcheck"}"#);
        assert!(!r.contains("sk-agentdeck-selfcheck"));
        assert!(r.contains("<REDACTED>"));
    }

    #[test]
    fn redact_keeps_ordinary_text_intact() {
        let plain = "this is a normal sentence with words";
        assert_eq!(redact(plain), plain);
    }

    #[test]
    fn redact_preserves_whitespace_layout() {
        // Redaction must not collapse newlines/spacing — the record stays
        // readable (premise 5: humans can read it).
        let r = redact("line one\nline two\n");
        assert_eq!(r, "line one\nline two\n");
    }

    #[test]
    fn run_record_writes_header_and_appends_events_with_agent_kind() {
        use agentdeck_protocol::{
            AgentItem, AgentItemMeta, AgentKind, ServerEvent, SessionId, ThreadId,
        };
        let dir = app_data_dir().unwrap();
        let cwd = std::path::PathBuf::from("/tmp/example");
        let rec = RunRecord::open(
            "run_test_123",
            AgentKind::Codex,
            || "codex-cli 0.x".to_string(),
            &cwd,
        )
        .expect("open run record");

        let event = ServerEvent::AgentItem {
            session_id: SessionId("sid".into()),
            thread_id: ThreadId("tid".into()),
            agent_kind: AgentKind::Codex,
            turn_id: agentdeck_protocol::TurnId("turn".into()),
            item_id: "message".into(),
            state: agentdeck_protocol::AgentItemState::Completed,
            item: AgentItem::AssistantMessage {
                text: "hello".into(),
                meta: AgentItemMeta::default(),
            },
        };
        rec.append_event(&event).expect("append event");
        rec.close().expect("close run record");

        let log = dir.join("runs/run_test_123.jsonl");
        let body = std::fs::read_to_string(&log).expect("read run log");
        let lines: Vec<&str> = body.lines().collect();
        assert!(
            lines.len() >= 3,
            "expected header + event + footer, got {lines:?}"
        );
        let header: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(header["kind"], "runHeader");
        assert_eq!(header["agentKind"], "codex");
        assert_eq!(header["agentVersion"], "codex-cli 0.x");
        let event_line: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(event_line["type"], "agentItem");
        assert_eq!(event_line["agentKind"], "codex");
        let footer: serde_json::Value = serde_json::from_str(lines[2]).unwrap();
        assert_eq!(footer["kind"], "runFooter");

        std::fs::remove_file(log).unwrap();
    }

    #[test]
    fn try_append_failure_returns_reason_not_panic() {
        let run_id = "blocked-record";
        let path = record_dir().unwrap().join(format!("{run_id}.jsonl"));
        std::fs::create_dir_all(&path).unwrap();
        let error = try_append(run_id, "{}").expect_err("a directory cannot be a run file");
        assert!(error.starts_with("open "));
        std::fs::remove_dir(path).unwrap();
    }
}
