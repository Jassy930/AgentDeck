//! Claude Code cross-agent history layer (N8 守护：CC 原生接口为事实唯一来源).
//!
//! Phase 4 Task 4B. **No AgentDeck-side metadata layer** — list /
//! read / archive / rename all go through CC's native artefacts
//! (`~/.claude/projects/<encoded_cwd>/*.jsonl`, `claude rm`,
//! `claude --resume --name`). No `cc-meta/` directory exists; this
//! file does not create one.
//!
//! ## Wire-shape findings vs spec § 5.6
//!
//! The spec assumed `claude agents --json` was the catalogue of "all
//! CC sessions for a cwd"; reality is that it's the **background /
//! interactive agent view** (only sessions tracked by `agents start`
//! or currently-running interactive REPLs). The full session
//! catalogue (which the user actually needs in a cross-agent history
//! sidebar) lives in:
//!
//!   `~/.claude/projects/<encoded_cwd>/<session_uuid>.jsonl`
//!
//! where `<encoded_cwd>` is `/`→`-` (and `.`→`-`) with leading
//! separators preserved by the same substitution (so
//! `/Users/jassy/foo` → `-Users-jassy-foo`).
//!
//! `claude rm <id>` is **background-agent-only**. For regular `--print`
//! sessions there is no native "archive" command — we fall back to
//! a structured error so the UI tells the user to delete the jsonl
//! file manually (and so we don't silently lose state).
//!
//! Rename: `claude --print --resume <id> -n <name>
//! --output-format stream-json --input-format stream-json < /dev/null`
//! writes a `{"type":"custom-title", "customTitle":"<name>", ...}`
//! line into the jsonl tail; subsequent list scans pick it up as
//! `HistoryListItem::title`. Verified live against `claude 2.1.191`.

use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::time::SystemTime;

use super::is_collaboration_tool_name;
use super::translate::server_tool_result;
use crate::process::Child;
use agentdeck_protocol::{
    AgentItem, AgentItemMeta, AgentKind, CONTEXT_KIND_KEY, DiffFile, DiffStatus, HistoryListItem,
    HistoryReadResponse, HistoryTurn, ImageAttachment, ProtocolError, ShellStatus, ThreadId,
    effective_history_list_limit,
};
use serde::Deserialize;
use serde_json::Value;
use tokio::process::Command;

// ── Path encoding (CC convention) ───────────────────────────────────────────

/// Encode a cwd into CC's project-directory name (replace `/` with
/// `-`, also `.`). Round-trip-tested below.
pub fn encode_cwd(cwd: &Path) -> String {
    let s = cwd.to_string_lossy();
    s.replace('/', "-").replace('.', "-")
}

/// Decode a CC project-directory name back into an absolute path.
/// Best-effort — CC drops the `/` vs `-` distinction, so any `-` in
/// the original cwd becomes ambiguous. We re-build the most plausible
/// absolute path by replacing every `-` with `/`.
pub fn decode_cwd(dirname: &str) -> PathBuf {
    let s = dirname.replace('-', "/");
    PathBuf::from(s)
}

/// `~/.claude/projects/` resolved against the native user's home directory.
fn claude_projects_root() -> Option<PathBuf> {
    Some(
        crate::platform::home_dir()?
            .join(".claude")
            .join("projects"),
    )
}

/// 正在运行的 CC 进程当前的 session id：读 `~/.claude/sessions/<pid>.json`。
/// 这是 CC 未文档化的内部文件，只读它的 `sessionId`，不碰同目录的 `.key`（K9）。
pub fn live_session_id(pid: u32) -> Option<String> {
    let path = crate::platform::home_dir()?
        .join(".claude")
        .join("sessions")
        .join(format!("{pid}.json"));
    let record: Value = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    record["sessionId"]
        .as_str()
        .filter(|id| !id.is_empty())
        .map(str::to_string)
}

// ── claude agents --json parser (best-effort live-agent enrichment) ─────────

/// Subset of fields `claude agents --json` returns. Real shape includes
/// many more (sessionId, kind, status, state, pid, …). We keep only
/// the fields the v0.2 sidebar needs, all optional, so a future CC
/// shape change lands soft.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
struct AgentsJsonRow {
    session_id: Option<String>,
    cwd: Option<String>,
    name: Option<String>,
    /// epoch millis
    started_at: Option<u64>,
    kind: Option<String>,
    state: Option<String>,
    status: Option<String>,
}

impl Default for AgentsJsonRow {
    fn default() -> Self {
        Self {
            session_id: None,
            cwd: None,
            name: None,
            started_at: None,
            kind: None,
            state: None,
            status: None,
        }
    }
}

/// Parse a `claude agents --json` payload. Tolerant: each row's
/// fields are all optional, and rows without a `session_id` are
/// dropped (they can't be addressed in the History namespace anyway).
pub fn parse_agents_json_array(raw: &str) -> Result<Vec<HistoryListItem>, ProtocolError> {
    // CC's serializer uses camelCase, but we accept either by setting
    // serde's default. (#[serde(default)] keeps unknown fields out of
    // the way.)
    let rows: Vec<serde_json::Value> =
        serde_json::from_str(raw.trim()).map_err(|e| ProtocolError {
            code: "cc-history-parse".into(),
            message: format!("claude agents --json parse failed: {e}"),
            diagnostic_ref: None,
        })?;
    let mut out = Vec::with_capacity(rows.len());
    for v in rows {
        // Manual extraction: CC uses both camelCase and snake_case in
        // different versions; pulling fields by name in either casing
        // is more robust than two struct variants.
        let row = AgentsJsonRow {
            session_id: v
                .get("sessionId")
                .or_else(|| v.get("session_id"))
                .and_then(Value::as_str)
                .map(String::from),
            cwd: v.get("cwd").and_then(Value::as_str).map(String::from),
            name: v.get("name").and_then(Value::as_str).map(String::from),
            started_at: v
                .get("startedAt")
                .or_else(|| v.get("started_at"))
                .and_then(Value::as_u64),
            kind: v.get("kind").and_then(Value::as_str).map(String::from),
            state: v.get("state").and_then(Value::as_str).map(String::from),
            status: v.get("status").and_then(Value::as_str).map(String::from),
        };
        let Some(session_id) = row.session_id else {
            continue;
        };
        let cwd = row.cwd.map(PathBuf::from).unwrap_or_else(PathBuf::new);
        // CC `agents` `state ∈ {stopped, failed, done, blocked}` are
        // "no longer live"; we surface those as `archived=false` (the
        // catalogue still owns them) so the UI sidebar shows them
        // until the user explicitly removes via `claude rm`.
        let _ = (row.kind, row.state, row.status); // intentionally unused fields kept for future filters
        out.push(HistoryListItem {
            thread_id: ThreadId(session_id),
            agent_kind: AgentKind::ClaudeCode,
            title: row.name,
            cwd,
            last_active_ms: row.started_at.unwrap_or(0),
            archived: false,
        });
    }
    Ok(out)
}

// ── .jsonl-based catalogue (the actual source of all sessions) ──────────────

/// Enumerate every `*.jsonl` under `~/.claude/projects/<encoded_cwd>/`
/// (or every project dir when `cwd_filter` is `None`) and return one
/// `HistoryListItem` per file.
///
/// Title resolution: scan the jsonl for the latest
/// `{"type":"custom-title", "customTitle":"<x>"}` line (set by
/// `rename`); fall back to first 80 chars of the first `user`
/// message content; fall back to `None`.
pub fn list_history_from_jsonl(
    cwd_filter: Option<&Path>,
    limit: Option<usize>,
) -> Result<Vec<HistoryListItem>, ProtocolError> {
    let root = match claude_projects_root() {
        Some(r) => r,
        None => return Ok(vec![]),
    };
    list_history_from_jsonl_root(&root, cwd_filter, effective_history_list_limit(limit))
}

fn list_history_from_jsonl_root(
    root: &Path,
    cwd_filter: Option<&Path>,
    limit: usize,
) -> Result<Vec<HistoryListItem>, ProtocolError> {
    struct HistoryListCandidate {
        path: PathBuf,
        thread_id: ThreadId,
        cwd: PathBuf,
        last_active_ms: u64,
    }

    let mut candidates = Vec::new();
    // Windows drive letters, separators and punctuation are lossy in the vendor
    // directory key. Filter by the exact cwd in JSONL instead of guessing that key.
    let directory_filter = if cfg!(windows) { None } else { cwd_filter };
    let dirs: Vec<PathBuf> = if let Some(cwd) = directory_filter {
        let p = root.join(encode_cwd(cwd));
        if p.is_dir() { vec![p] } else { vec![] }
    } else {
        match std::fs::read_dir(&root) {
            Ok(rd) => rd
                .filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| p.is_dir())
                .collect(),
            // Missing projects dir = no history. Not an error.
            Err(_) => vec![],
        }
    };
    for dir in dirs {
        let Some(dirname) = dir.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let cwd = decode_cwd(dirname);
        let rd = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(_) => continue,
        };
        for entry in rd.flatten() {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("jsonl") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            // session id is the bare uuid; sanity-check shape (length
            // & dashes) so transient files don't pollute the list.
            if stem.len() < 8 || !stem.contains('-') {
                continue;
            }
            let thread_id = ThreadId(stem.to_string());
            let last_active_ms = file_mtime_ms(&path);
            candidates.push(HistoryListCandidate {
                path,
                thread_id,
                cwd: cwd.clone(),
                last_active_ms,
            });
        }
    }
    // Newest first — what the sidebar wants by default.
    candidates.sort_by_key(|i| std::cmp::Reverse(i.last_active_ms));

    let mut items = Vec::new();
    for candidate in candidates {
        if items.len() >= limit {
            break;
        }
        if is_memory_agent_session(&candidate.path) {
            continue;
        }
        let (title, recorded_cwd) = scan_session(&candidate.path);
        #[cfg(windows)]
        if let Some(expected) = cwd_filter {
            let Some(actual) = recorded_cwd.as_deref() else {
                continue;
            };
            if !actual
                .components()
                .map(|part| part.as_os_str().to_string_lossy().to_lowercase())
                .eq(expected
                    .components()
                    .map(|part| part.as_os_str().to_string_lossy().to_lowercase()))
            {
                continue;
            }
        }
        // An encoded Windows directory cannot reconstruct a trustworthy absolute
        // cwd. Leave old records without cwd empty rather than inventing a path.
        let fallback_cwd = if cfg!(windows) {
            PathBuf::new()
        } else {
            candidate.cwd
        };
        items.push(HistoryListItem {
            thread_id: candidate.thread_id,
            agent_kind: AgentKind::ClaudeCode,
            title,
            // The directory name is lossy (`-` and `/` collide); the cwd CC
            // records on each line is exact.
            cwd: recorded_cwd.unwrap_or(fallback_cwd),
            last_active_ms: candidate.last_active_ms,
            archived: false,
        });
    }

    Ok(items)
}

fn file_mtime_ms(p: &Path) -> u64 {
    std::fs::metadata(p)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Scan a jsonl for its title — the last `custom-title` line (CC's rename
/// artefact) or, failing that, the first user message excerpt — and the
/// first `cwd` CC recorded for the session.
fn scan_session(path: &Path) -> (Option<String>, Option<PathBuf>) {
    let Ok(content) = std::fs::read_to_string(path) else {
        return (None, None);
    };
    let mut custom: Option<String> = None;
    let mut first_user: Option<String> = None;
    let mut cwd: Option<PathBuf> = None;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let v: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(_) => continue,
        };
        if cwd.is_none() {
            cwd = v.get("cwd").and_then(Value::as_str).map(PathBuf::from);
        }
        let kind = v.get("type").and_then(Value::as_str).unwrap_or("");
        match kind {
            "custom-title" => {
                if let Some(t) = v
                    .get("customTitle")
                    .or_else(|| v.get("custom_title"))
                    .and_then(Value::as_str)
                {
                    // Last one wins.
                    custom = Some(t.to_string());
                }
            }
            "agent-name" if custom.is_none() => {
                if let Some(t) = v
                    .get("agentName")
                    .or_else(|| v.get("agent_name"))
                    .and_then(Value::as_str)
                {
                    custom = Some(t.to_string());
                }
            }
            "user" if first_user.is_none() && !is_injected(&v) => {
                let content = v.get("message").and_then(|m| m.get("content"));
                first_user = content
                    .and_then(Value::as_str)
                    .into_iter()
                    .chain(
                        content
                            .and_then(Value::as_array)
                            .into_iter()
                            .flatten()
                            .filter(|block| {
                                block.get("type").and_then(Value::as_str) == Some("text")
                            })
                            .filter_map(|block| block.get("text").and_then(Value::as_str)),
                    )
                    // Slash/bash command echoes are not a usable title.
                    .filter(|s| {
                        !split_command_caveat(s)
                            .map_or(*s, |(_, rest)| rest)
                            .trim_start()
                            .starts_with('<')
                    })
                    .flat_map(|s| user_items(s, false))
                    .find_map(|item| match item {
                        AgentItem::UserMessage { text, meta, .. }
                            if !meta.vendor_extensions.contains_key(CONTEXT_KIND_KEY) =>
                        {
                            Some(text.chars().take(80).collect())
                        }
                        _ => None,
                    });
            }
            _ => {}
        }
    }
    (custom.or(first_user), cwd)
}

/// CC marks injected user lines (command caveats, skill bodies, image
/// captions, system reminders) with `isMeta: true` and the post-compaction
/// recap with `isCompactSummary: true`; none is user input.
fn is_injected(v: &Value) -> bool {
    ["isMeta", "isCompactSummary"]
        .iter()
        .any(|k| v.get(*k).and_then(Value::as_bool).unwrap_or(false))
}

fn split_command_caveat(text: &str) -> Option<(&str, &str)> {
    text.trim_start()
        .strip_prefix("<local-command-caveat>")?
        .split_once("</local-command-caveat>")
}

fn user_items(raw: &str, injected: bool) -> Vec<AgentItem> {
    if let Some((caveat, rest)) = split_command_caveat(raw) {
        return context_item("context", caveat)
            .into_iter()
            .chain(user_item(rest.trim(), injected))
            .collect();
    }
    user_item(raw, injected).into_iter().collect()
}

/// Map a CC user line to a neutral item. What the user typed stays a plain
/// `UserMessage` (slash commands as `/name args`, `!` shell as `! cmd`); CLI
/// echoes and injected context carry [`CONTEXT_KIND_KEY`] so clients fold them.
fn user_item(raw: &str, injected: bool) -> Option<AgentItem> {
    let text = raw.trim();
    if text.is_empty() {
        return None;
    }
    if text.starts_with("<task-notification>") {
        let body: Vec<&str> = ["summary", "result"]
            .iter()
            .filter_map(|tag| tag_inner(text, tag))
            .filter(|s| !s.is_empty())
            .collect();
        return context_item("notification", &body.join("\n\n"));
    }
    if injected {
        return context_item("context", text);
    }
    let typed = |text: String| AgentItem::UserMessage {
        text,
        images: Vec::new(),
        origin: None,
        meta: AgentItemMeta::default(),
    };
    // Skill invocations lead with `<command-message>`; prose that merely
    // mentions the tag must stay a plain prompt.
    if ["<command-name>", "<command-message>"]
        .iter()
        .any(|tag| text.starts_with(tag))
    {
        let name = tag_inner(text, "command-name").unwrap_or_default();
        let args = tag_inner(text, "command-args").unwrap_or_default();
        let line = format!("{name} {args}").trim().to_string();
        return (!line.is_empty()).then(|| typed(line));
    }
    if text.starts_with("<bash-input>") {
        return tag_inner(text, "bash-input").map(|cmd| typed(format!("! {cmd}")));
    }
    const STDOUT: [&str; 2] = ["local-command-stdout", "bash-stdout"];
    const STDERR: [&str; 2] = ["local-command-stderr", "bash-stderr"];
    let tags = || STDOUT.iter().chain(&STDERR);
    if tags().any(|tag| text.starts_with(&format!("<{tag}>"))) {
        let inner = |tags: &[&str]| -> Vec<&str> {
            tags.iter()
                .filter_map(|tag| tag_inner(text, tag))
                .filter(|s| !s.is_empty())
                .collect()
        };
        let (out, err) = (inner(&STDOUT), inner(&STDERR));
        let kind = if err.is_empty() { "output" } else { "error" };
        return context_item(kind, &[out, err].concat().join("\n"));
    }
    // hc 代理投递的外部输入保留 CC 收到的包装原文、不带 origin：v10 客户端照常解码，
    // v11 客户端按包装还原来源（`MessageOrigin::unwrap_external`）。
    Some(typed(raw.to_string()))
}

fn context_item(kind: &str, text: &str) -> Option<AgentItem> {
    let text = unwrap_tag(text.trim());
    if text.is_empty() {
        return None;
    }
    let mut meta = AgentItemMeta::default();
    meta.vendor_extensions
        .insert(CONTEXT_KIND_KEY.into(), Value::from(kind));
    Some(AgentItem::UserMessage {
        text: text.into(),
        images: Vec::new(),
        origin: None,
        meta,
    })
}

/// 用户随消息粘贴的 base64 图片挂到本行的用户消息上；只发图片时没有 text
/// block，单独开一轮空文字消息。
/// ponytail: 图片随 history read 内联返回，图多的长会话回复会很大；需要时改成按需取图。
fn attach_images(
    blocks: &[Value],
    injected: bool,
    current: &mut Vec<AgentItem>,
    turns: &mut Vec<HistoryTurn>,
) {
    let images: Vec<ImageAttachment> = blocks
        .iter()
        .filter(|block| block.get("type").and_then(Value::as_str) == Some("image"))
        .filter_map(|block| {
            let source = block.get("source")?;
            (source.get("type").and_then(Value::as_str) == Some("base64")).then_some(())?;
            Some(ImageAttachment {
                media_type: source.get("media_type")?.as_str()?.into(),
                data: source.get("data")?.as_str()?.into(),
            })
        })
        .collect();
    if images.is_empty() || injected {
        return;
    }
    let has_text = blocks
        .iter()
        .any(|block| block.get("type").and_then(Value::as_str) == Some("text"));
    if has_text
        && let Some(AgentItem::UserMessage {
            images: attached,
            meta,
            ..
        }) = current.last_mut()
        && !meta.vendor_extensions.contains_key(CONTEXT_KIND_KEY)
    {
        attached.extend(images);
        return;
    }
    push_user_item(
        AgentItem::UserMessage {
            text: String::new(),
            images,
            origin: None,
            meta: AgentItemMeta::default(),
        },
        current,
        turns,
    );
}

/// Typed input opens a new turn; folded context joins the current one.
fn push_user_item(item: AgentItem, current: &mut Vec<AgentItem>, turns: &mut Vec<HistoryTurn>) {
    let typed = matches!(&item, AgentItem::UserMessage { meta, .. }
        if !meta.vendor_extensions.contains_key(CONTEXT_KIND_KEY));
    if typed && !current.is_empty() {
        turns.push(HistoryTurn {
            items: std::mem::take(current),
        });
    }
    current.push(item);
}

/// `<system-reminder>…</system-reminder>` → its body, so the folded
/// summary line shows content rather than the tag.
fn unwrap_tag(text: &str) -> &str {
    let Some(tag) = text
        .strip_prefix('<')
        .and_then(|rest| rest.split_once('>'))
        .map(|(tag, _)| tag)
        .filter(|tag| {
            !tag.is_empty() && tag.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
    else {
        return text;
    };
    match text[tag.len() + 2..].split_once(&format!("</{tag}>")) {
        Some((inner, "")) => inner.trim(),
        _ => text,
    }
}

fn tag_inner<'a>(text: &'a str, tag: &str) -> Option<&'a str> {
    let start = text.find(&format!("<{tag}>"))? + tag.len() + 2;
    let end = start + text[start..].find(&format!("</{tag}>"))?;
    Some(text[start..end].trim())
}

fn is_memory_agent_session(path: &Path) -> bool {
    if is_memory_agent_project_path(path) {
        return true;
    }
    let Ok(file) = std::fs::File::open(path) else {
        return false;
    };
    let reader = BufReader::new(file);
    let mut bytes_seen = 0usize;
    for line in reader.lines() {
        let Ok(line) = line else {
            break;
        };
        bytes_seen = bytes_seen.saturating_add(line.len());
        if bytes_seen > 64 * 1024 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if v.get("content")
            .and_then(Value::as_str)
            .map(is_memory_agent_prompt)
            .unwrap_or(false)
        {
            return true;
        }
        if v.get("type").and_then(Value::as_str) != Some("user") {
            continue;
        }
        return v
            .get("message")
            .and_then(|m| m.get("content"))
            .and_then(Value::as_str)
            .map(is_memory_agent_prompt)
            .unwrap_or(false);
    }
    false
}

fn is_memory_agent_project_path(path: &Path) -> bool {
    path.parent()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        .map(|name| name.contains("claude-mem-observer-sessions"))
        .unwrap_or(false)
}

fn is_memory_agent_prompt(prompt: &str) -> bool {
    let normalized = prompt.trim_start().to_ascii_lowercase();
    normalized.starts_with("hello memory agent") || normalized.starts_with("you are a claude-mem")
}

/// List history (async wrapper). Spawning is sync-blocking on the
/// filesystem so we run inside `spawn_blocking` to keep tokio runtime
/// responsive even on slow disks.
pub async fn list_history(
    cwd_filter: Option<&Path>,
    limit: Option<usize>,
) -> Result<Vec<HistoryListItem>, ProtocolError> {
    let cwd_owned = cwd_filter.map(PathBuf::from);
    tokio::task::spawn_blocking(move || list_history_from_jsonl(cwd_owned.as_deref(), limit))
        .await
        .map_err(|e| ProtocolError {
            code: "cc-history-task-join".into(),
            message: format!("history task panicked: {e}"),
            diagnostic_ref: None,
        })?
}

// ── jsonl → HistoryReadResponse ─────────────────────────────────────────────

/// Parse one session's jsonl content into a `HistoryReadResponse`.
///
/// Grouping rule: every `type=user` line opens a new `HistoryTurn`;
/// assistant content blocks and tool_result blocks (echoed on `user`
/// lines that carry a `tool_result`) accumulate into the open turn.
pub fn parse_session_jsonl(
    content: &str,
    thread_id: ThreadId,
) -> Result<HistoryReadResponse, ProtocolError> {
    let mut turns: Vec<HistoryTurn> = Vec::new();
    let mut current: Vec<AgentItem> = Vec::new();
    let mut in_flight: HashMap<String, (String, Value)> = HashMap::new();

    let flush = |current: &mut Vec<AgentItem>, turns: &mut Vec<HistoryTurn>| {
        if !current.is_empty() {
            turns.push(HistoryTurn {
                items: std::mem::take(current),
            });
        }
    };

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let v: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let line_kind = v.get("type").and_then(Value::as_str).unwrap_or("");
        match line_kind {
            "user" => {
                // Two sub-shapes:
                //   1) plain user prompt: message.content is a string
                //      → open a new turn with UserMessage
                //   2) tool_result echo: message.content is an array
                //      with `type:"tool_result"` blocks → fold into
                //      the current turn (don't open a new one)
                let content_val = v.get("message").and_then(|m| m.get("content"));
                let injected = is_injected(&v);
                if let Some(text) = content_val.and_then(Value::as_str) {
                    for item in user_items(text, injected) {
                        push_user_item(item, &mut current, &mut turns);
                    }
                } else if let Some(arr) = content_val.and_then(Value::as_array) {
                    for block in arr {
                        if block.get("type").and_then(Value::as_str) == Some("tool_result") {
                            let id = block
                                .get("tool_use_id")
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            let is_error = block
                                .get("is_error")
                                .and_then(Value::as_bool)
                                .unwrap_or(false);
                            let text = extract_tool_result_text(block);
                            if let Some((name, input)) = in_flight.remove(id) {
                                current.push(tool_result_to_agent_item(
                                    id, &name, &input, is_error, &text,
                                ));
                            } else {
                                current.push(AgentItem::Raw {
                                    raw_kind: "user.tool_result_orphan".into(),
                                    raw_payload: serde_json::to_string(block).unwrap_or_default(),
                                    meta: AgentItemMeta::default(),
                                });
                            }
                        } else if block.get("type").and_then(Value::as_str) == Some("text") {
                            // Plain user prompt that arrived as a block array.
                            if let Some(text) = block.get("text").and_then(Value::as_str) {
                                for item in user_items(text, injected) {
                                    push_user_item(item, &mut current, &mut turns);
                                }
                            }
                        }
                    }
                    attach_images(arr, injected, &mut current, &mut turns);
                }
            }
            "assistant" => {
                let blocks = v
                    .get("message")
                    .and_then(|m| m.get("content"))
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                for block in &blocks {
                    let bk = block.get("type").and_then(Value::as_str).unwrap_or("");
                    match bk {
                        "text" => {
                            if let Some(t) = block.get("text").and_then(Value::as_str) {
                                if !t.is_empty() {
                                    current.push(AgentItem::AssistantMessage {
                                        text: t.to_string(),
                                        meta: AgentItemMeta::default(),
                                    });
                                }
                            }
                        }
                        "thinking" => {
                            if let Some(t) = block
                                .get("thinking")
                                .or_else(|| block.get("text"))
                                .and_then(Value::as_str)
                            {
                                if !t.is_empty() {
                                    current.push(AgentItem::Reasoning {
                                        text: t.to_string(),
                                        meta: AgentItemMeta::default(),
                                    });
                                }
                            }
                        }
                        "tool_use" | "server_tool_use" => {
                            if let (Some(id), Some(name)) = (
                                block.get("id").and_then(Value::as_str),
                                block.get("name").and_then(Value::as_str),
                            ) {
                                let input = block.get("input").cloned().unwrap_or(Value::Null);
                                in_flight.insert(id.to_string(), (name.to_string(), input.clone()));
                                current.push(tool_use_to_agent_item(id, name, &input));
                            }
                        }
                        kind if kind.ends_with("_tool_result") => {
                            let id = block
                                .get("tool_use_id")
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            if let Some((name, input)) = in_flight.remove(id) {
                                let (is_error, text) = server_tool_result(block);
                                current.push(tool_result_to_agent_item(
                                    id, &name, &input, is_error, &text,
                                ));
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {
                // attachments, hook events, mode-changes, etc. — not
                // surfaced in the v0.2 history reader.
            }
        }
    }
    flush(&mut current, &mut turns);

    Ok(HistoryReadResponse {
        thread_id,
        agent_kind: AgentKind::ClaudeCode,
        turns,
    })
}

/// Map a `tool_use` block onto an `AgentItem` (Shell / Diff /
/// ToolCall depending on the tool name). Mirrors translator logic but
/// without mutable state.
fn tool_use_to_agent_item(tool_use_id: &str, name: &str, input: &Value) -> AgentItem {
    match name {
        "Bash" => {
            let command = input
                .get("command")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            AgentItem::Shell {
                command,
                status: ShellStatus::Running,
                exit_code: None,
                duration_ms: None,
                meta: tool_meta(tool_use_id, name),
            }
        }
        "Edit" | "Write" | "MultiEdit" => AgentItem::Diff {
            files: diff_files_from_tool_use(name, input),
            meta: tool_meta(tool_use_id, name),
        },
        _ => {
            let mut meta = tool_meta(tool_use_id, name);
            meta.vendor_extensions
                .insert("status".into(), serde_json::json!("inProgress"));
            AgentItem::ToolCall {
                name: name.to_string(),
                args: input.clone(),
                result: None,
                meta,
            }
        }
    }
}

/// Build a finalized AgentItem from a tool_result given the matching
/// original tool_use's name + input.
fn tool_result_to_agent_item(
    tool_use_id: &str,
    name: &str,
    input: &Value,
    is_error: bool,
    result_text: &str,
) -> AgentItem {
    match name {
        "Bash" => {
            let command = input
                .get("command")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            AgentItem::Shell {
                command,
                status: if is_error {
                    ShellStatus::Failed
                } else {
                    ShellStatus::Completed
                },
                exit_code: Some(if is_error { 1 } else { 0 }),
                duration_ms: None,
                meta: tool_meta(tool_use_id, name),
            }
        }
        "Edit" | "Write" | "MultiEdit" => AgentItem::Diff {
            files: diff_files_from_tool_use(name, input),
            meta: tool_meta(tool_use_id, name),
        },
        _ => {
            let mut meta = tool_meta(tool_use_id, name);
            meta.vendor_extensions.insert(
                "status".into(),
                serde_json::json!(if is_error { "failed" } else { "completed" }),
            );
            if is_error {
                meta.vendor_extensions
                    .insert("isError".into(), serde_json::json!(true));
            }
            AgentItem::ToolCall {
                name: name.to_string(),
                args: input.clone(),
                result: Some(serde_json::json!(result_text)),
                meta,
            }
        }
    }
}

fn tool_meta(tool_use_id: &str, tool_name: &str) -> AgentItemMeta {
    let mut meta = AgentItemMeta::default();
    meta.vendor_extensions
        .insert("toolUseId".into(), serde_json::json!(tool_use_id));
    if is_collaboration_tool_name(tool_name) {
        meta.vendor_extensions
            .insert("activityKind".into(), serde_json::json!("collaboration"));
    }
    meta
}

fn diff_files_from_tool_use(tool_name: &str, input: &Value) -> Vec<DiffFile> {
    match tool_name {
        "Write" => {
            let path = input.get("file_path").and_then(Value::as_str).unwrap_or("");
            let content = input.get("content").and_then(Value::as_str).unwrap_or("");
            vec![DiffFile {
                path: PathBuf::from(path),
                status: DiffStatus::Added,
                patch: Some(content.to_string()),
            }]
        }
        "Edit" => {
            let path = input.get("file_path").and_then(Value::as_str).unwrap_or("");
            let old = input
                .get("old_string")
                .and_then(Value::as_str)
                .unwrap_or("");
            let new = input
                .get("new_string")
                .and_then(Value::as_str)
                .unwrap_or("");
            vec![DiffFile {
                path: PathBuf::from(path),
                status: DiffStatus::Modified,
                patch: Some(synth_patch(old, new)),
            }]
        }
        "MultiEdit" => {
            let path = input.get("file_path").and_then(Value::as_str).unwrap_or("");
            let edits = input
                .get("edits")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let mut patch = String::new();
            for e in &edits {
                let old = e.get("old_string").and_then(Value::as_str).unwrap_or("");
                let new = e.get("new_string").and_then(Value::as_str).unwrap_or("");
                patch.push_str(&synth_patch(old, new));
                patch.push('\n');
            }
            vec![DiffFile {
                path: PathBuf::from(path),
                status: DiffStatus::Modified,
                patch: Some(patch),
            }]
        }
        _ => Vec::new(),
    }
}

fn synth_patch(old: &str, new: &str) -> String {
    let mut out = String::new();
    for line in old.lines() {
        out.push('-');
        out.push_str(line);
        out.push('\n');
    }
    for line in new.lines() {
        out.push('+');
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn extract_tool_result_text(block: &Value) -> String {
    let c = block.get("content");
    if let Some(s) = c.and_then(Value::as_str) {
        return s.to_string();
    }
    if let Some(arr) = c.and_then(Value::as_array) {
        return arr
            .iter()
            .filter_map(|el| {
                if el.get("type").and_then(Value::as_str) == Some("text") {
                    el.get("text").and_then(Value::as_str)
                } else {
                    None
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
    }
    String::new()
}

// ── Public async API ────────────────────────────────────────────────────────

const VENDOR_STDERR_WITHHELD_NOTE: &str =
    "vendor stderr content withheld by the vendor-token boundary";

struct VendorCommandFailureCodes {
    spawn: &'static str,
    wait: &'static str,
    status: &'static str,
}

/// Owns one vendor CLI process while an async history mutation is in flight.
///
/// The hub may cancel the surrounding future at its history deadline. Tokio's
/// default `Child` drop behavior leaves the process running, so every command
/// gets its own process group and this guard synchronously SIGKILLs that group
/// when cancellation drops the future. `kill_on_drop` remains the portable
/// direct-child fallback.
struct CancelSafeVendorChild {
    child: Option<Child>,
}

impl CancelSafeVendorChild {
    fn spawn(command: &mut Command) -> std::io::Result<Self> {
        command.kill_on_drop(true);
        #[cfg(unix)]
        command.process_group(0);
        crate::process::spawn(command).map(|child| Self { child: Some(child) })
    }

    async fn wait(mut self) -> std::io::Result<ExitStatus> {
        let status = self
            .child
            .as_mut()
            .expect("cancel-safe vendor child exists until wait completes")
            .wait()
            .await?;
        #[cfg(windows)]
        self.child
            .as_mut()
            .expect("vendor child exists until cleanup completes")
            .terminate_tree_and_wait(std::time::Duration::from_secs(2))
            .await?;
        // The child has been reaped; disarm cancellation cleanup so a recycled
        // pid can never be targeted after a successful wait.
        self.child.take();
        Ok(status)
    }
}

impl Drop for CancelSafeVendorChild {
    fn drop(&mut self) {
        let Some(child) = &mut self.child else {
            return;
        };
        #[cfg(unix)]
        if let Some(pid) = child.id().and_then(|pid| i32::try_from(pid).ok()) {
            unsafe {
                cc_history_kill(-pid, SIGKILL);
            }
        }
        let _ = child.start_kill();
    }
}

/// Run a history mutation without ever retaining vendor stdout/stderr bytes.
/// Failure details stay bounded to our own operation label, exit status and
/// structured failure code.
async fn run_vendor_command(
    mut command: Command,
    operation: &str,
    codes: VendorCommandFailureCodes,
) -> Result<(), ProtocolError> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let child = CancelSafeVendorChild::spawn(&mut command).map_err(|error| ProtocolError {
        code: codes.spawn.into(),
        message: format!("spawn {operation}: {error}"),
        diagnostic_ref: None,
    })?;
    let status = child.wait().await.map_err(|error| ProtocolError {
        code: codes.wait.into(),
        message: format!("wait for {operation}: {error}"),
        diagnostic_ref: None,
    })?;
    if !status.success() {
        return Err(ProtocolError {
            code: codes.status.into(),
            message: format!("{operation} exited with {status}; {VENDOR_STDERR_WITHHELD_NOTE}"),
            diagnostic_ref: None,
        });
    }
    Ok(())
}

#[cfg(unix)]
const SIGKILL: i32 = 9;
#[cfg(unix)]
unsafe extern "C" {
    #[link_name = "kill"]
    fn cc_history_kill(pid: i32, sig: i32) -> i32;
}

/// Read a session's transcript. Looks up the jsonl file by scanning
/// all project dirs for `<thread_id>.jsonl` (the cwd is encoded into
/// the dir name and is not knowable up front for read requests).
pub async fn read_history(thread_id: &ThreadId) -> Result<HistoryReadResponse, ProtocolError> {
    let tid = thread_id.clone();
    tokio::task::spawn_blocking(move || -> Result<HistoryReadResponse, ProtocolError> {
        let root = claude_projects_root().ok_or_else(|| ProtocolError {
            code: "cc-history-no-home".into(),
            message: "user home unavailable; cannot resolve ~/.claude/projects".into(),
            diagnostic_ref: None,
        })?;
        let rd = std::fs::read_dir(&root).map_err(|e| ProtocolError {
            code: "cc-history-projects-read".into(),
            message: format!("read {}: {e}", root.display()),
            diagnostic_ref: None,
        })?;
        for entry in rd.flatten() {
            let dir = entry.path();
            if !dir.is_dir() {
                continue;
            }
            let candidate = dir.join(format!("{}.jsonl", tid.0));
            if candidate.is_file() {
                let content = std::fs::read_to_string(&candidate).map_err(|e| ProtocolError {
                    code: "cc-history-read".into(),
                    message: format!("read {}: {e}", candidate.display()),
                    diagnostic_ref: None,
                })?;
                return parse_session_jsonl(&content, tid.clone());
            }
        }
        Err(ProtocolError {
            code: "cc-history-not-found".into(),
            message: format!("session {} not found in ~/.claude/projects", tid.0),
            diagnostic_ref: None,
        })
    })
    .await
    .map_err(|e| ProtocolError {
        code: "cc-history-task-join".into(),
        message: format!("read task panicked: {e}"),
        diagnostic_ref: None,
    })?
}

/// Archive a session. CC's `claude rm <id>` only handles background
/// agents — for regular `--print` sessions there is no native archive,
/// so we **invoke `claude rm` best-effort** and propagate its exit
/// status as a structured error if it fails. The hub layer decides
/// whether to fall back to a UI-side "hidden" flag (out of N8 scope —
/// not allowed).
pub async fn archive(thread_id: &ThreadId) -> Result<(), ProtocolError> {
    // CC's `claude rm` looks up the session by ID within the current cwd.
    // We must run it from the session's ORIGINAL cwd, discovered via list_history.
    let cwd = find_session_cwd(thread_id).await?;
    run_claude_in(&["rm", &thread_id.0], &cwd).await
}

/// Look up the original cwd for a session by scanning history. Returns
/// error if not found.
async fn find_session_cwd(thread_id: &ThreadId) -> Result<PathBuf, ProtocolError> {
    let items = list_history(None, Some(agentdeck_protocol::MAX_HISTORY_LIST_LIMIT)).await?;
    items
        .into_iter()
        .find(|i| i.thread_id == *thread_id)
        .map(|i| i.cwd)
        .filter(|cwd| !cwd.as_os_str().is_empty())
        .ok_or_else(|| ProtocolError {
            code: "cc-session-not-found".into(),
            message: format!(
                "session {} or its original cwd not found in history",
                thread_id.0
            ),
            diagnostic_ref: None,
        })
}

/// Rename a session via `claude --print --resume <id> -n <name>
/// --output-format stream-json --input-format stream-json` with stdin
/// closed (empty input). Verified live (CC 2.1.191): exits cleanly,
/// writes `{"type":"custom-title","customTitle":"<name>"}` to the
/// jsonl tail. Subsequent `list_history` scans pick the title up.
pub async fn rename(thread_id: &ThreadId, title: &str) -> Result<(), ProtocolError> {
    // CC `--resume` looks up the session by ID within the current cwd. We
    // must run rename from the session's original cwd, discovered via
    // list_history. Without this the CC binary reports
    // "No conversation found with session ID: <id>".
    let session_cwd = find_session_cwd(thread_id).await?;
    let mut command = Command::new(crate::platform::executable("claude"));
    command
        .current_dir(&session_cwd)
        .arg("--print")
        .arg("--resume")
        .arg(&thread_id.0)
        .arg("-n")
        .arg(title)
        .arg("--output-format")
        .arg("stream-json")
        .arg("--input-format")
        .arg("stream-json")
        .arg("--verbose");
    // A null stdin delivers EOF immediately, matching the previously verified
    // closed-pipe behavior without retaining a pipe across cancellation.
    run_vendor_command(
        command,
        "claude --resume --name",
        VendorCommandFailureCodes {
            spawn: "cc-rename-spawn",
            wait: "cc-rename-wait",
            status: "cc-rename-status",
        },
    )
    .await
}

/// Generic wrapper for fire-and-forget `claude <args>` invocations used by
/// archive. Vendor output is discarded at the process boundary.
async fn run_claude_in(args: &[&str], cwd: &std::path::Path) -> Result<(), ProtocolError> {
    let mut command = Command::new(crate::platform::executable("claude"));
    command.current_dir(cwd);
    for a in args {
        command.arg(a);
    }
    run_vendor_command(
        command,
        "claude history mutation",
        VendorCommandFailureCodes {
            spawn: "cc-archive-spawn",
            wait: "cc-archive-wait",
            status: "cc-archive-status",
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn cancelled_vendor_command_kills_its_process_group() {
        let dir = tempdir_unique();
        let marker = dir.join("late-side-effect");
        let ready = dir.join("helper-ready");
        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg(
                r#"(sleep 30; printf late > "$1") & helper=$!; printf '%s' "$helper" > "$2"; wait"#,
            )
            .arg("cancel-safe-vendor-test")
            .arg(&marker)
            .arg(&ready);

        let task = tokio::spawn(run_vendor_command(
            command,
            "cancel-safe vendor test",
            VendorCommandFailureCodes {
                spawn: "test-vendor-spawn",
                wait: "test-vendor-wait",
                status: "test-vendor-status",
            },
        ));
        let helper_started = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while !ready.is_file() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .is_ok();

        task.abort();
        let cancellation = task
            .await
            .expect_err("history future cancellation must abort the command waiter");
        assert!(cancellation.is_cancelled());
        assert!(
            helper_started,
            "vendor helper must start before cancellation"
        );

        tokio::time::sleep(std::time::Duration::from_millis(700)).await;
        assert!(
            !marker.exists(),
            "a process-group descendant survived cancellation and performed a late side effect"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn vendor_status_error_withholds_stderr_contents() {
        let secret = "sk-vendor-secret-must-not-cross-k9";
        let mut command = Command::new("/bin/sh");
        command
            .arg("-c")
            .arg(format!("printf '%s' '{secret}' >&2; exit 7"));

        let error = run_vendor_command(
            command,
            "failing vendor test",
            VendorCommandFailureCodes {
                spawn: "test-vendor-spawn",
                wait: "test-vendor-wait",
                status: "test-vendor-status",
            },
        )
        .await
        .expect_err("non-zero vendor exit must fail");

        assert_eq!(error.code, "test-vendor-status");
        assert!(error.message.contains(VENDOR_STDERR_WITHHELD_NOTE));
        assert!(!error.message.contains(secret));
    }

    #[test]
    fn encode_cwd_round_trip_unix_path() {
        let p = Path::new("/Users/jassy/Documents/glm/AgentDeck");
        assert_eq!(encode_cwd(p), "-Users-jassy-Documents-glm-AgentDeck");
    }

    #[test]
    fn decode_cwd_recovers_a_plausible_path() {
        let d = decode_cwd("-Users-jassy-Documents-glm-AgentDeck");
        assert_eq!(d, PathBuf::from("/Users/jassy/Documents/glm/AgentDeck"));
    }

    #[test]
    fn parse_agents_json_real_shape_extracts_sessionid_and_name() {
        // Truncated real `claude agents --json` payload (CC 2.1.191).
        let raw = r#"[
          {"id":"31472303","cwd":"/private/tmp/claude-bg","kind":"background",
           "startedAt":1782398046433,
           "sessionId":"31472303-b986-42f3-9e63-71a1fa9605c6",
           "name":"write hello to /tmp/claude-bg/note.txt then wait 30 seconds",
           "state":"stopped"},
          {"pid":7088,"cwd":"/Users/jassy/Documents/glm/AgentDeck","kind":"interactive",
           "startedAt":1782791596105,
           "sessionId":"590b6337-73da-4285-836e-87071ac305db","status":"busy"}
        ]"#;
        let items = parse_agents_json_array(raw).expect("parse ok");
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].thread_id.0, "31472303-b986-42f3-9e63-71a1fa9605c6");
        assert_eq!(items[0].cwd, PathBuf::from("/private/tmp/claude-bg"));
        assert!(
            items[0]
                .title
                .as_deref()
                .unwrap_or("")
                .starts_with("write hello")
        );
        assert_eq!(items[0].agent_kind, AgentKind::ClaudeCode);
        assert_eq!(items[0].last_active_ms, 1782398046433);
        assert!(items[1].title.is_none());
    }

    #[test]
    fn parse_agents_json_rows_without_sessionid_dropped() {
        let raw = r#"[{"cwd":"/x","kind":"background"}]"#;
        let items = parse_agents_json_array(raw).expect("parse ok");
        assert!(items.is_empty(), "row without sessionId must be dropped");
    }

    #[test]
    fn parse_agents_json_malformed_returns_structured_error() {
        let err = parse_agents_json_array("not json").unwrap_err();
        assert_eq!(err.code, "cc-history-parse");
    }

    #[test]
    fn parse_session_jsonl_image_prompts_keep_text_and_open_turns() {
        let content = r#"
{"type":"user","message":{"role":"user","content":[{"type":"text","text":"看图"},{"type":"image","source":{"type":"base64","media_type":"image/png","data":"AAAA"}}]}}
{"type":"assistant","message":{"role":"assistant","content":[{"type":"text","text":"一只猫"}]}}
{"type":"user","message":{"role":"user","content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":"AAAA"}}]}}
{"type":"assistant","message":{"role":"assistant","content":[{"type":"text","text":"一只狗"}]}}
"#;
        let resp = parse_session_jsonl(content, ThreadId("abc".into())).unwrap();
        let users: Vec<_> = resp
            .turns
            .iter()
            .map(|turn| match &turn.items[0] {
                AgentItem::UserMessage { text, images, .. } => (text.as_str(), images.len()),
                other => panic!("turn must start with the prompt, got {other:?}"),
            })
            .collect();
        assert_eq!(users, [("看图", 1), ("", 1)]);
    }

    #[test]
    fn parse_session_jsonl_user_then_assistant_groups_into_one_turn() {
        let content = r#"
{"type":"user","message":{"role":"user","content":"hello"},"sessionId":"abc"}
{"type":"assistant","message":{"role":"assistant","content":[{"type":"text","text":"world"}]},"sessionId":"abc"}
"#;
        let resp = parse_session_jsonl(content, ThreadId("abc".into())).unwrap();
        assert_eq!(resp.turns.len(), 1);
        assert_eq!(resp.turns[0].items.len(), 2);
        assert!(matches!(
            resp.turns[0].items[0],
            AgentItem::UserMessage { .. }
        ));
        assert!(matches!(
            resp.turns[0].items[1],
            AgentItem::AssistantMessage { .. }
        ));
    }

    #[test]
    fn parse_session_jsonl_bash_tool_use_and_result_emit_shell_pair() {
        let content = r#"
{"type":"user","message":{"role":"user","content":"run ls"}}
{"type":"assistant","message":{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"Bash","input":{"command":"ls"}}]}}
{"type":"user","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"a\nb","is_error":false}]}}
"#;
        let resp = parse_session_jsonl(content, ThreadId("x".into())).unwrap();
        assert_eq!(resp.turns.len(), 1);
        let items = &resp.turns[0].items;
        assert!(matches!(items[0], AgentItem::UserMessage { .. }));
        match &items[1] {
            AgentItem::Shell {
                command,
                status,
                meta,
                ..
            } => {
                assert_eq!(command, "ls");
                assert!(matches!(status, ShellStatus::Running));
                assert_eq!(meta.vendor_extensions["toolUseId"], "t1");
            }
            other => panic!("expected Shell tool_use, got {other:?}"),
        }
        match &items[2] {
            AgentItem::Shell {
                command,
                status,
                exit_code,
                meta,
                ..
            } => {
                assert_eq!(command, "ls");
                assert!(matches!(status, ShellStatus::Completed));
                assert_eq!(*exit_code, Some(0));
                assert_eq!(meta.vendor_extensions["toolUseId"], "t1");
            }
            other => panic!("expected Shell tool_result, got {other:?}"),
        }
    }

    #[test]
    fn parse_session_jsonl_pairs_server_tool_use_with_its_result() {
        let content = r#"
{"type":"user","message":{"role":"user","content":"ask"}}
{"type":"assistant","message":{"id":"m1","role":"assistant","content":[{"type":"server_tool_use","id":"srvtoolu_1","name":"advisor","input":{}}]}}
{"type":"assistant","message":{"id":"m1","role":"assistant","content":[{"type":"advisor_tool_result","tool_use_id":"srvtoolu_1","content":{"type":"advisor_tool_result_error","error_code":"unavailable"}}]}}
"#;
        let resp = parse_session_jsonl(content, ThreadId("x".into())).unwrap();
        let items = &resp.turns[0].items;
        assert_eq!(items.len(), 3);
        match &items[2] {
            AgentItem::ToolCall {
                name, result, meta, ..
            } => {
                assert_eq!(name, "advisor");
                assert_eq!(result, &Some(serde_json::json!("unavailable")));
                assert_eq!(meta.vendor_extensions["toolUseId"], "srvtoolu_1");
                assert_eq!(meta.vendor_extensions["status"], "failed");
            }
            other => panic!("expected failed advisor ToolCall, got {other:?}"),
        }
    }

    #[test]
    fn parse_session_jsonl_generic_tool_snapshots_share_tool_use_id() {
        let content = r#"
{"type":"user","message":{"role":"user","content":"read it"}}
{"type":"assistant","message":{"role":"assistant","content":[{"type":"tool_use","id":"read-1","name":"Read","input":{"file_path":"/tmp/a"}}]}}
{"type":"user","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"read-1","content":"done","is_error":false}]}}
"#;
        let resp = parse_session_jsonl(content, ThreadId("x".into())).unwrap();
        let items = &resp.turns[0].items;
        assert_eq!(items.len(), 3);

        match &items[1] {
            AgentItem::ToolCall { result, meta, .. } => {
                assert!(result.is_none());
                assert_eq!(meta.vendor_extensions["toolUseId"], "read-1");
                assert_eq!(meta.vendor_extensions["status"], "inProgress");
                assert!(!meta.vendor_extensions.contains_key("activityKind"));
            }
            other => panic!("expected in-progress ToolCall, got {other:?}"),
        }
        match &items[2] {
            AgentItem::ToolCall { result, meta, .. } => {
                assert_eq!(result, &Some(serde_json::json!("done")));
                assert_eq!(meta.vendor_extensions["toolUseId"], "read-1");
                assert_eq!(meta.vendor_extensions["status"], "completed");
                assert!(!meta.vendor_extensions.contains_key("activityKind"));
            }
            other => panic!("expected completed ToolCall, got {other:?}"),
        }
    }

    #[test]
    fn parse_session_jsonl_collaboration_tool_keeps_neutral_marker() {
        let content = r#"
{"type":"user","message":{"role":"user","content":"delegate it"}}
{"type":"assistant","message":{"role":"assistant","content":[{"type":"tool_use","id":"agent-1","name":"Agent","input":{"description":"review","subagent_type":"Explore","prompt":"inspect UI"}}]}}
{"type":"user","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"agent-1","content":"done","is_error":false}]}}
"#;
        let resp = parse_session_jsonl(content, ThreadId("x".into())).unwrap();
        let items = &resp.turns[0].items;
        assert_eq!(items.len(), 3);

        for item in &items[1..] {
            match item {
                AgentItem::ToolCall { meta, .. } => {
                    assert_eq!(meta.vendor_extensions["toolUseId"], "agent-1");
                    assert_eq!(meta.vendor_extensions["activityKind"], "collaboration");
                }
                other => panic!("expected collaboration ToolCall, got {other:?}"),
            }
        }
    }

    #[test]
    fn generic_tool_result_preserves_failure_metadata() {
        let item = tool_result_to_agent_item(
            "tool-use-1",
            "Read",
            &serde_json::json!({ "file_path": "/tmp/missing" }),
            true,
            "file not found",
        );

        match item {
            AgentItem::ToolCall { result, meta, .. } => {
                assert_eq!(result, Some(serde_json::json!("file not found")));
                assert_eq!(meta.vendor_extensions["toolUseId"], "tool-use-1");
                assert_eq!(
                    meta.vendor_extensions["status"],
                    serde_json::json!("failed")
                );
                assert_eq!(meta.vendor_extensions["isError"], serde_json::json!(true));
            }
            other => panic!("expected ToolCall failure, got {other:?}"),
        }
    }

    #[test]
    fn parse_session_jsonl_two_user_messages_yield_two_turns() {
        let content = r#"
{"type":"user","message":{"role":"user","content":"q1"}}
{"type":"assistant","message":{"role":"assistant","content":[{"type":"text","text":"a1"}]}}
{"type":"user","message":{"role":"user","content":"q2"}}
{"type":"assistant","message":{"role":"assistant","content":[{"type":"text","text":"a2"}]}}
"#;
        let resp = parse_session_jsonl(content, ThreadId("x".into())).unwrap();
        assert_eq!(resp.turns.len(), 2);
        assert_eq!(resp.turns[0].items.len(), 2);
        assert_eq!(resp.turns[1].items.len(), 2);
    }

    #[test]
    fn parse_session_jsonl_folds_cli_context_and_keeps_typed_commands() {
        let jsonl = r#"{"type":"user","isMeta":true,"message":{"role":"user","content":"<local-command-caveat>Caveat: x</local-command-caveat>"}}
{"type":"user","message":{"role":"user","content":"<command-name>/model</command-name>\n<command-message>model</command-message>\n<command-args>opus</command-args>"}}
{"type":"user","message":{"role":"user","content":"<local-command-stdout>Set model</local-command-stdout>"}}
{"type":"user","message":{"role":"user","content":"<local-command-stdout></local-command-stdout>"}}
{"type":"user","message":{"role":"user","content":"<bash-input>ls</bash-input>"}}
{"type":"user","message":{"role":"user","content":"<bash-stdout>a</bash-stdout><bash-stderr>boom</bash-stderr>"}}
{"type":"user","isMeta":true,"message":{"role":"user","content":"<task-notification>\n<status>completed</status>\n<summary>Agent done</summary>\n</task-notification>"}}
{"type":"user","isMeta":true,"message":{"role":"user","content":"<system-reminder>\nnote\n</system-reminder>"}}
{"type":"user","isCompactSummary":true,"message":{"role":"user","content":"This session is being continued"}}
{"type":"user","message":{"role":"user","content":"why does <command-name> leak"}}
{"type":"user","message":{"role":"user","content":"real question"}}
"#;
        let resp = parse_session_jsonl(jsonl, ThreadId("abc".into())).unwrap();
        let items: Vec<_> = resp
            .turns
            .iter()
            .map(|t| {
                t.items
                    .iter()
                    .map(|i| match i {
                        AgentItem::UserMessage { text, meta, .. } => {
                            match meta.vendor_extensions.get(CONTEXT_KIND_KEY) {
                                Some(kind) => format!("[{}] {text}", kind.as_str().unwrap()),
                                None => text.clone(),
                            }
                        }
                        other => panic!("unexpected {other:?}"),
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        assert_eq!(
            items,
            [
                vec!["[context] Caveat: x"],
                vec!["/model opus", "[output] Set model"],
                vec![
                    "! ls",
                    "[error] a\nboom",
                    "[notification] Agent done",
                    "[context] note",
                    "[context] This session is being continued",
                ],
                vec!["why does <command-name> leak"],
                vec!["real question"],
            ]
        );

        let dir = tempdir_unique();
        let path = dir.join("s.jsonl");
        std::fs::write(&path, jsonl).unwrap();
        assert_eq!(
            scan_session(&path).0.as_deref(),
            Some("why does <command-name> leak")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mixed_caveat_keeps_context_user_text_and_title() {
        let raw = "<local-command-caveat>Caveat: x</local-command-caveat>\n\n请继续处理剩下的问题";
        for content in [
            serde_json::json!(raw),
            serde_json::json!([{ "type": "text", "text": raw }]),
        ] {
            let jsonl = serde_json::json!({
                "type": "user",
                "message": { "role": "user", "content": content },
            })
            .to_string();
            let response = parse_session_jsonl(&jsonl, ThreadId("mixed".into())).unwrap();
            let items: Vec<_> = response.turns.iter().flat_map(|turn| &turn.items).collect();
            assert_eq!(items.len(), 2, "caveat 和真实正文都必须保留");
            assert!(matches!(items[0], AgentItem::UserMessage { text, meta, .. }
                if text == "Caveat: x" && meta.vendor_extensions[CONTEXT_KIND_KEY] == "context"));
            assert!(matches!(items[1], AgentItem::UserMessage { text, meta, .. }
                if text == "请继续处理剩下的问题" && !meta.vendor_extensions.contains_key(CONTEXT_KIND_KEY)));

            let dir = tempdir_unique();
            let path = dir.join("mixed.jsonl");
            std::fs::write(&path, jsonl).unwrap();
            assert_eq!(
                scan_session(&path).0.as_deref(),
                Some("请继续处理剩下的问题")
            );
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn hc_delivered_messages_replay_verbatim_without_origin() {
        use agentdeck_protocol::{MessageOrigin, MessageOriginKind};
        let wrapped = crate::runtime::hc_bridge::agent_prompt(
            &MessageOrigin {
                kind: MessageOriginKind::Agent,
                address: Some("t4".into()),
                name: Some("ext".into()),
            },
            "  do it",
        );
        // 包装原文 + 历史里粘贴的 hc 信封 + 裸文本：都原样回放、不带 origin，
        // 序列化后没有 `origin` 字段（v10 客户端的 deny_unknown_fields 能解码）。
        for raw in [
            wrapped.as_str(),
            r#"<hc from="t4 ext">pasted by the user</hc>"#,
            "plain",
        ] {
            let item = user_item(raw, false).unwrap();
            let AgentItem::UserMessage { text, origin, .. } = &item else {
                panic!("{item:?}");
            };
            assert_eq!((text.as_str(), origin), (raw, &None));
            assert!(serde_json::to_value(&item).unwrap().get("origin").is_none());
        }
        // v11 客户端从包装原文还原来源与正文。
        let (origin, body) = MessageOrigin::unwrap_external(&wrapped).unwrap();
        assert_eq!((origin.address.as_deref(), body), (Some("t4"), "  do it"));
    }

    #[test]
    fn folded_context_and_command_output_preserve_sibling_tags() {
        let siblings =
            "<system-reminder>first</system-reminder>\n<system-reminder>second</system-reminder>";
        for (raw, injected, kind) in [
            (siblings.to_string(), true, "context"),
            (
                format!("<local-command-stdout>{siblings}</local-command-stdout>"),
                false,
                "output",
            ),
        ] {
            assert!(
                matches!(user_item(&raw, injected), Some(AgentItem::UserMessage { text, meta, .. })
                if text == siblings && meta.vendor_extensions[CONTEXT_KIND_KEY] == kind)
            );
        }
        assert_eq!(
            unwrap_tag("<system-reminder> note </system-reminder>"),
            "note"
        );
        let nested =
            "<system-reminder>first<system-reminder>second</system-reminder>end</system-reminder>";
        assert_eq!(unwrap_tag(nested), nested);
    }

    #[test]
    fn parse_session_jsonl_skips_attachments_and_modes() {
        let content = r#"
{"type":"queue-operation","operation":"enqueue"}
{"type":"mode","mode":"normal"}
{"type":"permission-mode","permissionMode":"default"}
{"type":"user","message":{"role":"user","content":"hi"}}
"#;
        let resp = parse_session_jsonl(content, ThreadId("x".into())).unwrap();
        // Only the user line opens a turn.
        assert_eq!(resp.turns.len(), 1);
        assert_eq!(resp.turns[0].items.len(), 1);
    }

    #[test]
    fn scan_title_prefers_custom_title_line() {
        let dir = tempdir_unique();
        let path = dir.join("sess.jsonl");
        std::fs::write(
            &path,
            r#"{"type":"user","message":{"role":"user","content":"first prompt here"}}
{"type":"custom-title","customTitle":"My Renamed Session"}
"#,
        )
        .unwrap();
        let (title, _) = scan_session(&path);
        assert_eq!(title.as_deref(), Some("My Renamed Session"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_session_reads_the_recorded_cwd_instead_of_the_lossy_dirname() {
        let home = tempdir_unique();
        let root = home.join(".claude").join("projects");
        let real_cwd = Path::new("/tmp/agent-deck/my.app");
        let project = root.join(encode_cwd(real_cwd));
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(
            project.join("aaaaaaaa-0000-0000-0000-000000000001.jsonl"),
            r#"{"type":"mode","mode":"normal"}
{"type":"user","cwd":"/tmp/agent-deck/my.app","message":{"role":"user","content":"hi"}}
"#,
        )
        .unwrap();
        let items = list_history_from_jsonl_root(&root, None, 10).unwrap();
        assert_eq!(items[0].cwd, real_cwd);
        assert_ne!(decode_cwd(&encode_cwd(real_cwd)), real_cwd);
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn scan_title_falls_back_to_first_user_snippet() {
        let dir = tempdir_unique();
        let path = dir.join("sess.jsonl");
        std::fs::write(
            &path,
            r#"{"type":"user","message":{"role":"user","content":"first prompt content here"}}
{"type":"assistant","message":{"role":"assistant","content":[{"type":"text","text":"reply"}]}}
"#,
        )
        .unwrap();
        let (title, _) = scan_session(&path);
        assert_eq!(title.as_deref(), Some("first prompt content here"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn windows_history_uses_recorded_drive_path_instead_of_directory_encoding() {
        let root = tempdir_unique();
        let project = root.join("lossy-vendor-directory-key");
        std::fs::create_dir_all(&project).unwrap();
        let recorded = Path::new(r"C:\Users\Example\project-name.app");
        std::fs::write(project.join("aaaaaaaa-0000-0000-0000-000000000001.jsonl"),
            serde_json::json!({"type":"user", "cwd":recorded, "message":{"role":"user", "content":"fixture"}}).to_string()).unwrap();
        let items = list_history_from_jsonl_root(
            &root,
            Some(Path::new("c:/users/example/project-name.app")),
            10,
        )
        .unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].cwd, recorded);
        assert!(
            list_history_from_jsonl_root(&root, Some(Path::new(r"D:\other")), 10)
                .unwrap()
                .is_empty()
        );
        std::fs::write(
            project.join("bbbbbbbb-0000-0000-0000-000000000002.jsonl"),
            r#"{"type":"user","message":{"role":"user","content":"no cwd"}}"#,
        )
        .unwrap();
        let all = list_history_from_jsonl_root(&root, None, 10).unwrap();
        assert!(
            all.iter()
                .find(|item| item.thread_id.0.starts_with("bbbbbbbb"))
                .unwrap()
                .cwd
                .as_os_str()
                .is_empty()
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn list_history_from_jsonl_root_sorts_newest_first_and_applies_limit() {
        let home = tempdir_unique();
        let root = home.join(".claude").join("projects");
        let project = root.join(encode_cwd(Path::new("/tmp/agentdeck")));
        std::fs::create_dir_all(&project).unwrap();

        for idx in 0..3 {
            let path = project.join(format!("00000000-0000-0000-0000-00000000000{idx}.jsonl"));
            std::fs::write(
                &path,
                format!(
                    r#"{{"type":"user","message":{{"role":"user","content":"prompt {idx}"}}}}"#
                ),
            )
            .unwrap();
            let now = std::time::SystemTime::now() + std::time::Duration::from_secs(idx as u64);
            std::fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(now)
                .unwrap();
        }

        let items = list_history_from_jsonl_root(&root, None, 2).unwrap();
        assert_eq!(items.len(), 2);
        assert!(
            items[0].last_active_ms >= items[1].last_active_ms,
            "items should stay newest-first"
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn list_history_filters_memory_agent_sessions_and_backfills_limit() {
        let home = tempdir_unique();
        let root = home.join(".claude").join("projects");
        let project = root.join(encode_cwd(Path::new("/tmp/agentdeck")));
        std::fs::create_dir_all(&project).unwrap();

        let claude_mem = project.join("00000000-0000-0000-0000-000000000300.jsonl");
        std::fs::write(
            &claude_mem,
            r#"{"type":"user","message":{"role":"user","content":"You are a Claude-Mem, a specialized observer tool for creating searchable memory FOR FUTURE SESSIONS."}}"#,
        )
        .unwrap();
        let newest = std::time::SystemTime::now() + std::time::Duration::from_secs(180);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&claude_mem)
            .unwrap()
            .set_modified(newest)
            .unwrap();

        let memory = project.join("00000000-0000-0000-0000-000000000200.jsonl");
        std::fs::write(
            &memory,
            r#"{"type":"user","message":{"role":"user","content":"Hello memory agent, you are continuing to observe the primary Claude session."}}"#,
        )
        .unwrap();
        let second_newest = std::time::SystemTime::now() + std::time::Duration::from_secs(120);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&memory)
            .unwrap()
            .set_modified(second_newest)
            .unwrap();

        let normal = project.join("00000000-0000-0000-0000-000000000100.jsonl");
        std::fs::write(
            &normal,
            r#"{"type":"user","message":{"role":"user","content":"real user prompt"}}"#,
        )
        .unwrap();
        let older = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&normal)
            .unwrap()
            .set_modified(older)
            .unwrap();

        let items = list_history_from_jsonl_root(&root, None, 1).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].thread_id.0, "00000000-0000-0000-0000-000000000100");
        assert_eq!(items[0].title.as_deref(), Some("real user prompt"));

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn list_history_filters_claude_mem_observer_project_dir() {
        let home = tempdir_unique();
        let root = home.join(".claude").join("projects");
        let observer = root.join("-Users-jassy--claude-mem-observer-sessions");
        let project = root.join(encode_cwd(Path::new("/tmp/agentdeck")));
        std::fs::create_dir_all(&observer).unwrap();
        std::fs::create_dir_all(&project).unwrap();

        let observer_session = observer.join("00000000-0000-0000-0000-000000000200.jsonl");
        std::fs::write(
            &observer_session,
            r#"{"type":"user","message":{"role":"user","content":"internal observer prompt"}}"#,
        )
        .unwrap();
        let newest = std::time::SystemTime::now() + std::time::Duration::from_secs(120);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&observer_session)
            .unwrap()
            .set_modified(newest)
            .unwrap();

        let normal = project.join("00000000-0000-0000-0000-000000000100.jsonl");
        std::fs::write(
            &normal,
            r#"{"type":"user","message":{"role":"user","content":"real user prompt"}}"#,
        )
        .unwrap();
        let older = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&normal)
            .unwrap()
            .set_modified(older)
            .unwrap();

        let items = list_history_from_jsonl_root(&root, None, 1).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].thread_id.0, "00000000-0000-0000-0000-000000000100");

        let _ = std::fs::remove_dir_all(&home);
    }

    #[cfg(unix)]
    #[test]
    fn list_history_applies_limit_before_scanning_titles() {
        use std::io::Write;
        use std::sync::mpsc;
        use std::time::Duration;

        let home = tempdir_unique();
        let root = home.join(".claude").join("projects");
        let project = root.join(encode_cwd(Path::new("/tmp/agentdeck")));
        std::fs::create_dir_all(&project).unwrap();

        let newest = project.join("00000000-0000-0000-0000-000000000100.jsonl");
        std::fs::write(
            &newest,
            r#"{"type":"user","message":{"role":"user","content":"newest prompt"}}"#,
        )
        .unwrap();
        let future = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&newest)
            .unwrap()
            .set_modified(future)
            .unwrap();

        let stale_fifo = project.join("00000000-0000-0000-0000-000000000001.jsonl");
        let status = std::process::Command::new("mkfifo")
            .arg(&stale_fifo)
            .status()
            .unwrap();
        assert!(
            status.success(),
            "mkfifo should create a blocking stale candidate"
        );

        let root_for_thread = root.clone();
        let (tx, rx) = mpsc::channel();
        let handle = std::thread::spawn(move || {
            let result = list_history_from_jsonl_root(&root_for_thread, None, 1);
            let _ = tx.send(result);
        });

        match rx.recv_timeout(Duration::from_millis(500)) {
            Ok(result) => {
                let items = result.unwrap();
                assert_eq!(items.len(), 1);
                assert_eq!(items[0].thread_id.0, "00000000-0000-0000-0000-000000000100");
            }
            Err(_) => {
                let mut writer = std::fs::OpenOptions::new()
                    .write(true)
                    .open(&stale_fifo)
                    .unwrap();
                writeln!(
                    writer,
                    r#"{{"type":"user","message":{{"role":"user","content":"stale prompt"}}}}"#
                )
                .unwrap();
                drop(writer);
                let _ = handle.join();
                let _ = std::fs::remove_dir_all(&home);
                panic!("history list blocked while scanning a truncated-out stale title");
            }
        }

        let _ = handle.join();
        let _ = std::fs::remove_dir_all(&home);
    }

    fn tempdir_unique() -> PathBuf {
        static NEXT_TEMP_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let sequence = NEXT_TEMP_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "agentdeck-cc-history-test-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
            sequence,
        ));
        std::fs::create_dir_all(&base).unwrap();
        base
    }
}
