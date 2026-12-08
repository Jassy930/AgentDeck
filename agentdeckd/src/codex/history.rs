//! Codex history adapter backed by the official app-server thread APIs.
//!
//! Each operation owns a short-lived app-server connection: initialize,
//! issue bounded request/response calls, then terminate the child. The live
//! session adapter and this module share the same process and JSONL transport
//! primitives in `app_server.rs`.

use crate::codex::app_server::{SHORT_LIVED_SHUTDOWN_TIMEOUT, ShortLivedAppServer};
use crate::codex::translate::history_item_to_agent_item;
use agentdeck_protocol::{
    AgentKind, HistoryListItem, HistoryReadResponse, HistoryReply, HistoryResponse, HistoryTurn,
    ProtocolError, ThreadId, effective_history_list_limit,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::cmp::Reverse;
use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::Duration;

const HISTORY_OPERATION_TIMEOUT: Duration = Duration::from_secs(30);
const DECODE_DETAILS_WITHHELD_NOTE: &str =
    "vendor response details withheld by the vendor-token boundary";

fn history_work_timeout() -> Duration {
    // Reserve enough of the public 30-second deadline to SIGKILL the process
    // group and wait for the direct child. This keeps cleanup explicit even
    // when the history operation itself times out.
    HISTORY_OPERATION_TIMEOUT.saturating_sub(SHORT_LIVED_SHUTDOWN_TIMEOUT)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ThreadListPage {
    data: Vec<ThreadListEntry>,
    #[serde(default)]
    next_cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ThreadListEntry {
    id: String,
    #[serde(default)]
    name: Option<String>,
    preview: String,
    cwd: PathBuf,
    updated_at: i64,
}

#[derive(Debug, Deserialize)]
struct ThreadReadResult {
    thread: ThreadReadThread,
}

#[derive(Debug, Deserialize)]
struct ThreadReadThread {
    id: String,
    turns: Vec<ThreadReadTurn>,
}

#[derive(Debug, Deserialize)]
struct ThreadReadTurn {
    items: Vec<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ThreadTurnsPage {
    data: Vec<ThreadReadTurn>,
    next_cursor: Option<String>,
}

fn history_turn(turn: ThreadReadTurn) -> HistoryTurn {
    HistoryTurn {
        items: turn.items.iter().map(history_item_to_agent_item).collect(),
    }
}

fn decode_error(operation: &str, _error: serde_json::Error) -> ProtocolError {
    ProtocolError {
        code: "codex-history-decode-failed".into(),
        message: format!(
            "无法解析 Codex {operation} 响应，可能存在协议或历史数据格式不兼容；请检查 AgentDeck 更新。{DECODE_DETAILS_WITHHELD_NOTE}"
        ),
        diagnostic_ref: None,
    }
}

fn history_timeout_error(operation: &str) -> ProtocolError {
    ProtocolError {
        code: "codex-history-timeout".into(),
        message: format!(
            "Codex history {operation} exceeded the {} second operation deadline",
            HISTORY_OPERATION_TIMEOUT.as_secs()
        ),
        diagnostic_ref: None,
    }
}

async fn with_history_deadline<T>(
    operation: &str,
    timeout: Duration,
    future: impl Future<Output = Result<T, ProtocolError>>,
) -> Result<T, ProtocolError> {
    tokio::time::timeout(timeout, future)
        .await
        .map_err(|_| history_timeout_error(operation))?
}

fn runtime_cwd() -> Result<PathBuf, ProtocolError> {
    std::env::current_dir().map_err(|error| ProtocolError {
        code: "codex-history-cwd-unavailable".into(),
        message: format!("resolve current directory for Codex history query: {error}"),
        diagnostic_ref: None,
    })
}

fn thread_list_params(cwd_filter: Option<&Path>, limit: usize, cursor: Option<&str>) -> Value {
    // `modelProviders: []` 按官方语义表示"不过滤 provider"。省略它时 app-server
    // 只返回当前配置 provider 下的线程：本机 config.toml 解析失败就退回默认
    // provider，自定义 provider 记下的历史会被整体过滤成空列表。历史是只读展示，
    // 不该依赖用户的 provider 配置是否有效。
    let mut params = json!({
        "archived": false,
        "limit": u32::try_from(limit).expect("AgentDeck history limit fits u32"),
        "modelProviders": [],
        "sortDirection": "desc",
        "sortKey": "updated_at",
    });
    let object = params
        .as_object_mut()
        .expect("thread/list params literal is an object");
    if let Some(cwd) = cwd_filter {
        object.insert("cwd".into(), json!(cwd.to_string_lossy()));
    }
    if let Some(cursor) = cursor {
        object.insert("cursor".into(), json!(cursor));
    }
    params
}

fn last_active_ms(updated_at: i64) -> Result<u64, ProtocolError> {
    u64::try_from(updated_at)
        .ok()
        .and_then(|seconds| seconds.checked_mul(1_000))
        .ok_or_else(|| ProtocolError {
            code: "codex-history-invalid-timestamp".into(),
            message: format!("thread/list returned invalid updatedAt={updated_at}"),
            diagnostic_ref: None,
        })
}

fn decode_thread_list_page(
    value: Value,
) -> Result<(Vec<HistoryListItem>, Option<String>), ProtocolError> {
    let page: ThreadListPage =
        serde_json::from_value(value).map_err(|error| decode_error("thread/list", error))?;
    let mut items = Vec::with_capacity(page.data.len());
    for thread in page.data {
        let title = thread
            .name
            .filter(|name| !name.trim().is_empty())
            .or_else(|| (!thread.preview.trim().is_empty()).then_some(thread.preview));
        items.push(HistoryListItem {
            thread_id: ThreadId(thread.id),
            agent_kind: AgentKind::Codex,
            title,
            cwd: thread.cwd,
            last_active_ms: last_active_ms(thread.updated_at)?,
            archived: false,
        });
    }
    Ok((items, page.next_cursor))
}

/// List non-archived interactive Codex threads, newest updated first.
/// `cwd_filter` is passed to app-server's exact-match `cwd` filter. Pages are
/// followed until the neutral AgentDeck limit is satisfied.
pub async fn list_history(
    cwd_filter: Option<&Path>,
    limit: Option<usize>,
) -> Result<HistoryReply, ProtocolError> {
    let cwd_filter = cwd_filter.map(Path::to_path_buf);
    let started = tokio::time::Instant::now();
    let mut client = with_history_deadline(
        "list",
        history_work_timeout(),
        ShortLivedAppServer::spawn_for_history(&runtime_cwd()?),
    )
    .await?;
    let result = with_history_deadline(
        "list",
        history_work_timeout().saturating_sub(started.elapsed()),
        list_history_inner(&mut client, cwd_filter, limit),
    )
    .await;
    client.shutdown().await?;
    result
        .map(|items| HistoryReply {
            response: HistoryResponse::List(items),
            warnings: client.version_warning().into_iter().collect(),
        })
        .map_err(|error| client.enrich_error(error))
}

async fn list_history_inner(
    client: &mut ShortLivedAppServer,
    cwd_filter: Option<PathBuf>,
    limit: Option<usize>,
) -> Result<Vec<HistoryListItem>, ProtocolError> {
    let target = effective_history_list_limit(limit);
    client.initialize().await?;

    let mut items: Vec<HistoryListItem> = Vec::with_capacity(target);
    let mut positions: HashMap<ThreadId, usize> = HashMap::with_capacity(target);
    let mut cursor: Option<String> = None;
    loop {
        let remaining = target - items.len();
        let result = client
            .request(
                "thread/list",
                thread_list_params(cwd_filter.as_deref(), remaining, cursor.as_deref()),
            )
            .await?;
        let (page_items, next_cursor) = decode_thread_list_page(result)?;
        let page_was_empty = page_items.is_empty();
        for item in page_items {
            if let Some(&index) = positions.get(&item.thread_id) {
                if item.last_active_ms > items[index].last_active_ms {
                    items[index] = item;
                }
            } else {
                positions.insert(item.thread_id.clone(), items.len());
                items.push(item);
            }
        }

        if items.len() >= target || page_was_empty || next_cursor.is_none() {
            break;
        }
        if next_cursor == cursor {
            return Err(ProtocolError {
                code: "codex-history-pagination-stalled".into(),
                message: "thread/list returned the same pagination cursor twice".into(),
                diagnostic_ref: None,
            });
        }
        cursor = next_cursor;
    }
    items.sort_by_key(|item| Reverse(item.last_active_ms));
    items.truncate(target);
    Ok(items)
}

fn decode_thread_read(
    value: Value,
    requested_thread_id: &ThreadId,
) -> Result<HistoryReadResponse, ProtocolError> {
    let response: ThreadReadResult =
        serde_json::from_value(value).map_err(|error| decode_error("thread/read", error))?;
    if response.thread.id != requested_thread_id.0 {
        return Err(ProtocolError {
            code: "codex-history-thread-mismatch".into(),
            message: format!(
                "thread/read returned id={} for requested id={}",
                response.thread.id, requested_thread_id.0
            ),
            diagnostic_ref: None,
        });
    }
    let turns = response
        .thread
        .turns
        .into_iter()
        .map(history_turn)
        .collect();
    Ok(HistoryReadResponse {
        thread_id: requested_thread_id.clone(),
        agent_kind: AgentKind::Codex,
        turns,
    })
}

/// Read all persisted turns/items for one Codex thread. The item payloads are
/// mapped through the same completed-item translator as live sessions.
pub async fn read_history(thread_id: &ThreadId) -> Result<HistoryReply, ProtocolError> {
    let started = tokio::time::Instant::now();
    let mut client = with_history_deadline(
        "read",
        history_work_timeout(),
        ShortLivedAppServer::spawn_for_history(&runtime_cwd()?),
    )
    .await?;
    let result = with_history_deadline(
        "read",
        history_work_timeout().saturating_sub(started.elapsed()),
        read_history_inner(&mut client, thread_id.clone()),
    )
    .await;
    client.shutdown().await?;
    result
        .map(|response| HistoryReply {
            response: HistoryResponse::Read(response),
            warnings: client.version_warning().into_iter().collect(),
        })
        .map_err(|error| client.enrich_error(error))
}

async fn read_history_inner(
    client: &mut ShortLivedAppServer,
    thread_id: ThreadId,
) -> Result<HistoryReadResponse, ProtocolError> {
    client.initialize().await?;
    let result = client
        .request(
            "thread/read",
            json!({ "threadId": thread_id.0.clone(), "includeTurns": false }),
        )
        .await?;
    let mut history = decode_thread_read(result, &thread_id)?;
    let mut cursor: Option<String> = None;
    loop {
        let result = client
            .request(
                "thread/turns/list",
                json!({
                    "threadId": thread_id.0,
                    "cursor": cursor,
                    "limit": 100,
                    "sortDirection": "asc",
                    "itemsView": "full",
                }),
            )
            .await?;
        let page: ThreadTurnsPage = serde_json::from_value(result)
            .map_err(|error| decode_error("thread/turns/list", error))?;
        history
            .turns
            .extend(page.data.into_iter().map(history_turn));
        if page.next_cursor.is_none() {
            return Ok(history);
        }
        if page.next_cursor == cursor {
            return Err(ProtocolError {
                code: "codex-history-pagination-stalled".into(),
                message: "thread/turns/list returned the same pagination cursor twice".into(),
                diagnostic_ref: None,
            });
        }
        cursor = page.next_cursor;
    }
}

/// Archive is not exposed yet; return a structured error.
pub async fn archive(_thread_id: &ThreadId) -> Result<(), ProtocolError> {
    Err(ProtocolError {
        code: "codex-archive-not-supported".into(),
        message: "Codex thread archive not exposed in v0.2".into(),
        diagnostic_ref: None,
    })
}

/// Unarchive is not exposed yet.
pub async fn unarchive(_thread_id: &ThreadId) -> Result<(), ProtocolError> {
    Err(ProtocolError {
        code: "codex-unarchive-not-supported".into(),
        message: "Codex thread unarchive not exposed in v0.2".into(),
        diagnostic_ref: None,
    })
}

/// Rename is not exposed yet.
pub async fn rename(_thread_id: &ThreadId, _title: &str) -> Result<(), ProtocolError> {
    Err(ProtocolError {
        code: "codex-rename-not-supported".into(),
        message: "Codex thread rename not exposed in v0.2".into(),
        diagnostic_ref: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentdeck_protocol::{AgentItem, DiffStatus, ShellStatus};

    fn thread_fixture(id: &str, name: Option<&str>, preview: &str, updated_at: i64) -> Value {
        json!({
            "agentNickname": null,
            "agentRole": null,
            "cliVersion": "0.155.0-alpha.16",
            "createdAt": 10,
            "cwd": "/tmp/project",
            "ephemeral": false,
            "forkedFromId": null,
            "gitInfo": null,
            "id": id,
            "modelProvider": "openai",
            "name": name,
            "parentThreadId": null,
            "path": null,
            "preview": preview,
            "recencyAt": updated_at,
            "sessionId": "session-1",
            "source": "vscode",
            "status": { "type": "notLoaded" },
            "threadSource": null,
            "turns": [],
            "updatedAt": updated_at,
        })
    }

    #[test]
    fn thread_list_params_match_official_filter_and_pagination_shape() {
        let params = thread_list_params(Some(Path::new("/tmp/project")), 25, Some("next-1"));
        assert_eq!(params["archived"], false);
        assert_eq!(params["cwd"], "/tmp/project");
        assert_eq!(params["cursor"], "next-1");
        assert_eq!(params["limit"], 25);
        // 空数组 = 全部 provider；缺省会被 app-server 收窄到当前配置的 provider。
        assert_eq!(params["modelProviders"], json!([]));
        assert_eq!(params["sortKey"], "updated_at");
        assert_eq!(params["sortDirection"], "desc");
        assert!(params.get("sourceKinds").is_none());
        assert!(params.get("useStateDbOnly").is_none());
    }

    #[test]
    fn thread_list_response_maps_official_threads_to_neutral_items() {
        let response = json!({
            "backwardsCursor": "back-1",
            "data": [
                thread_fixture("thread-1", Some("Named thread"), "first prompt", 20),
                thread_fixture("thread-2", None, "preview fallback", 15),
            ],
            "nextCursor": "next-1",
        });
        let (items, cursor) = decode_thread_list_page(response).expect("decode list fixture");
        assert_eq!(cursor.as_deref(), Some("next-1"));
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].thread_id, ThreadId("thread-1".into()));
        assert_eq!(items[0].agent_kind, AgentKind::Codex);
        assert_eq!(items[0].title.as_deref(), Some("Named thread"));
        assert_eq!(items[0].cwd, PathBuf::from("/tmp/project"));
        assert_eq!(items[0].last_active_ms, 20_000);
        assert!(!items[0].archived);
        assert_eq!(items[1].title.as_deref(), Some("preview fallback"));
    }

    #[test]
    fn thread_list_rejects_negative_updated_timestamp() {
        let response = json!({
            "data": [thread_fixture("thread-1", None, "preview", -1)],
            "nextCursor": null,
        });
        let error = decode_thread_list_page(response).expect_err("negative timestamp must fail");
        assert_eq!(error.code, "codex-history-invalid-timestamp");
    }

    #[test]
    fn thread_list_decode_failure_withholds_vendor_value() {
        let secret = "sk-list-secret-must-not-cross-k9";
        let error = decode_thread_list_page(json!({
            "data": secret,
            "nextCursor": null
        }))
        .expect_err("invalid thread/list data shape must fail");

        assert_eq!(error.code, "codex-history-decode-failed");
        assert!(error.message.contains(DECODE_DETAILS_WITHHELD_NOTE));
        assert!(!error.message.contains(secret));
    }

    #[test]
    fn thread_read_reuses_live_item_mapping_and_preserves_turns() {
        let response = json!({
            "thread": {
                "cliVersion": "0.155.0-alpha.16",
                "createdAt": 10,
                "cwd": "/tmp/project",
                "ephemeral": false,
                "id": "thread-1",
                "modelProvider": "openai",
                "preview": "hello",
                "sessionId": "session-1",
                "source": "vscode",
                "status": { "type": "notLoaded" },
                "turns": [{
                    "id": "turn-1",
                    "itemsView": "full",
                    "status": "completed",
                    "items": [
                        {
                            "id": "user-1",
                            "type": "userMessage",
                            "content": [{ "type": "text", "text": "hello" }]
                        },
                        { "id": "agent-1", "type": "agentMessage", "text": "world" },
                        {
                            "id": "reason-1",
                            "type": "reasoning",
                            "summary": ["short summary"],
                            "content": ["long content"]
                        },
                        {
                            "id": "shell-1",
                            "type": "commandExecution",
                            "command": "pwd",
                            "commandActions": [],
                            "cwd": "/tmp/project",
                            "status": "completed",
                            "exitCode": 0,
                            "durationMs": 12
                        },
                        {
                            "id": "diff-1",
                            "type": "fileChange",
                            "status": "completed",
                            "changes": [
                                {
                                    "path": "README.md",
                                    "kind": { "type": "update", "move_path": null },
                                    "diff": "@@ -1 +1 @@"
                                },
                                {
                                    "path": "new.txt",
                                    "kind": { "type": "add" },
                                    "diff": "+new"
                                },
                                {
                                    "path": "old.txt",
                                    "kind": { "type": "delete" },
                                    "diff": "-old"
                                },
                                {
                                    "path": "before.txt",
                                    "kind": {
                                        "type": "update",
                                        "move_path": "after.txt"
                                    },
                                    "diff": ""
                                }
                            ]
                        },
                        {
                            "id": "activity-1",
                            "type": "subAgentActivity",
                            "kind": "interacted",
                            "agentThreadId": "child-1",
                            "agentPath": "/root/schema_mapping_check"
                        },
                        { "id": "compact-1", "type": "contextCompaction" }
                    ]
                }],
                "updatedAt": 20
            }
        });
        let history = decode_thread_read(response, &ThreadId("thread-1".into()))
            .expect("decode read fixture");
        assert_eq!(history.agent_kind, AgentKind::Codex);
        assert_eq!(history.turns.len(), 1);
        let items = &history.turns[0].items;
        assert!(matches!(
            &items[0],
            AgentItem::UserMessage { text, .. } if text == "hello"
        ));
        assert!(matches!(
            &items[1],
            AgentItem::AssistantMessage { text, .. } if text == "world"
        ));
        assert!(matches!(
            &items[2],
            AgentItem::Reasoning { text, .. } if text == "short summary"
        ));
        assert!(matches!(
            &items[3],
            AgentItem::Shell {
                command,
                status: ShellStatus::Completed,
                exit_code: Some(0),
                duration_ms: Some(12),
                ..
            } if command == "pwd"
        ));
        assert!(matches!(
            &items[4],
            AgentItem::Diff { files, .. }
                if files.len() == 4
                    && matches!(files[0].status, DiffStatus::Modified)
                    && matches!(files[1].status, DiffStatus::Added)
                    && matches!(files[2].status, DiffStatus::Deleted)
                    && matches!(files[3].status, DiffStatus::Renamed)
                    && files[3].path == PathBuf::from("after.txt")
        ));
        assert!(matches!(
            &items[5],
            AgentItem::ToolCall { name, meta, .. }
                if name == "Schema mapping check"
                    && meta.vendor_extensions["activityKind"] == "collaboration"
                    && meta.vendor_extensions["activityEvent"] == "interacted"
        ));
        assert!(matches!(
            &items[6],
            AgentItem::ToolCall { name, meta, .. }
                if name == "contextCompaction"
                    && meta.vendor_extensions["activityKind"] == "contextMaintenance"
        ));
    }

    #[test]
    fn thread_read_rejects_mismatched_thread_id() {
        let response = json!({
            "thread": { "id": "other-thread", "turns": [] }
        });
        let error = decode_thread_read(response, &ThreadId("requested-thread".into()))
            .expect_err("mismatched id must fail");
        assert_eq!(error.code, "codex-history-thread-mismatch");
    }

    #[test]
    fn thread_read_decode_failure_withholds_vendor_value() {
        let secret = "sk-read-secret-must-not-cross-k9";
        let error = decode_thread_read(
            json!({
                "thread": {
                    "id": "thread-1",
                    "turns": secret
                }
            }),
            &ThreadId("thread-1".into()),
        )
        .expect_err("invalid thread/read turns shape must fail");

        assert_eq!(error.code, "codex-history-decode-failed");
        assert!(error.message.contains(DECODE_DETAILS_WITHHELD_NOTE));
        assert!(!error.message.contains(secret));
    }

    #[cfg(unix)]
    fn write_history_fixture(executable: &Path, log: &Path, replies: &[Value]) {
        use std::os::unix::fs::PermissionsExt;
        let mut script = format!(
            "#!/bin/sh\nif [ \"$1\" = '--version' ]; then\n  printf '%s\\n' '{}'\n  exit 0\nfi\n",
            "codex-cli 99.0.0"
        );
        for (index, reply) in replies.iter().enumerate() {
            script.push_str(&format!(
                "IFS= read -r frame || exit 10\nprintf '%s\\n' \"$frame\" >> '{}'\nprintf '%s\\n' '{}'\n",
                log.display(), reply
            ));
            if index == 0 {
                script.push_str(&format!(
                    "IFS= read -r frame || exit 11\nprintf '%s\\n' \"$frame\" >> '{}'\n",
                    log.display()
                ));
            }
        }
        script.push_str("while IFS= read -r frame; do :; done\n");
        std::fs::write(executable, script).unwrap();
        std::fs::set_permissions(executable, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn history_list_backfills_unique_threads_and_keeps_latest_metadata() {
        use crate::codex::app_server::CodexBinary;

        let root =
            std::env::temp_dir().join(format!("agentdeck-history-list-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        let executable = root.join("codex");
        let log = root.join("requests.jsonl");
        let entry = |id, title, time| thread_fixture(id, Some(title), "", time);
        let replies = [
            json!({"id": 1, "result": {}}),
            json!({"id": 2, "result": {"data": [
                entry("a", "old", 10), entry("a", "same-page update", 20), entry("b", "B", 30)
            ], "nextCursor": "second"}}),
            json!({"id": 3, "result": {"data": [entry("a", "latest A", 40)], "nextCursor": "third"}}),
            json!({"id": 4, "result": {"data": [entry("c", "C", 5)], "nextCursor": "unused"}}),
        ];
        write_history_fixture(&executable, &log, &replies);
        let binary = CodexBinary::resolve_at(&executable, false).await.unwrap();
        let mut client = ShortLivedAppServer::spawn_with_binary(&root, &binary).unwrap();
        let items = list_history_inner(&mut client, None, Some(3))
            .await
            .unwrap();
        client.shutdown().await.unwrap();
        let requests = std::fs::read_to_string(log).unwrap();
        std::fs::remove_dir_all(root).unwrap();
        assert_eq!(
            items
                .iter()
                .map(|item| (
                    item.thread_id.0.as_str(),
                    item.title.as_deref(),
                    item.last_active_ms
                ))
                .collect::<Vec<_>>(),
            [
                ("a", Some("latest A"), 40_000),
                ("b", Some("B"), 30_000),
                ("c", Some("C"), 5_000)
            ]
        );
        let pages: Vec<Value> = requests
            .lines()
            .filter_map(|line| {
                let request: Value = serde_json::from_str(line).unwrap();
                (request["method"] == "thread/list").then(|| request["params"].clone())
            })
            .collect();
        assert_eq!(
            pages,
            [
                thread_list_params(None, 3, None),
                thread_list_params(None, 1, Some("second")),
                thread_list_params(None, 1, Some("third"))
            ]
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn history_reads_full_turn_pages_in_order_and_rejects_incomplete_results() {
        use crate::codex::app_server::CodexBinary;

        let first_page = json!({
            "data": [{ "items": [{ "type": "userMessage", "content": [
                { "type": "text", "text": "first turn" }
            ] }] }],
            "nextCursor": "page-2"
        });
        let cases = [
            (
                json!({ "result": {
                "data": [{ "items": [{ "type": "agentMessage", "text": "second turn" }] }]
            } }),
                None,
            ),
            (
                json!({ "result": { "data": [], "nextCursor": "page-2" } }),
                Some("codex-history-pagination-stalled"),
            ),
            (
                json!({ "result": { "data": "sk-malformed-page-secret" } }),
                Some("codex-history-decode-failed"),
            ),
            (
                json!({ "error": { "code": -32603, "message": "sk-upstream-secret" } }),
                Some("codex-protocol-error"),
            ),
            (
                json!({ "error": { "code": -32601, "message": "sk-unsupported-secret" } }),
                Some("codex-protocol-error"),
            ),
        ];
        for (mut last_reply, expected_error) in cases {
            let root = std::env::temp_dir()
                .join(format!("agentdeck-history-pages-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir(&root).unwrap();
            let executable = root.join("codex");
            let log = root.join("requests.jsonl");
            let method_unsupported = last_reply["error"]["code"] == -32601;
            last_reply["id"] = json!(4);
            let replies = [
                json!({ "id": 1, "result": {} }),
                json!({ "id": 2, "result": { "thread": { "id": "thread-1", "turns": [] } } }),
                json!({ "id": 3, "result": first_page }),
                last_reply,
            ];
            write_history_fixture(&executable, &log, &replies);
            let binary = CodexBinary::resolve_at(&executable, false).await.unwrap();
            let mut client = ShortLivedAppServer::spawn_with_binary(&root, &binary).unwrap();
            let warning = client
                .version_warning()
                .expect("unverified runtime warning");
            assert_eq!(warning.agent_kind, AgentKind::Codex);
            assert_eq!(warning.code, "codex-version-unverified");
            for detail in [
                "codex-cli 99.0.0",
                crate::codex::capabilities::supported_codex_version(),
                executable.to_str().unwrap(),
                "已继续读取历史",
            ] {
                assert!(warning.message.contains(detail), "{}", warning.message);
            }
            let result = read_history_inner(&mut client, ThreadId("thread-1".into())).await;
            client.shutdown().await.unwrap();
            let requests: Vec<Value> = std::fs::read_to_string(&log)
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            std::fs::remove_dir_all(&root).unwrap();

            assert_eq!(requests.len(), 5);
            assert!(requests[0]["params"].get("capabilities").is_none());
            assert_eq!(requests[1]["method"], "initialized");
            assert_eq!(requests[2]["method"], "thread/read");
            assert_eq!(requests[2]["params"]["includeTurns"], false);
            for (request, cursor) in requests[3..].iter().zip([Value::Null, json!("page-2")]) {
                assert_eq!(request["method"], "thread/turns/list");
                assert_eq!(
                    request["params"],
                    json!({
                        "threadId": "thread-1", "cursor": cursor,
                        "limit": 100, "sortDirection": "asc", "itemsView": "full"
                    })
                );
            }
            if let Some(code) = expected_error {
                let error = client.enrich_error(
                    result.expect_err("later-page failure must not return partial history"),
                );
                assert_eq!(error.code, code);
                assert!(!error.message.contains("sk-"));
                assert!(error.message.contains("thread/turns/list"));
                assert!(error.message.contains(binary.version()));
                assert!(error.message.contains(&format!(
                    "已验证：{}",
                    crate::codex::capabilities::supported_codex_version()
                )));
                assert!(error.message.contains(&binary.path().display().to_string()));
                if method_unsupported {
                    assert!(error.message.contains("不支持此方法"));
                    assert!(error.message.contains("-32601"));
                } else if code != "codex-history-pagination-stalled" {
                    assert!(error.message.contains("可能存在"));
                    assert!(error.message.contains("AgentDeck 更新"));
                }
            } else {
                let history = result.unwrap();
                assert_eq!(history.turns.len(), 2);
                assert!(matches!(&history.turns[0].items[0],
                    AgentItem::UserMessage { text, .. } if text == "first turn"));
                assert!(matches!(&history.turns[1].items[0],
                    AgentItem::AssistantMessage { text, .. } if text == "second turn"));
            }
        }
    }

    #[tokio::test]
    async fn operation_deadline_returns_history_specific_timeout() {
        let never = std::future::pending::<Result<(), ProtocolError>>();
        let error = with_history_deadline("list", Duration::ZERO, never)
            .await
            .expect_err("expired history operation must time out");
        assert_eq!(error.code, "codex-history-timeout");
        assert!(error.message.contains("history list"));
    }

    #[test]
    fn public_history_deadline_reserves_bounded_child_cleanup() {
        assert_eq!(
            history_work_timeout() + SHORT_LIVED_SHUTDOWN_TIMEOUT,
            HISTORY_OPERATION_TIMEOUT
        );
    }

    #[tokio::test]
    async fn gated_real_codex_list_and_read_smoke() {
        if std::env::var("AGENTDECK_E2E").as_deref() != Ok("1") {
            eprintln!("SKIP gated_real_codex_list_and_read_smoke: AGENTDECK_E2E != 1");
            return;
        }
        let reply = list_history(None, Some(3))
            .await
            .expect("real Codex thread/list should succeed");
        let HistoryResponse::List(items) = reply.response else {
            panic!("expected history list response");
        };
        assert!(items.len() <= 3);
        assert!(items.iter().all(|item| item.agent_kind == AgentKind::Codex));
        if let Some(first) = items.first() {
            let reply = read_history(&first.thread_id)
                .await
                .expect("real Codex thread/read should succeed");
            let HistoryResponse::Read(detail) = reply.response else {
                panic!("expected history read response");
            };
            assert_eq!(detail.thread_id, first.thread_id);
            assert_eq!(detail.agent_kind, AgentKind::Codex);
        }
    }

    #[tokio::test]
    async fn archive_returns_structured_error() {
        let err = archive(&ThreadId("x".into())).await.unwrap_err();
        assert_eq!(err.code, "codex-archive-not-supported");
    }

    #[tokio::test]
    async fn unarchive_returns_structured_error() {
        let err = unarchive(&ThreadId("x".into())).await.unwrap_err();
        assert_eq!(err.code, "codex-unarchive-not-supported");
    }

    #[tokio::test]
    async fn rename_returns_structured_error() {
        let err = rename(&ThreadId("x".into()), "name").await.unwrap_err();
        assert_eq!(err.code, "codex-rename-not-supported");
    }
}
