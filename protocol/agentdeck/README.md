# AgentDeck 中立协议 schema

`agentdeck-protocol.schema.json` 是**生成产物**，由 `agentdeck-protocol::protocol_schema()`
从 Rust 类型生成，**不要手写**。

## 重新生成
- 推荐：`agentdeck protocol schema > protocol/agentdeck/agentdeck-protocol.schema.json`
- 或：`UPDATE_SCHEMA=1 cargo test -p agentdeck-protocol schema_matches_committed_snapshot`

## 版本
`protocolVersion` = `agentdeck-protocol::PROTOCOL_VERSION`。改动本地 wire 形态时 +1 并
重生成快照；仅清除不属于本地 IPC 的聚合根不改变版本。`cargo test` 的 drift 测试
会在类型与快照脱节时失败。

当前为 v11。`AgentItem::UserMessage` 增加可缺省的 `origin: MessageOrigin`（`kind` 为 `agent` / `notice` / `external`，
可带 `address` / `name`）：标记不是本客户端输入、而是从会话外投递进来的用户轮（hc 代理，见
`docs/plans/2026-12-07-hc-proxy-phase1-design.md`）。缺省即本地输入且不写出，v10 形状不变；旧客户端的
`AgentItem` 拒绝未知字段：旧桌面遇到带 `origin` 的事件行会跳过，v10 CLI 则会以退出码 3 退出，所以交互仍要求协议一致。Swift mirror 同步。
`origin` 只出现在实时流。历史回放从不带它：送给 agent 的正文是 `<agentdeck-external-input id=… kind=… from=… name=…>`
包装（首尾同一随机 `id`，第 2 行是给模型的提示），历史里保留这段原文，v10 客户端照常解码；v11 客户端只在读历史时用
`MessageOrigin::unwrap_external` 还原来源与正文，实时流里的本地输入一律原样显示（格式是 wire 契约，见设计文档“评审修复”）。
用户逐字粘贴的完整包装在历史里与真实投递无法区分，读历史时同样会显示为外部输入。

v10 新增只读的 `ClientCommand::TerminalList` 与 `ClientCommand::TerminalRead { terminal }`：
admin 回复分别为 `{"reply":"terminalList","terminals":[TerminalInfo…]}`（终端宿主出错时另带 `error`、列表为空）
和 `{"reply":"terminalRead","terminal":"t5","text":"…"}`（失败带 `error`，回显 `terminal` 供并发配对）。
`TerminalInfo` 纳入生成快照，字段全部中立；`app` / `state` / `kind` 是程序自报的原词。旧 daemon 收到这两条命令
只会回 parse-error 事件，客户端必须先确认协议为 v10。Swift mirror 同步两条命令编解码。

v7 新增 `ClientCommand::AgentInstall { agentKind }`，由 adapter 提供官方安装命令；
admin 回复以 `reply: "agentInstall"` 和 `agentKind` 标识目标，成功携带 `output`，失败携带 `error`。
v6 增加 `ClientCommand::AgentUpdate { agentKind }`，admin 回复以
`reply: "agentUpdate"` 和 `agentKind` 标识目标，成功携带 `output`，失败携带 `error`。
`Selfcheck` 回复提供 daemon 的 `version` 和 `protocolVersion`；桌面端确认协议与当前版本一致（v7）
后才允许发起 CLI 安装／更新，旧 daemon 仍可读取历史。Swift mirror 同步两种命令编解码。

v5 的历史成功 admin 回复保留 `response`，新增可选 `warnings` 数组；每项包含
`agentKind`、`code`、`message`。空 warnings 省略；`requestId` 仍原样回显，失败仍使用
`error`。`HistoryReply` / `HistoryWarning` 均纳入生成快照。
`HistoryReply` 是成功回复的内容类型，允许完整 admin 回复中的 `reply` / `requestId`
等额外字段；客户端先校验关联并识别错误，再解码成功内容。Swift mirror 使用相同的
字段与 warnings 缺省/省略规则。

## actionDecision wire 形态

`ActionDecision` 是 `ClientCommand` 的 typed variant，并包含在 schema：

```json
{
  "command": "actionDecision",
  "sessionId": "<string>",
  "decision": {
    "requestId": "<string>",
    "decision": "approve",
    "persist": false
  }
}
```

`decision.decision` 只接受 `approve` / `deny`；协议没有顶层 numeric `id`、`payload`
包装或 `cancel` decision。

## v0.2 起：两层协议

v0.2 引入了严格的两层协议结构：

### Layer A — 事件主干（中立，vendor 中性）

包含：`AgentItem` / `ActionRequest` / `SessionStarted` / `SessionCapabilities` /
`TurnStarted` / `TurnFinished` / `SessionClosed` / `Error`。`TurnComplete` 暂只作为
尚未迁移的 Claude Code legacy terminal 保留。

**守护规则**：主干类型严禁出现 `Codex`、`OpenAI`、`Anthropic`、`Claude` 字样。
由 `agentdeck-protocol/src/neutrality_tests.rs` 中的静态断言守护（N1 不变量）。

每条主干事件必须带 `agentKind` 字段（K4 升级）。`SessionCapabilities` 必须
先于该 session 的任何 `AgentItem`（N7 不变量）。

### Layer B — Vendor 控件命名空间

包含：`VendorControl` / `VendorPanelEvent`。

payload 是 enum-by-AgentKind，类型化，禁止 `serde_json::Value` 透传（N4 不变量）。
vendor 字段只能出现在 `capabilities.*` / `vendorControl.*` / `vendorPanel.*` 三个
命名空间下。

### 四道守护测试

`agentdeck-protocol` 通过一组测试守护协议正确性，其中四道核心守护：

1. `schema_matches_committed_snapshot` — 协议类型变更必须重生成 schema 快照（K10）
2. `protocol_neutrality_main_trunk` — 主干类型不出现 vendor 字样（N1）
3. `capabilities_namespace_is_typed` — vendor enum variant 不含 `serde_json::Value` 或裸 `String` raw payload（N4）
4. `agent_kind_appears_on_every_trunk_event` — 主干 enum 全部 variant 都有 `agent_kind` 字段（K4）

### UPDATE_SCHEMA 命令

改动 `agentdeck-protocol` 中任何公开类型后，须重生成 schema 快照，否则
`schema_matches_committed_snapshot` 测试失败：

```bash
UPDATE_SCHEMA=1 cargo test -p agentdeck-protocol schema_matches_committed_snapshot
```

重生成后须将快照提交进仓库：

```bash
git add protocol/agentdeck/agentdeck-protocol.schema.json
```

独立验证 schema 与当前代码同步（无需运行 test）：

```bash
cargo build --locked \
  -p agentdeckd --bin agentdeckd \
  -p agentdeck-cli --bin agentdeck
AGENTDECK_DAEMON_BIN="$PWD/target/debug/agentdeckd" \
  ./target/debug/agentdeck \
  --data-dir /tmp/agentdeck-schema protocol schema \
  | diff - protocol/agentdeck/agentdeck-protocol.schema.json \
  && echo "schema in sync"
```
