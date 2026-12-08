# AgentDeck 架构（GPUI 重启基线）

本文件记录稳定架构边界。产品定位、使用方式和构建命令见 `README.md`；具体功能设计和实施历史见 `docs/plans/`。

## 北极星

AgentDeck 是 Coding Agent 的统一原生桌面客户端。它把 OpenAI Codex 和 Anthropic Claude Code 作为绝对一等公民，两家的功能、概念和原始语义都被完整保留——AgentDeck 不强行统一它们，而是为它们提供同一个工作台。

AgentDeck 不做 IDE，不做通用多 agent 聊天界面，不是 Codex Desktop 替代品。

## 当前总体结构

```text
AgentDeck.app
├─ agentdeck-desktop（Rust / GPUI / gpui-component）
│  ├─ Application + Window
│  ├─ Root + 外壳组件树
│  ├─ daemon.rs（typed local client：每机一个常驻 agentdeckd 连接，按 requestId 多路复用）
│  └─ --selfcheck（不连 daemon）
└─ agentdeckd（bundle 内自带，供上面的 client spawn）

agentdeck-protocol / agentdeck-cli
└─ 协议事实源与参考客户端；CLI 与 GUI 互相独立

AgentDeckMobileCore + ios/
└─ iOS companion 使用的 Swift 共享模型和 UIKit 前端
```

唯一允许的本机桌面通路是
`agentdeck-desktop → typed local client → agentdeckd`。该通路已落地，覆盖历史读取
（agent list / history list / history read）、新建会话与续聊：生命周期命令先在同一连接检查协议版本，再写入命令而不等待运行回复，daemon
推回的 `ServerEvent` 进每台机器的事件通道，桌面按 sessionId 交给 live 会话。新建会话先以本地 draft key 展示空记录与工作目录输入，
首条 `SessionStart` 不带 resumeThreadId；收到 `SessionStarted` 的真实 threadId 后替换 draft key 并加入侧栏，后续轮次复用原 session。
selfcheck 不走这条通路。每台机器一条常驻连接，history 按 requestId
多路复用，进程退出后下次请求重连。每条连接记录自己的 sessionId，EOF 只向这些会话发
`daemon-disconnected`，旧连接的迟到通知不会中断新连接上的会话。每个机器实例持有独立 client，异步请求在调度时
捕获该实例；显式断开取消其请求并回收子进程，旧实例不能自动重连或借用后来重新添加的
同名机器连接。已完成请求及时移除等待条目。对用户在界面上添加的远端机器，typed
local client 把子进程换成 `ssh <host> bash -lc 'exec agentdeckd'`，协议和依赖方向不变，
daemon 仍不监听网络。

Codex 本地 transport 已决定为 `agentdeckd` 直接持有 session-scoped
`codex app-server --listen stdio://` 子进程；不依赖用户全局 managed daemon/proxy。
Issue #3 已把该 transport 的 protocol v3 生命周期落到代码：单 owner 持有 child 与
RPC correlation，完成规范握手、顺序 turn、interrupt、close/wait、Unix 进程组消失确认
和 stderr pump join。
RuntimeHub 通过单一有序 worker 处理 lifecycle command，在清除路由后发
`SessionClosed`；stdin EOF 会 drain 已读命令并关闭 retained session，cleanup 无法确认则
poison 并退出 daemon。protocol v4 增加累计消息的 item identity/state/turnId，持久 CLI
和生产 RunRecord/diagnostics 已接线；desktop 解锁仍以完整 M0 的实际验收证据为准，见
`docs/AGENTDECKD_STATUS.md` 为准。

## 分层边界

- `agentdeck-desktop/`：macOS/Linux/Windows 的 GPUI executable。负责窗口、组件根节点、外壳布局（侧栏 / 空态 / 会话态 / 机器管理页）和桌面 selfcheck。`daemon.rs` 是唯一的数据入口：发送 `AgentList`、`AgentCapabilities`（同次读取 CLI 版本与完整 typed 能力）、`AgentInstall` / `AgentUpdate`（机器页安装／更新 CLI，命令由各 adapter 提供）、`Selfcheck`、`ProtocolVersion`、`History`、`TerminalList` / `TerminalRead`（侧栏 “Herdr” tab 选中或开着终端页时每 3 秒轮询，否则 30 秒，点开只读视图见 `herdr.rs`），以及新建与续聊的 `SessionStart` / `TurnStart` / `TurnCancel` / `ActionDecision` / `VendorControl`；消费 typed reply 与 `ServerEvent`，不解析 vendor JSON。`session_router.rs` 依据 typed `VendorCapabilities` 构造受支持的默认启动选项，以 `StreamingMessages` / `Approval` / `ClaudeCodePermissionMode` 控制消息、审批与权限模式命令；新建与续聊共用此路由，会话握手后的 `SessionCapabilities` 取代启动前缓存的能力。侧栏与空态卡片按 daemon 返回的 `AgentKind` 迭代生成，来源图标仅用它标识 agent，不按 vendor 分支路由会话操作。阻塞 IPC 一律走 GPUI background executor，UI 线程不等 daemon。机器页另在本机 `curl` 查 npm registry 的 CLI 最新版本（`versions.rs`），并能把与桌面端同版本的预编译 agentdeckd 从 GitHub Release 经 ssh 装到 Linux/macOS 远端的 `~/.local/bin`（`remotes.rs`）。
- `Sources/AgentDeckMobileCore/`：iOS 使用的平台无关 Swift 模型，禁止 import AppKit/UIKit。
- `agentdeck-protocol/`：本地 IPC 协议事实源 crate。分 trunk / capabilities / vendor 三个模块，`PROTOCOL_VERSION` = 11，`protocol_schema()` 聚合本地 v11 类型。
- `agentdeckd/src/ipc.rs`：re-export `agentdeck-protocol::*` 壳，保持 daemon 内 `crate::ipc::X` 引用不变。
- `agentdeckd/src/agent.rs`：`Agent` trait + `AgentKind` 枚举。两个 adapter 共享的逻辑在此，不得让 adapter 相互引用。
- `agentdeckd/src/runtime/`：`RuntimeHub`（stdin loop + stdout writer）+ `AgentRouter`（sessionId → agentKind → adapter）+ `hc_bridge`（C′ 第一阶段：本机装了 hc 时给每个 CC 会话起代理终端 `agentdeckd bridge`，经仅本用户可访问的本地 Unix socket 回连 daemon；外来消息排队到 turn 结束后包成“外部输入”交给 CC、对客户端作为带 `origin` 的用户轮，状态以 OSC 7501 镜像给 hc；这是 daemon 唯一的 listener，见 `docs/plans/2026-12-07-hc-proxy-phase1-design.md`）。
- `agentdeckd/src/codex/`：Codex app-server adapter。Codex vendor JSON、方法名和 schema 翻译只能留在此子模块。
- `agentdeckd/src/claude_code/`：ClaudeCodeAdapter。`claude` CLI 子进程接入，stream-json 解析，CC 特色能力（auth / history / permission / hooks）实现在此。
- `agentdeckd/src/record.rs`：run record 写入与脱敏，写入包含 `agent_kind` 字段。
- `agentdeckd/src/diag.rs`：诊断日志、自检和机器可读诊断报告，诊断事件带 `agent_kind`。
- `agentdeckd/src/platform.rs`：平台用户目录、PATH 与原生 executable 发现；Windows 只接受 `.exe`，vendor 安装策略仍由 adapter 决定。`agentdeck-desktop/src/platform.rs` 负责桌面路径与辅助命令设施，不跨越 typed client 边界。
- `agentdeckd/src/process.rs`：Windows 子进程先暂停创建、绑定 Job、再恢复；清理时终止并等待整个 Job。普通继承的子进程属于该树，由外部服务代理另行创建的进程不在这项所有权保证内。Unix 保持原有独立进程组语义。
- `agentdeck-cli/`：参考客户端与门控 E2E 驱动。提供 `agentdeck` 二进制，不在 GUI 实时通路上。
- `protocol/`：官方 Codex app-server schema 快照和 spike 事实源。
- `protocol/agentdeck/`：AgentDeck 自身中立协议 JSON Schema 快照（schemars 派生，`cargo test` 漂移测试守护）。
- `docs/plans/`：设计、实施计划和决策历史。

## 不变量

### 废止的旧不变量（v0.1，v0.2 起不再适用）

| # | 旧不变量 | 废止理由 |
|---|---|---|
| W1 | Swift 层不得解析 Codex vendor JSON | 新方向要求 vendor SubView 直接消费 vendor 类型 |
| W2 | 中立 IPC 中不出现 vendor 字样 | 改成「主干中立 + vendor 命名空间允许 vendor 前缀」 |
| W3 | Codex 持久化策略字段只能留在 daemon adapter | persistence 必须在 UI 暴露 |

### 保留的不变量（K 系列，v0.1–v0.2）

- **K1**：daemon 的 stdin 主循环不得被单个 turn 阻塞；长时间工作放到 worker。
- **K2**：`RuntimeHub` 必须按 `sessionId` 阻止同一 runtime 并发 turn；session 创建时 `agentKind` 不可变，整个生命周期固定到一个 adapter。
- **K3**：每个 turn 的成功、失败或取消 terminal 发出前，worker 必须先释放 turn-local 占用；连接仍健康时 session 回到 Ready 并保留 session-scoped child。只有 `SessionClosed` 表示 session 已结束，且必须在 direct child wait、所属进程树清理确认（Unix 进程组 / Windows Job）、pump 停止和路由清理后发送。
- **K4**（加强）：所有事件主干消息必须带 `agentKind` 字段。
- **K5**：run record 与 diagnostic log 写入平台数据根目录下的 `AgentDeck/`（stable）或 `AgentDeck-Dev/`（dev）。根目录为 macOS 的 `~/Library/Application Support/`、Linux 的 `~/.local/share/`、Windows 的 `%LOCALAPPDATA%`（缺失时回退用户目录下 `AppData\Local`），不得写入用户项目 git。
- **K6**：`AGENTDECK_DATA_DIR` / `--profile` / `AGENTDECK_PROFILE` 控制数据目录隔离，不影响 vendor 登录状态或 vendor 历史。
- **K7**：写入前做 best-effort 密钥脱敏；写失败不能静默，必须在可诊断位置暴露。
- **K8**：vendor schema 不手写，Codex 协议来自官方 `codex app-server generate-json-schema`。
- **K9**：AgentDeck 不读取、不保存、不转发任何 vendor token（Codex 或 Claude Code）。
- **K10**：`schema_matches_committed_snapshot` 漂移测试随 `cargo test` 运行；协议类型变更未重生成快照则失败。
- **K11**：历史管理请求的 `requestId` 在线协议中保持可选以兼容旧客户端；生产桌面与 CLI 客户端必须始终发送唯一值，daemon 必须在成功和错误终态回复中原样回显。客户端只接受与当前请求严格匹配的回复，并忽略其他请求或已超时请求的迟到回复。

### 新增不变量（N 系列，v0.2 起）

| # | 不变量 | 守护方式 |
|---|---|---|
| **N1** | **两层协议**：`AgentItem`、turn/session terminal、`SessionStarted`、`SessionCapabilities`、`Error` 等主干必须 vendor 中立；vendor 字段默认只能出现在 `capabilities.*` / `vendorControl.*` / `vendorPanel.*` 三个命名空间下。唯一例外是 `ActionRequest.vendor`，用于 typed approval detail，禁止任意 JSON 透传 | schemars 派生 + `neutrality_tests.rs` 静态断言 |
| **N2** | **Capabilities Handshake**：daemon 在 `SessionStarted` 后必须立即发 `SessionCapabilities`，且早于该 session 的 `TurnStarted` / `AgentItem` / approval 等运行事件；UI 必须按它路由控件渲染；禁止 UI 硬编码 vendor 分支 | daemon M0 集成测试 + GPUI `SessionRouter`、live 状态机单测与静态边界测试 |
| **N3** | **Adapter 互不知晓**：`agentdeckd/src/codex/` 不依赖 `claude_code/` 任何类型，反之亦然；共享逻辑下沉到 `agent.rs` trait | cargo 模块依赖检查 |
| **N4** | **Adapter 内 vendor JSON 不外泄**：被 IPC 推到 UI 的 vendor 字段必须经 adapter 显式建模，禁止 `serde_json::Value` 透传 | `capabilities_namespace_is_typed` 测试断言 |
| **N5** | **一等公民对称约束**：`CodexAdapter` 实现的每个非独有 capability，`ClaudeCodeAdapter` 必须有等价实现或文档化"不适用"原因 | capability 矩阵文档 + cargo test |
| **N7** | **`SessionCapabilities` 必须先于该 session 任何 `AgentItem`** | 集成测试断言序 |
| **N8** | **CC 数据事实唯一来源**：AgentDeck 不为 CC 维护任何元数据层；不在 `~/Library/Application Support/AgentDeck/` 下创建 `cc-meta/` 目录 | code review + 文件存在性断言 |

## 依赖方向

```text
agentdeck-desktop
  -> GPUI / gpui-component
  -> typed local client（agentdeck-desktop/src/daemon.rs）
  -> agentdeck-protocol
  -> agentdeckd（子进程，JSONL stdio）

daemon main
  -> ipc（re-export agentdeck-protocol）
  -> AgentRouter → CodexAdapter / ClaudeCodeAdapter
  -> record / diag
  -> codex app-server child process / claude CLI child process

agentdeck-cli（参考客户端 / E2E 驱动，与 GUI 互相独立）
  -> agentdeck-protocol（共享类型）
  -> ProcessTransport → daemon stdio child process
```

允许的跨层访问应沿上图向下：
- UI 不允许跳过按 `SessionCapabilities` 建立的 typed capability routing 直读 vendor 字段。
- `CodexAdapter` 不允许调 `ClaudeCodeAdapter`，反之亦然。
- 新增功能如需反向依赖，先把接口下沉到 `agent.rs` trait 或 `agentdeck-protocol`。

## 协议即契约

`agentdeck-protocol` crate 是 IPC 协议的唯一事实源：

- `PROTOCOL_VERSION`：当前为 11。v11 为 `AgentItem::UserMessage` 增加可缺省的 `origin: MessageOrigin`（`agent` / `notice` / `external` 加可选地址与名字），标记从会话外经 hc 代理投递的用户轮（`agentdeckd/src/runtime/hc_bridge.rs`，设计见 `docs/plans/2026-12-07-hc-proxy-phase1-design.md`）。v10 增加只读终端宿主命令 `TerminalList` / `TerminalRead { terminal }` 与中立类型 `TerminalInfo`（地址、where 标题、程序自报的 app/state/kind、cwd，能映射时带 `agentKind` / `threadId`），admin 回复为 `reply: "terminalList"` / `"terminalRead"`（后者回显 `terminal`）；daemon 经该机器上的 herdr-core（`hc`）取数，没装 hc 时为空列表（`agentdeckd/src/terminals.rs`，设计见 `docs/plans/2026-12-07-herdr-terminals-readonly-design.md`）。v9 为 `TurnStart` 与 `InitialTurn` 增加可缺省的 `images: ImageAttachment[]`
  （`mediaType` 限 png/jpeg/gif/webp + base64 `data`，内联传输以便经 ssh 送到远端 daemon；一轮至少有文字或图片），
  `AgentItem::UserMessage` 同步增加可缺省的 `images`，历史回放时带出用户发过的内联图片，
  Codex 译为 `UserInput` 的 data URL image，CC 译为 stream-json image content block。v8 为审批补 `ActionRequest.detail`、`ActionKind::ApprovePlan`、
  `ActionDecision.message` 与 CC `canPersist`，提问用 `ActionKind::AnswerQuestions` + `ActionRequest.questions`
  + `ActionDecision.answers`，新增 CC 面板事件 `PermissionModeChanged`（新字段均可缺省，
  v7 形状仍可解码）。v7 增加 `AgentInstall { agentKind }`，v6 增加 `AgentUpdate { agentKind }`，通过 admin 回复返回
  安装／更新输出或错误；`Selfcheck` 回复携带 daemon 版本。桌面端确认 `protocolVersion` 与当前版本一致（v11）
  后才开放 CLI 安装／更新，旧 daemon 的只读历史继续可用，Swift Core 同步命令编解码。
  v5 增加 `HistoryReply` / `HistoryWarning`，历史成功回复
  保留顶层 `response` 并可携带同层 `warnings`；`HistoryReply` 只表示成功内容，忽略
  `reply` / `requestId` 等 envelope 字段，关联校验和错误识别仍由 client 负责。
  Swift Core 同步对应 Codable 类型。失败仍走 `error`。v4 的 `AgentItem` 必须携带 `turnId`、`itemId` 与
  `state`（streaming/completed），同 item 的文本是累计快照。v3 引入 caller-owned `sessionId` / `turnId`、显式
  `TurnStart` / `TurnCancel` / `SessionClose` 和两级 terminal；Codex 与 Claude Code
  均已迁移，`TurnComplete` 仅为 wire 兼容保留、不再产生。
- `protocol_schema()`：schemars 从 Rust 类型派生的 JSON Schema，聚合所有 v11 公共类型。
- 快照：`protocol/agentdeck/agentdeck-protocol.schema.json`（`UPDATE_SCHEMA=1 cargo test -p agentdeck-protocol schema_matches_committed_snapshot` 重生成）。
- 漂移测试随 `cargo test` 运行。
- 中立性测试（`neutrality_tests.rs`）守护 N1/N4。

## 变更指引

- **改 UI 行为**：改 `agentdeck-desktop/`，并对照当前 GPUI 设计计划；不要从历史 AppKit 计划复制实现。
- **改 IPC**：同步更新 Rust 协议、仍由 iOS 消费的 Swift Core mirror、测试、schema 快照和 README/架构文档。
- **改 Codex 协议翻译**：先看 `protocol/SPIKE_FINDINGS.md` 和 `protocol/CODEX_VERSION.txt`，再改 `agentdeckd/src/codex/` 子模块。
- **改 daemon session 生命周期**：先看 `docs/AGENTDECKD_STATUS.md`、Codex 生命周期 ADR 和 agentdeckd M0 设计；状态升级必须同步更新能力矩阵。
- **改 CC 协议翻译**：先看 `docs/plans/completed/2026-06-30-unified-shell-v02-design.md` § 5，再改 `agentdeckd/src/claude_code/` 子模块。
- **改诊断或记录**：同步更新 `docs/AGENT_DIAGNOSTICS.md` 和 `docs/QUALITY.md`。
- **新增 adapter**：在 `agentdeckd/src/<vendor>/` 下建子模块，实现 `Agent` trait；在 `AgentRouter` 注册；在 `agentdeck-protocol` 的 `VendorCapabilities` / `VendorSessionOptions` 枚举中添加对应 variant；更新 `agentdeck-cli` 的 `--agent` 可选值。新 adapter 不得要求 UI 知道该 adapter 的 vendor JSON（N2），也不得修改现有 adapter capability（N5）。
