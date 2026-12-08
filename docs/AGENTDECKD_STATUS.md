# agentdeckd 功能完整度

本文持续追踪 `agentdeckd` 已落地能力、当前缺口和验证证据。它描述当前代码事实，
不代替产品北极星、稳定架构或具体实施计划。

- 首次盘点基线：`7bebadc`（2026-08-17）
- 2026-12-08 复核基线为 `70fa30e`，AgentDeck IPC 当前为 **v11**。v4 引入累计消息，v5 增加历史 warnings，v11 增加外部输入来源。
  六条原始 issue 的判定、复现与验收范围见 [M0 剩余缺口评估](plans/completed/2026-12-08-agentdeckd-m0-gap-review.md)。
- M0 历史验证：2026-09-21，基于 `32f10e6` 的变更。完整离线门禁、8 项实际 CLI
  fake 集成、Swift 和 CLI 自检通过；真实 Codex 四轮 M0 在下述临时配置覆盖环境通过，
  当时的本机默认配置与 0.145.0 不兼容，历史列表首轮超时、复验通过但耗时接近 deadline。
  iOS iPhone 17 Simulator 已执行 21 项测试且全部通过。详见 [M0 CLI 实施记录](plans/completed/2026-09-21-backend-m0-cli-implementation.md)。
- 当前桌面边界：GPUI 桌面已连接 daemon，使用 `AgentList`、`History` 与新建会话、续聊所需的
  SessionStart / TurnStart / TurnCancel / ActionDecision，以及 CC 权限模式的 VendorControl。Claude Code 续聊已真实验证，
  Codex 从桌面发送未验证，本页其余 backend 能力仍不能视为桌面端可用能力。
- 运行时策略：复用本机 Codex，macOS 桌面端优先、CLI 兜底。历史 list/read 接受首个
  版本探测成功的运行时，版本不同仅 warning；live session 仍保留精确版本门禁。
  warning 显示实际版本、路径和已验证基线；历史 RPC/解码失败保留实际运行时
  信息与方法名，只在方法明确不支持时给出确定提示，其他失败不武断归因为协议。
  桌面未知历史条目显示不支持提示；自带 Codex 与自动下载暂不实施。
- 2026-09-24 历史读取验收使用 `codex-cli 0.155.0-alpha.16`，该版本至今仍是 live session 的固定版本。
  当时的 AgentDeck IPC 为 v5，历史成功回复可携带 warnings。列表包含全部 provider，正文经稳定的
  `thread/turns/list` 按页读取完整条目，不启用 `experimentalApi`。本版本真实 CLI
  list/read、桌面正文与 50 → 100 条加载更多已验收，证据见只读历史实施记录。
- 当前 Codex 接入：`agentdeckd` 直接启动 `codex app-server` 子进程；不使用 managed
  daemon/proxy。session-scoped owner 已接通累计消息、持久 CLI 和生产运行记录；
  真实 vendor 证据必须与离线结果单独记录。
- desktop 接入前的目标边界：
  `docs/plans/2026-08-17-codex-app-server-lifecycle-adr.md` 与
  `docs/plans/2026-08-17-agentdeckd-minimum-stable-boundary-design.md`。代码实现包含生命周期、streaming/item identity、持久 CLI 与 RunRecord/diagnostics；
  M0 已完成限定环境验收；GPUI desktop 已接入历史、新建会话与续聊。

## 状态定义

本页只使用以下四种状态：

| 状态 | 含义 |
| --- | --- |
| 较完整 | 主要路径和失败路径已经实现并有对应测试；剩余问题不阻断该能力在当前边界内使用。 |
| 部分 | 主要路径可运行，但存在会影响受支持用法的明确缺口，或缺少关键真实链路证据。 |
| 骨架 | 类型、接口、helper 或局部测试已存在，但尚未接入生产事件流或没有形成可操作闭环。 |
| 未接通 | 当前入口无法使用该能力，或实现明确返回不支持、丢弃关键事件、仅返回无效果 Ack。 |

## 事实源

判断按以下优先级取证：

1. `agentdeck-protocol/src/`：AgentDeck 中立 IPC 类型、capabilities 和 schema 派生源。
2. `agentdeckd/src/runtime/`、`agentdeckd/src/agent.rs`：daemon 调度、session 路由和
   adapter 契约。
3. `agentdeckd/src/codex/`、`agentdeckd/src/claude_code/`：两家 vendor 的启动、
   翻译、审批、取消和历史实现。
4. `agentdeckd/src/record.rs`、`agentdeckd/src/diag.rs`：运行记录与诊断基础设施。
5. `agentdeck-cli/src/`、`agentdeck-cli/tests/`：当前可操作入口与 E2E 证据。
6. `protocol/`：由官方 `codex app-server generate-json-schema` 生成的 Codex 协议快照。

README、架构、诊断和计划文档用于解释目标与不变量；当文档描述和可执行代码不一致
时，以代码、协议快照及可复验结果为当前状态依据，同时修正文档漂移。

## 能力矩阵

| 范围 | 能力 | 状态 | 当前事实与边界 | 主要证据 |
| --- | --- | --- | --- | --- |
| daemon runtime | JSONL stdin/stdout 与单 writer | 较完整 | 能解析 `ClientCommand`，统一串行写出 streaming event 与 admin reply；坏 JSON 会返回结构化错误。 | `agentdeckd/src/runtime/hub.rs` |
| daemon runtime | lifecycle 有序且不阻塞 admin | 较完整 | stdin loop 只把 SessionStart/TurnStart/TurnCancel/SessionClose 入一个有序 worker，防止生命周期命令互相越过；admin 与 history 留在独立路径，因此慢 handshake/control 期间 Ping 仍可响应，history 有总 timeout。stdin EOF 会先 drain 已读 lifecycle 命令，再关闭并等待 retained session；stdout 写失败则立即停止 intake、丢弃尚未执行的 lifecycle 命令、关闭/回收已 retained session，并由 daemon 返回原始 I/O error。 | `agentdeckd/src/runtime/hub.rs` |
| daemon runtime | adapter 注册与 typed router | 较完整 | Codex、Claude Code 通过同一 `Agent` trait 注册，按 `AgentKind` 和 `sessionId` 路由；两家实现互不依赖。 | `agentdeckd/src/agent.rs`、`agentdeckd/src/runtime/router.rs` |
| daemon runtime | session 生命周期与并发约束 | 部分 | sessionId/turnId 由调用方生成；同一 Codex owner 复用 child/thread，并拒绝并发或重复 turn。SessionClosed 在 child wait、进程组消失、pump join 和路由清理后发出；cleanup 失败 poison 并退出。固定版 Codex 的真实四轮复用了同一 PID/threadId，诊断只记录一次 spawn。Claude Code 自 2026-10-20 起也是 session-scoped owner：一个常驻 stream-json 子进程跑多轮，拒绝并发 turn；owner 保存启动 PGID，即使主进程已 wait 也回收同组工具进程并确认组消失，无法确认时返回 `cc-cleanup-failed`，不报告成功清理。 | `agentdeckd/src/codex/session.rs`、`agentdeckd/src/claude_code/session.rs`、`agentdeck-cli/tests/support/live.rs` |
| daemon runtime | turn cancel / session close | 部分 | Codex TurnCancel 使用官方 interrupt，健康会话回 Ready；SessionClose 才回收 child。session live 暴露完整控制命令，run/continue 保留自动 close/wait；真实四轮已证明第三轮取消后第四轮成功，最终 child/进程组消失。2026-12-08 已用固定版与本机配置复验。Claude Code TurnCancel 走 stream-json `interrupt` control request，结果映射为 canceled/ready，2026-10-20 真实验证通过。 | `agentdeckd/src/codex/session.rs`、`agentdeck-cli/src/commands.rs` |
| admin | ping、协议版本/schema、agent list/capabilities | 较完整 | 已有 typed command 和 CLI 入口，回复由单 writer 输出。 | `agentdeckd/src/runtime/hub.rs`、`agentdeck-cli/src/` |
| admin | CLI 安装／更新 | 部分 | IPC v7 新增 `AgentInstall`，与 `AgentUpdate` 共用执行器；各 adapter 提供官方原生安装脚本或 CLI 自更新命令，600 秒超时。下载失败会返回错误；stdin EOF 或 stdout 写失败会取消操作、终止进程组并等待回收。App 内置 Codex 返回 `agent-update-unsupported` 并引导通过对应 App 更新。离线 fake 覆盖安装／更新成功、失败、超时和断开清理；真实 CLI 安装、更新与登录尚未验收。桌面只向协议匹配的 daemon 发送写请求，不自动重试；安装完成后刷新版本和历史，登录仍由用户在官方 CLI 完成。 | `agentdeckd/src/runtime/hub.rs`、`agentdeckd/src/runtime/router.rs`、`agentdeck-desktop/src/daemon.rs` |
| admin | selfcheck | 部分 | `agentdeckd --selfcheck` 验证数据目录、诊断和 record 写入；CLI selfcheck 验证 daemon IPC 与静态 adapter 注册。两者都不证明 vendor CLI 登录、握手、真实 turn 或历史来源健康。 | `agentdeckd/src/main.rs`、`agentdeckd/src/runtime/hub.rs` |
| Codex | app-server 进程与 JSON-RPC | 部分 | locator 在共享 5 秒预算内先探测 macOS ChatGPT.app 自带 executable，再探测 PATH 与常见 CLI 位置。历史使用首个版本探测成功的候选，不匹配只 warning；live session 跳过不匹配候选，要求精确匹配。缺失候选跳过，其他探测失败立即返回。`AGENTDECK_CODEX_BIN` 显式绝对路径覆盖自动查找且不回退；probe 与 spawn 使用同一规范化路径。live 与 short-lived 路径均在 initialize response 后发送 `initialized`；live close 确认 direct child、进程组与 stderr pump 清理。固定版 `0.155.0-alpha.16` 的真实四轮已通过。 | `agentdeckd/src/codex/app_server.rs`、`agentdeckd/src/codex/session.rs`、`protocol/ClientNotification.json` |
| Codex | 新 session | 部分 | `SessionStart` 先完成 initialize → initialized → thread/start 或 thread/resume，再发 `SessionStarted`、`SessionCapabilities`；可携 initial turn，且启动前校验 caller ID、cwd 和固定 M0 options。固定版已在本机配置下完成真实握手、新建 thread 和首轮 prompt。0.145.0 的历史回执另覆盖 thread/start 失败后的清理。 | `agentdeckd/src/codex/adapter.rs`、`agentdeckd/src/codex/session.rs` |
| Codex | resume 与 live 后续 turn | 部分 | resume 验证 threadId 和固定选项，并以 `excludeTurns=true` 省去未使用的历史轮次；session live 可在同一 daemon/owner/thread 上启动后续 turn。固定版已验证同一 live 会话内的后续轮次。one-shot run/continue 的真实回执来自 0.145.0，两条命令各自启动 daemon，完整启动配置恢复仍待验证。 | `agentdeckd/src/codex/session.rs`、`agentdeck-cli/tests/e2e_codex.rs` |
| Codex | 固定 M0 options / capabilities | 部分 | 仅接受 never/read-only/medium、persistApproval=false、无 MCP；只声明 StreamingMessages。审批、工具展示和正式 coding session 默认配置不在 M0 范围。 | `agentdeckd/src/codex/adapter.rs`、`agentdeckd/src/codex/capabilities.rs` |
| Codex | 消息、reasoning、plan、shell、diff、tool 翻译 | 部分 | 常见 completed item 与 `functionCallOutput` 能映射到中立类型，未知 item 有受限 raw 降级；若干 progress、usage 和 vendor panel 信息未进入主干。 | `agentdeckd/src/codex/translate.rs` |
| Codex | 客户端可见累计 streaming | 较完整 | 每个非空 assistant delta 发累计快照，带官方 itemId、caller turnId 和 streaming/completed；最终文本不回退、completed 不重复，终态清空缓存。官方形状 fixture、实际 CLI fake 和限定环境的真实四轮链路均覆盖跨轮复用及顺序。 | `agentdeckd/src/codex/translate.rs`、`agentdeckd/src/codex/session.rs` |
| Codex | turn 终态 | 部分 | owner 将官方 completed/failed/interrupted 分别映射为 succeeded/failed/canceled。`turn/interrupt` 被拒时，已收到的官方终态仍决定轮次结果。运行中请求关闭会话时，TurnFinished 携带 closing，清理后发 SessionClosed。失败诊断写入成功时附 diagnosticRef。`inProgress` 按 fatal protocol failure 收口。summary 的 elapsedMs 使用 daemon 从接受该轮起的单调时钟。每个已接受 turn 使用 typed `TurnFinished(outcome,nextState)`；Claude Code 也已改发 `TurnFinished`，旧 `TurnComplete` 不再由任何 adapter 产生。真实 succeeded/canceled 已在限定环境验收；真实 failed turn 仍未验收，token usage 尚未进入 summary。 | `agentdeckd/src/codex/session.rs`、`protocol/ServerNotification.json` |
| Codex | command/file/permission 审批 | 未接通 | M0 固定 `approvalPolicy=never`，capabilities 不宣称 approval，`submit_decision` 明确返回不支持。owner 收到任意带 id 的 server request 会回匹配 JSON-RPC not-supported error，并 interrupt/fail 当前 turn，避免静默悬挂；交互式 typed approval 留在 M0 外。 | `agentdeckd/src/codex/adapter.rs`、`agentdeckd/src/codex/session.rs` |
| Codex | history list/read | 部分 | 列表使用官方 `thread/list(modelProviders=[])`；正文用 `thread/read(includeTurns=false)` 核对会话，再用稳定的 `thread/turns/list(itemsView=full, sortDirection=asc)` 读完所有页，不启用 `experimentalApi`。候选查找与 RPC 共用 28 秒工作预算，另预留 2 秒 cleanup；任一页失败不返回部分历史。升级后的真实读回见实施记录，大历史时延风险仍保留。 | `agentdeckd/src/codex/history.rs`、`agentdeckd/src/codex/app_server.rs`、`protocol/codex_app_server_protocol.v2.schemas.json` |
| Codex | history archive/unarchive/rename | 未接通 | 三项当前都返回明确的 `codex-*-not-supported` 错误。 | `agentdeckd/src/codex/history.rs` |
| Claude Code | 安装、版本、认证预检 | 部分 | 有结构化 failure code 和启动前探测；selfcheck 本身不执行完整真实 turn。 | `agentdeckd/src/claude_code/auth.rs`、`agentdeckd/src/claude_code/capabilities.rs` |
| Claude Code | 新 session 与多轮 | 部分 | 以 `--print --input-format/--output-format stream-json --permission-prompt-tool stdio` 启动常驻子进程，子进程环境覆盖 `CLAUDE_CODE_ENTRYPOINT=agentdeck`（避开 `sdk-cli` 额度加权，#97074；未经真实会话读回），daemon 预生成 `--session-id`；`TurnStart` 往同一进程写 user 行。2026-10-20 claude 2.1.304 真实三轮（审批、中断、切模式）通过；尚无门控 E2E 测试固化。 | `agentdeckd/src/claude_code/adapter.rs`、`agentdeckd/src/claude_code/session.rs` |
| Claude Code | resume / continue | 部分 | `SessionStart.resumeThreadId` 以调用方选项 `--resume`，真实续聊已验证。旧 `continue_thread` 入口仍强制 `bypassPermissions`。 | `agentdeckd/src/claude_code/adapter.rs` |
| Claude Code | 消息、tool、hook、system status 翻译 | 部分 | completed snapshot 与主要事件可中立化；`result` 映射为 `TurnFinished`（success → succeeded，其余 → failed/`cc-turn-failed`）。工具进度与部分终态信息不保真。 | `agentdeckd/src/claude_code/translate.rs` |
| Claude Code | 客户端可见实时 delta | 较完整 | text/thinking delta 按 content block 累计成 Streaming 快照（itemId=`<messageId>:<index>`），随后的 assistant snapshot 用同一 itemId 收为 Completed。 | `agentdeckd/src/claude_code/translate.rs` |
| Claude Code | 审批 | 部分 | `can_use_tool` control request → `ActionRequest`（requestId=control request_id）；decision 回 `control_response` allow(updatedInput)/deny，`persist` 附带 `updatedPermissions`。v8 起附完整 `detail`（命令、patch、写入内容、计划 markdown）、`canPersist`，ExitPlanMode 映射为 `approvePlan`，AskUserQuestion 映射为 `answerQuestions`（`questions` 中立结构，approve 带 `answers` 写入 `updatedInput.answers`），deny 可带反馈 `message`。离线 fake 与真实 allow/deny/persist/计划拒绝后改计划均验证；桌面按会话 Approval 能力展示完整审批卡，多个 requestId 排队，断线和写失败清空；权限卡与问答卡的点击、草稿保留及滚动已通过 fake daemon 实窗验证；本轮未重跑真实 vendor E2E。 | `agentdeckd/src/claude_code/session.rs`、`agentdeckd/src/claude_code/translate.rs` |
| shared | 图片输入 | 部分 | v9 `TurnStart` / `InitialTurn.images`（png/jpeg/gif/webp base64 内联）；router 与 Codex owner 校验“文字或图片至少一项、格式受支持”。Codex 译为 `{"type":"image","url":"data:…"}`，CC 带图时 `content` 改为 text + image(base64) block 数组，纯文字仍是字符串。`AgentItem::UserMessage.images` 在历史回放时带出用户图片（CC base64 image block、Codex data URL）。离线单测覆盖两侧格式化、校验与历史解析；CC 真实收图与真实历史带图已验证，Codex 未验证。 | `agentdeckd/src/codex/session.rs`、`agentdeckd/src/claude_code/session.rs` |
| shared | 终端宿主只读（herdr-core） | 部分 | v10 `TerminalList` / `TerminalRead`：经 `hc connect` 的 `terminal.list` 只列上报过 7501 状态的 agent 终端，`hc read --json` 取屏幕；没装 hc 回空列表，hc 卡住 5 秒超时回错误；CC 终端按前台 pid 的 `~/.claude/sessions/<pid>.json`（未文档化内部文件，只读 `sessionId`）再按 `alma.session` 标签映射，Codex 只按标签，`machine/tN` 不映射。离线单测覆盖解析与映射，`agentdeckd/tests/terminals_hc.rs` 用临时 `HC_SESSION` 加探针终端经真实 daemon stdin 验证；本机真实 core 只读冒烟与桌面截图已做。未做事件推送（桌面 3 秒轮询）、远端 hc 实测。 | `agentdeckd/src/terminals.rs` |
| shared | 会话加入 hc 网络（C′ 第一阶段） | 部分 | 本机装了 hc 时每个 CC 会话起代理终端（`agentdeckd bridge`，标签 `agentdeck.session`），经本地 Unix socket（目录 0700、socket 0600）回连 daemon；CC 子进程注入 `HC_TERMINAL_ID=<代理>`；外来消息每会话 FIFO，turn 结束后作为带 `UserMessage.origin`（v11）的用户轮投递；状态 idle / working / blocked(permission\|question) 以 OSC 7501 镜像，收信立刻报 working（已 blocked 时不覆盖），每轮结束按序报 idle 保证 hc `turn` 与投递对齐；送给 CC 的正文统一包成外部输入（随机 id 定界、来源自称、不授予权限）；bridge 以一次性凭据握手、绑定后不可替换；hc 按机器页规则发现并要求 core 第 1 代 ≥ 0.1.23；`SessionClosed` 或 daemon 退出时代理终端退出并被 `--rm` 删除。`agentdeckd/tests/hc_bridge.rs` 用 fake claude + 临时 `HC_SESSION` 覆盖设计 7.5 的离线验收与降级。已知：hc 0.1.23 的忙时 `send --wait` 在当前一轮结束时返回，不等自己那一轮。本机真实探针已完成：2026-12-08 在 `1b7fd89`、CC 2.1.336、hc 0.1.23 上读回外来投递、子会话回信、default 模式下 Bash 单次审批和关闭回收。此前桌面探针中的权限模式异常仍未归因。Codex、跨机、中途注入、`hc interrupt` 与持久化仍在范围外。详见 [C′ 实测记录](plans/2026-12-07-hc-proxy-phase1-design.md)。 | `agentdeckd/src/runtime/hc_bridge.rs` |
| Claude Code | history list/read | 部分 | 能扫描 CC 原生 JSONL 并构造列表和读取结果；这是本地格式解析，需随受支持 CC 版本持续验证保真性。 | `agentdeckd/src/claude_code/history.rs` |
| Claude Code | history rename | 已实测 | 按 threadId 定位原生 JSONL，在会话原 cwd 执行 CC 原生改名。离线回归覆盖最近 2,000 条之外的会话。2026-12-08 在 macOS、CC 2.1.336 的临时空目录中新建会话并改名，随后用新 CLI/daemon 执行 history list，按同一 threadId 精确读回新标题。 | `agentdeckd/src/claude_code/history.rs`、`agentdeck-cli/tests/e2e_claude_code.rs` |
| Claude Code | history archive/unarchive | 未接通 | 普通会话直接返回 `cc-archive-not-supported` 或 `cc-unarchive-not-supported`。实际 CLI 离线回归验证两项退出码为 3、供应方零调用。 | `agentdeckd/src/claude_code/adapter.rs`、`agentdeck-cli/tests/history_mutations.rs` |
| shared history | 跨 agent list | 较完整 | 两个来源并发查询、独立 deadline、best-effort 合并、按最近活动排序并应用总 limit；全部失败与合法空结果可区分。 | `agentdeckd/src/runtime/router.rs` |
| vendor control | session 内控制更新 | 部分 | typed payload 与路由存在；Codex 返回 requires-new-turn。CC 的 `UpdatePermissionMode` 经 `set_permission_mode` 即时生效，含会话中切到 bypassPermissions（启动带 `--allow-dangerously-skip-permissions`）；结果按 CC 回包发 `PermissionModeChanged` 或 `cc-permission-mode-rejected`，CC 自身的模式变化（计划批准、persist 的 setMode）也会推送。VendorControl 与 SessionStart/TurnStart 同走有序 lifecycle 队列。其余 CC 控制仍返回 not-supported。 | 两个 adapter 的 `submit_vendor_control` |
| observability | run record | 较完整 | router 在 spawn 前打开 session record，单 writer 按事件顺序 append，SessionClosed 后写 footer；启动失败或 legacy EOF/cancel 的遗留记录在 writer drain 后收尾。open/append/close 失败发非终态告警，诊断成功落盘时提供引用；连续 append 失败仅首次及终态告警。多个 daemon 在同一数据目录独占创建 header；已用 sessionId 返回 `session-already-exists` 并提示换 ID，跳过 vendor 启动，旧记录和旧引用保持原样。CLI 仍等待真实 terminal。JSONL/脱敏/数据目录格式保持不变。 | `agentdeckd/src/runtime/router.rs`、`agentdeckd/src/runtime/hub.rs`、`agentdeckd/src/record.rs` |
| observability | diagnostic log/report | 部分 | Codex lifecycle 已覆盖 spawn/version/PID、RPC、turn outcome、interrupt、cleanup；failure diagnosticRef 仅在成功落盘后返回，对应实际 runId/eventSeq。写失败省略引用并保留 stderr fallback；report 默认展示最近 20 条，`diagnostics report --ref <runId:eventSeq>` 可在完整日志中精确查找。CC 审批错误可经 writer 补 session 引用，history 的 admin 错误仍缺此关联。 | `agentdeckd/src/diag.rs`、`agentdeckd/src/codex/session.rs` |
| quality | 默认测试离线安全 | 较完整 | 真实 session、prompt、history、auth 和 vendor process 测试统一只认 `AGENTDECK_E2E=1`；普通 version/auth probe 使用可注入 fake。marker tripwire 通过临时 HOME 隔离用户 vendor history 与默认 AgentDeck data dir，并通过 `AGENTDECK_CODEX_BIN` 绑定 Codex marker，验证标准 workspace tests 不执行 vendor shim；macOS workflow 已配置该门禁，首个 hosted run 已在 2026-08-18 通过。普通 passed 仍不代表真实 E2E 已执行。 | `agentdeckd/tests/support/mod.rs`、`scripts/verify-offline-tests.sh`、`.github/workflows/offline-ci.yml` |
| CLI | admin、session、history | 部分 | session live 在一个 daemon 连接上双向转发 typed JSONL，支持顺序多轮、cancel、close、Ping，EOF 有序关闭。run/continue 保持 one-shot；record_write_failed 不终止健康会话。实际 CLI 配合替身验证了 ActionDecision/VendorControl、持久授权拒绝后原请求重试，以及最终错误 JSON 保留 daemon 的诊断引用。macOS 上的 EOF、坏输入和 SIGINT 均验证了进程回收及唯一 SessionClosed/footer。 | `agentdeck-cli/src/commands.rs`、`agentdeck-cli/src/client.rs`、`agentdeck-cli/tests/session_live.rs` |
| product integration | GPUI desktop → daemon | 部分 | bundle 自带 `agentdeckd`；桌面每台机器维持一个常驻 daemon 连接（远端经 SSH stdio），按 requestId 多路复用 JSONL，用 `AgentList` + `History(List/Read)` 驱动侧栏与会话记录，阻塞 IPC 走 background executor，selfcheck 不连 daemon。读取失败支持自动与手动重试，每来源按 50 条扩展，最多 2,000 条。2026-09-23 的 alpha.16 实窗已验收 Codex 正文及 50 → 100 条加载更多，Claude Code 返回 49 条。2026-10-20 起可续聊已有会话：`AgentCapabilities` 缓存完整 typed 能力，`SessionRouter` 构造受支持的默认选项，会话握手后按 `SessionCapabilities` 控制续聊与审批；生命周期命令只写不等回复，断线仅向该连接的 sessionId 推 `daemon-disconnected`。CC 续聊、流式与审批条已有实窗截图证据，审批与问答点击已通过 fake daemon 实窗验证，C′ 的本机桌面探针已观察到真实 Bash 单次允许后工具继续；完整审批与问答的真实桌面点击仍待验收。主页 agent 卡片“＋”可新建会话（不带 resumeThreadId 的 SessionStart，见 `plans/2026-10-20-cc-interactive-session-design.md` 的“P4 桌面新建会话”）；权限模式控制按会话能力路由，旧协议 daemon 保留历史但禁用交互。 | `agentdeck-desktop/src/daemon.rs`、`agentdeck-desktop/src/session_router.rs`、`agentdeck-desktop/src/shell.rs`、`script/build_and_run.sh` |

## 当前验收边界

- 2026-12-08，#5 在 `0edc721`（含 #4、#6）使用固定版 `codex-cli 0.155.0-alpha.16` 和本机配置首次通过。四轮共用同一 PID/threadId，第三轮取消后第四轮成功。唯一 SessionClosed、子进程回收以及同一记录内唯一的 header/footer 均已核对。[真实复验](plans/completed/2026-12-08-agentdeckd-m0-gap-review.md#真实复验)
- **#10 本地 Codex M0 技术验收已完成。** 同提交通过本地默认离线门禁，失败诊断引用有替身回执，真实会话只声明 `streamingMessages`。GitHub 上 #3、#7 已关闭，正式关闭 #10 仍待 #4、#5、#6 链接证据并关闭，以及该提交的 `Offline CI / offline` 通过。
- #4 的累计 streaming、#5 的持久连接用例及 #6 的生产记录/诊断已实现。#4 的取消竞态和耗时来源已由离线 owner 测试验证，覆盖供应方三种终态以及携带、缺省 durationMs 的情形。#6 的同目录重复 ID 拒绝、换 ID 重试及较早诊断引用已由实际 CLI/daemon 和 vendor 替身覆盖。#8 历史修改及 #9 CLI 控制独立于 Codex M0。
- 2026-09-21 的历史验收在 Codex 0.145.0、当时 checkout 的 daemon、`AGENTDECK_E2E=1` 下通过（首版 58.39 秒，PR 修复后复验 50.40 秒）。临时 PATH launcher 使用 `-c features.context_management=false` 覆盖本机不兼容配置；全局配置未改，原生登录未复制。
- 当时本机配置的 `features.context_management` 是 table，0.145.0 要求 bool：initialize 成功后 thread/start 失败，失败路径 cleanup 已确认。该结果不是 failed 模型 turn；覆盖环境的成功也不表示默认环境已修复。
- 0.145.0 的真实四轮为 succeeded/succeeded/canceled/succeeded，streaming 快照数为 29/30/2/28；PID `9186`、threadId `01a0c1d3-2841-75e1-93f7-fb678dd68b4a` 全程复用。唯一 SessionClosed(closed)、完整 record/footer、IPC 同序和进程组消失断言通过，diagnostics report 已生成。
- 0.145.0 的验收回执目录：`/tmp/agentdeck-m0-real-launcher-efmchgel/`；record 与 diagnostics：`/var/folders/zy/fn4lmxbx1cd5flcp81mk2xx80000gn/T/agentdeck-codex-live-e2e-9179-1789958234236367000/`。其余 7 项 Codex E2E 中，agent list、capabilities、Ping、selfcheck、one-shot run、continue 通过，history list 首轮在 30 秒总 deadline 超时。
- history list 同条件复验返回 500 条并通过（27.57 秒）；独立官方探测确认 500 条分五页，总耗时 25.64 秒，接近 28 秒工作截止时间。8 项均有单项通过回执，但首轮套件不是全绿，历史查询时延风险未修复；真实 failed turn 仍未验收。
- Codex 交互审批、history 管理语义和远程能力仍在 M0 外。Claude Code lifecycle、partial streaming 和审批已于 2026-10-20 在 daemon 侧落地并接入桌面续聊，见 `plans/2026-10-20-cc-interactive-session-design.md`。
- GPUI desktop 可新建会话并续聊侧栏已有会话；后端验证通过不等于桌面产品闭环完成。

## 证据与验证边界

### 默认离线验证

```bash
scripts/verify-offline-tests.sh

# tripwire 内的标准 Cargo 入口
env -u AGENTDECK_E2E cargo test --workspace --locked

# 单独复验当前 checkout 的 daemon / CLI plumbing
cargo build --locked \
  -p agentdeckd --bin agentdeckd \
  -p agentdeck-cli --bin agentdeck
AGENTDECK_DAEMON_BIN="$PWD/target/debug/agentdeckd" \
  ./target/debug/agentdeck \
  --data-dir /tmp/agentdeck-selfcheck selfcheck
```

- tripwire 在临时目录放置会写 marker 并失败的 `codex` / `claude` shim，把它们置于 PATH
  首位，并使用临时 HOME 隔离用户 vendor history 与默认 AgentDeck data dir；未设置和 `0`
  各跑完整 workspace tests，空值、`false` 和其他值跑全部 gated integration targets，每次都断言
  marker 不存在。
  Rust gate 单测另行覆盖纯值矩阵。
- CLI selfcheck 必须用绝对 `AGENTDECK_DAEMON_BIN` 绑定当前 checkout 构建物；变量一旦
  存在但为空、相对、不可执行或不存在就立即失败，不得回退到旧 sibling 或系统安装。
- Issue #3 的 focused 离线证据入口为：

  ```bash
  cargo test -p agentdeck-protocol
  cargo test -p agentdeck-cli --bin agentdeck
  cargo test -p agentdeckd --lib codex::
  cargo test -p agentdeckd --lib runtime::hub
  cargo test -p agentdeckd --lib runtime::router
  cargo test -p agentdeckd --test codex_adapter_shape
  swift test
  ```

  这些测试用于发现当前 IPC/schema 漂移、错误的 binary/argv/握手顺序、session owner
  状态机与 RPC 关联、路由/terminal 顺序、固定 option/resume 参数漂移和 Swift mirror
  漂移。Issue #3 当前确定性用例还覆盖同 connection 两轮、interrupt 后复用、running
  close、malformed/unmatched/EOF、handshake failure、unsupported server request、terminal
  status、direct child wait 后进程组消失确认与 stderr join，以及 stdin EOF/cleanup failure
  的 poison→daemon exit。
  全部使用 fake、duplex 或 stub；通过也不等于真实 vendor 已验收。
- Issue #3 已实现“probe 与 spawn 使用同一绝对 binary，并拒绝与
  `protocol/CODEX_VERSION.txt` 不匹配的版本”。生产路径是否能在当前用户登录态完成
  session，仍只能由单独授权的真实门禁回答。
- daemon/CLI selfcheck 和 diagnostics report 仍只用于 plumbing 排查。它们不证明 vendor
  可用或真实 session 已闭环；生产记录由实际 CLI integration 另行验收。

### 真实链路必须额外证明什么

```bash
cargo build --locked -p agentdeckd --bin agentdeckd
AGENTDECK_DAEMON_BIN="$PWD/target/debug/agentdeckd" AGENTDECK_E2E=1 \
  cargo test -p agentdeck-cli --test e2e_codex -- --nocapture
AGENTDECK_DAEMON_BIN="$PWD/target/debug/agentdeckd" AGENTDECK_E2E=1 \
  cargo test -p agentdeck-cli --test e2e_claude_code -- --nocapture
AGENTDECK_DAEMON_BIN="$PWD/target/debug/agentdeckd" AGENTDECK_E2E=1 \
  cargo test -p agentdeck-cli --test e2e_cross_agent_history -- \
  --nocapture --test-threads=1
```

- 这些测试会真实使用本机 vendor CLI、登录状态和用户配置，只能在明确允许创建真实
  vendor 会话的环境运行。
- 所有真实路径统一要求 `AGENTDECK_E2E=1` 严格等值；unset、空值、`0`、`false` 或其他
  值都在 vendor I/O 前提前返回。真实验证仍必须单独授权并显式使用 `1`。
- 未启用真实门禁时显示 passed 可能只是测试提前返回；该结果不能作为真实 Codex 或
  Claude Code 链路证据。
- `e2e_codex_live_four_turn_lifecycle` 经实际 CLI 验证同 PID/threadId 两轮、第三轮取消、
  第四轮成功及最终回收，并核对 run record 与 diagnostics。原 one-shot run/continue
  仍只证明单轮和新进程 resume；审批、配置恢复及其他历史管理语义是独立验收范围。
- `cargo run -p agentdeck-desktop -- --selfcheck` 只验证 GPUI/Metal/窗口初始化，与
  daemon 或 vendor 链路无关。

## 更新规则

1. 影响 daemon、IPC、adapter、CLI、history、record 或 diagnostics 的变更，必须在同一
   工作切片检查本页对应行是否需要更新。
2. 状态升级必须同时给出实现事实和与风险相称的验证；真实 vendor 行为不能只凭 fixture、
   mock、普通 `cargo test` 或 selfcheck 升级。
3. 若实现明确丢弃关键事件、返回 not-supported、使用 speculative wire，或 Ack 不产生
   可观察效果，保持为“骨架”或“未接通”，不要按类型已经存在来提升状态。
4. capabilities 必须与本页和真实实现一致；能力降级或暂未验证时，优先收紧声明。
5. 每次更新记录新的审计提交和日期；已解决缺口从本页删除，设计取舍与实施步骤写入
   `docs/plans/`，不要把本页扩成实施日志。
6. 默认收口运行 `scripts/verify-offline-tests.sh`；真实 vendor 验证必须显式授权并使用
   `AGENTDECK_E2E=1`。随后运行 `scripts/verify-agent-docs.sh` 和 `git diff --check`，只报告
   实际运行过的命令；普通 Cargo passed 不得记录成真实 E2E 证据。
