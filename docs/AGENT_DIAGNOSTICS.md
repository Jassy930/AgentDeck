# AgentDeck Agent Diagnostics

本页给没有历史上下文的 agent 使用。目标是在 5 分钟内判断 AgentDeck 当前是否能记录、诊断和复验问题。

## 快速入口

```bash
# GPUI 桌面壳：只验证 UI/平台 renderer/隐藏窗口/Root 初始化
cargo run -p agentdeck-desktop -- --selfcheck

# backend：独立验证 daemon 与 adapter
cargo build --locked \
  -p agentdeckd --bin agentdeckd \
  -p agentdeck-cli --bin agentdeck
AGENTDECK_DAEMON_BIN="$PWD/target/debug/agentdeckd" \
  ./target/debug/agentdeck \
  --data-dir /tmp/agentdeck-selfcheck selfcheck
cargo run -p agentdeckd -- --diagnostics-report
```

当前 GPUI 桌面端通过 daemon 读取 agent 列表与会话历史、续聊已有会话，尚无 profile、run record 或
diagnostics report 的 UI 入口。桌面 selfcheck 不连接 daemon，成功不能证明 backend
或 vendor CLI 健康。

## 日志位置

| 平台 | 默认 stable 数据目录 |
| --- | --- |
| macOS | `~/Library/Application Support/AgentDeck/` |
| Linux | `~/.local/share/AgentDeck/` |
| Windows | `%LOCALAPPDATA%\AgentDeck\` |

run record 位于上述目录的 `runs/*.jsonl`，diagnostic log 为 `diagnostic.log`；dev profile
把应用目录名改为 `AgentDeck-Dev`。Windows 用户目录优先 `USERPROFILE`，缺失时回退 `HOME`；
`LOCALAPPDATA` 缺失时回退用户目录下的 `AppData\Local`。`AGENTDECK_DATA_DIR` 显式覆盖优先，
排障烟测必须指向本次独立临时目录，避免读取或写入用户现有诊断。

## 关联规则

优先用 `runId` 关联 `diagnostic.log` 与 `runs/*.jsonl`。
同一个 `runId` 内用 `eventSeq` 排序。
没有 `runId` 的诊断只作为进程级问题处理。

生产会话使用 `runId=sessionId`；Codex 与 Claude Code 的同一个 run record 都包含多轮事件、
`SessionClosed` 和一个 footer；启动失败或
legacy EOF/cancel 缺少终态时，writer 排空全部事件后补 footer，连接保持期间暂不关闭记录。`diagnosticRef` 为 `runId:eventSeq`，按这两个字段可在 `diagnostic.log`
定位实际条目。默认报告展示最近 20 条。把错误事件里的完整引用传给以下命令，可在同一数据目录的
整份日志中查找。结果在 `matches` 数组中，旧日志若有重号会列出全部命中。

```bash
agentdeck --data-dir "$data_dir" diagnostics report --ref "$diagnostic_ref"
```

`codex_child_spawned` / `codex_turn_started` 的 detail JSON 包含 `childPid`，
`codex_cleanup_completed` 包含 child wait 与进程组清理结果。自由文本 prompt、vendor
frame 和 stderr 不写入生命周期诊断。

hc 代理（`runtime/hc_bridge.rs`）只写进程级诊断：`hc_bridge_unavailable`（core 不满足第 1 代且 ≥ 0.1.23、握手失败，
或 socket 绑定失败、私有 `hc` 启动脚本写不出或在本会话环境里执行不了（如 noexec 的 TMPDIR），带程序路径与版本或错误；会话按基础会话启动）、`hc_bridge_attach`（bridge 握手成功后，会话 id 与代理终端地址）、
`hc_bridge_attach_failed`（`hc run` 失败、超时或 bridge 未握手的原因，会话照常启动但不在 hc 网络里）、
`hc_bridge_rejected`（凭据不符或已绑定时的第二条连接）、`hc_bridge_detach`。消息内容不写日志。会话在 hc 里看不到时：
确认机器页能找到 hc、`AGENTDECK_HC_BRIDGE` 不是 `0`，再查这几条；代理终端里的 `hc read <代理>` 能看到投递与本轮结束的摘要。

daemon 在写 header 时独占创建 `runs/<sessionId>.jsonl`。同目录中已有该记录，即使上次会话已经关闭，
启动也会返回 `session-already-exists` 并提示换 ID；该错误不写入旧记录或旧会话诊断，两个 adapter 均跳过版本探测和启动。
普通磁盘错误导致记录 open/append/close 失败会发非 terminal `record_write_failed`，CLI 显示告警并继续
等待真实 turn/session terminal；连续 append 失败仅首次告警，终态写入仍失败时再告警。若记录文件未能创建，后续进程无法据此判重，重试时仍须换新 ID。
iOS fixture 消费方同样保留 warning 后的 streaming 和会话状态。诊断写入失败使用
stderr fallback，省略 `diagnosticRef`，不返回无法定位的引用，也不改变会话结果。

## 标准自查流程

1. 跑 `cargo run -p agentdeck-desktop -- --selfcheck`，确认桌面基础是否可启动。
2. 构建当前 checkout 的 daemon 与 CLI，再按上面的 `AGENTDECK_DAEMON_BIN` 绝对路径运行
   selfcheck，独立确认 backend，避免命中旧 sibling 或系统安装。
3. 如果 backend 失败，跑 `cargo run -p agentdeckd -- --diagnostics-report`。
4. 查看 `byLevel` / `byEvent` 和 `tail` 中最近的错误或告警。
5. 按 `tail` 里的事件上下文继续执行只读检查。

桌面启动的 daemon 继承 `AGENTDECK_PROFILE` 与 `AGENTDECK_DATA_DIR`，遵循相同的
backend 数据目录规则；这些变量不改变 vendor 历史来源。

## Failure Codes

| code | 含义 | 下一步 |
| --- | --- | --- |
| `record_write_failed` | run record 写入失败 | 检查 data dir 路径和权限 |
| `diagnostic_write_failed` | diagnostic log 写入失败 | 检查 data dir 路径和权限 |
| `redaction_failed` | 测试 secret 明文落盘 | 停止分享日志，修 redaction |
| `adapter_unhandled_method` | app-server 协议出现未识别事件 | 查看 raw record 和 schema |
| `ipc_malformed_jsonl` | client/daemon IPC 收到坏 JSONL | 查看上一条 IPC line |
| `daemon_spawn_failed` | backend client 无法启动 daemon | 检查 `agentdeckd` 路径 |
| `agent-install-failed` | 官方 CLI 安装命令启动、下载、执行或取消清理失败 | 检查界面返回的退出状态与安装输出；确认官方安装域名可达、Unix 的 curl/bash 或 Windows 的 powershell.exe 可用，以及用户目录可写；不要修改执行策略规避失败 |
| `agent-install-unsupported` | adapter 不支持一键安装 | 按对应 CLI 官方说明安装 |
| `app_server_handshake_failed` | app-server 握手失败 | 检查 agent 登录、版本和 GUI 启动环境里的 `PATH` / `node` |
| `turn_failed` | turn 执行失败 | 按 runId 查看 run record |
| `daemon-shutdown-failed` | CLI 已收到成功 terminal，但 daemon 随后非零退出、超时或未能确认回收 | 将本次命令视为失败；检查 daemon exit status、cleanup failure 与残留进程，不要只采信先到的 turn terminal |
| `approval_wait_stalled` | turn 正在等待用户审批 | 查看当前 runtime 的 `actionRequest`，确认 UI 是否已回写 `actionDecision` |

## Codex app-server stderr

daemon 会持续 drain Codex app-server 子进程 stderr，避免管道回压卡死子进程，
但 K9 token 边界禁止保存或转发这段自由文本。错误最多附带
`stderr ... content withheld` 标记，stderr 正文不会进入 IPC、UI、
`diagnostic.log` 或 run record。排障以结构化 failure code、Codex 版本与可复现
命令为准，不要求用户把可能含凭据的 vendor stderr 交给 AgentDeck。

### Codex live session failure codes

| code | 含义 | 下一步 |
| --- | --- | --- |
| `codex-handshake-timeout` | `initialize` 或 `thread/start|resume` 未在握手 deadline 内完成 | 核对固定 Codex 版本与登录状态；暂时禁用异常 MCP 配置后复测 |
| `codex-rpc-timeout` | live session 的 turn/interrupt RPC 未在 deadline 内返回 | 按当前 session/turn 定位卡住的方法；连接会进入不可恢复关闭，不要重放 prompt |
| `codex-interrupt-timeout` | `turn/interrupt` 后未在 grace period 内收到权威 terminal | 等待 failed `SessionClosed` 与 daemon 退出；从保留的 threadId 显式恢复，不要自动重放 |
| `codex-close-timeout` | close 已开始，但 active turn 未在 close deadline 内收口 | 等待 daemon 执行强制 cleanup；若随后是 failed close，按 cleanup failure 排查 |
| `codex-disconnected` / `codex-stdout-read-failed` / `codex-stdin-write-failed` | app-server transport 在 terminal 前断开或读写失败 | 将当前 session 视为不可继续；核对 Codex 版本、进程退出原因与对应 diagnosticRef |
| `codex-malformed-json` / `codex-unmatched-response` / `codex-protocol-error` | vendor frame 无法按固定 schema 解码、response 无对应 request，或 JSON-RPC error | 与 `protocol/` 中 0.155.0-alpha.16 官方 schema 对照；不要把该 session 恢复为 Ready |
| `codex-unsupported-server-request` / `codex-terminal-status-invalid` | app-server 发出 M0 不支持的 server request，或 terminal status 仍是 `inProgress` | 记录可复现方法与固定版本；该 turn/session 会按 protocol failure 收口 |
| `codex-cleanup-failed` | 无法确认 direct child 已 wait、Unix 进程组 / Windows Job 已清理或 stderr pump 已停止 | 不再向该 daemon 发新 session；等待 failed `SessionClosed` 后 daemon 退出，检查残留 app-server/helper 进程 |
| `turn-id-already-used` | client 在同一 session 内复用了已接受的 caller-owned `turnId` | 生成新的 `turnId` 后重试；该拒绝不会写入 vendor 或改变 Ready session |

`initialize` 成功仍可能在 `thread/start` 因用户配置类型不兼容而返回 `codex-protocol-error`；2026-09-21 的 0.145.0 验收曾遇到 `features.context_management` 的 table/bool 冲突，仅用进程级 `-c features.context_management=false` 覆盖完成真实验收，未修改全局配置。当前 0.155.0-alpha.16 尚未重跑 lifecycle E2E，详见 [当前验收边界](AGENTDECKD_STATUS.md#当前验收边界)。

Claude Code 历史改名子进程遵守同一 K9 边界：daemon 将其
stdout / stderr 直接丢弃，非零退出只返回结构化 failure code、exit status 和
`vendor stderr content withheld` 标记。完整历史请求超时或被取消时，daemon
同时终止该命令的独立进程组（Windows 为所属 Job），禁止 CLI helper 在超时回复后继续产生晚到副作用。

## 真实 Codex / Claude Code 历史刷新

GPUI 桌面端已接入只读历史；来源加载失败会在侧栏显示错误。可通过 CLI/daemon
独立排查对应来源：

```bash
agentdeck history list
agentdeck history list --agent codex --limit 20
agentdeck history list --agent claude-code --limit 20
```

排查“全部历史为空”时不要加 `--cwd-filter`，否则结果会被缩小到指定项目。Codex
列表调用官方 `thread/list(modelProviders=[])`，避免按当前 provider 过滤掉其他来源的
历史。同一 `threadId` 在本页或后续页重复时保留最近更新的记录，按不同会话数补齐请求条数或读到末页。
正文先调用 `thread/read(includeTurns=false)` 核对会话，再用
`thread/turns/list(itemsView=full, sortDirection=asc)` 跟随游标读取全部轮次；不扫描
当前 AgentDeck 会话或猜测本地记录格式。任意页面失败会使整次读取失败，不返回残缺正文。
当前固定版本的分页接口属于稳定 API，不需要 `experimentalApi`。

若列表正常而读取返回 `codex-protocol-error`，需区分分页接口与 vendor 数据兼容性：
调查中旧 0.145.0 曾拒绝解析部分新版客户端保存的子代理 `completed` 记录（上游
`-32603`）。当前已将协议与版本升级至 0.155.0-alpha.16；仍须核对实际运行版本和
逐页读回结果，不能改用摘要或空列表掩盖失败。桌面 selfcheck 和 fake bundle 验证
均不能证明真实正文可读。

macOS daemon 优先探测桌面端的 `/Applications/ChatGPT.app/Contents/Resources/codex`，
其次探测 PATH 与常见 CLI 安装位置。历史 list/read 跳过不存在的候选，选择首个版本探测
成功的 executable；与 `protocol/CODEX_VERSION.txt` 不同时仅返回
`codex-version-unverified` warning 并继续读取。live session 仍逐候选寻找精确匹配。
因此 shell 中的 `codex --version` 不代表 daemon 实际使用的版本。probe 与 spawn 使用
同一规范化绝对路径。执行失败、非法输出、超时或清理失败立即返回，不再尝试其他候选。
所有候选共享 5 秒探测预算，历史请求的候选查找与 RPC 共享 28 秒工作预算，另预留
2 秒清理。App 更新后历史读取会继续尝试，实际失败再按对应错误排查。
若设置 `AGENTDECK_CODEX_BIN`，只使用指定的绝对路径，不执行自动候选查找；路径无效
返回 `codex-version-probe-failed`；历史版本不匹配只 warning，live session 则返回
`codex-version-unsupported`，均不回退到其他路径。
Windows 仅接受原生 EXE，跳过 PATH 中的 `.cmd` / `.bat` wrapper，并探测用户 `.local\bin`、
`.bun\bin` 和官方 Codex 安装目录。排查 Windows 的“未安装”时先核对实际 `.exe` 路径；
发现 npm wrapper 不构成原生可执行文件已可用的证据。目录和安装入口见 [RELEASE.md](RELEASE.md)。
历史 warning 含实际路径、版本与已验证基线，桌面非阻断显示，CLI 写 stderr，stdout
成功 JSON 保持不变。正文 warning 默认折叠为一行，可展开；列表失败时旧 warning
清除，已有条目保留。这不证明协议一定不兼容，也不保证未知格式语义完全保真。
未找到任何文件时明确提示安装或指定路径。历史 RPC/解码失败会附实际使用的
路径与版本；运行时版本未验证时，启动或读取失败还会附已验证基线。
`-32601` 明确提示方法不支持，其他 RPC 错误也可能来自配置或历史数据，
不能一概归因为版本。桌面错误文本支持滚动，重试按钮保持可见。

CLI 与桌面 client 都为每次历史请求生成唯一 `requestId`。daemon 无论成功还是失败
都在对应的 history admin 终态回复中原样回显。客户端只消费严格匹配当前
`requestId` 的回复，忽略其他请求或已超时请求的迟到回复。wire 字段保持可选仅用于
兼容旧客户端；当前客户端的请求或回复缺少该字段，应按关联链路回归排查。

| code | 含义 | 下一步 |
| --- | --- | --- |
| `codex-version-unverified`（warning） | 历史读取使用的版本不同于已验证基线，继续执行读取 | 可继续查看；若实际读取失败，再根据对应错误检查 AgentDeck / Codex 更新 |
| `codex-version-unsupported` | 未找到 Codex，或 live session 的候选均不匹配已验证版本；历史不会仅因版本不同返回此错误 | 未安装则先安装；live session 使用已验证版本，或更新 AgentDeck 后重试 |
| `codex-version-probe-failed` | 已存在的候选无法执行、`--version` 非零退出或输出不是合法版本 | 检查该 executable 或 launcher 的权限、退出码及版本输出；修复此候选后重试，不会回退到其他系统安装 |
| `codex-version-timeout` | 所有候选共享的 5 秒探测预算耗尽；探测会终止并回收独立进程组，清理预算另为 2 秒 | 检查所定位 executable 或 launcher 是否挂起；不能将它视为版本不匹配或合法空历史 |
| `codex-spawn-failed` | 已定位 `codex`，但无法启动 `codex app-server`，或子进程标准管道不可用 | 使用实际匹配版本的 executable 运行 `app-server --help`；结合错误中的系统原因检查可执行权限、隔离属性和启动环境 |
| `codex-rpc-timeout` | 单次 `initialize` / `thread/list` / `thread/read` / `thread/turns/list` RPC 超过 20 秒 | 分别执行 Codex list/read 定位卡住的方法；核对 Codex 版本，并暂时禁用异常 MCP 配置后复测 |
| `codex-history-timeout` | Codex 历史 list/read 的候选查找与 RPC 共用 28 秒工作预算，另预留 2 秒清理；工作阶段超时后 daemon 清理短生命周期 app-server 进程组 | 分别执行 Codex list/read 定位卡住的操作；优先排查 app-server 或 MCP helper 卡住 |
| `codex-history-decode-failed` | 官方 history 返回值无法按当前协议结构解码；错误只带固定 withheld 标记，不包含 serde 文本或 vendor 响应值 | 记录实际使用的 executable 路径及 `--version`，与 `protocol/CODEX_VERSION.txt` 对照；按官方 schema 刷新流程确认是否发生版本漂移，不要把它当作合法空历史 |
| `codex-history-pagination-stalled` | 列表或正文分页返回了未推进的游标 | 本次读取失败；核对固定版本的分页接口，不能把已读页面当完整结果 |
| `history-no-sources` | router 中没有注册任何历史来源 | 运行 `agentdeck selfcheck` 和 `agentdeck agent list`，确认 App 使用的是当前打包 daemon 且 adapter 已注册 |
| `history-source-timeout` | 跨 agent list 中单一来源超过 router 的 30 秒独立 deadline；若另一来源成功，router 会保留其结果并完成 best-effort 回复 | 用带 `--agent` 的 list 命令单独探测慢来源；检查对应 vendor CLI 或 app-server 是否挂起 |
| `history-all-sources-failed` | 已注册的所有来源都失败；错误消息保留各来源的底层 failure code 与完整说明 | 分别运行两条带 `--agent` 的 list 命令，按各自底层 code 修复；该错误不能按“历史为空”处理 |
| `history-request-timeout` | 包含双来源合并在内的完整历史请求超过 daemon 的总 deadline | 分别运行两条带 `--agent` 的 list 命令定位慢来源；该请求已被 daemon 终止，不会在下一次刷新中产生迟到 reply |

跨 agent list 是 best-effort：每个来源有独立的 30 秒 deadline；只要至少一个来源
成功，router 就合并并返回成功来源的数据，另一来源失败或超时不会阻断结果；成功
来源合法返回空列表时，合并结果也可能为空。
因此“看到一些会话”或“没有收到聚合错误”都不代表两家来源同时健康，必须用上述
两条带 `--agent` 的命令分别确认。只有没有来源或所有来源失败时，才分别返回
`history-no-sources` / `history-all-sources-failed`，不再伪装成成功空列表。

## Raw / Warning 可见性

未知 adapter item 必须在 daemon 侧中立化为 `raw`，并继续进入 run record。
`rawKind` 只保留最长 64 字节的安全方法/类型标识，`rawPayload` 固定为
`[vendor payload withheld]`，不携带 vendor 原始 JSON。GPUI 历史正文对 raw 显示
“暂不支持的内容”、类型与检查更新提示，不显示占位 payload，其余条目仍可阅读。
GPUI 续聊条目使用同一正文渲染路径；进一步定位可通过 CLI、测试和 record 排查。

daemon 写入失败等非致命问题会发出 `warning` 事件。当前选中的 runtime 应显示
自己的 warning；没有选中 runtime 时才回退显示 legacy session warning。

## Claude Code System Events

CC `stream-json` 中 `system.subtype=init` 只用于抓取原生 `session_id`。
`hook_started` / `hook_response` 仍映射为 `VendorPanelEvent::hookFired`；
其他 `system` 诊断事件（例如 `api_retry`、`status`、`thinking_tokens`）
映射为 `VendorPanelEvent::systemStatus`，保留 `subtype`、可读 `message`、
`attempt`、`error`、`errorStatus`、`maxRetries` 和 `retryDelayMs`，不进入
中立 `AgentItem` 主干，也不透传原始 vendor JSON。

顶层 `tool_progress` 是工具运行期间约每 30 秒一次的心跳。仍在运行的工具
会以原 `toolUseId` 重发运行中快照：Bash 为 `Shell{running}` 带 `durationMs`，
其他工具为 `ToolCall` 带 `status=inProgress` 与 `durationMs`（桌面显示
“运行中 · 30.0s”）；Edit/Write 类工具和已结束工具的心跳直接丢弃，不再显示为
“暂不支持的内容”。

## Approval 卡住排查

GPUI 仅在当前 `SessionCapabilities` 包含 `Approval` 时显示“允许 / 拒绝”。Claude Code 的
`can_use_tool` 映射为中立 `ActionRequest`，桌面按 requestId 排队处理；一项决定不应覆盖其他待决请求。
断线、发送失败或本轮结束会清空队列。卡住时先核对会话能力、当前 requestId 和写回的
`ActionDecision`；旧连接的 `daemon-disconnected` 只影响该连接启动的会话。
Codex 当前 M0 固定 `approvalPolicy=never` 且不声明 `Approval`，不提供交互审批。

## Claude Code Adapter Failure Codes（v0.2 新增）

| code | 含义 | 下一步 |
| --- | --- | --- |
| `cc-not-installed` | `claude` 二进制不存在 | 在机器页安装，或在目标机运行官方原生安装命令 `curl -fsSL https://claude.ai/install.sh \| bash` |
| `cc-version-too-old` | `claude` 版本过老，不支持 `--output-format stream-json` | 在机器页更新，或运行 `claude update` |
| `cc-not-authenticated` | 用户未 `claude auth login` | 运行 `claude auth login` 完成登录 |
| `cc-spawn-failed` | `claude` CLI 进程 spawn 失败（权限或路径问题） | 检查 `PATH` 和 `claude` 可执行权限；确认 GUI 启动环境里 `node` 可找到 |
| `cc-history-not-found` | 指定 session_id 在 `~/.claude/projects/` 下找不到对应 `.jsonl` | 确认 session_id 正确；历史可能已被 `claude rm` 彻底删除 |
| `cc-history-parse-failed` | 读取 CC `.jsonl` 历史文件时解析失败 | 检查 `~/.claude/projects/<encoded_cwd>/<id>.jsonl` 文件格式；可能是 CC 版本升级导致格式变更 |
| `cc-archive-not-supported` | 普通 CC 会话不支持归档，CLI 退出码为 3 | 可通过原 threadId 继续读取历史 |
| `cc-unarchive-not-supported` | 普通 CC 会话不支持取消归档，CLI 退出码为 3 | 可通过原 threadId 继续读取历史 |
| `cc-session-not-found` | 改名找不到目标会话文件或原 cwd | 按 threadId 核对 CC 项目目录下的同名 JSONL 及其中的 cwd |
| `cc-rename-status` | CC 原生改名命令非零退出 | 确认原 cwd 可访问，当前 CC 版本支持 `--resume <id> -n <title>` |
| `cc-turn-failed` | CC 本轮 `result` 不是 success（非 AgentDeck 自己发起的中断） | 查看 message 中的 result subtype 与 errors；常见于 API 错误或达到 max turns |
| `cc-process-exited` | 常驻 `claude` 子进程意外退出或关闭 stdout | message 附带退出状态和 stderr 尾部；按其复现，必要时重开会话 |
| `cc-stdin-write-failed` | 向 `claude` stdin 写 user 行或 control 消息失败 | 子进程大概率已退出，见随后的 `cc-process-exited` |
| `cc-cleanup-failed` | 无法确认 direct child 已 wait、Unix 进程组已消失或 stderr pump 已停止 | daemon 会 poison；检查残留 `claude` 与工具进程 |
| `cc-decision-persist-not-supported` | 请求的 `canPersist=false`，客户端却提交了 `persist=true` | 用原 `requestId` 和 `persist=false` 重新提交一次性决定 |
| `cc-decision-no-route` | ActionDecision 的 requestId 没有对应的待决 `can_use_tool` | 该请求已被决定、被 CC 撤回（`control_cancel_request`），或所在 turn 已结束 |
| `cc-permission-mode-rejected` | CC 拒绝 `set_permission_mode`（会话不中断，模式保持不变） | 按 message 处理；旧 daemon 启动的会话没带 `--allow-dangerously-skip-permissions`，切到 bypass 会被拒，重开会话即可 |
| `cc-vendor-control-not-supported` | 收到不支持的 ClaudeCodeVendorControl variant | 检查 client 与 daemon 协议版本是否匹配（v4）；升级 client 到最新版 |

## v0.2 双 adapter 探测

daemon 注册了 Codex 和 ClaudeCode 两个 adapter。`agentdeck selfcheck` 会在响应中
报告已注册的 adapter 列表；GPUI desktop selfcheck 不报告 adapter：

```bash
# CLI 探测（输出 JSON，含 adapters 数组）
agentdeck selfcheck

# 查看可用 adapter 列表
agentdeck agent list

# 查看各 adapter 的 capabilities
agentdeck agent capabilities --agent codex
agentdeck agent capabilities --agent claude-code
```

若 selfcheck 只报告一个 adapter，说明另一个 adapter 的 preflight 探测失败
（对应 `cc-not-installed` / `cc-not-authenticated` 等错误码）。先修复对应
failure，再重跑 selfcheck 验证。

两家 adapter 互不影响：Codex 不可用时 CC 仍可正常工作，反之亦然。
