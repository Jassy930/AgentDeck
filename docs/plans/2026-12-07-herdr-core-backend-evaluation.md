# 评估：AgentDeck 后端从 agentdeckd 切到 herdr-core（hc）

状态：active

- 日期：2026-12-07
- 评估对象：herdr-core `hc 0.1.23`（`~/.local/share/herdr-core/current`），AgentDeck `master` 9812ec9（协议 v9，workspace 0.1.6）
- 性质：只读评估，分两轮。没有改代码，也没有跑真实 vendor 会话：按 `AGENTS.md`，真实 Codex/CC 会话需要用户另行授权。
  - 第一轮评估后端切换（第 1–6 节）。hc 实验使用 `HC_SESSION=agentdeck-eval`。
  - 第二轮评估多 agent 编排（第 7 节；7.7 机制补验用 `HC_SESSION=agentdeck-eval3`），依据加了：docket mod 的 `dispatch.js` / `lead.js`、`alma lead` skill 与 CLI 帮助、`claude --help`、claude 2.1.336 二进制字符串、`codex app-server generate-json-schema`（含 `--experimental`）、`codex mcp --help`。hc 实验使用 `HC_SESSION=agentdeck-eval2`。
  - 两次 hc 实验都用 `/tmp` 下的独立 XDG 目录，做完已停止对应 core 并删除目录，没有碰用户正在运行的 hc 终端。
  - Claude 官方文档网页本次取不到（WebFetch 返回 “Socket is closed”），CC 相关依据只限 help、二进制字符串和仓库代码。

## 结论（两轮总体）

用户的核心诉求已明确为**多 agent 编排与互相通信**：开子 agent、派任务、发消息、等结果、收汇报，跨 Claude/Codex 与跨机器。据此调整第一轮结论。

1. **仍不全量替换 agentdeckd**（第一轮路线一 / 第二轮方案 A）。
   多 agent 能力在 hc 里是现成的，但代价是 AgentDeck 的结构化会话退化为读屏、JSONL 和 hooks：流式快照、工具卡、审批卡、提问卡、图片内联都会丢，工作量 3–6 个月。
2. **推荐方案 C′：让 AgentDeck 会话加入用户现有的 hc 网络**，不另造一套编排。
   - hc 负责寻址、投递、等待、父子关系和跨机，`<hc from>` 信封也由 hc 生成。
   - agentdeckd 给每个会话在 hc 里配一个**代理终端**，并把它的地址作为 `HC_TERMINAL_ID` 注入 vendor 子进程。
   - 这样 AgentDeck 会话里的 agent 能直接用 `hc run/send/wait/read` 调度任何 hc agent，别的 agent 也能 `hc send/wait/read` 这个 AgentDeck 会话。
   - 结构化会话、审批卡、流式输出全部保留。
3. **方案 B（agentdeckd 自建编排，注入 MCP 工具）作为备选**：只有用户不接受依赖 hc 时才选。
   它在技术上可行：CC 的 `--mcp-config` 已有透传，Codex app-server 有稳定的 `turn/steer` 和 `item/tool/call`。
   但它要重造 hc 已有的寻址、投递、等待、父子、跨机，而且和用户现有的 hc 网络（docket 派单、alma lead）不通。
4. **会话持久化从第一轮的“可选”升级为编排的硬前提。**
   lead 会等子 agent 很久，而 agentdeckd 在 stdin EOF 时会关闭全部会话（`agentdeckd/src/runtime/hub.rs:666`），关掉应用整个编排就断了。
   第一阶段可以先限定“应用开着”的场景，但第二阶段前要做断线续接。
5. **许可与分发结论不变**：hc 是 Apache-2.0，依赖用户自行安装，不打包。
   C′ 是检测到本机有 hc 才启用的可选能力；跨机要求远端也装 hc。

## 1. agentdeckd 与相关组件的职责逐项对照

“谁承担”按代码归位。题目里列的 SSH 多机、远端安装、自更新实际在桌面端，不在 agentdeckd。

| 职责 | 当前承担者（依据） | hc 等价能力（依据） | 差距 |
| --- | --- | --- | --- |
| Codex app-server 子进程：JSON-RPC 握手、thread start/resume、累计流式、turn 终态、interrupt | agentdeckd `codex/app_server.rs`、`codex/session.rs`（4074 行）、`codex/translate.rs` | 无。`terminal.run` 只能在 PTY 里起进程（`hc schema`：“Start a program in a new terminal”）。没有管道式 stdin/stdout 长连接，`machine.exec` 是一次性的，最长 600 秒，结束才返回输出（schema `machine.exec`） | **大**：协议层全部要保留 |
| CC stream-json 常驻会话：多轮、partial delta、interrupt、set_permission_mode | agentdeckd `claude_code/session.rs`、`translate.rs`；设计见 `2026-10-20-cc-interactive-session-design.md` | hc 只能跑 TUI 版 `claude`，用 `send`（粘贴并回车）、`keys`、`interrupt`（按 Esc 或 Ctrl+C），状态只有 `idle/working/blocked/done/error`（`hc --skill`：“Status comes from the program's OSC 7501 reports”） | **大**：没有流式结构化输出，也没有 typed 中断回执 |
| 审批 / AskUserQuestion / 计划审批 / persist | agentdeckd `claude_code/session.rs`：`can_use_tool` 映射为 `ActionRequest`，`control_response` 回写 | 只有 `blocked` 状态。手册：“`blocked` means a person is needed … read the screen and ask your user”，回答要靠读屏加按键 | **大**：拿不到 typed detail、questions、suggestions |
| 粘贴图片（v9 `images` base64 内联） | agentdeckd `codex/session.rs`、`claude_code/session.rs`；桌面截获粘贴 | `terminal.put` 把文件写到终端旁边（≤8 MB），“Types nothing: paste the path yourself” | **中**：只能在 TUI 里粘贴路径，靠 vendor TUI 自己识别 |
| 历史 list/read（CC 原生 JSONL 解析，Codex `thread/list`、`thread/turns/list`） | agentdeckd `claude_code/history.rs`（2000 行）、`codex/history.rs` | 无。`file.read` 可以远程读文本文件（≤8 MB/次），只能当传输 | **大**：解析逻辑仍得在某处运行 |
| AgentInstall / AgentUpdate（vendor CLI） | agentdeckd `runtime/hub.rs`、`router.rs` | `machine.exec` 可以跑安装命令（≤600 秒） | 小到中：执行器可以替换，适配逻辑仍在 |
| run record / diagnostics（K5、K7 脱敏） | agentdeckd `record.rs`、`diag.rs` | hc 有自己的 `core.log`、`holder.log`、`screens/`（实验时在 `$XDG_STATE_HOME/herdr-core/<session>/` 下看到），不脱敏，也不在 AgentDeck 数据目录 | **大**：不是等价物 |
| SSH 远端多机：每机一条常驻 ssh stdio 连接到远端 agentdeckd | 桌面 `agentdeck-desktop/src/daemon.rs`（ControlMaster、login shell） | `machine.add/list/connect/rename/rm`、`--on`、`hc connect`（“the API over stdin/stdout (ssh box hc connect)”）、`needs_login` 重试 | **hc 更成熟**，但它连的是 hc core，不是 agentdeckd |
| 远端 daemon 安装 | 桌面 `remotes.rs` `install_daemon` | `hc machine add --install`（“Copy this hc there when it has none or one too old”） | 可替代“装 hc”，装不了 agentdeckd |
| 桌面自更新 | 桌面 `update.rs`（GitHub Release、SHA256、空闲重启） | `hc update` 只更新 hc 自己 | 不相关，AgentDeck 仍需自己的更新器 |
| 会话持久化：客户端断开 | **没有**：stdin EOF 时 `shutdown_retained_sessions` 关闭所有会话（`agentdeckd/src/runtime/hub.rs:666`）；设计文档“已知边界”写明 CC 子进程随 daemon 回收 | **有**：终端独立于客户端存活；hc 更新和 `server restart` 时转交 holder，程序不中断（`hc --skill` “Updates keep running terminals”） | **hc 的真实增量** |
| 会话持久化：core 或宿主丢失 | 没有 | 部分：`--keep` 用程序上报的 OSC 7577 resume 命令恢复，没有就起一个 shell；herdr-app 文档原文“its original command is never run again” | 没有上报 resume 的程序不会原样恢复；agentdeckd 要自己上报 7577 才能接上 |
| 结构化状态存储 | 无（事件流） | `doc.get` / `doc.set`：不透明 JSON 文档，≤1 MiB，带版本校验，可指定 `on` 机器；`events.subscribe` 可按 `docs` 过滤 | 是状态文档，不是事件流 |
| 状态订阅 | agentdeckd 事件流 | `events.subscribe`：created、status、turn、title、labels 等事实变化，15 秒 heartbeat，落后时发 `missed` 和新快照 | 粒度是终端级，不是条目级 |

## 2. 根本模型差异：结构化数据在 hc 模型下从哪来

agentdeckd 是 vendor 协议到中立事件流的翻译器。hc 是终端运行时，对外提供的是屏幕文本、原始字节和 OSC 状态词。

实测 `hc get $HC_TERMINAL_ID` 返回 `status: {app: "claude-code", state: "working"}`。OSC 7501 由谁上报未确认（claude 二进制里没检索完）。

### 2.1 把 stream-json / app-server 直接放进 hc 终端：实测不可行

实测（`HC_SESSION=agentdeck-eval`，macOS，python 探针程序）：

- 终端里 stdin 和 stdout 都是 TTY（`isatty stdin=True stdout=True`）。
- 规范模式下，用 `hc send` 发一条 3000 字节的 JSON 行，回显停在 **1024 字节**，程序一直收不到这一行，后面的短行也被堵住（`hc wait --timeout 8` 超时）。这是 macOS PTY 的 MAX_CANON 上限。
  图片 base64、长 prompt 都会超过这个长度。Linux 的上限没有测。
- 900 字节的行和短行可以送达，但输入会被 PTY 回显进输出流，和程序输出混在一起。
- `hc read` 能把软换行的 3033 字节输出行还原成一行。它读的是屏幕文本，不是字节流。
- `hc send` 本身是“粘贴 + 回车”，有约 3 秒的静默等待，还要等用户草稿（schema `terminal.send`）。它不是协议写通道。

### 2.2 hc 托管 + 程序自己切 raw 模式：可行，但不可靠

- 实测：探针执行 `tty.setraw(0)` 后，同一条 3000 字节的行完整收到，3061 字节，以 `\r` 结尾。
- 双向字节通道只能用 `terminal.attach`（framed 连接上的 DATA 帧）。schema 原文是“first paint, then live bytes”，“Loss ends the stream even when kept; reattach after the restarted event”。
  重连后拿到的是屏幕重绘，不是漏掉的字节，所以 PTY 流不能当可靠的消息通道。
  要可靠，包装进程得自己带序号和补发缓冲，这正是 agentdeckd 需要补的“断线续接”层。attach DATA 帧这条路径本次没有实测。

另一条候选是 hc 文档通道。schema 原文：`doc.set`“Write an opaque JSON document (at most 1 MiB) if its version still matches … emits a doc event”，`events.subscribe` 可以按 `docs` 订阅，落后时发 `missed` 加新快照。
它是带版本的状态文档，不是流：1 MiB 装不下 v9 内联图片和长会话，落后时只给快照，不补发中间事件。用它承载会话事件和补发本次未测。

### 2.3 TUI 模式下结构化数据的可能来源（均未验证）

| 桌面需要的数据 | hc + TUI 下的可能来源 | 风险 |
| --- | --- | --- |
| 会话记录（消息、工具调用、结果） | tail vendor 原生 JSONL（CC 在 `~/.claude/projects`，Codex rollout）。agentdeckd 的历史解析器可以复用 | 未验证增量落盘的时机和粒度；拿不到 partial delta，流式退化为逐条 |
| 工具卡片运行中状态 | JSONL 里的 tool_use / tool_result，加上 hc `status` | 没有 `tool_progress` 心跳，耗时只能估算 |
| 权限卡 / AskUserQuestion | CC hooks（如 PermissionRequest/Notification）注入，或读屏解析 TUI 对话框 | hooks 要改用户配置或传 `--settings`；读屏依赖 TUI 布局，每个 CC 版本都可能变；回答要靠按键模拟，不能回写 `updatedInput.answers` |
| Codex 审批 | Codex TUI 读屏 | 同上，而且 hc 要求 `codex --no-daemon`（`hc --skill` 末行） |
| 切权限模式、中断回执 | 按键（Shift+Tab、Esc），结果靠读屏 | 不是 typed 结果 |

旁证：

- 本机当前终端带 `alma.session=claude:id:<uuid>` 标签，docket mod 的 `lead.js:60` 只用它把终端映射到 CC session id。说明基于 hc 的界面是“终端 + 会话 id 关联”，取消息的方式本次没有考证。
- CC 设计文档已经把“PTY 驱动 TUI 的 shim”列为备选：“它要重做审批、提问卡、中断、切模式和流式输出，需另立设计文档”。这正是路线一的成本。
- 它的唯一好处是计费：TUI 的 entrypoint 是 `cli`（当前终端环境 `CLAUDE_CODE_ENTRYPOINT=cli`）。现在 AgentDeck 用 `CLAUDE_CODE_ENTRYPOINT=agentdeck` 规避，这是非官方 workaround。

## 3. 可选路线

工作量口径：按现有代码行数类比（agentdeckd 21256 行，desktop 12171 行，protocol 1282 行），单人全职粗估，不含真实 vendor 验收排队。

### 路线一：全量替换（桌面直连 hc，删除 agentdeckd）

- 改动范围：
  - 桌面 `daemon.rs`、`live.rs`、`session_router.rs` 改写为 hc JSON-RPC 客户端。
  - agentdeckd 的历史解析、翻译、审批逻辑要么搬进桌面（违背 NORTH_STAR 和 iOS 共享层），要么另起 hc 终端里的辅助进程，变相仍是 daemon。
  - 审批和提问改走 hooks 或读屏，可能还要在 GPUI 里加终端视图。
- 工作量：约 3–6 个月，大部分是重做 2.3 的取数和审批，以及跨 CC/Codex 版本的读屏回归。
- 风险：
  - 保真度下降：失去 partial streaming、typed 审批、answers 回写和 v9 图片内联。
  - 违反 N1/N4：vendor TUI 细节进入 UI。
  - N2 的 capabilities 握手无从谈起。
  - 回归面巨大，CC TUI 每次发版都可能打破读屏。
- 对现有用户：
  - v0.1.x 用户必须安装 hc，远端改为 `hc machine add`；现有 `desktop-remotes` 和远端 agentdeckd 作废。
  - Windows 原生 hc 只有手册声明，未实测；AgentDeck 的 Windows CI 证据要全部重建。
  - CLI 和 Swift 协议镜像失去后端；iOS 由 fixture 驱动，没有网络代码，不直接受影响。

### 路线二：hc 只做进程与终端托管，协议层保留

- 形态：每台机器的 agentdeckd，或每会话一个 session host，作为 hc 终端长驻（`--keep`，raw 模式）。
  vendor 子进程仍由它通过管道驱动，桌面经 hc attach 连接（文档通道的限制见 2.2），协议 v9 不变。
- 前置工作（与 hc 无关、必须先做）：
  - agentdeckd 改为“连接断开不关会话”（改 `hub.rs` 的 EOF 语义）。
  - 会话事件加序号，并提供重连补发缓冲。
  - 新协议命令：attach/detach，可能需要 v10。
  - 桌面重连后对齐 live 状态。约 2–4 周。
- hc 接入：桌面加 hc 客户端（hello/framed/attach），远端改走 `hc connect`，打包检测并提示安装 hc。约 2–3 周。
- 风险：
  - 消息通道跑在 PTY 字节流上，需要自建帧和重连，attach DATA 路径未实测。
  - 依赖 0.1.x 的外部运行时，它跨 generation 升级时 AgentDeck 要跟进（`hc update --force` 原文：“a release of another protocol generation”）。
  - 增加一套进程模型。
  - 有一个可能的好处：vendor 进程归属签名的 Herdr Core，或可绕开 AgentDeck adhoc 签名导致的 macOS 本地网络权限问题。未验证；手册原文：“privacy requests from terminal programs belong to Herdr Core”。
- 对现有用户：可以做成可选后端，有 hc 用 hc，没有回退到现有直连，不破坏 v0.1.x。双路径会增加测试矩阵。

### 路线三：不切换（推荐），按需补持久化与互通

- 持久化：把 agentdeckd 做成断线不关会话 + 事件补发，再由常驻服务承载。上面的前置工作同样适用，不引入外部依赖。
  - **约 3–5 周只含本机 macOS**（launchd 常驻 + 本地 socket 重连）。
  - Linux 要处理 systemd 用户服务和 logout lingering，Windows 要处理后台进程、job object 和更新替换。
  - 远端 agentdeckd 现在是 ssh 会话的子进程，要改成独立常驻再经 ssh 接入。
  - 全平台加远端预计还要翻倍。hc 手册里这些问题都有成熟处理，这是路线二最实在的理由。
- 互通（可选，约 1–3 天）：侧栏加“在 Herdr 中打开”，执行 `hc run --keep --label herdr.space=… -- claude --resume <threadId>`。只在检测到 hc 时显示，不改协议。
- 风险最低，对现有用户无影响。

## 4. 许可、分发、跨平台与版本稳定性

| 项 | 事实 | 依据 | 对 AgentDeck 的含义 |
| --- | --- | --- | --- |
| 许可 | hc 是 Apache-2.0；内含 libghostty-vt（MIT）、Zig compiler_rt（MIT）、Linux 静态 musl（MIT/BSD），Rust 依赖均为 MIT/Apache/Unicode-3.0 | `hc --licenses`；schema `info.license` | 依赖或再分发都允许，再分发需附 LICENSE/NOTICE 与第三方声明 |
| 分发（macOS） | 独立 `.app` bundle，`dev.herdr.core`，hardened runtime，TeamIdentifier `2W9652Q7QR`；安装到 `~/.local/share/herdr-core/active/`，`current` 软链加 `~/.local/bin/hc`；`hc update` 自更新，“Managed installs must be updated with their package manager” | `codesign -dv`、`plutil`、`hc --skill` | 打包进**未签名**的 AgentDeck 会和 hc 自己的安装和更新路径冲突，隐私授权也绑定在其签名上。**应依赖用户安装，不打包** |
| Linux | 手册与 licenses 声明 Linux 构建（musl 静态、systemd lingering 处理） | `hc --licenses`、`hc --skill` | 手册声明，**未实测**（dt 未验证） |
| Windows | 手册描述 Windows 行为（`%APPDATA%\herdr-core`、PowerShell 恢复、job-object 清理、`--via` WSL）；Herdr 应用更新说明有 Windows/WSL 修复 | `hc --skill`、`~/.config/herdr-app/update-notes-cache.md` | 手册声明，**未实测**；AgentDeck 当前不支持 Windows 作 SSH 目标（`docs/RELEASE.md`），hc 支持远端 Windows |
| 版本稳定性（core） | `0.1.23`，“Protocol generation 1”；跨 generation 需 `--force`；手册多处有版本迁移说明（“Terminals created before this bundle upgrade may still have broken macOS privacy access”“Cores installed before this session metadata need an update or explicit restart once”） | `hc schema` info、`hc update --help`、`hc --skill` | pre-1.0，行为仍在演进，依赖方要跟版本 |
| 版本节奏（Herdr 应用，非 core） | 应用从 0.1.12（2026-11-02）到 0.1.20（2026-12-03）约 9 个版本；说明里多次写“needs herdr-core 0.1.21”等 core 联动 | `update-notes-cache.md` | 只能间接说明 core 也在快速迭代 |
| 源码仓库与非 macOS 二进制获取方式 | 未查到 URL；licenses 提到 “See distribution/notices/README.md in the source” | `hc --licenses` | **待确认** |

## 5. 不变量检查

| 不变量 | 路线一 | 路线二 | 路线三 |
| --- | --- | --- | --- |
| N1/N4 主干中立、vendor JSON 不外泄 | 难以保证（读屏和 hooks 原样数据） | 保持 | 保持 |
| N2/N7 capabilities 握手先于事件 | 无法保持 | 保持 | 保持 |
| N3 adapter 互不知晓 | 视实现而定 | 保持 | 保持 |
| K5/K7 记录在 AgentDeck 数据目录且脱敏 | hc 在自己的 state 目录存未脱敏屏幕；K5 只禁写项目 git，但 K7 脱敏无从覆盖 | AgentDeck 记录不变；hc 仍另存屏幕 | 不变 |
| K8 Codex schema 来自官方 | 不再使用 app-server | 保持 | 保持 |
| K9 不碰 vendor token | 保持 | 保持 | 保持 |
| N8 不建 cc-meta | 保持 | 保持 | 保持 |

## 6. 需要用户拍板的问题

1. ~~**核心诉求是什么？**~~ 已答复：多 agent 编排与互相通信，见第 7 节。
2. **是否接受 AgentDeck 依赖外部安装、仍在 0.1.x 的 hc？** 如果接受，是作为可选后端（路线二），还是只做互通入口？
3. **是否授权真实 vendor 实验？** 包括：在 hc 里跑 CC TUI 并观察 JSONL 增量落盘粒度、用 hooks 获取并回写审批。这决定 2.3 表格里的路径能不能成立。
4. **是否先排期“agentdeckd 断线续接 + 事件补发”？** 它是路线二、路线三持久化的共同前置。
5. **常驻进程自建还是借 hc？** 自建是路线三，无外部依赖，但三平台加远端的常驻和更新都要自己做。借 hc 是路线二，省这部分，但绑定 0.1.x 的外部运行时。

## 7. 第二轮：以多 agent 编排为目标

### 7.0 结论

- **推荐 C′：AgentDeck 会话在 hc 中可寻址，编排复用 hc**（7.3）。
  - 第一阶段只做本机 + CC：给会话配代理终端、注入 `HC_TERMINAL_ID`、外来消息排队到 turn 结束后作为带来源标记的用户轮投递。
  - 约 2–3 周，可用 fake `claude` 加临时 `HC_SESSION` 离线验收（7.5）。
- 中途注入、Codex 和跨机放到后续阶段。
  - Codex 的前提是先解除 M0 限制：固定 never / read-only / 无 MCP，审批未接通，live 会话有精确版本门禁。
- 在这之前还有一个零代码的第 0 阶段可以马上验证需求：AgentDeck 里的 CC 会话直接用 Bash 调 `hc`，单向调度 hc agent。需用户授权跑真实会话。
- **机制补验（7.7）已确认 C′ 依赖的 hc 机制全部成立**：
  - 信封来源只取 `HC_TERMINAL_ID`。
  - 代理上报的 7501 状态驱动 `wait` 和 `send --wait`。
  - 上报 blocked 后，父方收到通知，其他人的 `send` 被拒（exit 9）。
  - 以代理身份 `hc run` 的子终端，`parent` 是代理，子终端退出或 blocked 时以 `<hc>…</hc>` 粘贴进代理的输入。
- 修订：代理收到消息要立刻上报 working，否则每条 send 白等约 5 秒。信封可以被同用户的任何进程冒用，不能当认证。

### 7.1 hc 多 agent 能力的组成：core 提供 vs 约定

| 能力 | 由谁提供 | 依据 |
| --- | --- | --- |
| 进程与终端生命周期：run/kill/rm/keep，`--outlive-parent` | **hc core** | `hc --help`；schema `terminal.run` |
| 寻址：`t7`、名字、`machine/t7` | **hc core** | `hc --help`：“<t> is an address like t7 or t1b, or a name” |
| 投递：`send` 粘贴加回车，等用户草稿和约 3 秒静默；`keys`、`interrupt`、`put` | **hc core** | schema `terminal.send`、`terminal.keys`、`terminal.put` |
| 父子关系：启动时记录 `parent`，子随父结束，`notify` 让父收到退出、blocked、error 通知 | **hc core** | schema `Terminal.parent`：“The terminal that started it, set once at start”；`notify`：“Its parent gets notes about it”。实测：带 `HC_TERMINAL_ID=t1` 执行 `hc run`，子终端 `parent=t1` |
| 等待：`wait <t>`、`wait --children all/any`、`send --wait`，以 `turn` 计数 | **hc core** | schema `terminal.wait`；`Terminal.turn`：“Goes up each time the status leaves working” |
| 状态：OSC 7501 记录，含 `state`、`kind`（permission/question/auth）、`msg`、`progress` | core 解析和存储，**由程序自己上报** | schema `Status`：“Words are the program's own; nothing is translated” |
| 消息信封 `<hc from="t3 lead" reach="hc send t3 …">` | **hc core**：按发送方身份生成，`notes = false` 可关 | `hc --help`：“notes = false: hc types nothing on its own (no notes to parent agents, no <hc> tags on messages)”；`lead.js` 给 shell 发启动命令前删掉 `HC_TERMINAL_ID` 来“去掉 hc 信封” |
| 跨机：`machine add`、`--on`、`machine/t7` | **hc core** | `hc --skill` “Other machines and files” |
| 模板：frontmatter 定义 command，正文作为首条消息，等就绪后发送 | **hc core**（文件内容由用户维护） | `hc --skill` “Delegate a task”；本机 `hc templates` 为空 |
| 怎么用：`--bg`、给子任务写清范围、完成或卡住时 `hc send $HC_TERMINAL_ID` 汇报、不许子 agent 再开 agent、长结果写文件 | **约定**：skill 文档 | `hc --skill`；herdr-core skill |
| 角色与项目：`todo.role=lead/hub`、`todo.folder`、`todo.managed`、`herdr.space/tab`、`alma.session` | **约定**：标签由 core 存储，语义归各 mod | `lead.js:1-8`、`dispatch.js` |
| 派单正文、汇报命令（`lead.js --owner … --send`）、事项文件里的 `agent:` 标记 | **约定**：docket mod | `dispatch.js`（`dispatchTask`、`setAgent`） |
| 跨 Alma 对话与 herdr 对话的 lead：spawn/wait/send/read/handoff | **另一层产品**：Alma 的 `alma lead` | `~/.claude/skills/alma-lead/SKILL.md`；`alma --help` 有 `thread send`（“Run a prompt in another thread as if the user typed it”）和 `thread notify` |

实测补充（`agentdeck-eval2`）：

- 两个终端跑的都是从不上报 7501 的普通程序，带 `HC_TERMINAL_ID` 互发 `hc send`，对方收到的是**裸文本**，没有信封。
- 本会话收到的消息带 `<hc from="t10w">`。
- 7.7 已补验：信封只对上报过 7501 的 agent 目标生成，来源只取发送方的 `HC_TERMINAL_ID`。

小结：hc 的 core 提供的是**机制**，包括地址、投递、等待、父子、状态、跨机。“谁向谁汇报、用什么格式”全靠 skill 文档和 mod 约定。
因此 AgentDeck 接入时只需在机制层实现：可寻址、能上报状态、能接收粘贴文本。约定层（skill）可以原样复用。

### 7.2 vendor 侧能力：中途注入与挂 MCP

| 问题 | Claude Code（本机 2.1.336） | Codex app-server（仓库快照 0.155，本机 0.174） |
| --- | --- | --- |
| 会话外挂 MCP server | **能**。`claude --help`：“--mcp-config <configs...> Load MCP servers from JSON files or strings”，另有 `--strict-mcp-config`。agentdeckd 已有透传：`agentdeckd/src/claude_code/adapter.rs:130` 把 `mcp_config_path` 拼成 `--mcp-config`，生产默认为 `None`（`adapter.rs:429`） | **能，但被 M0 挡住**。`thread/start` 的 `config` 是任意对象（schema `ThreadStartParams.config: additionalProperties`），可携带 `mcp_servers`；也可以用 `codex mcp add`。但 agentdeckd M0 要求 “no MCP overrides”，否则拒绝（`agentdeckd/src/codex/adapter.rs:408-412`） |
| 宿主进程内提供工具，不起外部进程 | **有迹象，未文档化**。二进制里的 `initialize` 控制请求含 `sdkMcpServers` / `sdkMcpServerConfigs`，CC 会发 `control_request{subtype:"mcp_message", server_name, message}` 给宿主。agentdeckd 现在对这类请求一律回 error（`agentdeckd/src/claude_code/session.rs:371`） | **有，但属 experimental**。服务端请求 `item/tool/call` 在稳定快照里（`protocol/ServerRequest.json:1978`），`DynamicToolCallParams` 含 threadId/turnId/callId/tool/arguments。声明工具用的 `ThreadStartParams.dynamicTools` 只在 `generate-json-schema --experimental` 里出现，而 STATUS 写明不启用 `experimentalApi` |
| 会话进行中注入外部消息 | **未验证**。stream-json 输入允许 turn 进行中再写 user 行（设计文档实测：多轮在同一进程，并发 turn 由 owner 拒绝）。二进制里有 `priority: ["now","next","later"]` 字段，但从压缩代码看不出属于哪种消息，语义也没测。**第一阶段不依赖中途注入** | **能（稳定）**。`turn/steer`（`protocol/client-methods.txt:99`），参数 `expectedTurnId` 原文：“Required active turn id precondition”。另有 `thread/inject_items`（`client-methods.txt:78`，“Raw Responses API items to append to the thread's model-visible history”） |
| 回连 agentdeckd 的通道 | agentdeckd **没有**任何 listener（`grep -rn Listener agentdeckd/src` 为空），外部 stdio MCP 进程或代理终端都无法回调 daemon，**要新建本地 IPC**（Unix socket 0600 / Windows named pipe） | 同左 |
| vendor 原生子 agent | 有 Task/Agent 工具，以及 `--forward-subagent-text`（help 原文：“Forward subagent text and thinking blocks … with parent_tool_use_id set”） | `CollabAgentTool` 枚举：spawnAgent、sendInput、wait、sendMessage、listAgents 等（v2 schema） |

vendor 原生子 agent 只在本 vendor 进程内，不跨 vendor、不跨机。它们和这次的需求互补，不能替代。

### 7.3 方案逐个评估

| 方案 | 做法 | 多 agent 能力 | 对结构化会话（流式、工具卡、审批卡、图片）的影响 | 工作量（单人粗估） | 主要风险 |
| --- | --- | --- | --- | --- | --- |
| **A** 会话直接跑在 hc 里（TUI），结构化视图取自 JSONL 和 hooks | 即第一轮路线一 | **全部现成**：hc 已覆盖 claude/codex/pi 等 TUI agent 和跨机 | **大幅退化**：无 partial streaming；审批和提问要靠 hooks 或读屏，按键回答；图片只能 `put` 后粘贴路径（第 2 节） | 3–6 个月 | 每个 CC/Codex 版本都可能打破读屏；违背 N1/N2/N4；AgentDeck 变成 Herdr 的翻版 |
| **B** agentdeckd 自建编排，注入 spawn/send/wait/read/list 工具 | CC 走 `--mcp-config`（需新建 IPC 回连）或 SDK MCP（未文档化）；Codex 走 MCP（需先解除 M0）或 experimental dynamicTools；外来消息作为带来源的用户轮投递 | 只在 AgentDeck 自己的会话之间；**不通 hc 网络**；跨机要么经桌面中转（应用必须开着），要么新建 daemon 间通道 | **全部保留**；子会话的审批照常显示为审批卡 | CC 单机 3–4 周；加 Codex 前提另计；跨机再加 2–3 周 | 重造 hc 已有机制；子会话卡在审批时怎么通知父方、长 wait 占住父方 turn、权限继承、注入内容不可信，这些都要自己设计 |
| **C′**（推荐）AgentDeck 会话在 hc 中可寻址，编排复用 hc | 每个会话一个代理终端（上报 7501，接收粘贴文本，转回 daemon），vendor 子进程环境注入 `HC_TERMINAL_ID=<代理>`；AgentDeck 里的 agent 用 Bash 调 `hc` | **与 hc 网络双向互通**：父子、wait、信封、跨机都由 hc 提供；AgentDeck 会话可以当 lead，也可以当被派单方 | **全部保留**；外来消息显示为带来源标记的用户轮；hc 侧 `read` 看到代理终端打印的文本摘要 | 第一阶段 2–3 周（7.5）；之后每阶段 2–3 周 | 依赖 0.1.x 的 hc；`HC_TERMINAL_ID` 由非该终端内的进程使用，7.7 实测可用（`HC_SCOPE` 不参与），但 core 以后是否收紧**未知**；代理终端在 daemon 退出后要正确上报退出 |
| **C** 混合（AgentDeck 会话之间走 B，和 hc 互通走 hc） | B 加 C′ | 两套地址空间 | 保留 | B 与 C′ 之和 | 两套语义，不推荐；除非用户要求“不装 hc 也能编排” |
| **D** AgentDeck 只做 hc 终端的另一个前端 | 侧栏列出 hc agent（`events.subscribe` / `hc ls`），读屏、发消息、按键 | **不给 AgentDeck 会话任何编排能力**，只是旁观和操作 hc agent | 自身会话不变；hc agent 只有文本视图 | 纯文本版 2–4 周，带终端渲染更多 | 和 Herdr、Alma 重复；与 NORTH_STAR“不是通用多 agent 聊天界面”有张力 |

C′ 补充说明：

- **两类子 agent**：
  - hc 原生 TUI agent：任何 vendor、任何机器，审批在终端里处理。
  - AgentDeck 托管会话：结构化，审批在 AgentDeck 里处理。后者需要一个 `agentdeck run` 入口（经新 IPC 让 daemon 开会话并配代理终端），桌面还得能接管“不是自己发起的会话”。
  - 现状是 `agentdeck-desktop/src/shell.rs:931-939` 只把事件路由给本地 `live` 里已有的 sessionId，其他事件直接丢弃。
- **状态映射**：
  - 会话 Ready 对应 `idle`，turn 运行中对应 `working`。
  - 有待决 ActionRequest 时对应 `blocked`，`kind` 填 permission 或 question。hc 会因此通知父方，其他 agent 的 `send` 也会被拒绝，除非 `--force`。
  - 会话关闭对应代理终端退出。
- **安全**：
  - 外来消息按不可信内容处理，UI 标明来源。
  - 子 agent 是 CC 通过 Bash 执行 `hc run` 开的，会经过 AgentDeck 现有的 Bash 审批，这是天然门禁。
  - 代理终端与 daemon 之间的 IPC 仅限本用户（0600）。

不变量检查：

- N3：编排和代理放 `runtime/`，不放 adapter。
- N1：新字段（如 `UserMessage.origin`、会话 `parentSessionId`）保持 vendor 中立。
- N5：第一阶段只做 CC，Codex 不适用的原因要写明，即 M0 选项与审批未接通。
- NORTH_STAR：编排是“工作台 / 控制台”能力，不是把 AgentDeck 做成聊天室。D 和 A 偏离定位，B、C′ 不偏离。

### 7.4 第 0 阶段：零代码验证（需授权跑真实会话）

AgentDeck 里的 CC 会话不在 hc 终端内，没有 `HC_TERMINAL_ID`，但仍能调 `hc`：第一轮实验中 `hc run/send/read/wait` 在无 `HC_TERMINAL_ID` 时都正常工作。

- 能做到：开子 agent（`hc run --bg claude "…"`）、`hc send`、`hc wait <t>` 后 `hc read`。
- 做不到：子 agent 没有 parent，`wait --children` 不适用，子方无法把汇报推回 AgentDeck 会话。
- 用途：一天内确认“在 AgentDeck 里当 lead”的需求和体验，再决定是否投入第一阶段。

### 7.5 分阶段计划

**第一阶段（最小可验证）：本机、CC、C′ 双向寻址**

> 已实现（2026-12-07，分支 `claude/hc-proxy-p1`），设计、偏差与验收见 `2026-12-07-hc-proxy-phase1-design.md`。协议落在 v11（v10 已被只读 demo 占用）；3a 实测与预期不符：hc 0.1.23 的忙时 `send --wait` 在当前一轮结束时返回。

- agentdeckd：
  - 会话启动时检测 hc，用 hc API / CLI 起代理终端，`argv = agentdeckd bridge --session <id>`，带标签 `agentdeck.session=<id>`。
  - 新增本地 IPC（Unix socket），供 bridge 回连。
  - CC 子进程环境注入 `HC_TERMINAL_ID=<代理>`。
  - 外来消息进入每会话 FIFO，turn 结束（Ready）后以 TurnStart 投递，不做中途注入。
  - bridge 镜像状态，用 OSC 7501 格式 `ESC]7501;state=<s>:app=agentdeck[:kind=permission|question]ESC\`（7.7 第 0 条）：
    - 收到消息立刻上报 working。
    - 有待决审批时上报 blocked，带 kind。
    - 排队消息投递前先回到 idle 再切到 working，让 `turn` 计数与投递对齐。
  - bridge 打印文本摘要，供 `hc read` 查看。
  - bridge 切 raw 模式，并开启 bracketed paste。输入分三类：带 `from` 的信封、不带 `from` 的 `<hc>` note、裸文本，分别映射为不同的 origin。
- 协议 v10：`UserMessage.origin`（来源地址和标签），可缺省，与 v9 兼容。
- 桌面：用户气泡上显示来源标记。会话列表不变，本阶段子 agent 都是 hc 原生 TUI agent。
- 离线验收（fake `claude` 加临时 `HC_SESSION`，沿用 `claude_code::session` 的 owner 测试方式）：
  1. `hc send <代理> msg` → daemon 发出带 origin 的 TurnStarted。
  2. turn 进行中再 send → 排队，在 TurnFinished 后投递。
  3. 有待决审批时 `hc get <代理>` 显示 `blocked`，`kind=permission`；他人执行 `hc send` 退出码为 9。
  3a. 会话忙时 `hc send --wait` 排队，返回时机对应的是它自己触发的那一轮（7.7 修订 1，未验证项）。
  3b. 子终端退出的 `<hc>…</hc>` note 被投递为 origin=hc-note 的用户轮。
  4. fake `claude` 带注入的 `HC_TERMINAL_ID` 执行 `hc run` → 子终端 `parent` 是代理。
  5. daemon EOF 后代理终端退出，不残留。
- 需授权的真实探针（1–2 条）：
  - AgentDeck 里的真实 CC 会话用 `hc run --bg claude` 开子 agent，子 agent `hc send $HC_TERMINAL_ID` 的汇报出现在 AgentDeck 里，作为带来源的用户轮。
  - 另一个 hc agent `hc send --wait` 给 AgentDeck 会话派任务，并拿到 turn 结束结果。
- 工作量：约 2–3 周（daemon 1–1.5k 行含测试，协议小改，桌面几百行）。

**第二阶段：AgentDeck 托管子会话与持久化**

- `agentdeck run`：开结构化子会话，带 parent。桌面接管非自己发起的会话，侧栏挂在父会话下。
- 断线续接（第一轮第 3 节）：否则长编排会随应用关闭而中断。
- 2–3 周，持久化另计（macOS 3–5 周）。

**第三阶段：Codex 与跨机**

- Codex：先解除 M0（审批、MCP 选项、版本门禁），再接代理终端；中途注入可以用稳定的 `turn/steer`。
- 跨机：远端 agentdeckd 配远端 hc 代理，寻址和投递由 hc 的 `machine/t7` 负责。
- 可选增强：CC 中途注入（需实测 `priority`）、SDK MCP 内置工具（需实测）。

### 7.6 需要用户拍板

1. **是否要求和现有 hc 网络（docket 派单、alma lead、Herdr 里的 agent）互通？** 这是 B 与 C′ 的分界：要互通选 C′，不想依赖 hc 选 B。
2. **能否接受编排能力依赖本机（以及跨机时远端）安装 hc 0.1.x？** 未装时编排功能不可用，其余功能不受影响。
3. **第 0 阶段是否授权**在 AgentDeck 里跑真实 CC 会话，用 Bash 调 hc 做一次单向编排试用？第一阶段的真实探针也需要同样授权。
4. **持久化排在第二阶段还是更早？** 如果近期就要“lead 跑几个小时”，断线续接要提前。
5. **子会话权限**：子 agent 能否用比父会话更宽的权限模式？spawn 本身是否需要额外确认（现在由 Bash 审批兜底）？

### 7.7 机制补验（2026-12-07，`HC_SESSION=agentdeck-eval3`）

**结论**

- C′ 依赖的四项 hc 机制全部实测成立：
  - 信封来源只取 `HC_TERMINAL_ID`。
  - wait 按代理上报的状态返回。
  - blocked 时父方会收到通知，其他人的 `send` 被拒。
  - 只设 `HC_TERMINAL_ID=<代理>` 的进程起的子终端，`parent` 就是代理；子终端退出或 blocked 时，代理会收到 note。
- 由此对设计有四点修订，见本节末尾和 7.5。

**环境**

- 临时 core，XDG 四个目录都在 `/tmp/hc-eval3` 下。
- 探针是 python 程序：
  - 先切 raw 模式，按 `\r` 切分输入，把收到的字节原样记进日志。
  - 用 OSC 7501 上报状态。消息里含 `WORK n` 时上报 working，n 秒后回到 idle；`BLOCK` 时上报 blocked，带 `kind=permission`；`UNBLOCK` 时回到 idle；`RUN <cmd>` 时在本终端环境里执行命令。
- 两个角色：`ext`（t4）扮演外部 agent，从实验 shell 启动；`proxy`（t5）扮演代理终端，由 ext 在自己终端内执行 `hc run` 启动。

**0. OSC 7501 报文格式**

二进制里只找到查询应答 `ESC]7501;?:states=idle,working,done,blocked,error:kinds=permission,question,auth`，于是试了三种写法：

```text
printf 'ESC]7501;state=working:app=probe ESC\'   → hc get: {'app': 'probe', 'state': 'working'} reported=True
printf 'ESC]7501;state=working;app=probe ESC\'   → status=None reported=False
printf 'ESC]7501;working ESC\'                   → status=None reported=False
```

格式是 `key=value`，用冒号分隔，ST（`ESC \`）结尾。上报 `state=blocked:app=probe:kind=permission:msg=need approval` 后，`hc get` 返回 `{'app': 'probe', 'kind': 'permission', 'state': 'blocked'}`。`msg` 没有出现，原因未查。

另外，本机 claude 2.1.336 二进制和 `~/.config/iterm2/cc-status` 钩子里都检索不到 `7501`，CC 终端的 `status.app=claude-code` 由谁上报仍未确认。

**1. 信封与身份**

终端内的环境变量（来自 ext 日志）：

```text
START env={"HC_SCOPE": "10827727593698-f4f6…", "HC_SESSION": "agentdeck-eval3", "HC_TERMINAL_ID": "t4",
           "HC_TERMINAL_SOCKET": "/tmp/hc-eval3/runtime/herdr-core/agentdeck-eval3.sock"}
```

从实验 shell（不在任何终端内）向 proxy 发送，proxy 日志原样记录如下：

| 发送方环境 | 命令 | proxy 收到的字节 |
| --- | --- | --- |
| 不设任何 HC_* | `hc send proxy "msg-a no-id"` | `b'msg-a no-id'` |
| 只设 `HC_TERMINAL_ID=t4` | `HC_TERMINAL_ID=t4 hc send proxy "msg-b id-only"` | `b'<hc from="t4 ext">msg-b id-only</hc>'` |
| `HC_TERMINAL_ID=t99`（不存在） | 同上 | `b'msg-c bogus-id'` |
| `HC_TERMINAL_ID=t4` + `HC_SCOPE=bogus-scope` | 同上 | `b'<hc from="t4 ext">msg-e id+bad-scope</hc>'` |
| `HC_TERMINAL_ID=t4` + ext 的真实 `HC_SCOPE` | 同上 | `b'<hc from="t4 ext">msg-f id+real-scope</hc>'` |
| 只设真实 `HC_SCOPE` | 同上 | `b'msg-g scope-only'` |
| ext 终端内部（完整环境） | `hc send ext "RUN hc send proxy 'msg-d from-inside-ext'"` | `b'<hc from="t4 ext">msg-d from-inside-ext</hc>'` |

结论：

- 信封的来源**只取 `HC_TERMINAL_ID`**，并解析成存活终端的“地址 + 名字”。id 不存在就不加信封。
- `HC_SCOPE` 不参与身份判断，错误的值也照样加信封。
- `HC_TERMINAL_SOCKET` 只决定连哪个 core：终端内执行 `hc server status` 返回的 core id 与临时 core 一致。
- **只设 `HC_TERMINAL_ID` 的非终端进程，以该终端的身份发送**：同一用户的任何进程都能冒用任意存活终端的身份。C′ 正好依赖这一点，但它也意味着信封不是可信的认证。
- 和 `agentdeck-eval2` 对照：当时目标从不上报 7501，同样带 `HC_TERMINAL_ID` 发送，收到的却是裸文本。因此**信封只对上报过 7501 的 agent 目标生成**。
- 本次各消息都没有出现 `reach=` 属性。手册示例里出现它的条件未查明。

**2. wait 与 send --wait**

```text
$ hc send --wait proxy "WORK 6"
{"started":true,"status":"idle","turn":0,"wait":{"ended":true,"reason":"status","status":"idle","terminal":"t5","turn":1}}
elapsed 6s
$ hc send proxy "WORK 8"; sleep 1; hc wait proxy
{"started":true,"status":"idle","turn":1}
{"ended":true,"reason":"status","status":"idle","terminal":"t5","turn":2}
wait elapsed 7s
$ hc wait proxy          # 已经 idle
{"ended":true,"reason":"status","status":"idle","terminal":"t5","turn":2}
elapsed 0s
```

- 两者都按代理上报的 working→idle 返回，`turn` 每次离开 working 时加 1。
- **副作用**：目标收到消息后如果不切到 working，`hc send` 会等约 5 秒，然后返回 `"started":false`。实测每条这样的消息耗时 5.2 秒。

**3. blocked（kind=permission）**

```text
$ hc send proxy "BLOCK"
$ hc get proxy   → {'app': 'probe', 'kind': 'permission', 'state': 'blocked'}
$ HC_TERMINAL_ID=t4 hc send proxy "should be refused"
{"error":{"hint":"typing would answer its dialog; read its screen first (hc read t5), or --force","kind":"blocked","message":"t5 is blocked (permission)"}}
exit=9
$ hc wait proxy   → {"ended":true,"reason":"status","status":"blocked",…}   elapsed 0s
父方 ext 的输入（ext 日志）：
RECV b'<hc>t5 proxy is blocked (permission). See: hc read t5</hc>'
$ hc send --force proxy "UNBLOCK"   → 送达，状态回到 idle
```

- 他人的 `send` 被拒，退出码 9；`--force` 可以绕过。
- `wait` 立即返回 `status:"blocked"`。
- 父方在数秒内收到 note。note 的格式是 `<hc>…</hc>`，**不带 `from` 属性**。

**4. 以代理身份起子终端**

```text
$ HC_TERMINAL_ID=t5 hc run --bg --name kid -- sh -c 'echo kid working; sleep 4; exit 3'
{"address":"t6","name":"kid","parent":"t5",…}          # notify=true
$ HC_TERMINAL_ID=t5 hc wait --children all
{"children":[{"exit_code":3,"reason":"exit","terminal":"t6"}],"reason":"children","terminal":"t5"}   elapsed 4s
→ 之后代理没有收到 t6 的退出 note：等待方已经拿到退出码，note 被省掉

$ HC_TERMINAL_ID=t5 hc run --bg --name kid3 -- sh -c 'echo kid3; sleep 2; exit 5'   # 不等待
代理输入：RECV b'<hc>t8 kid3 exited (exit 5). Last lines:\nkid3\nRead: hc read t8</hc>'

$ HC_TERMINAL_ID=t5 hc run --bg --name kid2 -- python3 … agent.py kid2；hc send kid2 "WORK 2"
→ 子终端 working→idle，代理没有收到 note
$ hc send kid2 "BLOCK"
代理输入：RECV b'<hc>t7 kid2 is blocked (permission). See: hc read t7</hc>'
```

- 子终端的 `parent` 就是代理，`hc ls --all` 显示 `t6 kid finished t5 3`、`t8 kid3 finished t5 5`。
- 退出和 blocked 都会以 `<hc>…</hc>` 的形式**作为粘贴文本加回车**送进代理的输入。note 里含 `\n`，以 `\r` 结尾。
- 子终端正常 working→idle 不发 note，与手册“notifies you when a child cannot report (blocked, error, exited)”一致。
- note 的延迟约 5–13 秒，没有精确计时。

**对 C′ 设计的修订**

1. **代理收到消息必须立刻上报 working。**
   - 否则发送方每条消息都要白等约 5 秒，还会拿到 `started:false`。
   - 会话忙时消息先排队，代理本来就是 working。这时 `send --wait` 等的是“当前这一轮”结束，还是“这条消息触发的那一轮”结束，**没有验证**。
   - 建议排队投递后，代理先短暂上报 idle 再切回 working，保证 `turn` 计数与投递对齐。这一条要写进第一阶段的离线验收。
2. **代理要区分三类输入。**
   - 带 `from` 的消息：来自其他 agent，`origin` 取信封里的地址和名字。
   - 不带 `from` 的 `<hc>…</hc>`：hc 系统 note，即子终端退出或 blocked。
   - 裸文本：来自人或未设身份的进程。
   - 这三类都作为带来源的用户轮投递。消息可能多行，以 Enter 结束。建议代理开启 bracketed paste，用来界定一条消息的边界（hc 是否会包裹，**未验证**）。
3. **会话有待决审批时，代理上报 `state=blocked:kind=permission`，提问用 `kind=question`。**
   效果：父方自动收到通知，其他人的 `send` 被拒（hc 自带的保护），`wait` 立即返回。审批本身仍在 AgentDeck 的审批卡里处理。
4. **信封不能当认证用。** 同一用户的任何进程设了 `HC_TERMINAL_ID` 就能冒名。UI 上的来源只表示“hc 声称的来源”，注入的内容仍按不可信处理。
5. **AgentDeck 里的 agent 如果自己执行了 `hc wait --children`**，hc 会省掉对应子终端的退出 note，不会重复投递。如果没等，子终端结束后会以 note 形式进入会话。两条路径都不用额外处理。

## 附：本次实测与依据命令（第一轮；第二轮依据见第 7 节各表）

- `hc --skill`、`hc --help`、`hc schema`（OpenRPC，36 个方法）、`hc --licenses`、`hc update --help`、`hc machine add --help`、`hc machine ls`（本机 `{"machines":[]}`）。
- `hc get $HC_TERMINAL_ID --json`：观察 `status.app`、labels。
- PTY 实验：`HC_SESSION=agentdeck-eval` 加 `/tmp/hc-eval` 下的 XDG 目录；`hc run --bg` 启动 python 探针，`hc send` 发 3000、900 和短 JSON 行，`hc read --lines 50`、`hc wait --timeout`；raw 模式探针用 `tty.setraw(0)`。
  结束后执行 `hc server stop`，删除 `/tmp/hc-eval`。`pgrep -fl herdr-core` 只剩实验前就有的用户 core 进程（holder 1005、connect 7447）。
- 代码：`agentdeckd/src/runtime/hub.rs:666`（EOF 关闭全部会话）、`agentdeck-desktop/src/daemon.rs`（ssh 连接）、`remotes.rs`、`update.rs`、`~/.config/herdr-app/mods/docket/bin/lead.js:60`。
- 文档漂移：`docs/AGENTDECKD_STATUS.md` 曾写“GPUI desktop 可续聊侧栏已有会话，不能新建会话”，与 `agentdeck-desktop/src/shell.rs:1094` 的 `draft: true` 新建会话路径不符；已于 2026-12-07 修正（8963183）。
