# GPUI 桌面接入真实会话（只读历史）实施记录

状态：active

日期：2026-09-22

## Goal

把 GPUI 桌面端的示例会话换成本机及 SSH 远端 `agentdeckd` 返回的真实历史：侧栏显示真实会话
列表，点击后在主区渲染该会话的真实记录。本切片只读，不启动 session、不发 turn。

## Architecture

- `agentdeck-desktop/src/daemon.rs`：桌面自己的 typed local client。每个机器实例
  持有一个 client，首次请求启动 `agentdeckd`（远端经 SSH stdio），后续复用连接。
  异步任务在调度时捕获 client；显式断开取消在途请求、回收子进程，并阻止旧任务重连。
  - 不复用 `agentdeck-cli`：CLI 是 bin-only、依赖 clap/tokio，且架构上与 GUI 互相独立。
  - 同一连接并发处理 history，每次请求按 K11 生成唯一 `requestId`，成功与错误回复
    都必须严格匹配，完成后移除等待条目。daemon 内部 history 仍是短生命周期调用
    （Codex 每次另起 app-server，CC 每次扫描本地 JSONL）；桌面尚未接入 session streaming。
  - daemon 定位：`AGENTDECK_DAEMON_BIN`（必须是绝对可执行路径，不回退）→
    可执行文件同目录（`.app` bundle 内）→ `target/debug` / `target/release`。
  - macOS 在 child `pre_exec` 中用 `sigemptyset` / `sigprocmask` 恢复空 signal mask，
    让 daemon 的 Tokio child wait 能接收 `SIGCHLD`，不改变父 GCD worker 的 mask。
  - 自动重试仅覆盖尚未取得回复的可恢复传输失败，等待 1 秒后再试一次；daemon 的明确
    错误回复（包括超时）、定位/配置错误与响应解析错误直接返回，不重复历史查询。
- `agentdeck-desktop/src/shell.rs`：`Shell` 保存各机器、合并后的会话与各 agent 的加载结果；
  加载中、成功计数和失败原因分别保留，侧栏与空态共用状态文案。
  `Stage::Session` 持有来源机器和 `HistoryListItem`、`Transcript`（Loading / Ready / Failed）与
  本次读取序号，切走后重开同一会话也只接受最新读取结果。加载顺序是先 `AgentList`，
  再按 agent 各发一次 `History::List`，谁先返回谁先进侧栏，慢的来源不挡快的。
  各来源首批显示 50 条，查询时多取 1 条判断是否还有更多；“加载更多”将该来源的
  显示目标增加 50 条，复用现有 `limit` 查询重读列表，成功后替换同来源条目以避免
  重复，保留其他来源。加载中或失败时保留已有列表与计数；重试沿用失败请求的目标
  数量。侧栏“刷新”会在没有在途列表请求、agentdeckd 安装或 agent CLI 更新时重新执行每台机器的
  `AgentList` 与各来源首批读取；新结果成功前保留已有条目。读完显示“已全部加载”，
  达到中立协议的每来源 2,000 条上限时明确提示。
  阻塞 IPC 全部走 `cx.background_executor()`。
  `AgentList`、`History::List` 与 `History::Read` 共用客户端的传输重试；
  失败时分别提供 daemon 连接、来源列表与正文的重试按钮。加载期间不重复触发
  同一请求；来源重试保留其他来源的列表，正文重试沿用 `ReadQueue` 与 `read_id`，
  只接受当前会话的最新读取结果。
  会话读取最多执行一个，等待期间只保留最新待查会话；切回空态清空待查项，正在
  执行的读取仍由 daemon 按自身时限完成并清理。
  侧栏虚拟列表作为一个 Tab 停靠点，上下键移动键盘游标并滚入视野，Return 读取
  目标会话；游标按机器、agent 与 threadId 定位，列表扩展或重新排序不会改变目标身份。
  机器区限制高度并独立滚动，连接表单位于滚动区外；移除机器后的迟到回复仍会刷新
  全局加载状态。`desktop-remotes` 按 stable/dev profile 隔离，显式数据目录覆盖优先。
- `agentdeck-desktop/src/transcript.rs`：把中立 `AgentItem` 映射成消息或可展开过程块，
  单段原文上限 2000 字符；后台读取完成时转换一次，渲染复用最终文本。助手和过程块
  正文使用 Markdown，代码块提供高亮与复制；用户消息保持纯文本。命令状态独立于
  摘要显示，单行命令、思考和图片路径保留展开正文。图片节点按 Markdown 源码位置
  改为可见说明与目标链接／路径，代码示例不改写。普通字符串不猜测是否为二进制，
  仅明确的 base64 data URI 显示占位说明。
- `script/build_and_run.sh`：bundle 内同时装配 `agentdeckd`，`--verify` 额外断言它存在。

## 关键决策与坑点

- **selfcheck 不连 daemon**。`Shell::new(window, connect_daemon, cx)` 由 `--selfcheck`
  传 `false`，否则隐藏窗口也会 spawn daemon，stderr 会多出 `Broken pipe`，污染
  「成功输出必须是单行 JSON」的门禁。
- **侧栏每个 agent 首批显示 50 条，按需扩展 50 条**。沿用已有 `limit` 查询与
  中立协议的 2,000 条上限，没有新增 IPC 字段或依赖。每次多查 1 条判断“加载更多”
  是否可用，上限处停止扩展并明确提示。Codex 的 `thread/list` 按页聚合，500 条曾
  实测约 27 秒、逼近 daemon 的历史超时；扩展加载仍受该预算约束，失败保留已有列表。
- Codex 的候选查找使用异步版本探测，所有候选共享 5 秒探测预算，结束后终止独立
  进程组，并最多用 2 秒确认直接子进程已回收。history 从候选查找开始计入 28 秒
  工作预算，另预留 2 秒清理；超时与清理失败分别返回稳定 failure code。
- **GPUI 的 macOS GCD worker 会屏蔽 `SIGCHLD`**，`std::process::Command` 会将 mask
  传给 daemon，导致版本子进程已退出为 defunct，Tokio 仍等到 5 秒超时。2026-09-23
  对照中，相同环境、cwd 和 stdin EOF 的历史 list 在普通父线程下 1.58 秒成功；
  Python 父线程屏蔽 `SIGCHLD` 后，同一 daemon 在 5.02 秒返回版本探测超时。
  修复放在桌面启动子进程的边界；自动重试用于失败后的恢复，不能消除继承的 signal mask。
- **flex 滚动要 `min_h(0)`**。GPUI 用 taffy，flex item 默认按内容撑高，`overflow_y_scroll`
  单独用不会限制高度，长记录会顶穿底部只读提示。transcript 和侧栏列表都加了
  `min_h(px(0.))`，会话区外层再加 `overflow_hidden` 兜底。
- 会话标题允许收缩并以省略号截断，右侧 agent / 项目不收缩，长标题不会挤出环境信息。
- **`cargo` 不把 `MACOSX_DEPLOYMENT_TARGET` 计入 fingerprint**。普通 `cargo build` /
  `cargo test` 会留下 `minos=11.0` 的产物，脚本直接拷会让 `--verify` 失败；脚本现在
  先 `touch agentdeck-desktop/src/main.rs` 强制重新链接。
- **`cargo build -p A -p B --bin X` 会把 target 过滤到只剩 `X`**，A 根本不构建。脚本
  里两个包只能各自用 `-p`，不能加 `--bin`。
- UI 不硬编码 vendor：agent 展示名由 `AgentKind::as_str()` 派生（`claude_code` →
  `Claude Code`），空态卡片与侧栏 agent 区都按 daemon 返回的列表迭代。

## 验证结果

2026-09-22 在 macOS 15 arm64 本机完成：

```bash
cargo fmt --check -p agentdeck-desktop
cargo test -p agentdeck-desktop          # 9 passed
cargo run -p agentdeck-desktop -- --selfcheck
bash -n script/build_and_run.sh
./script/build_and_run.sh --verify
scripts/verify-offline-tests.sh          # verify-offline-tests: ok
scripts/verify-agent-docs.sh
```

- selfcheck 输出仍是 `{"status":"ok","surface":"desktop","ui":"gpui"}`，无额外 stderr。
- `--verify` 读回当前 bundle 的 pid、自带 `agentdeckd`、`LSMinimumSystemVersion=15.0`
  与 Mach-O `minos=15.0`。
- 真实链路目视验证：侧栏显示 42 条 Claude Code 会话（真实标题、按最近活动排序），
  底部 agent 区显示 `Codex 0 / Claude Code 42`；打开会话后主区渲染该会话的真实
  user / 命令 / 工具条目。截图通过 `screencapture -l <windowId>` 取窗口，不模拟鼠标点击。
- 本机 Codex `history list` 返回空列表（CLI 复验同样为 `{"kind":"list","value":[]}`），
  桌面显示的 0 条是对 daemon 返回的忠实反映，不是 desktop 侧的解析问题。

当前代码在 macOS 27 arm64 上补充完成离线验收：

- `cargo fmt --all -- --check`、13 项 desktop 单测、`scripts/verify-offline-tests.sh`、
  `swift test`、desktop selfcheck、绑定当前 checkout daemon 的 CLI selfcheck、
  临时数据目录 diagnostics report、文档检查与 `git diff --check` 均通过。
- 通过 `AGENTDECK_DAEMON_BIN` 注入 fake daemon，以 `/bin/bash script/build_and_run.sh --verify`
  验证最终 bundle 路径、自带 daemon、Info.plist 与 Mach-O 最低版本。本机 Homebrew Bash
  在 heredoc 写入处挂起，验证使用系统 Bash；脚本未因此修改。
- fake 窗口验收使用同一可执行文件的临时独立 bundle 标识，以区分其他 worktree 实例。
  键盘操作 A→B→A，先完成新 A 再返回旧 A 错误，窗口仍显示新 A；侧栏保留失败来源
  的错误原因与成功来源的会话，空态卡片同样区分失败和数量。fake 回执含错 ID 错误和
  缺 ID 成功回复，均未截断当前请求；请求日志确认所有历史请求 ID 唯一。
- 长中文标题下右侧 agent / 项目信息可见。自动化鼠标接口返回 `noWindowsAvailable`，
  未完成真实窗口缩至 900px 或拖动验证；窗口交互使用键盘与原生 zoom 动作。
  使用当前 Taffy 样式对 900px 窗口对应的 652px header 做布局测量，右侧信息结束于
  632px，保留 20px 内边距，没有收缩或越界。
- 本次未启用 `AGENTDECK_E2E=1`，以上 fake 验收不构成新增真实 vendor 证据。

PR 评论修复后的验证：

- 17 项 desktop 单测、10 项 Codex capabilities 与 7 项 app-server focused 测试、
  全量离线门禁、desktop selfcheck、绑定当前 checkout daemon 的 CLI selfcheck、
  diagnostics report、格式与文档检查通过。版本探测的假 launcher 覆盖正常结束后
  子进程仍持有管道及探测超时两条路径，均确认直接子进程与已记录 helper PID 消失。
- 最终 bundle 经系统 Bash 的 `--verify` 通过。相同可执行文件的独立测试 bundle
  使用 fake daemon 验证 A→B→C；日志顺序为 A 开始、A 结束、C 开始、C 结束，B
  未执行，窗口显示 C 正文。侧栏与会话顶部的长标题显示省略号；失败来源加成功零条
  时，侧栏和主区均显示“没有可显示的会话”，来源错误仍可见。
- 未运行真实 vendor E2E；900px 实窗缩放和窗口拖动仍未取得验收证据。

2026-09-24 PR #26 富文本与过程块修复验收：

- 31 项 desktop 单测、desktop selfcheck、31 项 Swift 测试、格式与文档检查通过。
- fake daemon 实窗确认长单行命令、思考和图片路径可展开至末尾；长命令保留失败、
  退出码与耗时。Markdown 图片显示说明与目标，两个相同代码块均能独立复制。
  普通数字列表保持文本，明确的 base64 data URI 显示二进制占位。
- bundle 的五项 `--verify` 通过。macOS 27 本机链接器生成的宿主宏出现
  `mis-aligned LINKEDIT string pool`，验证时用临时 rustc wrapper 将宿主 proc-macro
  的部署版本设为 11.0；最终应用与 Info.plist 仍为 15.0，仓库构建脚本未改。
- 未运行真实 vendor E2E，也未取得最小窗口宽度的实窗证据；图片加载和单段原文
  2000 字符上限仍是本切片边界。

## 已知缺口与后续

- ~~Claude Code 会话标题常常是 `<local-command-caveat>Caveat: …`~~ 已修（2026-10-20）：
  `agentdeckd/src/claude_code/history.rs` 把用户输入的斜杠命令显示为 `/name args`、`!` 命令
  显示为 `! cmd`；`isMeta`/`isCompactSummary` 注入、命令输出、`<task-notification>` 仍以
  `UserMessage` 发出，但在 `meta.vendorExtensions.contextKind` 标为
  `context`/`output`/`error`/`notification`（常量 `CONTEXT_KIND_KEY`），桌面默认折叠，
  `error` 标红，默认折叠且可展开；空输出丢弃，标题只取真实提问。命令 caveat 单独折叠，
  后续真实正文保留为普通用户消息并可作为标题。只有完整包裹文本的单一外层标签才解包，
  同名兄弟标签保留完整原文。旧客户端不认此键时退化为普通用户消息。
  iOS 只消费 live 事件流、不读 daemon 历史，暂不受影响；若接入历史，需在
  `AgentItemReducer` 认 `contextKind`。`[Request interrupted by user]`、`[Image #1]` 仍按用户消息显示。
  验证：历史解析 24 项测试、完整离线门禁（含 desktop 94 项）、CLI 与 desktop selfcheck、协议快照核对、bundle verify、Swift 77 项 XCTest 与 31 项 Swift Testing 均通过。
  隔离 fake daemon 的实窗确认普通问题与命令保持展开，输出、上下文、通知默认折叠，错误标红；展开后同名兄弟标签、反引号与末尾标记完整可见。此窗口验证只证明桌面渲染；caveat 后正文与标题保留由解析回归测试覆盖，未运行真实 vendor E2E。
- Codex 列表为空已定位为 provider 默认过滤，查询现在显式使用 `modelProviders=[]`。
  正文已适配稳定分页接口，版本与官方 schema 同步升级至 `0.155.0-alpha.16`；
  桌面正文点击已在 2026-09-23 补齐验收；升级后的真实 lifecycle E2E 尚未重跑。
- transcript 打开后停在顶部，没有自动滚到最新；同一 `toolUseId` 的 inProgress /
  completed 两条都会渲染。
- 没有客户端侧超时，依赖 daemon 自己的历史硬超时（见 `daemon.rs` 的 `ponytail:` 注释）。
- 仍属后续独立切片：启动/继续会话、turn 与 streaming、审批、图片加载、
  正文全文搜索、按项目分组（CC 的 `cwd` 是从目录名还原的，带 `-` 的路径会还原错，不能
  直接拿来分组）。

## 2026-09-22：Codex 分页正文与版本升级

Goal：读取已存在的 legacy 与 paginated 历史，保持桌面/CLI 的中立历史响应不变。

- `agentdeckd/src/codex/app_server.rs` 与 `capabilities.rs`：在共享 5 秒预算内依次异步
  探测 PATH 和常见安装位置，只跳过成功读出但不匹配的版本；执行失败或非法输出返回
  `codex-version-probe-failed`，超时与清理失败也立即返回，不继续寻找候选。
  使用首个精确匹配版本的规范化绝对路径；probe 与 spawn 使用同一 executable。
  探测期间的 SessionClose 立即回执，owner 等待探测子进程与进程组清理后才确认退出；
  清理失败保持 `cleanup_confirmed=false`。
  macOS 增加 `/Applications/ChatGPT.app/Contents/Resources/codex` 候选，Homebrew
  0.145.0 安装保留不动。history 与 live 均使用稳定 API 握手，不启用 `experimentalApi`。
- `agentdeckd/src/codex/history.rs`：先 `thread/read(includeTurns=false)` 核对 threadId，
  再以 `thread/turns/list(itemsView=full, sortDirection=asc, limit=100)` 逐页追加轮次，
  直到 `nextCursor` 为空或缺失。候选查找与 RPC 共用 28 秒工作预算，另预留 2 秒清理；
  任一页失败不返回部分历史。
- `agentdeckd/src/codex/translate.rs`：把稳定 schema 的 `functionCallOutput` 映射为
  中立工具结果；`session.rs` 的 resume 使用 `excludeTurns=true`，仅消费 thread ID。
- `protocol/`：固定完整版本 `codex-cli 0.155.0-alpha.9.2`，同步更新官方默认生成的
  schema 与 101 项稳定方法枚举。`thread/turns/list` 已进入稳定 API，使用同一套
  快照；AgentDeck 自身 IPC v4 不变，没有手写 vendor schema。
- focused fake 子进程用例覆盖完整握手、两页顺序、游标传递/停滞、第二页解码/上游错误，
  并确认错误不包含 vendor 自由文本。CLI fake 用例验证非零版本探测会结束 session，
  不启动后续系统候选；真实 Codex E2E 保留显式门控，取消仅依据 PATH 的安装前置判断。

验收命令：`cargo test --locked -p agentdeckd --lib codex::`、
`scripts/verify-offline-tests.sh`、绑定当前 checkout daemon 的 CLI selfcheck、
desktop selfcheck 与真实 bundle verify。历史验收使用 list/read。

升级前 0.145.0 的真实 CLI 读回：legacy 样本 4 轮 / 8 条目，paginated 样本 1 轮 / 1 条目，
Claude Code 样本 9 轮 / 147 条目。分页历史的另一实测样本前两页可读，但后续页面
包含固定版本不认识的子代理 `completed` 记录，整次读取按 `codex-protocol-error`
失败；这不是完整历史读取通过。

升级前上述 focused 测试、完整离线门禁、CLI/desktop selfcheck、格式/文档检查及 bundle verify
均通过。最终 App 从没有 daemon/data-dir 覆盖的环境启动，CLI 绑定 bundle 内 daemon
读回 Codex 50 条、Claude Code 46 条。桌面正文尚无本次点击验收证据。

独立对照本机 App 自带的 `0.155.0-alpha.9.2`：相同分页请求成功读取上述新版
子代理记录，两个 paginated 会话分别返回 3 轮 / 223 条目、30 轮 / 505 条目，
均无下一页。这证明新版原生接口能读取该批样本；项目已据此同步升级版本与协议基线。
升级后的 AgentDeck CLI 绑定当前 checkout daemon，显式 `AGENTDECK_E2E=1`：

| 样本 | 读取结果 |
| --- | --- |
| legacy 会话样本 | 4 轮 / 8 条目；读回文件 `/tmp/agentdeck-codex-0155-legacy.json` |
| 近期分页会话样本 | 4 轮 / 318 条目，127 项非空文本，7 项子代理完成事件 |
| 较长分页会话样本 | 30 轮 / 505 条目，364 项非空文本，4 项子代理完成事件 |

`subAgentActivity.kind=completed` 已在共享 translator 中保留为 `activityEvent`。
Codex 列表请求也成功返回 3 条。新 bundle 内 daemon 重读长会话得到相同的
30 轮 / 505 条目；桌面 bundle 已启动，但正文点击尚无目视验收证据。

升级后 Codex focused 85 项、完整离线门禁（含 desktop tests）、CLI/desktop selfcheck、
diagnostics report、格式/文档检查及真实 bundle verify 通过。离线门禁首次暴露旧失败
fixture 的版本不匹配会触发系统候选回退，曾误启动真实 Codex 并进入 `turnStarted`，
随后由测试退出回收；失败 fixture 已改为受支持版本返回握手错误，最终 marker 门禁通过。
另一次运行的记录写失败用例遇到空 diagnosticRef，单项及后续完整门禁复跑通过，未改动
该诊断逻辑。以上均不能替代升级后完整的真实 lifecycle E2E，后者尚未重跑。

PR #19 修复后的验证：Codex focused 88 项、CLI session live fake 9 项通过；完整离线
门禁（含 desktop tests）、CLI selfcheck、diagnostics report、desktop selfcheck 和真实
bundle verify 均通过。分页 fake 的最后一页省略 `nextCursor`，仍成功返回完整历史。
当前 checkout daemon 的真实 list 返回 3 条、legacy read 返回 4 轮 / 8 条目；
重建 bundle 内 daemon 的长会话 read 返回 30 轮 / 505 条目。此次只执行真实历史
list/read，未发送模型 prompt；新版完整 lifecycle 与桌面正文点击的验收边界不变。

macOS 进程组存在性查询在组仅剩僵尸进程时可能返回 `EPERM`；将其视为仍存在，
继续在原清理预算内等待 `ESRCH`。发送 SIGKILL 的权限错误仍立即报错。CI 的探测
清理用例捕获了此问题，本地 100 次子进程对照中复现 4 次查询 `EPERM`，最终均确认
进程组消失；该修复同时用于版本探测与 live session 的进程组退出确认。
修复后的 88 项 Codex focused、完整离线门禁、CLI/desktop selfcheck、diagnostics report
与真实 bundle verify 均通过。

## 2026-09-23：桌面子进程信号与读取重试验收

- 信号继承回归测试先复现失败，再验证 child 恢复 signal mask 后通过；20 项 desktop
  单测、完整离线门禁、desktop selfcheck、绑定当前 checkout daemon 的 CLI selfcheck、
  格式与文档检查均通过。真实 bundle verify 从无 daemon/data-dir/profile 覆盖的环境
  启动 `dist/AgentDeck.app`，使用 bundle 内 daemon。
- fake daemon 实窗验证了自动重试，以及“重试连接”、来源“重试”和正文“重试读取”
  三个入口。连续双击没有重复请求，来源重试保留其他来源条目；请求日志确认同一
  operation/source 没有重叠，requestId 唯一。
- 切回真实 bundle 后，窗口显示 Codex 50 条、Claude Code 49 条；点击 Codex 会话
  成功显示用户文本、助手文本和工具内容，补齐此前缺失的桌面正文点击证据。
- 本次真实验证仅执行历史 list/read，未发送模型 prompt；升级后的完整 lifecycle E2E
  仍未验收。

## 2026-09-23：加载更多验收

- 本轮仅改桌面加载状态、来源按钮及相关文档，保留此前信号与重试修复。
  `cargo test --locked -p agentdeck-desktop` 的 22 项测试通过，覆盖恰好 50/100 条、
  不足一批、2,000 条上限、失败保留计数及按相同目标重试。desktop selfcheck、
  bundle verify、格式与文档检查通过。
- fake daemon 的真实窗口验证了 Codex 50 → 加载失败 → 重试至 100 → 125 并显示
  “已全部加载”；Claude Code 恰好 50 条时直接显示“已全部加载”。已有列表和选中正文
  始终保留，滚动可见新增的第 125 条。请求日志确认连续双击未重复发起请求，失败
  自动重试与手动重试均请求 101 条（显示 100 条），下一批才请求 151 条。
- 最终切回无 daemon/data-dir/profile 覆盖的真实 bundle，Claude Code 返回 49 条。
  本机 ChatGPT.app 自带 Codex 已变为 `0.155.0-alpha.16`，PATH 中仍为 `0.145.0`；
  两者均不匹配项目固定的 `0.155.0-alpha.9.2`，窗口显示 `codex-version-unsupported`。
  因此本轮真实 Codex 增量读取尚未验收，需另行完成版本适配；此前成功读取的回执
  不代表当前安装环境仍匹配。本轮未发送模型 prompt。

## 2026-09-23：Codex alpha.16 升级验收

- 固定版本同步到本机 `codex-cli 0.155.0-alpha.16`，用该 executable 的官方
  `app-server generate-json-schema` 在临时目录生成并核对快照。101 个稳定方法及
  五个独立 schema 不变；聚合 schema 仅新增 `AppConfig.omit_tools_from` 和
  `ToolExposureSurface`，当前历史与 lifecycle 使用的字段不变，无需调整生产翻译逻辑。
  版本断言与 fake 数据同步，AgentDeck IPC 仍为 v4。
- 88 项 Codex focused 测试、完整离线门禁（含 22 项 desktop 测试）、绑定当前 checkout
  daemon 的 CLI selfcheck、diagnostics report、desktop selfcheck、真实 bundle verify、
  格式与文档检查均通过。
- 显式 `AGENTDECK_E2E=1` 的 CLI 真实 list 在约 2.9 秒返回 101 条，选取第 61 条
  成功读回 4 轮 / 120 条目。重建后的真实窗口先显示 Codex 50 条、Claude Code 49 条，
  再通过“加载更多”按钮（键盘激活）扩展到 Codex 100 条；点击 Codex 会话正文成功
  显示，扩展列表后仍保留当前正文。
- 本轮仅真实历史 list/read，未发送模型 prompt；alpha.16 的完整 lifecycle E2E
  仍未验收。上述回执补齐上一节因版本不匹配而未完成的真实增量读取验证。

## 2026-09-23：PR #22 重试与键盘导航修复验收

- 25 项 desktop 测试、完整离线门禁、desktop selfcheck、绑定当前 checkout daemon 的
  CLI selfcheck、格式与文档检查通过。bundle verify 使用显式 fake daemon，验证实际
  bundle 路径、内置 daemon、图标及 minOS；未运行真实 vendor E2E。
- fake daemon 实窗中，历史超时只产生一次请求并显示错误与手动重试按钮；提前 EOF
  在约 1 秒后自动重试一次并成功，两次尝试的 requestId 不同。
- Tab 进入侧栏后，连续向下导航能越过原先可见的 000–014，滚动并打开 020、025。
  Tab / Shift-Tab 可离开或重新进入列表；加载更多扩展到 100 条，当前正文保留。
  会话态 composer 普通键入与上下键未触发侧栏导航。
- release 实窗分别验证 `AGENTDECK_DEBUG=0` 不显示 FPS、`=1` 显示 FPS；debug
  bundle 保持默认显示。没有复测 120 FPS 性能或 vendor lifecycle。

## 2026-09-23：桌面端 Codex 优先

- Goal：继续复用本机运行时，macOS 自动查找先探测桌面端的
  `/Applications/ChatGPT.app/Contents/Resources/codex`，再探测 PATH 与常见 CLI 位置。
  不存在或版本不匹配时继续查找；执行失败、非法输出、超时与清理失败仍立即报错。
  `app_server.rs` 的共享定位器同时作用于 history 与 live session。
- `AGENTDECK_CODEX_BIN` 可显式指定绝对路径，设置后不回退。CLI fake 与离线 marker
  通过它绑定测试程序，避免桌面端优先后绕过 PATH shim。三个真实测试移除仅凭 PATH
  判断 Codex 不存在的跳过条件，仍保留 `AGENTDECK_E2E=1` 门禁。
- 11 项 app-server 定向测试、完整离线门禁、CLI selfcheck、diagnostics report、
  真实 bundle verify、格式与文档检查通过。真实 list 在 PATH 首位放置执行即失败的
  marker 时仍返回 3 条且 marker 未执行，证明选择了桌面端运行时；未发送模型 prompt。
- 离线门禁前两次遇到既有 record-warning 诊断引用用例失败，单项通过；并行测试的
  临时目录名只依赖 PID 与时钟，存在同名前缀碰撞可能。共享测试 helper 增加进程内
  序号、失败断言补充目录证据后，完整门禁通过。未修改生产诊断逻辑，旧日志不足以
  确证前两次失败是否由目录碰撞引起。

## 2026-09-23：外部运行时兼容提示

- Goal：沿用桌面端优先、系统 CLI 兜底与显式路径覆盖，不自带或下载 Codex。
  继续精确匹配 alpha.16，AgentDeck IPC 仍为 v4。版本不匹配表示“尚未验证”，
  不能据此宣称协议一定不兼容；版本先后使用已有的 `semver` crate 判断。
- `capabilities.rs` 与共享定位器保留候选实际版本、规范化路径、已验证版本和中文
  指引：旧版升级 Codex，新版升级 AgentDeck 或显式选择已验证版本，构建差异使用
  匹配构建。未安装、非法输出、执行失败与超时仍分别说明，不伪装成空历史。
- 历史 RPC/解码错误保留方法、错误码与实际运行时信息；`-32601` 提示方法不支持，
  其他 RPC 错误保留配置、数据与协议几种可能性。跨来源全部失败时完整保留底层
  message，不改变部分成功时的 best-effort 行为。没有修改 IPC schema。
- 桌面错误区可滚动查看详情，按钮独立于滚动区；未知历史条目显示中立中文提示与
  类型，保留前后正常内容。生产代码不展示 vendor 原始错误正文或 raw payload。
- 90 项 Codex focused、22 项 desktop 单测、完整离线门禁、绑定当前 checkout daemon
  的 CLI selfcheck、diagnostics report、desktop selfcheck 与 bundle verify 通过。
  fake CLI 覆盖新旧版本错误的 JSON code/message 与 stderr 指引；fake 分页响应覆盖
  方法不支持、内部错误与解码失败，均拒绝残缺正文并隐藏 vendor 错误原文。
- 实窗通过 bundle 内真实 daemon 连接临时 fake Codex：未验证版本提示可滚动读全，
  改为匹配版本后点击来源重试恢复列表；未知条目中文提示与前后正常文本均已读回。
- 正文错误区完整显示 `thread/turns/list`、`-32601`、Codex 版本、运行时完整路径与
  `codex-protocol-error`，重试按钮保持可见；`PRIVATE_VENDOR_DETAIL` 未展示。
- 已终止临时 fake 实例，清除 Codex、daemon、data-dir 与 profile 覆盖后打开最终
  bundle。真实窗口显示 Codex 50 条、Claude Code 49 条；点击真实 Codex 会话成功
  展示用户、助手与工具正文。
  本轮不发送模型 prompt，alpha.16 完整 lifecycle E2E 仍未验收；也不承诺识别所有
  不触发 RPC/解码错误的语义漂移。

## 2026-09-24：历史版本不匹配仅警告

- 历史 list/read 保持桌面端优先、系统 CLI 兜底，选择首个版本探测成功的运行时；
  版本不同返回 `codex-version-unverified` warning 并继续读取。显式路径不回退，
  探测、启动、RPC、解码和分页失败仍报错；任意一页失败不返回残缺正文。
- live session 保留精确版本门禁，Codex archive/unarchive/rename 仍不支持。
  vendor schema 基线仍为 alpha.16；AgentDeck IPC 升至 v5，成功历史回复以
  `HistoryReply` 携带中立 warnings，包括跨来源成功空列表。CLI 将 warning 写到
  stderr，成功 stdout 与退出码不变；桌面在来源和正文区域显示可滚动警告，成功
  新结果覆盖旧 warning，不重复累积，旧请求不能覆盖新正文。
- 91 项 Codex focused、30 项 desktop、protocol/router focused 与完整离线门禁通过；
  绑定当前 checkout daemon 的 CLI selfcheck、diagnostics report、desktop selfcheck、
  真实 bundle verify、格式与文档检查通过。
- 显式 `AGENTDECK_E2E=1` 的真实 CLI 使用桌面端 `0.155.0-alpha.16.3`，成功读取
  101 条列表，以及此前失败会话的 23 轮 / 1,576 个条目；两者均输出版本 warning。
  重建后的真实桌面显示 Codex / Claude Code 各 50 条，点击该 Codex 会话可见用户、
  助手和工具正文，顶部同时显示版本与完整路径。加载更多扩展到 Codex 100 条，
  正文保持显示，来源警告可滚动读全且未累积重复卡片。
- 本轮只验证真实历史读取，未发送模型 prompt；不承诺未知未来格式的完整语义保真。

## 2026-09-24：历史兼容警告审查修复

- `HistoryReply` 接受完整成功回复中的 transport metadata，desktop 不再手动删除
  `reply` / `requestId`；内部 response 与 warning 仍严格解码，IPC 保持 v5。
  Swift mirror 补齐 `HistoryReply` / `HistoryWarning`，缺失 warnings 默认为空，
  编码空 warnings 时省略该字段。
- 来源列表请求失败后清除旧 warning，保留已加载列表和重试位置；正文警告默认
  单行折叠，展开查看详情，切换会话或重新读取后恢复折叠。历史启动及读取失败
  统一附带实际版本、已验证基线与路径，仍隐藏 vendor 原始错误正文。
- 完整离线门禁、91 项 Codex focused、30 项 desktop 测试、Swift 105 项测试、
  iPhone 17 模拟器 21 项测试通过；绑定当前 checkout daemon 的 CLI selfcheck、
  diagnostics report、desktop selfcheck、真实 bundle verify、格式与文档检查通过。
- 真实 bundle 连接本机后端，Codex `0.155.0-alpha.16.3` 的历史正文可读；正文
  warning 默认折叠，展开后显示实际版本、已验证版本与完整路径。
  同一 bundle 连接临时 fake daemon，确认切换会话后默认折叠；加载更多失败后
  来源旧 warning 消失，50 条列表与当前正文保留；点击重试后恢复到 75 条且无
  来源 warning。Tab / Shift-Tab 可聚焦正文警告按钮，Enter / Space 可展开或收起。
  fake 回复附带额外 `durationMs`，客户端仍可读取。
- 真实验收仅覆盖只读历史，未发送模型 prompt。

## 2026-09-26：主页与侧栏布局整理

- 侧栏底部“本机 Agent”压成每个 agent 一行（图标、名称、计数，警告显示 ⚠），完整状态、
  兼容性警告和错误原因移入悬停详情；读取失败时行尾保留重试。“加载更多”合并为列表
  下方固定显示的一个按钮。原先常驻的警告卡片和两组按钮占去约 40% 侧栏高度，现已让给会话列表。
- 会话列表按本地日期分组（今天 / 昨天 / 近 7 天 / 更早），行尾显示时间；来源图标静止时为
  灰色，悬停或键盘光标所在行显示彩色。分组标题与会话行同高，继续使用 `uniform_list`；过滤和分组结果只在会话、搜索词
  或 agent 过滤变化时重建，不在每帧计算。本地日期用 `libc::localtime_r`，未引入新依赖。
  窗口跨午夜不操作时分组不刷新，已用 `ponytail:` 注释标出。
- “搜索（未开放）”换成侧栏搜索框，按标题或项目名过滤；空态 agent 卡片和侧栏 agent 行
  改为 agent 过滤开关。只读阶段删除 composer 输入框与禁用的发送按钮，两种形态都只留
  一行只读提示。
- 验证：desktop 36 项测试、selfcheck、真实 bundle verify 通过；窗口截图确认分组行高、
  行尾时间、底部 agent 行右对齐，以及临时把初始过滤设为 Codex 时的列表与卡片选中态
  （截图后已还原）。悬停详情与会话态底部提示未单独截图。

## 2026-09-27：滚动时的来源图标绘制开销

- Goal：消除会话滚动重绘侧栏时的逐像素绘制。`sidebar.rs` 使用 GPUI 现有 `Image` /
  `img` 缓存，四张灰色和彩色 PNG 编译期嵌入 `assets/agents/`，不增加依赖。
  32px 资源显示为 16px；静止、悬停和键盘光标的颜色规则保持不变。README 同步说明。
- A/B 环境：Apple M5 Pro、macOS 27.0、Rust 1.96.0，基线 `a3ba185`；双方均为
  默认未优化 dev 构建、1536×864 pt Retina 窗口、同一真实只读历史会话。
  用 `open -n <bundle> --env ZED_MEASUREMENTS=1 --stderr <log>` 记录帧耗时；
  预热上下各一页后，交替上下滚动 12 次，仅统计滚动区间。

  | 构建 | 帧样本 | CPU 帧耗时中位数 | P95 |
  | --- | ---: | ---: | ---: |
  | 修复前，默认 dev | 43 | 80.91 ms | 84.61 ms |
  | 修复后，默认 dev | 49 | 24.78 ms | 28.30 ms |

- GPUI 的 `frame duration` 包含 CPU 绘制、present 提交和 arena 清理，不是 GPU
  完成耗时；低频自动滚轮不能证明持续 60 FPS。此对照只支持默认 dev 构建的收益结论。
  右上角 FPS 统计 Shell render 调用频率，静止时的低数值不代表渲染能力。
- 验证：`cargo fmt --check -p agentdeck-desktop`、
  `env -u AGENTDECK_E2E cargo test --locked -p agentdeck-desktop`（39 项）、
  `cargo run --locked -p agentdeck-desktop -- --selfcheck`、
  `bash -n script/build_and_run.sh`、`./script/build_and_run.sh --verify`、
  `swift test`、`scripts/verify-agent-docs.sh` 通过。PNG 的像素网格、彩色与透明区域和旧矩阵
  一致，灰色保留原 HSL 去饱和亮度，只有 8 位量化误差；
  实窗确认正文实际滚动、静止图标灰色、悬停及键盘光标图标彩色。
  本轮只验证历史 UI，未运行真实 vendor lifecycle E2E。

## 2026-09-28：SSH 多机连接生命周期与侧栏验收

- 每个机器实例独立持有 client；显式断开取消在途和排队请求，旧实例的重试不能
  重连，也不能影响重新添加的同名机器。完成的 history 请求移除等待条目。
  远端配置按 stable/dev 隔离，`AGENTDECK_DATA_DIR` 优先。
- 机器区独立滚动并保留会话列表和连接表单空间；首页卡片的长机器名在卡片内换行。
  已移除机器的迟到回调仍通知界面更新加载状态。
- 验证通过：desktop 46 项测试、desktop selfcheck、真实 bundle verify、
  `scripts/verify-offline-tests.sh`、绑定当前 checkout daemon 的 CLI selfcheck 和
  diagnostics report、文档门禁。bundle 启动注入隔离数据目录和 fake daemon/ssh。
- 真实窗口使用离线 fixture 验收：7 台机器下会话可打开、机器区可滚至末台、连接表单
  始终可见；连接中断开后子进程回收且没有重连，重新添加同名机器恢复列表。
  禁用 `debug_assertions` 的桌面产物未启用 FPS 定时刷新，断开后加载提示仍自行结束；
  长机器名换行正确。未运行真实 SSH 主机或 vendor E2E。

## 2026-09-28：机器管理改为独立页面

- 侧栏底部的机器列表与连接表单移到独立的机器管理页（`Stage::Machines`，
  `agentdeck-desktop/src/machines.rs`），侧栏左下角只留一个服务器图标按钮（SVG 经 `AssetSource` 编译期嵌入，随文字颜色着色），
  悬停提示显示连接中或失败台数，失败时图标标红。
  后续设置、信息等页面沿用同一做法：`Stage` 加一个变体，侧栏底部加一个入口。
- 机器页每台机器一张卡片，连接错误、兼容性警告、读取错误与列表提示全部内联展开，
  不再依赖悬停提示；agent 行点击仍切换来源过滤，重试放在可点击行之外。
- 空态卡片仍按机器 × agent 展开，多机时数量随之增长，本轮未改。
- 验证：`cargo fmt --check`、`cargo clippy`（仅有既有警告）、desktop 45 项测试（删除随侧栏计数一并移除的 `count_label` 用例）、
  desktop selfcheck、`./script/build_and_run.sh --verify` 通过；
  实窗临时以机器页为初始状态并追加一台不可达主机截图，确认失败卡片、重试 / 断开、
  兼容性警告换行、侧栏失败摘要与输入框宽度正常，截图后已还原临时改动。

## 2026-09-28：机器页显示 CLI 版本

- 机器页 agent 名称旁显示该机器上 CLI 的实际安装版本（如 `v2.1.283`、`v0.156.1`），探测或查询失败时
  明示「拿不到版本号」，不显示任何默认版本。
- daemon：`AgentCapabilities` 的 `agentVersion` 改为实际探测值。Codex 之前返回固定的已验证版本，
  现在走 `Agent::detected_version`，用只读历史同一套 `CodexBinary::resolve_for_history` 探测；
  Claude Code 仍沿用 `claude --version`（进程内缓存）。版本探测会起子进程，hub 改为 spawn 回复，不阻塞 stdin。
- 桌面端：`agentCapabilities` 回复按 `agentKind` 分发给等待者（daemon 可能乱序返回）；
  每个 agent 的版本查询独立于会话读取，失败不影响会话列表。
- 远端机器需要重装新版 agentdeckd 后，Codex 才会显示实际版本；旧 daemon 仍返回固定版本号。
  dt 已按 README 流程重装，实测返回 `codex-cli 0.155.0-alpha.16` 与 `2.1.160 (Claude Code)`。
- 验证：`cargo test -p agentdeckd`、desktop 47 项测试（新增版本乱序分发与版本号缩写用例）、
  desktop selfcheck、`./script/build_and_run.sh --verify` 通过；本机 daemon 实测返回
  `codex-cli 0.156.1` 和 `2.1.283 (Claude Code)`。截图时屏幕处于锁定状态，窗口不重绘，未完成实窗目视确认。

## 2026-09-28：ssh config 快速添加与一键更新 CLI

- 远端列表来源：已添加的远端写在数据目录的 `desktop-remotes`（每行一个 ssh 目标），启动时读取；不是写死，也不是自动发现。
- 快速添加：进入机器页时读取 `~/.ssh/config`，跟随 `Include`（仅具体路径，不展开 glob），
  列出不含通配符、尚未连接的 Host 别名，点击即连接并保存。flex_wrap 在该布局下只按一行计算高度、
  会压到下方卡片，改用 6 列 grid。
- 一键更新：协议新增 `ClientCommand::AgentUpdate { agentKind }`，回复 `agentUpdate`（`output` 或 `error`），
  schema 快照已重新生成。更新命令由 adapter 提供（`Agent::update_command`）：Codex 为历史读取所用 codex 的 `update`，
  Claude Code 为 `claude update`。daemon spawn 执行，stdin 置空，上限 600s；非零退出时把输出带进错误。
  桌面端对该请求放宽等待到 620s，完成后重查版本。Claude Code 的 `detected_version` 改为现探，
  不再用进程内缓存，否则更新后版本不变。
- 风险：Codex live session 要求精确的已验证版本（`protocol/CODEX_VERSION.txt`），一键更新后可能偏离，
  只读历史仍可用但会出现兼容性警告。
- 验证：router `update_agent` 成功 / 失败用例，ssh config 解析用例，desktop 48 项测试；
  用假 `claude` 脚本走 daemon JSONL 端到端验证更新成功（输出与新版本）和失败（带 stderr）；
  实窗截图确认快速添加 grid、各 agent 版本与更新按钮布局，截图后已还原临时改动。未在真实机器上点击更新。

## 2026-09-28：快速添加样式、最新版本提示与 agentdeckd 安装

- 快速添加：主机改为虚线边框芯片（`+` 图标、主机名省略、hover 高亮、tooltip「连接 {host}」），4 列 grid。
  主机名文字节点必须 `flex_1` + `truncate()`（含 nowrap）：只有 flex_1 会被压到零宽，缺 nowrap 会按错误宽度折行只剩前几个字符。
- 最新版本：首次打开机器页时在本机 `curl` 查 npm registry（`@openai/codex`、`@anthropic-ai/claude-code`）
  的 `latest`，与各机器安装版本比较，显示「已是最新」或「可更新到 vX」；安装版本更新（预览通道）时不下结论，
  查询失败显示「无法获取最新版本」。selfcheck 路径不联网。版本比较手写（数字核心 + 预发布更旧），
  预发布之间只按字符串比。
- agentdeckd 版本：selfcheck 回复新增 `version`（`CARGO_PKG_VERSION`），机器卡片头部显示；
  旧 daemon 没有该字段时显示「拿不到版本号」，并提供「重装 agentdeckd」。
- 缺失检测：远端启动命令补 `~/.local/bin` 到 PATH，找不到时自己往 stderr 写 `agentdeckd-missing` 并退出 127，
  不依赖 shell 的本地化报错。
- 安装：`uname -sm` → musl 目标三元组，本机 `curl -fsSL` 下载
  `releases/download/v<桌面端版本>/agentdeckd-<target>.tar.gz`（钉桌面端版本，保证协议一致，也免 GitHub API 限流），
  经 ssh stdin 解到远端临时文件，试运行 `--version` 成功才 `mv -f` 替换（避开 ETXTBSY、拦住架构不对），
  trap 清理临时文件；成功后 `Client::reset` 关掉旧连接（允许重连）并重新读取。
  发布流程 `.github/workflows/release.yml`：推 `v*` tag 时构建 x86_64 / aarch64 linux musl 并上传到同名 Release。
- 验证：desktop 50 项测试（新增版本比较、uname 映射用例）、agentdeckd 177 项、selfcheck、`--verify`；
  dt 上 `rustup target add x86_64-unknown-linux-musl` 后直接构建出 static-pie 二进制（无需 musl-tools）；
  临时 ignored 测试走真实代码：移走 dt 的 daemon → 连接报 `agentdeckd-missing` → 用
  `AGENTDECK_RELEASE_URL=file://` 安装 → 重连成功、版本 0.1.0；不设覆盖时得到 404 的明确报错且原二进制完好。
  实窗截图确认芯片、版本提示、agentdeckd 版本与「未安装」状态，截图后已还原临时改动。
- 未完成：仓库还没有任何 GitHub Release，真实下载路径未验证；需要推送 workflow 并打 `v0.1.0` tag 后才能用。

## 2026-09-28：机器页收紧：快速添加折叠、兼容性徽标、更新二次确认

- 快速添加默认折叠成一行「› 从 ssh config 快速添加（N 台）」，点击展开 4 列芯片（`Shell::quick_add_open`）。
- 兼容性警告不再整段铺开：版本行尾只留「⚠ 兼容性」徽标，悬停显示完整警告（`Tooltip::element`，最宽 420px 自动换行）。
- 更新按钮两段式确认：第一次点击变成绿色「✓」（tooltip「再点一次确认更新」），再点才发 `AgentUpdate`；
  鼠标移开（`Button::on_hover` 为 false）即恢复「更新」。状态为 `Shell::update_armed`，同一时间只有一个按钮待确认。
- 验证：desktop 测试、`--verify`；实窗截图确认折叠行、徽标与「✓」态（临时初始状态，已还原）。
  悬停提示换行与鼠标移开恢复「更新」已由用户在实窗手动确认。

## 2026-09-29：机器页更新与安装生命周期

- IPC 升至 v6，Rust/schema 与 Swift mirror 同步 `AgentUpdate` 和 selfcheck 版本字段。
  桌面只向协议匹配的 daemon 发送更新，并在发送所用连接上重新核对；旧 daemon 仍可读取历史，
  更新按钮禁用并提示先重装。更新请求不经传输重试，避免丢失回复后重复执行。
- daemon 在 stdin EOF、stdout 写失败或更新超时后取消更新任务，终止 updater 的独立进程组并等待回收。
  App 内置 Codex 返回通过对应 App 更新的指引；独立 CLI 保持自身更新命令。
- 远端连接优先使用 `~/.local/bin` 中安装的 daemon；CLI 更新与 daemon 重装互斥。
  安装期间禁止断开机器，结束后恢复按钮并保留结果。侧栏失败摘要包含来源历史读取失败。
- 验证通过：完整 `scripts/verify-offline-tests.sh`（desktop 55 项、daemon lib 180 项及集成测试）、
  Swift 测试（XCTest 75 项、Swift Testing 31 项）、iPhone 17 Simulator 21 项测试；
  desktop selfcheck、真实 bundle verify、绑定当前 checkout daemon 的 CLI selfcheck（protocolVersion 6）
  与 diagnostics report、格式和文档门禁。
- 真实窗口使用隔离数据目录及 fake daemon/ssh：协议 5 的更新按钮禁用且不发送更新请求；
  安装期间“断开”禁用且机器卡片保留，安装成功后显示版本与结果、自动重连并恢复按钮；
  来源失败使入口标红，当前协议更新按钮可进入二次确认状态。
  本轮未执行真实 vendor 更新、真实远端安装、GitHub Release 下载或 aarch64 实机验收。

## 2026-09-29：macOS 更新进程组回收

- 更新清理的零信号探测遇到 `EPERM` 时继续等待进程组消失，覆盖 Darwin 仅剩僵尸进程的状态；
  发送终止信号时的权限错误仍返回清理失败。
- 新增 macOS 实际进程回归：保留未回收子进程，验证零信号探测继续等待、终止信号的权限错误仍上报，
  回收后确认进程组消失。断开与超时清理回归同时通过。
- 完整离线门禁通过（daemon lib 181 项），绑定当前 checkout 的 CLI selfcheck 与 diagnostics report、
  格式和文档检查通过；未执行真实 vendor 更新。

## 2026-09-29：过程分组与会话滚动条

- 连续两个以上的过程块默认折叠成一行摘要，折叠组仅占一个列表项；展开时按可见区域渲染成员，
  收起再展开保留单块状态。摘要在读取完成时计算，切换组时同步调整可见行与滚动锚点。
- 会话记录右侧常驻滚动条，支持拖动定位；总高按已测量条目估算，滑块长度会随滚动微调。
- desktop 57 项测试、selfcheck、真实 bundle verify、格式与文档门禁通过。
  实窗连接隔离 fake daemon/ssh，验证千项组展开收起、单块状态保留、多组切换、滚动条拖动、
  搜索后正文保留、机器页切换至远端小会话及重新打开长会话时默认折叠。
  未运行真实 vendor E2E，也未量化帧耗时。

## 2026-10-27：滚动条修正、轮次 rail 与回到最新

- 根因：`ListState` 只按已测量条目计算总高，而每次块变化（含流式 delta）都整表 `reset`，
  已测行高全部清零，总高约等于视口加 overdraw，滑块几乎占满或被隐藏。
- 列表改用 `measure_all()`：读完历史的首帧量出全部行高；`VisibleRows::sync` 返回首个变动块之后的
  行区间，交给 `ListState::splice` 只重排尾部，前面的行高与滚动锚点保留。
- 参照 AppKit 版 turn rail（`completed/2026-05-20-conversation-turn-rail-design.md`）做了精简版：右侧每条用户消息一个点，
  当前轮高亮、tooltip 摘要、点击跳转；不在底部时右下角显示“回到最新”按钮。
  未做 rail 上滚轮按轮跳转。
- 2026-10-28 补 Dock 式放大：rail 记下光标 y，`rail_layout` 按余弦权重拉开光标附近的间距（光标处每点多占 14px），
  位移由权重积分得到并向上下两侧累积，光标处的点不动；点大小随同一权重放大。影响半径为 4 个点距，
  点距压到 1px 时光标处仍有可点高度。已用固定光标位置的临时构建截图确认，真实鼠标跟随未目视。
- desktop 测试、selfcheck、真实 bundle verify 通过；真实窗口目视与超长会话首帧耗时待验证。

## 2026-09-29：同 ID 会话的侧栏交互隔离

- 侧栏按钮 ID 使用机器、agentKind 与 threadId，两个 agent 的同 ID 会话独立响应点击。
- desktop 57 项测试、selfcheck、真实 bundle verify、格式与文档门禁通过。
  实窗连接隔离 fake daemon/ssh，本机与远端的 Codex、Claude Code 四个同 ID 会话均可打开，
  正文及 history read 请求中的机器、agentKind 和 threadId 均正确。未运行真实 vendor E2E。
