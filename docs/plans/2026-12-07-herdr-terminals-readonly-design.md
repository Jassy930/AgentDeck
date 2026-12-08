# 只读 demo：在 AgentDeck 里看 Herdr 终端（设计）

状态：active

日期：2026-12-07。背景见 `2026-12-07-herdr-core-backend-evaluation.md` 第 7 节（方案 D 的最小只读切片）。

## 目标与非目标

- 目标：桌面侧栏列出本机（及已连接远端）herdr-core（`hc`）里当前的 agent 终端，并实时显示状态；点开后只读查看。
  - CC 终端能映射到 CC session id 时，复用 History Read 显示结构化记录。
  - 映射不到时显示屏幕文本，并定期刷新。
- 非目标：发送消息、按键、新建、关闭、attach、终端渲染（颜色和光标），以及 `events.subscribe` 推送。

## 数据通路

```text
desktop ──(现有每机常驻连接，ssh 远端同样)──> agentdeckd ──> hc connect / hc read
```

- 桌面不直接调 `hc`。远端机器经现有 ssh 连接执行该机器上的 `hc`，不需要额外通道。
- daemon 侧实现在 `agentdeckd/src/terminals.rs`：
  - **列表**：启动 `hc connect`，按行写入 JSON-RPC `hello` 和 `terminal.list`，读到 `id=2` 的回复后结束进程，硬超时 5 秒。
    - 不用 `hc ls --json`，因为它不带 labels、`status.kind` 和前台进程。
  - **只列 agent 终端**：只保留 `status.app` 非空的终端，即上报过 OSC 7501 的程序。普通 shell 没有 status，因此不列出。
  - **屏幕**：执行 `hc read <t> --json`，取 `text` 字段，硬超时 5 秒。
  - **找不到 `hc`**：列表回空，其余功能不受影响。
    - 查找路径是 PATH 加 `~/.local/bin`，与 vendor CLI 相同。Finder 启动的 app 的 PATH 里不一定有它。
  - **两条命令都 `tokio::spawn`**，不阻塞 stdin 主循环。每次请求恰好回一条 admin reply。
  - **不写日志**：argv（可能带完整 prompt）和屏幕文本不进协议，也不进 diag 或 run record。

## 协议改动（v10，向后兼容）

- `ClientCommand::TerminalList`
  - 回复：`{"reply":"terminalList","terminals":[TerminalInfo…]}`
  - hc 出错时另带 `error`，`terminals` 为空。
- `ClientCommand::TerminalRead { terminal }`
  - 回复：`{"reply":"terminalRead","terminal":"t5","text":"…"}`，失败时带 `error`。
  - 回复带 `terminal`，桌面按 `terminalRead:<terminal>` 匹配等待者，并发读不同终端时不会串。
- `TerminalInfo`（trunk，中立命名）：

| 字段 | 含义 |
| --- | --- |
| `address` | hc 地址，如 `t5` 或 `machine/t7` |
| `title` | `where` 标签，没有则取名字 |
| `app` / `state` / `kind` | 程序自己上报的 7501 原词，不翻译 |
| `cwd` | 前台进程当前的 cwd，没有则用终端 cwd |
| `agentKind` / `threadId` | 能映射到 agent 历史时给出 |

- 兼容性：
  - 旧 daemon 收到新命令会回 parse-error，不回 reply。所以桌面只对协议等于 v10 的机器发请求。
  - 远端仍是 v9 时没有 Herdr 终端，交互按现有规则禁用，提示更新 daemon。

## 映射规则

只对本机地址（不含 `/`）映射。`machine/tN` 的历史在另一台机器上，当前连接读不到。

| hc `status.app` | 第一顺序 | 第二顺序 |
| --- | --- | --- |
| `claude-code` | `~/.claude/sessions/<前台 pid>.json` 的 `sessionId` | `alma.session` 标签 `claude:id:<id>` |
| `codex` | — | `alma.session` 标签 `codex:id:<id>` |

- **为什么 pid 文件优先**：实测 t5 的标签还停在 12-02 的旧会话，pid 文件指向当前会话；t1p、t10y 两者一致。
  - pid 文件是 CC 未文档化的内部文件，只读 `<pid>.json`，不碰同目录的 `.key`（K9）。
  - 解析放在 `claude_code/history.rs`（N3）。
- **读历史失败时**（例如新会话还没落盘），桌面退回屏幕文本，不停在失败页。

## 桌面与刷新

- **轮询**：每台机器一个轮询循环。有人看终端（Herdr tab 选中，或主区开着该机器的终端页）时，上一次返回后等 3 秒再发 `TerminalList`；否则 30 秒一次，只用来发现有没有 hc 终端。切到 Herdr tab 时立即取一次。
  - 列表有变化才重建侧栏并重绘。
  - 请求失败后等 30 秒再试：断线时每次请求都会重连（远端即重开 ssh），掉线机器不能按 3 秒重试。
  - 已知：`hc connect` 会自动拉起该会话的 core，装了 hc 但从没用过的机器会因轮询多出一个常驻 core。
  - ponytail：轮询而非 `events.subscribe`。需要秒级以下的状态时，再在 daemon 里订阅事件推送。
- **侧栏**（2026-12-07 修订：分组改为 tab）：任一机器有 hc 终端时，搜索框上方显示 “会话 / Herdr” 两个 tab，默认 “会话”；没有终端时不显示 tab 栏，只有会话列表。
  - Herdr tab 每行显示 agent 图标（无法识别的 app 用终端图标）、where、机器标签和状态。
  - 状态文字：工作中（绿）、待确认（黄，blocked）、出错（红）、空闲或完成（灰）。
  - 搜索框只过滤当前 tab（会话按标题和项目，终端按 where、app 和地址），占位文字随 tab 变化；“加载更多”只在会话 tab。
  - 键盘上下只在会话之间移动。
  - “有没有 hc” 以终端列表是否非空判断：装了 hc 但没有 agent 终端时同样不显示 tab 栏。
- **主区**：独立的 `Stage::Terminal`，不复用会话页。
  - 原因：避免与历史里同一 thread 共用 SessionKey，导致双高亮或命中 live 续聊。
  - 主区没有输入框，也不会出现发送或续聊路径。
- **刷新**：
  - 结构化视图：状态变化时重读历史；工作中每 5 次轮询（约 15 秒）重读一次。
    - 只替换块，由 `transcript::render` 对账。停在底部时跟随，往上翻时保持位置。
  - 屏幕视图：每次轮询都重读屏幕。

## 验收

- daemon 离线测试 `agentdeckd/tests/terminals_hc.rs`：
  - 环境：临时 `HC_SESSION` 加 `/tmp` 下独立的 XDG 目录，并移除 `HC_TERMINAL_ID`、`HC_SCOPE` 和 `HC_TERMINAL_SOCKET`。
  - 防误连：先用 `hc ls` 确认是空 core，否则中止；确认之前 Drop 不发 `hc server stop`，不碰真实 core。
  - 探针终端：上报 `app=claude-code` 并打上 `alma.session` 标签。
  - 经真实 `agentdeckd` stdin 验证三项：`terminalList` 含探针及映射，`terminalRead` 含探针输出，普通 shell 不列出。
  - 没装 hc 时跳过。
- 其余：AGENTS.md 规定的验证命令；桌面按 GPUI 目视验证方法，临时切初始状态后截图。
