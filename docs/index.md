# AgentDeck 文档索引

本目录是 AgentDeck 的仓库内记录系统。`AGENTS.md` 只做入口导航；稳定知识必须落到这里或仓库根部的专门文档中。

## 顶层文档

- `../NORTH_STAR.md`：产品北极星、当前必赢目标和不做什么。
- `../README.md`：项目介绍、当前功能、构建运行和测试入口。
- `../ARCHITECTURE.md`：稳定架构、分层边界、依赖方向和不变量。
- `../AGENTS.md`：代理工作入口和仓库导航。

## 运行与诊断

- `AGENT_DIAGNOSTICS.md`：自检命令、诊断日志位置、failure code 和排查流程。
- `AGENTDECKD_STATUS.md`：daemon 当前能力矩阵、完整度、证据边界和 desktop 接入前缺口。
- `QUALITY.md`：按变更范围选择验证命令，以及文档结构检查入口。
- `RELEASE.md`：多平台 release 构建、安装、SHA256 校验、macOS/Windows 签名限制和统一发布门禁。
- `LINUX_DESKTOP.md`：Linux 桌面端现状、X11 + ibus 中文输入崩溃的根因与 `xim-ctext` 补丁、`scripts/linux-ime/` 无头输入法回归、`scripts/linux-e2e/` 完整流程验收（X11 / Wayland）。
- `RUST_BUILD_STORAGE.md`：Rust 构建产物、sccache 容量上限和分 worktree 清理流程。

## 计划与历史

- [计划规则与当前事实源](plans/README.md)列出仍指导实现的计划。根目录保留 `active` 计划，已完成或被替代的计划见[归档目录](plans/completed/)。
- `plans/*-design.md`：功能设计、架构取舍和验收标准。
- `plans/*-implementation.md`：可执行实施步骤、验证命令和收口记录。
- `plans/completed/2026-10-25-release-phase-one-design.md` / `plans/completed/2026-10-25-release-phase-one-implementation.md`：第一期多平台打包边界与实施入口。
- `plans/completed/2026-10-25-release-phase-two-design.md` / `plans/completed/2026-10-25-release-phase-two-implementation.md`：Linux ARM64 和 Windows x64 平台适配、打包与验证。

### GPUI 桌面端重启（2026-08-17，当前）

- `plans/2026-08-17-gpui-desktop-reset-design.md`：删除旧 AppKit target、建立最小 GPUI 桌面壳的目标、边界和验收标准。
- `plans/2026-08-17-gpui-desktop-reset-implementation.md`：最小壳切片的逐文件实施与验证命令。
- `plans/2026-09-21-gpui-desktop-shell-layout-implementation.md`：向 Codex Desktop 视觉范式对齐的外壳布局骨架（侧栏 / 空态 / 会话态 / composer，全部静态占位）、gpui-component 0.5.1 坑点与目视验证方式。
- `plans/2026-09-22-desktop-history-readonly-implementation.md`：桌面自带 typed local client 接入 `agentdeckd` 只读历史（侧栏真实会话列表 + 会话记录）、每机常驻连接、flex 滚动与 bundle 打包坑点。
- `plans/2026-10-09-desktop-visual-polish.md`：桌面端六轮视觉打磨（主页栅格卡片、会话气泡与 agent 身份、机器页状态胶囊、侧栏健康度）的评分表、每轮改动与验证方式。
- `plans/2026-10-20-cc-interactive-session-design.md`：Claude Code 改为 stream-json 双向常驻会话（多轮、审批、中断、会话内切权限模式、流式快照）的协议实测事实、owner 生命周期，以及桌面续聊（事件通道、live 状态机、输入框与审批条）与验证回执。

此前 macOS AppKit 文档仅保留为历史事实，不再定义当前桌面实现或默认迭代顺序。

### agentdeckd 最小稳定边界（2026-08-17，当前设计）

- `plans/2026-08-17-codex-app-server-lifecycle-adr.md`：决定由 `agentdeckd` 直接持有 session-scoped Codex app-server stdio 子进程，不采用 managed daemon/proxy。
- `plans/2026-08-17-agentdeckd-minimum-stable-boundary-design.md`：desktop 接入前的 Codex-only M0、生命周期、不变量和验收门禁；代码及验证状态见 `AGENTDECKD_STATUS.md`。
- `plans/completed/2026-09-21-backend-m0-cli-implementation.md`：累计 streaming、持久 CLI、生产记录/诊断与本地验证证据。
- `plans/2026-12-07-herdr-core-backend-evaluation.md`：评估后端切到 herdr-core（hc）与多 agent 编排接入方式；结论是不全量替换，推荐让 AgentDeck 会话经代理终端加入 hc 网络（C′），第一阶段已有下列设计与验收记录。
- `plans/2026-12-07-herdr-terminals-readonly-design.md`：只读 demo——侧栏 “会话 / Herdr” tab 经 agentdeckd（协议 v10 `TerminalList` / `TerminalRead`）查看 hc 里的 agent 终端；映射规则、刷新方式与验收。
- `plans/2026-12-07-hc-proxy-phase1-design.md`：C′ 第一阶段——CC 会话经代理终端加入 hc 网络（本地 IPC、状态机、协议 v11 `UserMessage.origin`、桌面来源标记），含忙时 `send --wait` 实测与离线验收。
- `plans/completed/2026-12-07-hc-proxy-phase1-review.md`：C′ 第一阶段五轮 Codex 评审记录（11→6→5→4→0 条必须修），含每轮回归对照和第五轮 B 档遗留。
- `plans/completed/2026-12-07-herdr-core-install-survey.md`：AgentDeck 自带安装 herdr-core 的调研：本机缺失时调官方用户级安装器，远端用 `hc machine add --install`，C′ 两端最低 0.1.23。

### iOS 前端计划（2026-07-03）

- `plans/completed/2026-07-03-ios-uikit-frontend-design.md`：iOS UIKit companion 前端设计（fixture 驱动界面骨架，状态：Implemented）。
- `plans/completed/2026-07-03-ios-uikit-frontend-implementation.md`：iOS UIKit companion 前端实施计划（Task 1–15；文中 `AgentDeckCore` 是实施时原名，现名为 `AgentDeckMobileCore`）。

### macOS AppKit 富文本渲染（2026-07-23，历史）

- `plans/completed/2026-07-23-native-markdown-table-rendering-implementation.md`：在现有 TextKit/NSAttributedString 管线中增加 GFM 表格识别、`NSTextTable` 原生布局、流式降级与像素快照门禁。

## 协议资料

- `../protocol/SPIKE_FINDINGS.md`：Codex app-server wire framing、方法和 schema 事实源。
- `../protocol/CODEX_VERSION.txt`：生成当前 schema 时使用的 Codex 版本。
- `../protocol/*.json`：官方 schema 快照。
- `../protocol/agentdeck/`：AgentDeck 自身中立协议 schema 与说明。`agentdeck-protocol.schema.json` 由 schemars 从 Rust 类型派生生成（非手写），`README.md` 说明生成与更新流程。

## 更新规则

- 代码行为变化时，同步更新对应产品、架构、诊断或计划文档。
- 文档不要重复大段实现细节；稳定事实放专门文档，临时决策放计划文档。
- 如果某条规则需要长期执行，优先补测试、脚本或 CI 检查，而不是只写自然语言。
- 每次阶段性收口前运行 `scripts/verify-agent-docs.sh`，确认文档入口没有漂移。
