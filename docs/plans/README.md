# AgentDeck 计划文档规则

计划文档是一等工件，用来保存设计取舍、实施步骤和验证证据。不要把长期规则埋在一次性聊天记录里。

## 文件命名

- 设计文档：`YYYY-MM-DD-<topic>-design.md`
- 实施计划：`YYYY-MM-DD-<topic>-implementation.md`
- 小型协调记录：`YYYY-MM-DD-<topic>.md`

同一主题先写 design，再写 implementation。窄小修复可以只写 implementation，但必须包含目标、涉及文件和验证命令。

## 文档内容

设计文档应包含：

- 背景和用户问题。
- 目标与非目标。
- 架构方案和边界。
- 错误处理与可观测性。
- 测试和验收标准。

实施计划应包含：

- Goal、Architecture、Tech Stack。
- 按任务拆分的文件清单。
- 每步要运行的命令和预期结果。
- 文档更新和最终收口步骤。

## 更新规则

- 计划执行中出现重要偏差时，更新计划或追加决策记录。
- 代码落地后，如果 README、架构、诊断或质量规则变化，必须同步更新对应文档。
- 不把计划文档变成完整日志。只保留未来 agent 需要复用的事实、命令和决策。

## 状态与归档

标题后的首段独占一行，写 `状态：active`、`状态：done` 或 `状态：superseded-by <文件>`。替代文件的路径相对于被替代计划所在目录。

- `active` 放在本目录，表示仍在执行、仍是现行事实源，或尚无证据判定已结束。
- `done` 表示计划范围内的工作已结束，实施和验收证据仍按文中记录的范围解读。
- `superseded-by` 表示已有后继方案，接手时沿路径查看。已完成和已替代的计划都用 `git mv` 移到 [completed/](completed/)，并更新仓库内引用。
- 归档约定变化时同步 `AGENTS.md`、`docs/index.md` 和 `scripts/verify-agent-docs.sh`。旧 AppKit 计划只作历史记录，其中的 `AgentDeckCore` 是现有 `AgentDeckMobileCore` 的旧名。

## 当前事实源

### GPUI 桌面

- [GPUI 桌面端重启设计](2026-08-17-gpui-desktop-reset-design.md)
- [GPUI 桌面端重启实施计划](2026-08-17-gpui-desktop-reset-implementation.md)
- [GPUI 桌面外壳布局实施](2026-09-21-gpui-desktop-shell-layout-implementation.md)
- [GPUI 桌面接入真实会话（只读历史）实施记录](2026-09-22-desktop-history-readonly-implementation.md)
- [桌面端视觉打磨（两批共六轮自检）](2026-10-09-desktop-visual-polish.md)
- [Claude Code 交互会话（stream-json 双向协议）设计](2026-10-20-cc-interactive-session-design.md)

### desktop 接入前的 daemon 边界

当前实现和验收证据见 [daemon 状态](../AGENTDECKD_STATUS.md)。

- [ADR：Codex app-server 连接方式与生命周期](2026-08-17-codex-app-server-lifecycle-adr.md)
- [agentdeckd 最小稳定边界设计](2026-08-17-agentdeckd-minimum-stable-boundary-design.md)
