# AgentDeck 代理工作入口

本文件只作为仓库地图和执行规则，不承载详细百科。更深的产品、架构、诊断和计划信息必须写入下游文档，并随代码同步更新。

## 按改动范围阅读与验证

产品目标见 [NORTH_STAR.md](NORTH_STAR.md)，用户可见行为见 [README.md](README.md)。跨范围改动合并对应行的门禁。

| 改动范围 | 阅读入口 | 验证章节 |
| --- | --- | --- |
| Desktop（GPUI、typed client、桌面打包脚本） | [架构](ARCHITECTURE.md)、[现行桌面计划](docs/plans/README.md#gpui-桌面) | [GPUI 开发门禁](docs/QUALITY.md#gpui-macos-开发-p0-门禁)，交互改动加做[桌面人工冒烟](docs/QUALITY.md#桌面人工冒烟) |
| daemon 与协议（adapter、IPC、记录、诊断） | [架构](ARCHITECTURE.md)、[daemon 状态](docs/AGENTDECKD_STATUS.md)、[诊断](docs/AGENT_DIAGNOSTICS.md)、[当前事实源](docs/plans/README.md#当前事实源)。Codex wire 协议查 [spike 与官方快照](protocol/SPIKE_FINDINGS.md) | [daemon 与 CLI](docs/QUALITY.md#daemon-与-cli)，IPC 类型变更加做 [schema 漂移测试](docs/QUALITY.md#agentdeck-ipc-schema-漂移测试) |
| CLI | [用户命令](README.md)、[daemon 状态](docs/AGENTDECKD_STATUS.md)、[诊断](docs/AGENT_DIAGNOSTICS.md) | [daemon 与 CLI](docs/QUALITY.md#daemon-与-cli) |
| iOS 与 Swift 共享模型 | [架构](ARCHITECTURE.md)、[UIKit 设计](docs/plans/completed/2026-07-03-ios-uikit-frontend-design.md) | [Swift Core 与 iOS Simulator](docs/QUALITY.md#swift-core-门禁) |
| 发版 | [发布与安装](docs/RELEASE.md)、[发版流程](.agents/skills/agentdeck-release/SKILL.md) | [原生打包与归档门禁](docs/QUALITY.md#release-包门禁) |
| 仅文档 | [文档索引](docs/index.md)、[计划状态、事实源与归档](docs/plans/README.md) | [文档结构检查](docs/QUALITY.md#文档结构检查) |

工作区与平台专项门禁见[按变更范围选择验证](docs/QUALITY.md#按变更范围选择验证)。真实 vendor E2E 须先取得用户确认，再按[门控 E2E 测试](docs/QUALITY.md#门控-e2e-测试)执行。

## 项目边界

- AgentDeck 是 Coding Agent 的统一原生桌面客户端，把 Codex 和 Claude Code 作为绝对一等公民，不是 IDE、不是 Codex Desktop 替代品、不是通用多 agent 聊天界面。
- 当前 macOS 桌面端是 `agentdeck-desktop/` 下的 Rust/GPUI 外壳，已通过自带的 typed local client（`src/daemon.rs`）连接本机 `agentdeckd`（并可在界面上添加远端机器，经 `ssh` 连接其 `agentdeckd`，stdio 协议不变，多机会话合并展示），覆盖历史（agent list / history list / history read）、对侧栏已有会话的续聊（SessionStart 续上原 thread、TurnStart、TurnCancel、审批与流式事件）和新建会话（主页 agent 卡片的“+”，见 `docs/plans/2026-10-20-cc-interactive-session-design.md`）；vendor 控制面板尚未接入，也不恢复旧 AppKit 兼容层。
- `agentdeckd` 的 Codex 本地链路固定为由 daemon 直接持有 session-scoped `codex app-server --listen stdio://` 子进程，不依赖 Codex managed daemon/proxy；M0 已完成限定环境验收，证据与剩余边界见 `docs/AGENTDECKD_STATUS.md`，GPUI desktop 已接入历史读取与续聊。
- 后续会话 UI 必须通过 Rust typed router 按 `SessionCapabilities` 路由，禁止硬编码 vendor 分支（N2）。
- IPC 主干类型严禁出现 vendor 字样；vendor 字段只能出现在 `capabilities.*` / `vendorControl.*` / `vendorPanel.*` 命名空间（N1）。
- Codex 细节只能留在 `agentdeckd/src/codex/` 子模块；CC 细节只能留在 `agentdeckd/src/claude_code/` 子模块；两者互不知晓（N3）。
- `protocol/` 中 Codex schema 必须来自官方 `codex app-server generate-json-schema`，不要手写或逆向猜测协议（K8）。
- AgentDeck 不读取、不保存、不转发任何 vendor token（Codex 或 Claude Code）；CC 历史走 CC 原生接口，不建 `cc-meta/` 目录（K9、N8）。
- AgentDeck 管理的 run record 与 diagnostic log 写入 `~/Library/Application Support/AgentDeck/`（Linux 为 `~/.local/share/AgentDeck/`，Windows 为 `%LOCALAPPDATA%\AgentDeck\`）；Windows 缺少 LOCALAPPDATA 时回退用户目录下 `AppData\Local`。不得写入用户项目 git（K5）。
- `Sources/AgentDeckMobileCore/` 是 iOS 使用的平台无关 Swift 层，禁止 import AppKit/UIKit；macOS GPUI target 不依赖它。`ios/` 是 fixture 驱动的 UIKit companion 前端，唯一数据入口是 `MobileSessionSource`，本期不含网络代码（设计见 `docs/plans/completed/2026-07-03-ios-uikit-frontend-design.md`）。

## 工作规则

macOS/Linux/Windows 打包和证据边界以 `docs/RELEASE.md` 为准；发版操作按 `.agents/skills/agentdeck-release/SKILL.md` 执行。Windows SSH 目标不在当前范围。

- 永远使用中文回答用户；项目文档默认使用中文。
- Python 使用 `uv`；JS/TS 使用 `bun`。
- 代码变更必须同步更新相关文档。若行为、架构、协议、诊断或用户可见流程变化，更新 `README.md`、`docs/` 或对应计划文档。
- 每个阶段性工作结束后，整理工作区并查看 `git status --short --branch`。
- 不添加 co-author / Codex 合作者信息。
- 不把本地构建产物、运行记录、诊断日志、token、`.env` 或用户项目数据提交进仓库。

## 浏览与外部资料

需要网页资料时优先使用当前环境可用的官方浏览工具和一手来源。不要引入项目级外部浏览 skill 依赖，也不要要求安装额外工具才能在本仓库工作。
