# macOS 本地网络权限为何在 AgentDeck 更新后失效

状态：active

**建议本地开发沿用现有 Apple Development 签名，公开 Release 改用同一团队的 Developer ID Application 签名并公证。** 开发入口已在 2026-10-23 修正。公开发行包仍有身份变化。本机 0.1.6 和 0.1.7 的 bundle ID 相同，但新版不满足旧版的签名要求，用户给旧版的局域网授权无法可靠沿用。[Issue #56](https://github.com/Jassy930/AgentDeck/issues/56) · [开发脚本修复 b41f3e1](https://github.com/Jassy930/AgentDeck/commit/b41f3e19e054b8f7dd829766fa931d15aff89e94)

## 谁获得授权

自 macOS 15 起，系统为**每个 macOS 用户**保存本地网络选择。当进程发起局域网操作时，系统找出对它负责的应用（responsible code），用该应用的名称和用途说明询问用户，并按其代码签名识别后续版本。签名中的指定要求（designated requirement，DR）描述如何认出同一个应用。Apple 签发的证书可以让不同构建满足同一要求。ad-hoc 签名的要求绑定当次代码的 `cdhash`，重新链接后即使保留 bundle ID 和安装路径也可能失配。Apple 还使用主程序的 Mach-O UUID，要求不同程序有各自的 UUID。公开文档没有把这些实现细节定义成可查询的 TCC 数据库主键。[Apple TN3179 · macOS 与构建注意事项](https://developer.apple.com/documentation/technotes/tn3179-understanding-local-network-privacy) · [Apple TN3127 · 代码身份与 DR](https://developer.apple.com/documentation/technotes/tn3127-inside-code-signing-requirements)

| AgentDeck 里的操作 | 谁在建立连接 | 授权归属 |
| --- | --- | --- |
| 本机会话执行 `ssh dt` | `AgentDeck.app → agentdeckd → claude → shell → ssh`。桌面到 daemon、daemon 到 Claude Code 都走 stdio，局域网 TCP 连接由本机的 ssh 建立 | 普通子进程链归到 AgentDeck.app。daemon 自己的签名、Claude Code 的工具审批、shell 的进程组都不会给 ssh 一份独立的系统授权 |
| 机器页连接局域网远端 | `AgentDeck.app → 本机 ssh → 远端 agentdeckd`。首次建立 SSH 连接发生在 Mac 上 | 同样归到 AgentDeck.app。登录以后，远端会话再连接其他主机，由远端系统管理 |

Issue 记录了第一行的现象。同机 Terminal 可以连，AgentDeck 内报 `No route to host`，用 `launchctl submit` 改变启动方式后也能连。Apple 明确对 Terminal 或 SSH 会话启动的命令行工具及其子进程自动放行。issue 的 `launchctl` 对照仅记录了那一次成功。第二行已从源码确认启动路径，实际连通性留待验收。`.local` 名称解析和到直连局域网 IP 的出站 TCP 都受管控，改用 IP 只能排除名称解析这一环。单看 ssh 错误也无法区分权限和真实路由故障。[桌面启动路径](../../agentdeck-desktop/src/daemon.rs) · [Claude Code 会话启动](../../agentdeckd/src/claude_code/adapter.rs) · [Apple TN3179 · 网络操作](https://developer.apple.com/documentation/technotes/tn3179-understanding-local-network-privacy#Local-network-operations)

## 本地构建与 Release 的实物对照

2026-12-08 在 Apple Silicon、macOS 27.0 上只读检查了以下现有产物。两个入口都已写入 `NSLocalNetworkUsageDescription`，其中的文字用于向用户解释 SSH 用途，授权由用户在首次局域网访问时决定。

| 产物 | 代码签名与打包行为 |
| --- | --- |
| 主工作区 `dist/AgentDeck.app` | 实物为 Apple Development，主应用的 DR 包含 `dev.agentdeck.AgentDeck`、Apple 信任锚与开发证书名称。脚本优先使用 `AGENTDECK_SIGN_IDENTITY`，否则取首张可用的 Apple Development 证书，找不到才警告并回退 ad-hoc。脚本先签包内 `dev.agentdeck.AgentDeck.agentdeckd`，再签主应用。本地构建没有 `RELEASE-VERSION`，不会被应用内自更新覆盖。[开发脚本](../../script/build_and_run.sh) |
| 已安装的 Release 0.1.7 及自更新留存的 0.1.6 | 两版均为 `dev.agentdeck.AgentDeck`、`Signature=adhoc`、无 Team ID，发行元数据均标记未公证。两版的 DR 分别绑定各自的 `cdhash`。用 `codesign --verify -R` 检查 0.1.6 的要求，旧版自身通过，0.1.7 返回 `code failed to satisfy specified code requirement(s)`。当前 0.1.7 与本地开发包各自通过严格签名校验，主程序都有 UUID。 |

Release 脚本只有显式收到 `AGENTDECK_MACOS_SIGN_IDENTITY` 才用 Developer ID，并已支持 Hardened Runtime 和安全时间戳。当前 workflow 未配置该身份，也没有公证步骤。DMG 和自更新使用的 tar.gz 装入同一份 app。更新器核对 `SHA256SUMS` 和版本后整包替换、重新启动。校验清单可发现下载损坏，系统另按新包的代码签名识别应用。[发行打包](../../scripts/release/package.sh) · [Release workflow](../../.github/workflows/release.yml) · [更新器](../../agentdeck-desktop/src/update.rs)

## 三种选择

### 1. 本地开发固定使用 Apple Development

本机已有可用证书，无新增费用或代码工作。有多张开发证书时，可用现有的 `AGENTDECK_SIGN_IDENTITY` 选定一张。其他开发者可用免费 Apple Account 在 Xcode 建立 Personal Team 开发身份。用户首次连接时允许，后续构建保留兼容的 DR。[Apple 会员与 Personal Team](https://developer.apple.com/support/compare-memberships/)

自行生成固定的自签证书也免费，需要在本机建立、信任和保管证书及私钥。它可以产生稳定的代码签名要求，但 Apple 对本地网络可靠识别明确推荐 Apple 签发的身份。自签能否在目标系统跨重建保留授权仍需实测。本机已有 Apple Development 身份，优先用它即可。开发版不自更新，若给已安装的 Release 手工重签，下一次整包替换就会覆盖本地签名。[TN3179 · 构建注意事项](https://developer.apple.com/documentation/technotes/tn3179-understanding-local-network-privacy#Build-time-considerations)

### 2. 公开发行使用 Developer ID Application 签名并公证

Apple Developer Program 标准价为 **99 美元/会员年**，已有团队会员可用现有资格，终端用户免费。维护者负责证书、私钥、公证凭据与续期。从 ad-hoc 发行版迁入时，用户可能要重新允许一次。之后同一团队、同一标识且签名要求兼容的发行版，预计可沿用授权。Apple Development 和 Developer ID 默认生成不同的 DR，两条渠道各自验收。[Apple 会员费](https://developer.apple.com/programs/whats-included/) · [Apple TN3127 · 默认签名要求](https://developer.apple.com/documentation/technotes/tn3127-inside-code-signing-requirements)

沿用当前整包更新机制，在受信任的发行任务中为 Apple Silicon 和 Intel 两个架构启用已有的签名分支，先签 daemon、再签主 app。增加 `notarytool` 公证步骤，成功后给 app 装订票据，再将它用于更新包 tar.gz 和安装包 DMG。给最终 DMG 签名、公证并装订，按最终产物生成校验清单，同步更新发行元数据和说明。用户更新时拿到的就是签好的 app。公证供 Gatekeeper 检查下载的应用，局域网访问仍需用户同意。[Apple 公证流程与容器格式](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow)

### 3. 独立 helper 承担连接

普通的子进程 helper 仍归责到 AgentDeck，关联到该 app 的用户级 LaunchAgent 也没有系统级 LaunchDaemon 的自动放行待遇。如果由一个真正独立的用户态应用建立连接，它需要自己的稳定签名，并由用户允许访问。系统级 LaunchDaemon 的部署则需要管理员批准。helper 没有额外的 Apple 收费，对外分发并公证仍需开发者会员。[Apple TN3179 · 负责进程与 LaunchAgent](https://developer.apple.com/documentation/technotes/tn3179-understanding-local-network-privacy#macOS-considerations) · [SMAppService](https://developer.apple.com/documentation/servicemanagement/smappservice)

只把机器页 SSH 搬进 helper，Claude Code 的 shell 仍会自己创建连接。要覆盖后者，还要调整会话由谁启动或传输，增加进程间通信、服务注册、退出与升级协调，发行和回滚都要处理两个组件。当前两条路径都能通过稳定签名覆盖，只有产品确实需要独立后台服务时，才值得承担这项改造。

## 怎样验收授权确实保留

后续实施时，在独立测试账号或干净 VM 中从 Finder 打开目标 app，记录首次提示显示的应用名称。用户点允许后，在**本机 Claude Code 会话**和**桌面机器页**分别向同一台已知可达的局域网主机新建连接，记录远端返回结果。首次请求可能在系统收到用户选择前就失败，允许后应重新连接。机器页启用了 SSH ControlMaster，复测前等旧连接退出，避免复用已建立的 TCP 连接。[Issue 的验收项](https://github.com/Jassy930/AgentDeck/issues/56) · [桌面 SSH 参数](../../agentdeck-desktop/src/daemon.rs)

对开发版，用同一身份签署有实际代码变化的第二次构建，替换后重试两条入口。对发行版，先记录 ad-hoc 迁入首个 Developer ID 版本的授权，再用应用内更新到第二个同身份发行版。**同一签名渠道内，旧版已允许、新版首次新建连接成功且未再次询问**，才算授权跨版本保留。发行时还需从 DMG 安装、从更新 tar.gz 解包分别验证 app 的票据和 Gatekeeper 结果。本次只读调研已验证现有产物的签名与版本间匹配关系。首次授权、真实 SSH 和升级后是否再弹窗仍待实测。
