# AgentDeck 如何在本机和远端安装 herdr-core

状态：done

调研日期为 2026-12-07。下文的 hc 指 herdr-core 命令行，C′ 指让 AgentDeck 会话通过代理终端加入用户已有的 hc 网络。

## 结论

- **本机优先复用，缺失时调用 Herdr 官方的用户级安装器。** 首次安装使用已验证的 `HC_VERSION=0.1.23`。macOS 和 Linux 用官方 `install.sh`，Windows x64 用官方 `install.ps1`。这样装出的 hc 可以沿用 `hc update`。这台 Mac 的 hc 已达标，AgentDeck 应直接使用。安装器按需联网即可，AgentDeck 安装包无需携带第二份 core。[官方安装入口][site] · [本机布局与升级依据](#本机布局与自更新)
- **远端推荐在用户选择「安装并加入 hc 网络」时，从本机调用 `hc machine add --install <SSH目标> --json`。** 它能为不同架构取包、传输并连接，成功后本机 Herdr 也会看到这台机器。AgentDeck 应先检查已有安装和机器记录，成功后核对远端实际版本。若用户只授权往远端放程序，应通过现有 SSH 通道运行官方安装器，把加入 hc 网络留给用户选择。[官方机器文档][machines] · [CLI 实现][mcli]
- **C′ 首版建议要求两端 hc 均 ≥ 0.1.23，且能以协议第 1 代握手。** 信封、wait 和父子寻址在首个公开版 0.1.10 已有源码证据，后续版本改变了父子退出和等待行为。AgentDeck 已有的本机代理实验使用 0.1.23。此次核对了本机版本与签名、上游源码和发布物，安装、升级及跨机联通仍待单独验收。[版本依据](#最低版本依据) · [本机既有实验 §7.7][eval]

## 官方来源、包与校验

Herdr 官网的 Core 页面链接到源码仓库 `herdrdev/herdr-core`，安装入口和二进制均在 `https://releases.herdr.dev/core/`。当日 `latest.json` 与固定版 `0.1.23/manifest.json` 均标为 `version=0.1.23`、`generation=1`。下载方按 `targets[平台].url` 取归档，以同一项的 `sha256` 校验完整归档；固定版本不依赖 GitHub Releases 的附件命名。[官网][site] · [最新清单][latest] · [固定版清单][manifest] · [发布工作流][release]

| 目标 | 0.1.23 官方下载 URL | 包内容与对应校验 |
| --- | --- | --- |
| macOS Apple Silicon | [herdr-core-macos-aarch64.tar.gz](https://releases.herdr.dev/core/0.1.23/herdr-core-macos-aarch64.tar.gz) | 完整 `Herdr Core.app` 和独立签名的 `herdr-core`，均随包发布。用户级安装校验归档 SHA-256 和 bundle 签名。[打包脚本][pack] · [签名规则][security] |
| macOS Intel | [herdr-core-macos-x86_64.tar.gz](https://releases.herdr.dev/core/0.1.23/herdr-core-macos-x86_64.tar.gz) | 同样包含完整 bundle 和独立程序，使用该架构自己的 SHA-256。Herdr 桌面 App 的 Apple Silicon 限制不影响 core 的 Intel 包。[清单][manifest] · [core README][readme] |
| Linux x86-64 | [herdr-core-linux-x86_64.tar.gz](https://releases.herdr.dev/core/0.1.23/herdr-core-linux-x86_64.tar.gz) | 静态 `herdr-core`、`LICENSE` 和 `THIRD-PARTY-NOTICES`。安装器使用 `sha256sum` 或 `shasum -a 256`，解包后试运行 `--version`。[安装脚本][sh] · [打包脚本][pack] |
| Linux ARM64 | [herdr-core-linux-aarch64.tar.gz](https://releases.herdr.dev/core/0.1.23/herdr-core-linux-aarch64.tar.gz) | 同一安装流程，使用 `linux-aarch64` 项的 URL 和摘要。[清单][manifest] · [发布工作流][release] |
| Windows x64 | [herdr-core-windows-x86_64.zip](https://releases.herdr.dev/core/0.1.23/herdr-core-windows-x86_64.zip) | `herdr-core.exe`、`conpty/conpty.dll`、`conpty/x64/OpenConsole.exe` 及许可证。安装器用 .NET 算 ZIP 的 SHA-256，再用系统 `tar.exe` 解包。清单无 Windows ARM64 原生包。[清单][manifest] · [PowerShell 安装器][ps] |

**校验的信任来源。** 清单和归档由同一 HTTPS 发布服务提供，上游没有用独立密钥签署清单。macOS 官方源另以 `codesign --verify --strict` 检查 bundle 标识 `dev.herdr.core`、Apple 证书链和 Team ID `2W9652Q7QR`。改变 `HERDR_RELEASES_URL` 或用本地 `update --from` 提供 bundle 时，签名要求会放宽，因此推荐方案使用官方源。Windows 工作流按签名配置决定是否签发；本次在内存中比对了 0.1.23 官方 Windows ZIP 的 SHA-256，匹配清单，EXE 的 Authenticode 证书表含 `CN=herdr` 证书。Windows 原生系统上的签名信任状态和实际运行尚未验证。[上游安全说明][security] · [发布工作流][release] · [固定版清单][manifest]

**许可证。** 本机 `hc --licenses` 首行声明 herdr-core 为 Apache-2.0，随后列出 Ghostty 等第三方组件的许可。上游从 0.1.15 起把第三方声明随包分发。若日后改为离线捆绑，发布物应保留上游许可证、第三方声明及平台配套文件。[core README][readme] · [打包脚本][pack] · [core 更新记录][changes]

## 本机布局与自更新

本机 `hc --version` 与活动 bundle 的 Info.plist 均为 `0.1.23`。以下是本机 `ls -l`、`readlink` 所见的指向，路径以当前账户为基准。用 `codesign -dv --verbose=4` 读到 `Developer ID Application: Herdr, Inc. (2W9652Q7QR)`、`dev.herdr.core`、hardened runtime 和已装订的公证票据；`codesign --verify --strict` 通过。[上游 macOS 布局实现][bundle]

```text
~/.local/bin/hc          ─┐
~/.local/bin/herdr-core  ─┴─→ ~/.local/share/herdr-core/current/Contents/MacOS/herdr-core

~/.local/share/herdr-core/
  active/Herdr Core.app/     当前实体，Contents/MacOS/herdr-core 为可执行文件
  current                 → active/Herdr Core.app
  Herdr Core.app          → current
  versions/<目录>/Herdr Core.app/   本机仍有一份 0.1.22
  install.lock               上游安装器的锁文件
```

| AgentDeck 遇到的情况 | 建议行为及依据 |
| --- | --- |
| 已有 hc 或 Herdr | 查 Herdr 配置指定的 `core`（如有）、用户 PATH 及平台默认安装位置，按真实路径调用 `--version` 识别 `hc X.Y.Z`。官方优先保护已占用的短名 `hc`；遇到其他软件同名，AgentDeck 用识别出的 `herdr-core` 绝对路径，保留原命令。供 agent 使用的启动指令也应引用该路径。已有机器或服务时沿用用户的 hc session。依据为本机 `~/.config/herdr-app/AGENTS.md` 的 `core` 配置项、[Unix 安装器][sh]和 [Windows 安装器][ps]。 |
| 本机缺失 | 用户发起安装后，以普通账户运行官方脚本。Unix 入口为 `https://releases.herdr.dev/core/install.sh`，Windows 入口为 `https://releases.herdr.dev/core/install.ps1`，为安装进程设置 `HC_VERSION=0.1.23`。macOS 用户目录内安装得到上述 bundle；`HC_INSTALL_DIR` 可改入口目录。以 root 或选系统目录会走独立文件，隐私权限归属也不同。Linux 默认写 `~/.local/bin/herdr-core`；Windows 默认写 `%LOCALAPPDATA%\Programs\herdr-core`、更新用户 PATH，空闲时创建 `hc.exe` 硬链接。安装结束按绝对路径读版本，避免 GUI 进程仍持有旧 PATH。[官方 Unix 安装器][sh] · [官方 Windows 安装器][ps] |
| 已装、可自行更新且版本偏低 | 用原安装路径执行 `hc update --version 0.1.23 --json`。参数表示“至少该版本”；达标通常无需下载。若磁盘已更新而运行中的 core 较旧，命令仍可触发重启并返回 `restarted: true`。新包交给 hc 自行切换，holder 保留现有终端；macOS 会保留仍在使用的旧 bundle，后续安装再回收。更新后的权限修复可能只对新建终端生效。不要把这条更新命令当作版本探测。依据为本机 `hc update --help`、`hc --skill` 和[升级实现][updatecli]。 |
| 包管理器所有或不可写 | Linux/macOS 的更新器会解析真实路径，识别 Homebrew Cellar、Nix store、mise installs，以及无法替换的安装位置。可复用达标版本；偏低时显示上游给出的原渠道更新指引，例如 `brew upgrade herdr-core`。切勿为了绕开这个结果再往用户 PATH 装一份。连接中的 core 可通过 `server.status.installed_by` 报告归属。[归属判定][owner] · [升级报错][updatecli] · [状态接口][api] |
| 想把 hc 放进 AgentDeck.app | 共享场景应让官方安装器管理用户目录。hc 更新时对正在执行的程序解析真实路径，macOS bundle 安装器会拒绝替换宿主 App。已采用 bundle 的安装若使用 `update --from`，必须提供完整签名的 `.app` 或其中的 `Contents/MacOS/herdr-core`；抽出单个文件无法完成这种更新。Windows 更新也需要 EXE 旁的 ConPTY 文件。[macOS 实现][bundle] · [Windows 实现][win] · [上游安全说明][security] |

**与 Herdr 的更新约定。** 本机 `~/.config/herdr-app/AGENTS.md` 的 Updates 段写明，Herdr App 自身升级后的首次启动也会尝试更新同协议代际的 core，并尊重包管理器归属。`update-notes-cache.md` 是 **Herdr App** 的远程更新记录缓存，其中 App 0.1.15 提到 core 0.1.20 的旧终端问题，App 0.1.16 提到需 core 0.1.21 的 Linux 登出提示。AgentDeck 应读取当前实际版本，只在需要时提出升级。普通启动无需检查最新包，卸载 AgentDeck 时也应保留共用的 hc。依据为上述两份本机文档、本机 `hc --skill` 和[上游版本检查逻辑][updatecmd]。

**命令选择。** 首次安装可先取官方脚本，在子进程环境中设置 `HC_VERSION=0.1.23`，用 `sh install.sh` 或 PowerShell 运行下载的脚本；普通账户即可。Unix 需有 `curl`、`tar` 及 SHA-256 工具；Windows 脚本要求 AMD64、`curl.exe` 和系统 `tar.exe`。已有 hc 执行不带参数的 `hc update` 会检查最新发布；`--from` 选用可信的本地构建；`--force` 可允许降级或跨代，而保存的状态只支持向前演进。AgentDeck 的常规升级应使用指定最低版本的命令。依据为本机 `hc update --help`、[Unix 安装脚本][sh]及 [Windows 安装脚本][ps]。

## 远端安装与加入 hc 网络

1. **先确定目标和所有权。** 本机需已有可用 hc，并能够以目标账户免交互 SSH 登录。沿用 AgentDeck 机器卡的 SSH Host 别名或 `user@host`。在启用 C′ 时，已有 hc 机器记录应按目标与 session 匹配，复用其实际名称；远端短名重复时 hc 可自动加后缀。远端 Unix 的 hc 查找顺序为 PATH 中的 `herdr-core`，然后是 `~/.local/bin/herdr-core`。已有包管理安装或自定义路径时先确认实际使用的是哪一份，以免在另一位置装完仍连到旧版。[机器手册][machines] · [远端路径与传输实现][transfer]
2. **首次加入可直接用 CLI。** `hc machine add --install <SSH目标> --json` 先尝试握手。只有 `hc_missing` 或 `incompatible` 才进入安装分支，然后重试 `machine.add`。同 OS、同 CPU 的 Unix 目标通常复制本机当前构建；不同平台由**发起端**下载与本机 hc **同版本**的目标包，校验后传输，因此远端无须能访问发布站。自编译的未发布版本可能缺另一架构的包。macOS 用户目标传完整 bundle，root 目标走独立文件；独立文件发送端不能覆盖已有的 bundle。Unix 远端需要可写的用户安装位置和相应的 shell、基础工具，bundle 路径还使用 `tar`。[CLI 分支][mcli] · [跨平台传输][transfer] · [下载校验][fetch]
3. **“能连接”和“满足 C′”分别判定。** hc 所说的“不兼容”按协议代际判断，同代但低于 0.1.23 的远端可以直接加入，`--install` 不会替它升级。遇到这种情况，对可自更新的安装通过原路径在远端执行 `update --version 0.1.23`，再看新握手的运行版本。已知远端较新但跨代时应先提示兼容性问题，避免 `--install` 把较新的对端换成本机版本。已有登记可看 `hc machine ls --json`，其中 `version` 是上次连接观察值，离线记录不能作为本次安装成功的回执。[握手实现][transfer] · [升级语义][updatecmd] · [机器状态字段][machinefields]
4. **把登记和认证的影响写进按钮。** 成功加入会将连接写入本机当前 session 的 `machines.json`、合并终端列表并在掉线时重连。加入后，本机 hc 客户端可按远端账户权限操作终端、命令和文件。失败可能发生在复制之后、第二次握手之前；重试时先回读远端版本及已有登记。首次 host key、密码、验证码需要用户在终端完成；`--install` 只免除复制确认。自定义 `--via` 要求 `--name`、无提示且双向字节透传。Linux 的 `keeps_running_after_logout=false` 表示最后一次登出会结束程序，即使安装和当前连接均已成功。[机器手册][machines] · [信任边界][security] · [CLI 分支][mcli]
5. **平台范围沿用 AgentDeck。** hc 自身另支持经 SSH 向原生 Windows x64 安装：本机取对应 ZIP、校验后用 `scp` 发送 ZIP 和 PowerShell 脚本，在目标账户下安装；`--via` 不支持这条原生 Windows 安装路径。Windows 客户端的 SSH 认证需使用密钥或 ssh-agent。本次建议支持 Windows 作为本机客户端、macOS/Linux 作为 AgentDeck 的远端目标。Windows 原生 SSH 目标仍在 AgentDeck 当前范围外。[上游 Windows 分支][transfer] · [AgentDeck 远端边界][adreadme]

已登记机器另有 `hc machine update <机器名>`，它主动复制发起端版本并重启目标 core。适合用户明确要求对齐两端版本的场景。仅要求达到最低版本时，在远端运行其原有可执行文件的 `update --version`，可以保留更高版本及安装归属。若选择“仅安装”而由 SSH 在目标执行官方安装器，目标机需要能访问发布站；采用 `machine add --install` 跨架构传包时只要求发起端能访问。依据为本机 `hc machine update --help`、[远端安装源码][transfer]及[官方安装器][sh]。

## 最低版本依据

| C′ 依赖的行为 | 最早可定位的公开依据 | 对版本门槛的影响 |
| --- | --- | --- |
| 带来源的 `<hc from="…">` 信封、无来源的父级系统通知，以及 blocked 时拒绝普通 send | **0.1.10** 是首个公开版，其随版手册已有两种信封、blocked/exit 通知示例和 send 拒绝说明，源码直接构造这些消息。[首版手册][firstmanual] · [首版消息实现][firstnotes] | 0.1.20 修正了跨机从普通 shell 发送时误加 agent 标签。C′ 要保留来源区别，还要尊重用户的 `notes=false`，该设置会关闭信封和父通知。本机 `hc --help`、[core 更新记录][changes]。 |
| `hc wait <t>`、`send --wait`、对子终端的等待 | **0.1.10** 手册已描述定向等待、`--children any`、收到消息提前返回及 `send --wait` 的 `not_started`。**0.1.18** 明确修正启动时已派任务的子终端被过早视作完成，**0.1.21** 修正 agent 崩溃或退出时的 `exit` 结果。[首版手册][firstmanual] · [core 更新记录][changes] | 等待结果依赖代理正确上报 OSC 7501。已有 0.1.23 实验记录了 working → idle 后返回和 `turn` 变化；忙碌时再次排队投递的轮次归属仍待验证。[本机实验 §7.7][eval] |
| `HC_TERMINAL_ID` 发起子终端、默认 parent、生命周期 | **0.1.10** 已按调用方设置 parent，支持显式覆盖。**0.1.13** 起默认随父结束，以 `--outlive-parent` 选择保留；**0.1.22** 修正跨机子程序在首次前台运行期间回连父终端的问题。[首版 run 实现][firstrun] · [core 更新记录][changes] | 本机 **0.1.23 已验证**：终端外的进程仅设置存活代理的 `HC_TERMINAL_ID`，即可带其身份向已上报 7501 的代理发送、以其为 parent 建子终端，并收到 blocked/退出通知。这是同一账户内的寻址约定。[本机实验 §7.7][eval] |

**落到产品上的判断。** 安装状态取磁盘上实际程序的版本；启用 C′ 取两端实际连接的 core 版本和握手代际。两端均达到 0.1.23 且代际受支持时才启用；更高同代版本按此兼容策略接受，当前有完整本机行为证据的版本仍是 0.1.23。用户关闭 notes 时应说明哪些编排行为不可用，并保留其设置。基础会话仍可继续走现有 agentdeckd。[状态与握手字段][api] · [既有 C′ 方案和实验][eval]

## 与 AgentDeck 现有实现的复用

| 仓库位置 | 可以直接沿用的部分 | hc 应单独处理的部分 |
| --- | --- | --- |
| [remotes.rs][adremote]、[daemon.rs][addaemon] | SSH 目标校验、Host 别名、非交互 SSH 及错误回传，可用于远端预查和原路径升级。 | `install_daemon` 在本机按 AgentDeck 版本取 GitHub 归档，经 SSH 标准输入解出一个 `agentdeckd`，试运行且精确等版后改名。hc 的包名、版本策略、macOS bundle 和 Windows 配套文件均不同，远端传包交给 hc 自己。 |
| [shell.rs 的机器卡安装操作][adshell] | 复用后台执行、同机操作互斥、进度/错误显示、成功后刷新机器信息。 | 分别显示“已安装的 hc 版本”和“已连接的远端 core 版本”；安装 hc 后只刷新对应 hc 连接，保留正常的 agentdeckd 会话。 |
| [update.rs][adupdate] | 若以后要在 UI 展示可安装版本，可沿用后台请求、超时和错误展示方式。 | AgentDeck 自更新读取自身 Release 的 `SHA256SUMS` 并交换桌面安装根；hc 的摘要来自 Herdr manifest，写入和切换由官方安装器或 `hc update` 完成。两套更新无需共用暂存目录、回滚或清理逻辑。 |

后续实现的验收应集中在直接影响方案的三处：干净用户目录首次安装后能通过原入口自行更新；已有 Herdr 或包管理器安装时继续使用同一份；macOS → Linux 异构 SSH 对“完全缺失”和“同代低版本”均能得到正确的最终运行版本。本机既有实验只覆盖 C′ 的代理行为，这三条安装链路均未在本次只读调研中执行。[上游安装与更新规则][security] · [机器安装实现][mcli] · [既有实验][eval]

## 桌面实现验收（2026-12-07）

macOS arm64 使用两个独立的临时 HOME、`HC_INSTALL_DIR`、XDG 目录和 hc session。官方安装器的绝对路径入口和更新回执如下（省略临时路径及进程号）。

| 操作 | 官方输出 |
| --- | --- |
| 全新安装 0.1.23 后读取版本 | `hc 0.1.23 installed as Herdr Core.app.`，`--version` 返回 `hc 0.1.23` |
| 同一入口执行 `update --version 0.1.23 --json` | `{"now":"hc 0.1.23","release":"0.1.23","updated":false}` |
| 另一目录从官方 0.1.22 升级 | `was="hc 0.1.22"`、`now="hc 0.1.23"`、`release="0.1.23"`、`restarted=false`；原入口复读 0.1.23，握手返回第 1 代，随后关闭该临时 core |

桌面单测使用假 hc 与隔离 shell 验证远端登记、复制后重试、原路径升级和连接状态核对。真实跨机安装及 Windows 原生安装仍待验收。

[site]: https://herdr.dev/core/
[latest]: https://releases.herdr.dev/core/latest.json
[manifest]: https://releases.herdr.dev/core/0.1.23/manifest.json
[sh]: https://releases.herdr.dev/core/install.sh
[ps]: https://releases.herdr.dev/core/install.ps1
[readme]: https://github.com/herdrdev/herdr-core/blob/v0.1.23/README.md
[release]: https://github.com/herdrdev/herdr-core/blob/v0.1.23/.github/workflows/release.yml
[pack]: https://github.com/herdrdev/herdr-core/blob/v0.1.23/scripts/package
[security]: https://github.com/herdrdev/herdr-core/blob/v0.1.23/docs/security.md#updates-and-signing
[machines]: https://github.com/herdrdev/herdr-core/blob/v0.1.23/docs/machines.md
[machinefields]: https://github.com/herdrdev/herdr-core/blob/v0.1.23/crates/herdr-core/src/machines.rs#L14-L40
[mcli]: https://github.com/herdrdev/herdr-core/blob/v0.1.23/crates/herdr-core/src/cli/machine.rs#L49-L85
[transfer]: https://github.com/herdrdev/herdr-core/blob/v0.1.23/crates/herdr-core/src/machines.rs
[fetch]: https://github.com/herdrdev/herdr-core/blob/v0.1.23/crates/herdr-core/src/releases.rs
[api]: https://github.com/herdrdev/herdr-core/blob/v0.1.23/crates/herdr-core/src/api.rs#L194-L249
[owner]: https://github.com/herdrdev/herdr-core/blob/v0.1.23/crates/herdr-core/src/client.rs#L22-L40
[bundle]: https://github.com/herdrdev/herdr-core/blob/v0.1.23/crates/herdr-core/src/platform/macos_bundle.rs
[win]: https://github.com/herdrdev/herdr-core/blob/v0.1.23/crates/herdr-core/src/platform/windows.rs#L434-L509
[updatecli]: https://github.com/herdrdev/herdr-core/blob/v0.1.23/crates/herdr-core/src/cli/update.rs
[updatecmd]: https://github.com/herdrdev/herdr-core/blob/v0.1.23/crates/herdr-core/src/cli.rs#L589-L634
[changes]: https://github.com/herdrdev/herdr-core/blob/v0.1.23/CHANGELOG.md
[firstmanual]: https://github.com/herdrdev/herdr-core/blob/v0.1.10/crates/herdr-core/src/agent-help.txt
[firstnotes]: https://github.com/herdrdev/herdr-core/blob/v0.1.10/crates/herdr-core/src/notes.rs#L143-L163
[firstrun]: https://github.com/herdrdev/herdr-core/blob/v0.1.10/crates/herdr-core/src/api/run.rs#L109-L120
[eval]: ../2026-12-07-herdr-core-backend-evaluation.md
[adremote]: ../../../agentdeck-desktop/src/remotes.rs#L119-L217
[addaemon]: ../../../agentdeck-desktop/src/daemon.rs#L142-L193
[adshell]: ../../../agentdeck-desktop/src/shell.rs#L1483-L1522
[adupdate]: ../../../agentdeck-desktop/src/update.rs#L147-L260
[adreadme]: ../../../README.md#L139-L154

## 真实验收

2026-12-07，Mac（arm64）→ `ssh dt`（Linux x86_64）。**全新安装和同代低版本升级均通过 CLI 实机验收。** 两轮结束时 dt 的运行版本都是 0.1.23，本机默认 hc 网络能列出 dt 的终端。升级前后使用同一用户安装、同一条机器登记。

本次构建并运行了 `550644f` 的 release bundle。机器页按钮还会调用本机 `hc connect` 做握手，本次限定本机 hc 只执行 `machine add`、`machine ls` 和 `ls`，故直接执行安装实现使用的 CLI 命令。以下记录覆盖真实安装、升级和跨机连接；机器页按钮、完整 Rust 调用链及 App 进程的局域网权限未在本次验证。Mac 工具 shell 可直接 SSH 到 dt，全程无需 `launchctl submit`。[机器页安装实现](../../../agentdeck-desktop/src/hc_install/remote.rs)

### 桌面构建与起始状态

以下 `$work` 表示 Mac 上本次使用的 `/tmp/agentdeck-dt-hc.trKkk9Om`。输出摘录仅保留与验收有关的字段。

```sh
work=$(mktemp -d /tmp/agentdeck-dt-hc.XXXXXXXX)
scripts/release/package.sh aarch64-apple-darwin desktop "$work"
tar -xzf "$work/AgentDeck-aarch64-apple-darwin.tar.gz" -C "$work"
cat "$work/AgentDeck.app/Contents/Resources/RELEASE-INFO.txt"
"$work/AgentDeck.app/Contents/MacOS/AgentDeck" --selfcheck
```

打包输出 `Packaged desktop 0.1.6 (aarch64-apple-darwin)`，包内记载 `commit=550644f458d5194cb9afb69abc40d0a64ac93204`。启动时 macOS 输出 `sandbox_extension_issue_file_to_process failed … (Operation not permitted)`，随后桌面返回 `{"status":"ok","surface":"desktop","ui":"gpui"}`，退出码 0。

| 起始检查 | 实测输出 |
| --- | --- |
| `ssh dt 'uname -sm; hostname; id -un'` | `Linux x86_64`、`jassy-dt`、`jassy` |
| dt 上对 `hc` 和 `herdr-core` 分别执行 `command -v`，检查 `~/.local/bin/{hc,herdr-core}` 和 `~/.local/share/herdr-core` | 两个命令均未找到，三个路径均不存在 |
| `ssh dt 'loginctl show-user "$USER" -p Linger'` | `Linger=yes`，测试前已启用 |
| `hc machine ls --json`，筛选 `target == "dt"` | `[]` |

### 从完全缺失安装

在 Mac 执行 `hc machine add --install dt --json`，输出 `dt now has hc 0.1.23`。随后分别用 SSH 读取 dt 的程序和运行中的 core，用本机 hc 核对登记和终端。下表的 `hello` 和 `server.status` 都直接发往 dt，查询命令如下（将 `method` 依次设为这两个值）。

```sh
printf '{"jsonrpc":"2.0","id":1,"method":"%s","params":{}}\n' "$method" |
  ssh -o BatchMode=yes dt '"$HOME/.local/bin/herdr-core" connect'
```

| 命令 | 实测输出 |
| --- | --- |
| `ssh dt '~/.local/bin/herdr-core --version'`；远端 `hello` | 磁盘 `hc 0.1.23`；握手 `generation=1`、`version=0.1.23`、`core.id=b38f5eb209ac4dab0513bfd717708b4a` |
| `hc machine ls --json` | `name=dt`、`target=dt`、`session=null`（默认）、`state=connected`、`version=0.1.23`，ID 与远端握手一致 |
| `hc ls --json`；随后在 dt 执行 `~/.local/bin/herdr-core run --bg --no-parent --rm --name agentdeck-dt-hc-probe --json -- /bin/sleep 600` | 初次列表里 dt 的终端为 `[]`；dt 创建临时终端，返回 `address=t1`、`agent=sleep`、`state=live` |
| 在 Mac 再执行 `hc ls --json` | `{"address":"dt/t1","agent":"sleep","state":"live","name":"agentdeck-dt-hc-probe"}` |

### 从同代 0.1.22 升级

先在 dt 用官方安装器准备低版本。直接指向原目录时，它返回退出码 1、`kind=refused`、`hc 0.1.22 is older than this hc 0.1.23`，并提示 `--force to go back anyway`。因此用同一安装器将 0.1.22 安装到 dt 的临时目录，再用 hc 自带的更新命令替换原入口。`--force` 只用于准备低版本。

```sh
curl -fsSL --max-time 60 https://releases.herdr.dev/core/install.sh -o "$work/install.sh"
ssh -o BatchMode=yes dt 'env -u HERDR_RELEASES_URL HC_VERSION=0.1.22 HC_INSTALL_DIR="$HOME/.local/bin" sh' < "$work/install.sh"

ssh -o BatchMode=yes dt 'set -eu
stage=$(mktemp -d "$HOME/.local/bin/.agentdeck-hc-accept.XXXXXXXX")
trap '\''rm -r -- "$stage"'\'' EXIT
env -u HERDR_RELEASES_URL HC_VERSION=0.1.22 HC_INSTALL_DIR="$stage" sh
"$stage/herdr-core" --version
"$HOME/.local/bin/herdr-core" update --from "$stage/herdr-core" --force --json' < "$work/install.sh"
```

安装器输出 `hc 0.1.22 installed into /home/jassy/.local/bin/.agentdeck-hc-accept.QvrIGCUQ/herdr-core.`，临时程序报告 `hc 0.1.22`。切换回执为 `was="hc 0.1.23"`、`now="hc 0.1.22"`、`path="/home/jassy/.local/bin/herdr-core"`、`restarted=true`。确认下表的升级前状态后，在 Mac 执行产品对已登记低版本使用的命令：

```sh
ssh -o BatchMode=yes dt "env -u HERDR_RELEASES_URL '/home/jassy/.local/bin/herdr-core' update --version 0.1.23 --json"
# {"now":"hc 0.1.23","path":"/home/jassy/.local/bin/herdr-core","pid":1023409,"release":"0.1.23","restarted":true,"was":"hc 0.1.22"}
```

| 独立回读 | 升级前 | 升级后 |
| --- | --- | --- |
| dt 原入口 `--version`；远端 `hello` | 磁盘和运行均为 0.1.22，第 1 代 | 磁盘和运行均为 0.1.23，第 1 代 |
| 在 dt 对原入口执行 `realpath`、`stat -Lc "%U:%G %a"`，再执行 `readlink ~/.local/bin/hc` | `/home/jassy/.local/bin/herdr-core`、`jassy:jassy 755`、`herdr-core` | 三项相同 |
| 远端 `server.status` | `installed_by=null`、`live=1` | `installed_by=null`、`live=1` |
| 本机 `hc machine ls --json` | `dt connected 0.1.22` | `dt connected 0.1.23`；两次 ID 均与首次登记一致 |
| 本机 `hc ls --json` | 首轮已见 `dt/t1` | 同一 `dt/t1` 仍为 `live`，名称仍为 `agentdeck-dt-hc-probe` |

收尾时，在 dt 执行 `~/.local/bin/herdr-core kill agentdeck-dt-hc-probe --json` 返回 `t1 was removed`（临时终端带 `--rm`）；远端 `ls --all --json` 返回 `{"hidden_finished":0,"terminals":[]}`，Mac 的 `hc ls --json` 也已无 `dt/t1`。dt 上 `find "$HOME/.local/bin" -maxdepth 1 -name ".agentdeck-hc-accept.*"` 无输出，Mac 的 `$work` 已删除。最后回读 dt 的用户安装为 `hc 0.1.23`，本机登记为 `dt connected 0.1.23`，均已保留。
