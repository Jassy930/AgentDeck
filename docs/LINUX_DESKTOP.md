# Linux 桌面端

发布流水线为 GPUI 桌面端提供 Ubuntu 24.04 x86_64 / ARM64 的归档包和配套 GNU daemon；
安装与验收边界见 [RELEASE.md](RELEASE.md)。两个架构均使用原生 runner 构建，
其他发行版、GPU 和 Wayland 组合需要单独验收。平台适配缺口记录在 issue #63（由 #52 拆出），
Ubuntu 发行包进度在 issue #53。

## 当前平台边界

本期增加 release 构建、打包和归档启动烟测，并修复 Linux `--selfcheck` 在事件循环开始前
调用退出导致挂起的问题；不代表 Linux 交互体验已全面验收。

- 第二期将远端机器列表改为 `~/.local/share/AgentDeck/desktop-remotes`，与 daemon 的
  默认记录和诊断目录一致。旧 macOS 风格路径中的列表不会自动迁移；需要保留旧列表时，
  应在退出应用后人工确认内容并迁移。
  `AGENTDECK_DATA_DIR` 可显式覆盖目录，dev profile 的应用目录名为 `AgentDeck-Dev`。
- 退出快捷键使用平台 secondary 修饰键（Linux 为 Ctrl+Q），输入框显示 Ctrl+Enter 换行。
  X11 / Wayland 的窗口装饰、真实 GPU 和
  桌面环境行为需要单独检查。发布 CI 的 Xvfb 隐藏窗口 selfcheck 不覆盖这些交互。
- Linux ARM64 桌面使用 Ubuntu 24.04 ARM 的 Xvfb/Mesa 软件 Vulkan 烟测；保留双架构
  独立 musl daemon。各平台是否通过，以最终提交的原生 CI 结果为准。

## 平台差异与适配状态

- **数据目录**：desktop 的 `desktop-remotes` 与 daemon 共用 `~/.local/share/AgentDeck/`（macOS 为 `~/Library/Application Support/AgentDeck/`）。`AGENTDECK_DATA_DIR` 可以覆盖；不读 `XDG_DATA_HOME`，和 daemon 保持一致。
- **快捷键**：
  - 退出：`secondary-q`，即 macOS 上 ⌘Q、Linux 上 Ctrl+Q。
  - 输入框：gpui-component 已按平台绑定，Linux 上 Ctrl+Enter 换行、Ctrl+V 粘贴。
- **菜单**：`set_menus` 在 Linux 上不生效，不另做菜单。退出可以用 Ctrl+Q 或关闭窗口；gpui 在 Linux 上关掉最后一个窗口时会自动停止事件循环。
- **`--selfcheck`**：Linux 上 gpui 的启动回调先于事件循环执行，回调里直接 `cx.quit()` 会被丢弃，所以退出改为放在前台任务里执行。在无显示的环境下用 `xvfb-run -a` 配合 lavapipe 运行。
- **窗口装饰**：
  - X11 上 gpui 请求服务端装饰，标题栏和关闭按钮由窗口管理器绘制。
  - 在 GNOME Wayland 等采用客户端装饰的环境中，AgentDeck 绘制可拖动的标题栏和最小化、最大化／还原、关闭按钮；进入全屏时隐藏标题栏。Linux 窗口使用与桌面入口一致的应用 ID `agentdeck`。

## 完整流程验收（dt）

`scripts/linux-e2e/` 在 Linux 主机上起一个隔离、常驻的图形会话，再逐步点击、输入、截图。
和输入法回归一样，私有 dbus、独立 HOME 与 XDG 目录、独立 display，不触碰真实桌面会话。

- **X11**：Xvfb 加 `gnome-shell --x11`。脚本等待本次 Xvfb 回报 `:97` 就绪后再启动 GNOME 和应用。显示号被占用时启动失败，原会话继续运行。设 `NO_WM=1` 时只起裸 Xvfb。
- **Wayland**：无头 gnome-shell。截图走 ScreenCast；输入走 RemoteDesktop，由常驻的 `input.py` 从 FIFO 读命令。

```bash
# 在 dt 的仓库副本里，只启动并截图。空 VENDOR_HOME 让测试 HOME 与真实模型历史隔离。
cargo build -p agentdeck-desktop -p agentdeckd
VENDOR_HOME= NO_INPUT=1 scripts/linux-e2e/session.sh x11 start
scripts/linux-e2e/step.sh x11 s1   # 截图 /tmp/agentdeck-e2e-x11/s1.png
scripts/linux-e2e/session.sh x11 stop
```

2026-10-30 在 dt（Ubuntu 24.04.4，debug 构建，lavapipe）上按以下流程跑了 X11（GNOME 窗口管理器）和 GNOME Wayland 各一遍：

| 步骤 | X11 | Wayland |
|---|---|---|
| 启动，读出真实 Codex / Claude Code 历史 | ✅ | ✅ |
| 打开历史会话，记录渲染 | ✅ | ✅ |
| 新建 CC 会话：「输入」路径选 cwd、最近项目下拉 | ✅ | ✅ |
| 发消息，侧栏「工作中」→「待确认」，权限卡点「允许」后文件真实写入 | ✅（Write） | ✅（Bash） |
| AskUserQuestion 提问卡，数字键作答 | ✅ | 未测 |
| 输入框 Ctrl+Enter 换行 | ✅ | — |
| Codex 新建与续聊 | 见下方 | 见下方 |
| Ctrl+Q 退出，desktop、daemon、claude、codex 子进程全部退出 | ✅ | ✅ |
| 标题栏 × 关窗即退出 | ✅ | 无标题栏 |
| `runs/`、`diagnostic.log` 写在 `~/.local/share/AgentDeck/`，不出现 `~/Library` | ✅ | ✅ |

两轮的 `app.log` 都没有 panic。帧率只有个位数，这是 lavapipe 加 debug 构建的结果，不能当作性能结论。

发现的问题：

- **Codex 用户消息重复显示**：Codex app-server 会把本轮输入回显成 `userMessage` 条目，而 live 轮次本来就用本地 prompt 渲染首条用户消息，结果每轮显示两遍。这个问题和平台无关，现已在 `live.rs` 中丢弃回显，并在 Wayland 续聊中确认只显示一次。
- **Codex 回合失败**：dt 的 Codex 走一个只放行官方客户端的中转，AgentDeck 以 `clientInfo.name = "agentdeck"` 初始化 app-server，被它以 403 `This account only allows Codex official clients` 拒绝。这属于账号或中转策略，和 Linux 无关；失败提示「Codex reported a failed turn」能正常显示。
- **Wayland 无窗口装饰**：当时的构建缺少客户端标题栏，当前实现见上文「窗口装饰」。
- **Dock 图标**：GNOME Dock 里显示的是通用齿轮图标，因为没有安装 `.desktop` 文件，属于 #53 的打包范围。

坑点：

- **CC 会清理旧会话记录**：链接真实 `~/.claude` 后，`claude` 启动时会按 `cleanupPeriodDays`（默认 30 天）删除过期的会话记录（`~/.claude/.last-cleanup` 记录时间）。2026-10-30 这一轮就删掉了 dt 上 30 天以前的 3 条 CC 记录（最早的是 6 月）。要保留旧记录，先在 `~/.claude/settings.json` 里调大 `cleanupPeriodDays`，或者不链接 vendor 状态（`VENDOR_HOME=`）。
- **Wayland 指针**：RemoteDesktop 在没有关联 ScreenCast 流时只能发相对位移（`NotifyPointerMotionRelative`）。不能先把指针顶到左上角，那里是 GNOME 热角，会打开概览，所以 `input.py` 先顶到右下角再移回目标位置。
- **gnome-shell 起来后停在概览**：交互模式启动时会发一次 Escape。`NO_INPUT=1` 跳过该按键和 Wayland 输入驱动，两种后端都可以单独截图。
- **结束进程**：远程执行 `pkill -f <模式>` 时，模式会匹配到执行这条命令的 shell 自身，导致 ssh 连接被杀。`session.sh stop` 改为按进程组结束。

## 中文输入法崩溃（X11 + ibus / fcitx4，已修复）

2026-10-28 反馈问题的用户用修复后的版本在真实 Ubuntu 桌面上确认已不再崩溃。

**现象**：Ubuntu 上用 ibus 输入中文时，一出现预编辑文本，桌面端就退出。backtrace 停在
`zed-xim-0.4.0-zed/src/client.rs:237`，报错信息是 `Encoding Error: UnsupportedEncoding`。

**根因**：

- gpui 0.2.2 在 X11 上通过 XIM 和输入法通信，用的是 `zed-xim 0.4.0-zed`。它依赖的 `xim-ctext 0.3.0` 负责解码 COMPOUND_TEXT，但只支持「整段 UTF-8」和「以 JIS X 0208 开头」这两种情况。
- ibus-x11 用 Xlib 把预编辑和上屏文本编码成 ISO-2022 形式的 COMPOUND_TEXT，字符集由 locale 决定：
  - `zh_CN.UTF-8` 下整段编码为 GB2312（`ESC $ ( A`）。
  - `en_US.UTF-8` 下 JIS X 0208 段和 GB2312 段交替出现，例如「中文输入法」。
- 遇到上面这些编码时，`xim-ctext` 返回错误，`zed-xim` 再对结果调用 `expect`，主线程就 panic 了。

**不受影响的情况**：

- fcitx5 走 XIM 时发送 UTF-8 段（`ESC % G`），所以不会崩。
- fcitx4（搜狗输入法 Linux 版基于它）的 XIM 前端和 ibus 一样按 locale 编码，修复前同样崩溃。
  搜狗把预编辑画在自己的候选窗里、不经 XIM，所以它在**选词上屏**时才崩（`client.rs:190`），不是一出预编辑就崩。
- Wayland 会话下，gpui 走 text-input-v3，不经过 XIM，也不会崩。

**修复**：

- 根 `Cargo.toml` 里的 `[patch.crates-io]` 把 `xim-ctext` 指向 `third_party/xim-ctext`。
- 这个本地版本保留 0.3.0 的公开 API，把解码重写成完整的 ISO-2022 状态机：
  - 字符集：GL/GR 指派、ASCII、ISO-8859 系列、GB2312、JIS X 0208、KS C 5601，以及 UTF-8 段。
  - 遇到无法识别的内容时，用 U+FFFD 替代，保证不会返回 Err。这样 zed-xim 里那 3 处 `expect` 永远不会触发。
- 不直接换成上游 `xim-ctext 0.4.1` 的原因有两个：一是 zed-xim 要求 `^0.3`，0.4.1 没法直接 patch 进来；二是 0.4.1 遇到未知转义时仍会返回 `Err(InvalidEncoding)`，zed-xim 的 `expect` 照样会 panic。另外，0.4.1 只识别 GL 形式的 GB2312（`ESC $ ( A`），GR 形式（`ESC $ ) A`）会被当成 Latin-1 解码，产生乱码。
- 实测中 ibus 发来的都是 GL 形式。补丁里对 GR 形式的处理是防御性的，只有单测覆盖。
- 等 gpui 依赖的 zed-xim 不再对解码结果 `expect`，并且换用了能正确解中文的 xim-ctext，就可以删掉这个补丁。

单测见 `third_party/xim-ctext/src/lib.rs`，其中包含在 Ubuntu 上实际抓到的 ibus 字节：

```bash
cargo test -p xim-ctext
```

## 无头输入法回归（dt）

`scripts/linux-ime/` 下的脚本在 Linux 主机上无头运行桌面端，并模拟拼音输入。脚本不触碰真实桌面会话，隔离方式如下：

- 私有 `dbus-run-session`
- 独立的 HOME 和 XDG 目录
- 独立的 X display 或 Wayland socket

| 脚本 | 会话 | 按键注入 | 截图 |
|---|---|---|---|
| `x11.sh <ibus\|fcitx5\|fcitx4> [display]` | Xvfb + XIM | xdotool | ImageMagick `import`，每步一张 |
| `wayland.sh [名称]` | `gnome-shell --headless --no-x11` + ibus | Mutter RemoteDesktop D-Bus | Mutter ScreenCast + PipeWire，每秒一帧 |

```bash
# 在 dt 的仓库副本里
cargo build -p agentdeck-desktop
LANG=zh_CN.UTF-8 scripts/linux-ime/x11.sh ibus 90      # 输出 ALIVE 或 APP DIED at step N
LANG=zh_CN.UTF-8 scripts/linux-ime/x11.sh fcitx5 91
LANG=zh_CN.UTF-8 scripts/linux-ime/wayland.sh zh
```

fcitx4 不装在 dt 主机上（避免和主机的 fcitx5/ibus 配置互相影响），放在容器里跑（镜像 `agentdeck-ime-fcitx4`，`scripts/linux-ime/fcitx4.Dockerfile`）：

```bash
docker run --rm -v ~/agentdeck-ime:/work -v /tmp/ime-out:/out -e LANG=zh_CN.UTF-8 \
  -e OUT_DIR=/out/fcitx4 agentdeck-ime-fcitx4 /work/scripts/linux-ime/x11.sh fcitx4 95
```

坑点：

- **Vulkan**：Xvfb 不支持 DRI3，默认的硬件 Vulkan ICD 会报 `Failed to create surface: PlatformNotSupported`。脚本通过 `VK_DRIVER_FILES` 强制使用 lavapipe 软件渲染。
- **locale**：COMPOUND_TEXT 的字符集取决于 locale，必须覆盖 `zh_CN.UTF-8`（需要先 `sudo locale-gen zh_CN.UTF-8`）。只测 en_US 不能代表中文用户的实际编码路径。
- **fcitx5**：需要 `[Behavior] ActiveByDefault=True`，否则按键直接以英文上屏，等于没测输入法。
- **Wayland 截图**：GNOME 的 `org.gnome.Shell.Screenshot` 在 headless 模式下拒绝调用，所以改用 ScreenCast。
- **Wayland 按键**：RemoteDesktop 的按键必须在同一个会话里连续发送，每次新建会话发出的按键会丢失。
- **Xvfb 首帧**：Xvfb 下没有窗口管理器，窗口要收到第一个输入事件才会开始绘制。只看启动画面时，先用 `xdotool mousemove` 触发一次。
- **改脚本时**：脚本里覆盖了 HOME，引用仓库外的文件要用绝对路径。

依赖（Ubuntu 24.04）：`xvfb xdotool imagemagick mesa-vulkan-drivers ibus-libpinyin fcitx5 fcitx5-chinese-addons`；Wayland 还需要 `pipewire wireplumber gstreamer1.0-pipewire python3-gi`。

2026-10-23 在 dt 上又做了一次只读启动：真实的 `~/.codex`、`~/.claude` 以符号链接放进隔离 HOME，并指定 `AGENTDECK_DAEMON_BIN`。本地 daemon 正常读出 Codex 和 Claude Code 历史，侧栏和主页显示正常。

2026-10-23 在 dt（Ubuntu 24.04.4）上的验证结果：

- **未打补丁的 master**：zh_CN + ibus 在第 3 步（第一次出现中文预编辑）就崩溃；en_US + ibus 在第 5 步崩溃。
- **打补丁后**：zh_CN 和 en_US 下，ibus 和 fcitx5 的 X11 组合，以及 zh_CN 下 ibus 的 Wayland 组合，都跑完了全部步骤，截图里的预编辑和上屏文字正确。

2026-10-28 在 dt 上用 fcitx4 + fcitx-pinyin（容器）补测：未打补丁时 zh_CN 在第 3 步、en_US 在第 5 步崩溃（`client.rs:237`，和 ibus 完全一致）；当前 master 两个 locale 都跑完全部步骤，文字正确。

同日用搜狗输入法 4.2.1.145（官方 amd64 deb，下载页有验证码，需手动下载）补测。镜像在 `agentdeck-ime-fcitx4` 之上派生，Ubuntu 上 postinst 会挪走搜狗自带的 Qt5，要装系统 Qt5：

```dockerfile
FROM agentdeck-ime-fcitx4
COPY sogou.deb /tmp/sogou.deb
RUN apt-get update && apt-get install -y --no-install-recommends /tmp/sogou.deb fcitx-module-dbus \
      libqt5qml5 libqt5quick5 libqt5quickwidgets5 qml-module-qtquick2 libgsettings-qt1 \
      libqt5svg5 librsvg2-2 libasound2t64 libpulse0 libxss1
```

运行时加 `-e FCITX4_IM=sogoupinyin`。结果：未打补丁时 zh_CN 在第 4 步（首次选词上屏）、en_US 在第 17 步崩溃，均为 `client.rs:190`；当前 master 两个 locale 都跑完全部步骤，截图里搜狗状态栏和上屏文字正确。
