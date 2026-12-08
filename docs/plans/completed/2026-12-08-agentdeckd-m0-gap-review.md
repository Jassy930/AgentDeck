# agentdeckd M0 剩余缺口评估

状态：done

2026-12-08 核对本地 master `70fa30e`（AgentDeck 0.1.7，IPC v11）。**建议先修 #4 的轮次终态和 #6 的记录串写，再用 #5 已有用例复验当前固定版 Codex，最后收口 #10。** #8、#9 按独立 backlog 排期。六条 issue 在评估时均为 open。下表按原票验收条件判断，工时按一人实现和验证估算，另行授权、登录和环境准备的等待时间另计。 #4、#6 合入后的实跑结果见[真实复验](#真实复验)。

| Issue | 判断 | 剩余交付 | 估算 |
| --- | --- | --- | --- |
| [#4 累计快照与轮次终态](https://github.com/Jassy930/AgentDeck/issues/4) | 部分有效 | 快照已覆盖。修正取消未生效时的结果和耗时来源 | 0.5–1 人日 |
| [#5 持久连接生命周期 E2E](https://github.com/Jassy930/AgentDeck/issues/5) | 部分有效 | 已有完整用例和旧版真实回执。补当前固定版四轮及记录读回 | 0.5 人日，复验失败再估修复 |
| [#6 RunRecord 与诊断](https://github.com/Jassy930/AgentDeck/issues/6) | 部分有效 | 生产接线已覆盖。解决跨 daemon 复用调用方会话 ID 时的记录和引用冲突 | 0.5–1 人日 |
| [#8 历史修改](https://github.com/Jassy930/AgentDeck/issues/8) | 仍完全有效 | 普通 CC 会话的归档语义、CLI 错误码验证和改名后读回均待交付 | 1–1.5 人日 |
| [#9 CLI 取消、审批与控制](https://github.com/Jassy930/AgentDeck/issues/9) | 部分有效 | 公共双向入口已覆盖。补持久授权拒绝、错误引用、Ctrl+C 收尾和 CLI 集成验收 | 1.5–2.5 人日 |
| [#10 M0 跟踪](https://github.com/Jassy930/AgentDeck/issues/10) | 部分有效 | 桌面已接入。按现行版本汇总子项和同一提交的验收证据 | 约 0.25 人日，不重复计算子项 |

## #4 · 累计快照已覆盖，终态仍有两处差异

Codex 的每个非空文本 delta 都发累计快照。事件携带 session、agent、thread、调用方 turn 和官方 item ID。完成快照沿用 item ID，防止文本回退和重复完成，也支持只有 completed 的消息。生产 owner 在终态取走当前 turn、清空翻译缓存。通常按 `params.turn.status` 区分成功、失败、中断，终态收到 `inProgress` 会关闭失败会话。Codex 只声明 `StreamingMessages`。这些行为已有官方形状 fixture、schema 漂移测试和真实 CLI 加替身 Codex 的四轮测试。[翻译器](../../../agentdeckd/src/codex/translate.rs) · [快照 fixture](../../../agentdeckd/tests/codex_translate.rs) · [能力声明](../../../agentdeckd/src/codex/capabilities.rs)

- **取消可能掩盖已发生的失败或成功。** 仓库已有“终态先到、interrupt 随后被拒”的用例，供应方在该用例回的是 `interrupted`。沿用相同顺序，分别让替身回 `completed`、`failed`，实际 CLI 两次均收到 `canceled/ready`。owner 保存了官方终态，但结算时优先采用本地 cancel/close 标志。调用方因此可能把已经完成的工作当作已取消，或丢失失败原因。[终态处理与竞态用例](../../../agentdeckd/src/codex/session.rs)
- **耗时来源与设计不符。** `finish_vendor_turn` 优先采用供应方的 `durationMs`，字段缺失才取 `started_at.elapsed()`。替身上报 86,400,000 ms，两次本地请求均在 1 秒内结束，回执原样显示 86,400,000 ms。[M0 的 TurnFinished 契约](../2026-08-17-agentdeckd-minimum-stable-boundary-design.md#服务端事件) · [生产 owner](../../../agentdeckd/src/codex/session.rs)

**建议验收**　在 owner 内区分本地取消意图、官方终态和会话是否正在关闭。复用已有竞态用例，interrupt 被拒且供应方已完成时只发一次 succeeded，已失败时只发一次 failed，并在诊断可写时附可定位的错误。实际 interrupted 仍发 canceled。运行中关闭仍按 closing → SessionClosed 收尾。对带任意供应方耗时和缺省耗时的两种输入，都用 daemon 从接受该轮起的单调时钟填写 summary。快照和 schema 已有回归可直接复用。

## #5 · 复用现有四轮用例，补当前版本回执

`e2e_codex_live_four_turn_lifecycle` 和离线 `session_live` 共用 `four_turn_scenario`。它持有实际 CLI 到一个 daemon 的同一条连接，核对每轮 streaming、线程与轮次 ID、运行中 Ping、第三轮首份快照后取消、第四轮恢复，再核对唯一 SessionClosed、单次 spawn、子进程 PID、进程组消失和 IPC/record 同序。握手失败、不支持的请求、畸形帧、提前 EOF、中断超时、清理失败后停止服务已有 owner/hub 离线用例。[四轮断言](../../../agentdeck-cli/tests/support/live.rs) · [真实入口](../../../agentdeck-cli/tests/e2e_codex.rs) · [失败与清理测试](../../../agentdeckd/src/runtime/hub.rs)

2026-09-21 的 Codex 0.145.0 在临时配置覆盖下两次通过四轮，复验 50.40 秒，结果为成功、成功、取消、成功。默认配置当时在 thread/start 就失败，留下了可定位诊断。当前固定版是 `0.155.0-alpha.16`，该版本已有历史 list/read 回执，仓库仍缺四轮 live 回执。当前四轮用例会比对所有事件，但对 header/footer 只检查首尾类型，尚未分别计数。[旧版四轮实测](2026-09-21-backend-m0-cli-implementation.md) · [固定版本](../../../protocol/CODEX_VERSION.txt) · [历史升级记录](../2026-09-22-desktop-history-readonly-implementation.md)

**建议验收**　给现有四轮断言补上恰好一个 header、一个 footer。#4、#6 修复后，在同一提交构建 CLI 和 daemon。取得真实运行授权，在独立数据目录绑定 daemon 绝对路径，设 `AGENTDECK_E2E=1`，运行 `cargo test --locked -p agentdeck-cli --test e2e_codex e2e_codex_live_four_turn_lifecycle -- --nocapture`。归档提交、实际版本和二进制路径、配置覆盖情况、四轮次序、同一 PID/threadId、唯一关闭与子进程回收，以及对应 record/footer 和诊断。失败时记录失败阶段，并按返回的引用读回同一条诊断。四轮场景本身没有 failed 模型轮，failed 映射可用确定性 fixture 验收，真实 failed 模型轮仍单列证据边界。

## #6 · 生产记录已接通，同名运行仍会串写

router 在调用 Codex adapter 前以 `runId=sessionId` 打开记录，writer 把会话事件按 IPC 顺序追加，SessionClosed 入档后写 footer。诊断能关联握手、RPC、轮次、子进程与回收。记录 open/append/close 失败会发非终态 `record_write_failed`，诊断写失败走 stderr 且省略引用。真实四轮记录和离线写失败用例都已存在。诊断报告列最近 20 条，并给出完整日志路径，更早的引用可按 runId/eventSeq 查原日志。[router](../../../agentdeckd/src/runtime/router.rs) · [writer](../../../agentdeckd/src/runtime/hub.rs) · [诊断规则](../../AGENT_DIAGNOSTICS.md#关联规则)

**可复现的缺口**　在同一临时数据目录中，两次启动公开的 `session live`，使用 README 所指示例中的固定 ID `cli-live-m0`。两次正常关闭后，同一 JSONL 中有两个 header 和两个 footer。再让两次连接各返回一次 `turn-not-active`，两次均得到 `cli-live-m0:15`，同一 diagnostic.log 中查到两条匹配记录。当前登记表只约束本 daemon，记录文件始终追加，诊断序号在新进程重新计数。来自自动生成新 ID 的常规桌面会话和每次使用新临时目录的四轮用例均避开了此条件。[CLI 示例](../../../agentdeck-cli/tests/support/live.rs) · [记录打开与写入](../../../agentdeckd/src/record.rs) · [诊断序号](../../../agentdeckd/src/diag.rs)

**建议验收**　保留现有格式，在首次写 header 时独占创建记录。已用 ID 给调用方明确的重复启动错误，提示换新 ID，避免将第二次尝试的诊断挂到旧引用上。普通磁盘写失败仍发可见告警并允许健康会话继续。用两个实际 CLI/daemon 进程、同一目录和同一 ID 验证旧记录仍只有一对 header/footer、旧引用只命中一次、第二次未启动 vendor。换新 ID 后应能正常完成。原票还要求能从诊断报告定位错误，可给现有 report 增加可选的按引用查询。用至少 20 条后续日志验证较早引用仍返回对应的唯一事件。

## #8 · 普通会话归档与改名读回仍按原票处理

Codex 三种修改在原票创建时就直接返回各自的 `codex-*-not-supported`，可保留。CC archive 仍先查原 cwd，再执行适用于后台作业的 `claude rm`，unarchive 直接回 Ack。现有 router 测试还要求该 Ack。CC rename 已通过原 cwd 下的 `--print --resume <id> -n <title>` 写原生标题，扫描器也识别 `custom-title`。按 ID 改名时，`find_session_cwd` 只查最近 2,000 条，较早的有效 threadId 会报 `cc-session-not-found`。现有真实用例把归档和改名绑在一起，接受归档返回任意非零退出，对改名只断言 Ack。2026-10-20 在 CC 2.1.304 上运行的整套 9/9 已通过，其中的改名结果仅证明命令返回 Ack。[Codex 实现](../../../agentdeckd/src/codex/history.rs) · [CC 原生命令](../../../agentdeckd/src/claude_code/history.rs) · [CC 路由](../../../agentdeckd/src/claude_code/adapter.rs) · [历史 E2E](../../../agentdeck-cli/tests/e2e_claude_code.rs)

**建议验收**　普通 CC archive/unarchive 在扫描历史和启动 vendor 前直接返回各自的稳定不支持码。用实际 CLI/daemon 分别调用两个 agent 的 archive/unarchive，断言精确错误码、失败退出和 vendor 零调用，另核对 Codex rename 的现有拒绝。替换要求 no-op Ack 的测试。改名按 threadId 查原生会话文件和 cwd，离线用超出列表上限的已知 ID 验证定位。单列受 `AGENTDECK_E2E=1` 门控的 CC 用例，授权后独立建会话、改名，再开新 CLI/daemon 执行 `history list`，按 threadId 精确核对新标题，记录 CC 版本。全程使用 CC 原生历史，不增设本地归档标记。该项可独立于 #4–#6 实施。

## #9 · CLI 双向控制已可达，仍缺可靠的退出和错误反馈

`session live` 会解析并转发 typed `ClientCommand`，因而同一连接已经能发 TurnCancel、SessionClose、ActionDecision 和 VendorControl。EOF 或坏输入会排空输出并等待 daemon。CC stream-json 已支持 allow/deny、带建议的 persist、问答与权限模式切换。2026-12-08 的 C′ 记录还验证了外部输入轮的 Bash 单次允许，父会话保持 default。该回执经 daemon stdio。仓库的公共 CLI 四轮测试使用的是替身 Codex。面向用户的 CLI 验收可直接使用现有 JSONL 入口。[CLI 转发与收尾](../../../agentdeck-cli/src/commands.rs) · [CC 决策处理](../../../agentdeckd/src/claude_code/session.rs) · [CC 交互回执](../2026-10-20-cc-interactive-session-design.md) · [C′ 实测](../2026-12-07-hc-proxy-phase1-design.md)

**建议范围与验收**　独立于 #8，可以复用 #5 的持久 CLI 夹具。

1. 用替身 CC 通过实际 CLI 收到 ActionRequest，按 requestId 提交 approve/deny。对 `canPersist=true` 核对回写 `updatedPermissions`。当前 `canPersist=false` 时提交 `persist=true` 会按一次允许执行。应准确报错并保留待决请求，随后可提交一次性决定。Codex 维持其 `action-decision-not-supported`。[CC translator](../../../agentdeckd/src/claude_code/translate.rs) · [Codex 决策边界](../../../agentdeckd/src/codex/adapter.rs)
2. 同一 CLI 入口分别断言权限模式成功回推 `PermissionModeChanged`、Codex `codex-vendor-control-requires-new-turn`、跨 vendor 的 `wrong-vendor`、CC 未支持控制的 `cc-vendor-control-not-supported`。已有 adapter 级用例可复用输入。[CC 控制分派](../../../agentdeckd/src/claude_code/adapter.rs) · [现有形状测试](../../../agentdeckd/tests/cc_adapter_shape.rs)
3. 将 daemon 的可选 `diagnosticRef` 保留到 CLI 最终错误 JSON。本次实际 CLI 的原始事件有 `turn-not-active` 及引用，最后一行只剩 code/message。用相同输入比对两处引用和现有退出码，另验诊断不可写时两处均无虚假引用。[错误封装](../../../agentdeck-cli/src/output.rs)
4. 让终端 Ctrl+C 也进入有界关闭流程。macOS 上向单独的 CLI 前台进程组发 SIGINT 模拟终端中断，实际记录停在 AgentItem，缺 SessionClosed 和 footer。本次替身进程自行退出。用同类进程测试分别验证 EOF、坏输入和 SIGINT，断言 daemon 与子进程回收、记录只关闭一次。用户发 TurnCancel 时仍可在同一 session 再开一轮。测试沿用临时数据与替身，无需 vendor token。[传输层](../../../agentdeck-cli/src/transport.rs) · [现有 CLI 集成](../../../agentdeck-cli/tests/session_live.rs)

## #10 · 桌面已接入，按当前基线收口

#3 和 #7 已关闭。Codex 单会话独占子进程的 owner、默认离线 CI 和桌面 typed client 均已落地，桌面已能读历史、新建及续聊。基线 `70fa30e` 的 GitHub Offline CI #159 成功。Codex 桌面真实发送仍待验收。CC stream-json 和 hc 代理的真实回执已归档，当前固定版 Codex 的 daemon 四轮回执仍缺。[#3](https://github.com/Jassy930/AgentDeck/issues/3) · [#7](https://github.com/Jassy930/AgentDeck/issues/7) · [基线 CI](https://github.com/Jassy930/AgentDeck/actions/runs/47981435751) · [桌面客户端](../../../agentdeck-desktop/src/daemon.rs) · [能力矩阵](../../AGENTDECKD_STATUS.md)

**建议验收**　#4、#6 可分别实施，#5 在两项合并后的同一提交执行，#10 最后记录该提交的默认 CI、固定版本真实四轮、唯一 record/footer、可定位的失败引用与能力声明。按原票正式收口还需维护者为 #3/#4/#5/#6/#7 链接证据并确认子项关闭。#8、#9 在 M0 外单独交付。

以上为 `70fa30e` 的评估结果。该次 macOS 替身探针和完整离线门禁通过，CLI selfcheck 报 v11、两个 adapter，协议 schema 与快照一致。

## 真实复验

2026-12-08，#5 在 macOS 27.0（arm64）使用固定版 `codex-cli 0.155.0-alpha.16` 首次通过，耗时 113.72 秒。实跑提交 `0edc721fb933f69ac46db974eda50eb37627eb7e` 基于本地 master `00f6a47`，包含 #4（`4fd8d32`）和 #6（`b664ac9`）。本次在共用的四轮断言中增加了整份记录的计数，要求恰好一个 header 和一个 footer。[四轮断言](../../../agentdeck-cli/tests/support/live.rs)

归档分支随后 rebase 到已包含 #9 的本地 master `41fc638`。该基线仅复验离线门禁。

**运行环境。** 同一 checkout 以 `--locked` 构建 CLI 和 daemon，使用共享 Cargo target 的原生 arm64 构建产物。测试调用的 CLI 为 `/Users/jassy/Documents/glm/AgentDeck/target/aarch64-apple-darwin/debug/agentdeck`。daemon 绑定到同次构建的独立副本。本机默认 Codex 为 `0.174.0`，本次通过绝对路径选用官方固定版。Codex 沿用本机配置与登录，没有额外的 `-c` 覆盖。会话使用 `never/read-only/medium`，`persistApproval=false`，MCP 覆盖列表为空。[官方二进制来源](https://github.com/openai/codex/releases/tag/rust-v0.155.0-alpha.16)

```bash
CARGO_TARGET_DIR=/Users/jassy/Documents/glm/AgentDeck/target \
CARGO_BUILD_TARGET=aarch64-apple-darwin \
TMPDIR=/tmp/ad-m0-PG6pXk/live1 \
AGENTDECK_DAEMON_BIN=/tmp/ad-m0-PG6pXk/bin/agentdeckd \
AGENTDECK_CODEX_BIN=/tmp/ad-m0-PG6pXk/bin/codex-aarch64-apple-darwin \
AGENTDECK_E2E=1 cargo test --locked -p agentdeck-cli --test e2e_codex \
  e2e_codex_live_four_turn_lifecycle -- --nocapture
```

四轮在同一 CLI 连接中运行，共用 sessionId `cli-live-m0`、app-server PID `7119` 和 threadId `01a254c9-f396-73a1-a807-e96ec5c7bd66`。实测 `SessionCapabilities.features` 只有 `streamingMessages`。第三轮在首个流式快照后发出 Ping 和 TurnCancel，收到了成功的 Ping 回复和该轮唯一终态。第四轮在原 thread 上继续。

| 轮次 | assistant streaming 快照 | TurnFinished.outcome | nextState | daemon elapsedMs |
| --- | ---: | --- | --- | ---: |
| turn-1 | 18 | succeeded | ready | 44846 |
| turn-2 | 25 | succeeded | ready | 54586 |
| turn-3 | 5 | canceled | ready | 3822 |
| turn-4 | 29 | succeeded | ready | 8349 |

独立数据目录为 `/tmp/ad-m0-PG6pXk/live1/agentdeck-codex-live-e2e-6696-1796718849627477000-0`。测试输出保存在同机 `/tmp/ad-m0-PG6pXk/live1.log`。

- **记录。** `runs/cli-live-m0.jsonl` 是唯一记录，共 98 行。首行是唯一的 `runHeader`，其后 96 个事件与 CLI 收到的 IPC 事件逐项同序。最后一个事件是唯一的 `SessionClosed(closed)`，末行是唯一的 `runFooter`。
- **诊断。** `diagnostic.log` 的 32 行全部解析成功，均为 info，其中 30 行关联本会话。日志只有一次 spawn 和一次 cleanup。用同一 CLI 执行 `diagnostics report --ref cli-live-m0:29`，唯一命中 `codex_cleanup_completed`，其中 `childWaited`、`processGroupGone`、`stderrPumpJoined` 均为 true。用例也确认 PID 和进程组均已消失。下一条 `cli-live-m0:30` 记录会话关闭。
- **失败引用。** 四轮场景覆盖真实成功和取消。离线 owner 竞态用例验证供应方已失败且 interrupt 被拒时仍返回 `codex-turn-failed`，并用返回的引用查到同一错误码。实际 CLI/daemon 配合替身还验证了写入 20 条后续错误后，`diagnostics report --ref` 仍唯一命中原来的 `turn-not-active`。[owner 用例](../../../agentdeckd/src/codex/session.rs) · [CLI 引用读回](../../../agentdeck-cli/tests/session_live.rs)

**#10 收口状态。** 本地 Codex M0 技术验收已完成。实跑提交通过默认离线门禁、CLI selfcheck（v11、两个 adapter）、协议快照比对、Rust 格式、桌面主题校验和 Swift 测试。9 项 `cli_live_` 替身集成测试通过。真实 failed 模型轮与 Codex 桌面发送仍待单独验收。2026-12-08 核对 GitHub，#3、#7 已关闭，#4、#5、#6 和 #10 仍为 open。正式关闭 #10 还需为子项链接证据并关闭余下三项，以及同提交的 GitHub 默认质量检查通过。[跟踪票及关闭条件](https://github.com/Jassy930/AgentDeck/issues/10) · [daemon 当前状态](../../AGENTDECKD_STATUS.md#当前验收边界)
