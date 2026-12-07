//! 机器管理页：连接远端 agentdeckd，逐台查看连接状态、各 agent 的读取状态与错误。
//!
//! 错误和兼容性警告在这里完整展开；侧栏只保留入口与失败摘要。

use gpui::{Context, IntoElement, ParentElement, SharedString, div, prelude::*, px};
use gpui_component::{
    ActiveTheme, Disableable, Icon, Sizable, StyledExt,
    button::{Button, ButtonVariants},
    h_flex,
    input::Input,
    tooltip::Tooltip,
    v_flex,
};

use crate::hc_install::{MIN_VERSION, Operation as HcOperation, Status as HcStatus};
use crate::remotes;
use crate::shell::{AgentHistory, AgentOperation, Machine, Shell, agent_label, machine_label};
use crate::sidebar;
use crate::versions;
use std::cmp::Ordering;

/// 内容列宽度上限，宽窗口下保持居中可读。
const CONTENT_WIDTH: f32 = 720.;

pub fn render(shell: &Shell, cx: &mut Context<Shell>) -> impl IntoElement + use<> {
    let cards: Vec<_> = shell
        .machines
        .iter()
        .map(|machine| machine_card(shell, machine, cx))
        .collect();

    v_flex()
        .flex_1()
        .h_full()
        .child(sidebar::titlebar_area("machines-titlebar"))
        .child(
            div()
                .id("machines-page")
                .flex_1()
                // flex item 需要 min_h(0) 才会真正滚动。
                .min_h(px(0.))
                .overflow_y_scroll()
                .px_10()
                .pb_10()
                .child(
                    v_flex()
                        .w_full()
                        .max_w(px(CONTENT_WIDTH))
                        .mx_auto()
                        .gap_6()
                        .child(
                            v_flex()
                                .gap_2()
                                .child(
                                    h_flex()
                                        .gap_3()
                                        .items_center()
                                        .child(
                                            div()
                                                .text_size(px(32.))
                                                .line_height(px(40.))
                                                .font_semibold()
                                                .child("机器"),
                                        )
                                        .child(
                                            div()
                                                .px_2()
                                                .py_0p5()
                                                .rounded_full()
                                                .bg(cx.theme().primary.opacity(0.1))
                                                .text_xs()
                                                .font_medium()
                                                .text_color(cx.theme().primary)
                                                .child(format!("{} 台", shell.machines.len())),
                                        ),
                                )
                                .child(
                                    div()
                                        .text_sm()
                                        .text_color(cx.theme().muted_foreground)
                                        .child("本机与经 ssh 连接的远端 agentdeckd。点击 agent 只看它的会话，再点取消。"),
                                ),
                        )
                        .child(remote_form(shell, cx))
                        .child(v_flex().gap_3().children(cards)),
                ),
        )
}

/// 连接远端：ssh 目标输入框，回车或点"连接"；下方可展开 ssh config 里可快速添加的主机。
fn remote_form(shell: &Shell, cx: &mut Context<Shell>) -> impl IntoElement + use<> {
    // ssh config 里尚未连接的主机，一键添加。
    let quick: Vec<_> = shell
        .ssh_hosts
        .iter()
        .filter(|host| !shell.is_connected(host))
        .map(|host| {
            let target = host.clone();
            let tip: SharedString = format!("连接 {host}").into();
            h_flex()
                .id(SharedString::from(format!("quick-add-{host}")))
                .min_w(px(0.))
                .gap_1p5()
                .px_2p5()
                .py_1()
                .items_center()
                .rounded_md()
                .border_1()
                .border_dashed()
                .border_color(cx.theme().border)
                .text_sm()
                .text_color(cx.theme().muted_foreground)
                .cursor_pointer()
                .hover(|style| {
                    style
                        .bg(cx.theme().accent)
                        .border_color(cx.theme().ring)
                        .text_color(cx.theme().foreground)
                })
                .tooltip(move |window, cx| Tooltip::new(tip.clone()).build(window, cx))
                .on_click(
                    cx.listener(move |shell, _, _, cx| shell.connect_host(target.clone(), cx)),
                )
                .child(
                    Icon::empty()
                        .path(crate::PLUS_ICON)
                        .xsmall()
                        .flex_shrink_0(),
                )
                .child(div().flex_1().min_w(px(0.)).truncate().child(host.clone()))
        })
        .collect();

    v_flex()
        .gap_1()
        .child(
            h_flex()
                .gap_2()
                .child(
                    Input::new(&shell.remote_input)
                        .small()
                        .prefix(
                            Icon::empty()
                                .path(crate::SERVER_ICON)
                                .xsmall()
                                .text_color(cx.theme().muted_foreground),
                        )
                        .flex_1(),
                )
                .child(
                    Button::new("connect-remote")
                        .primary()
                        .small()
                        .icon(Icon::empty().path(crate::PLUS_ICON))
                        .label("连接")
                        .on_click(cx.listener(|shell, _, _, cx| shell.connect_remote(cx))),
                ),
        )
        .when(!quick.is_empty(), |form| {
            // 默认折叠成一行，展开后才占位置。
            let open = shell.quick_add_open;
            form.child(
                h_flex()
                    .id("quick-add-toggle")
                    .pt_1()
                    .gap_1()
                    .items_center()
                    .text_xs()
                    .text_color(cx.theme().muted_foreground)
                    .cursor_pointer()
                    .hover(|style| style.text_color(cx.theme().foreground))
                    .on_click(cx.listener(|shell, _, _, cx| shell.toggle_quick_add(cx)))
                    .child(Icon::empty().xsmall().path(if open {
                        crate::CHEVRON_DOWN_ICON
                    } else {
                        crate::CHEVRON_RIGHT_ICON
                    }))
                    .child(format!("从 ssh config 快速添加（{} 台）", quick.len())),
            )
            // flex_wrap 在此布局下只按一行算高度，会压到下方卡片；固定列数的 grid 高度可靠。
            .when(open, |form| {
                form.child(div().pt_1().grid().grid_cols(4).gap_2().children(quick))
            })
        })
        .when_some(shell.remote_error.clone(), |form, error| {
            form.child(
                div()
                    .text_xs()
                    .whitespace_normal()
                    .text_color(cx.theme().danger)
                    .child(error),
            )
        })
}

/// 一台机器：状态圆点、名称、状态、重试 / 断开，完整错误，以及各 agent 行。
fn machine_card(
    shell: &Shell,
    machine: &Machine,
    cx: &mut Context<Shell>,
) -> impl IntoElement + use<> {
    let filter = shell.agent_filter.as_ref();
    let id = machine.id;
    let label = machine_label(&machine.host);
    let (status, dot) = if machine.installing {
        ("安装／升级 agentdeckd 中…", cx.theme().muted_foreground)
    } else if machine.connecting {
        ("连接中…", cx.theme().muted_foreground)
    } else if machine.daemon_missing() {
        ("未安装 agentdeckd", cx.theme().danger)
    } else if machine.error.is_some() {
        ("连接失败", cx.theme().danger)
    } else {
        ("已连接", cx.theme().success)
    };
    let (install, daemon_hint) = daemon_install_offer(machine);

    let header = h_flex()
        .gap_2()
        .items_center()
        .child(
            div()
                .min_w(px(0.))
                .text_ellipsis()
                .text_base()
                .font_semibold()
                .child(label.clone()),
        )
        .child(
            h_flex()
                .flex_1()
                .gap_2()
                .items_center()
                .child(
                    // 状态胶囊：圆点外加一圈同色光晕，颜色即状态。
                    h_flex()
                        .gap_1p5()
                        .items_center()
                        .px_2()
                        .py_0p5()
                        .rounded_full()
                        .bg(dot.opacity(0.1))
                        .text_xs()
                        .text_color(dot)
                        .child(
                            div()
                                .size(px(10.))
                                .flex()
                                .items_center()
                                .justify_center()
                                .rounded_full()
                                .bg(dot.opacity(0.25))
                                .child(div().size(px(6.)).rounded_full().bg(dot)),
                        )
                        .child(status),
                )
                .when_some(machine.daemon_version.as_deref(), |line, version| {
                    line.child(
                        div()
                            .text_xs()
                            .font_family("Menlo")
                            .text_color(cx.theme().muted_foreground)
                            .child(format!("agentdeckd {}", short_version(version))),
                    )
                }),
        )
        .child(
            Button::new(SharedString::from(format!("check-daemon-{label}")))
                .ghost()
                .xsmall()
                .label(if machine.daemon_checking {
                    "检查中…"
                } else {
                    "检查更新"
                })
                .disabled(machine.maintenance_busy() || machine.error.is_some())
                .tooltip(format!(
                    "检查当前运行的 agentdeckd 是否匹配桌面配套版本 v{}",
                    remotes::DAEMON_VERSION
                ))
                .on_click(cx.listener(move |shell, _, _, cx| shell.load_daemon_version(id, cx))),
        )
        .when_some(install, |header, label_text| {
            header.child(
                // 安装／升级是这张卡片唯一的主操作，用描边按钮和纯文字操作区分主次。
                Button::new(SharedString::from(format!("install-daemon-{label}")))
                    .outline()
                    .xsmall()
                    .label(if machine.installing {
                        "进行中…".to_string()
                    } else if label_text == "升级 agentdeckd" {
                        format!("升级到 v{}", remotes::DAEMON_VERSION)
                    } else {
                        label_text.to_string()
                    })
                    .disabled(machine.maintenance_busy())
                    .tooltip(format!(
                        "下载与桌面端同版本的预编译 agentdeckd v{}，装到该机器的 ~/.local/bin",
                        remotes::DAEMON_VERSION
                    ))
                    .on_click(cx.listener(move |shell, _, _, cx| shell.install_daemon(id, cx))),
            )
        })
        .when(
            machine.error.is_some() && !machine.installing_software(),
            |header| {
                header.child(
                    Button::new(SharedString::from(format!("retry-machine-{label}")))
                        .ghost()
                        .xsmall()
                        .label("重试")
                        .on_click(cx.listener(move |shell, _, _, cx| shell.retry_machine(id, cx))),
                )
            },
        )
        .when(machine.host.is_some(), |header| {
            header.child(
                Button::new(SharedString::from(format!("remove-machine-{label}")))
                    .ghost()
                    .xsmall()
                    .label("断开")
                    .disabled(machine.installing_software())
                    .when(machine.installing_software(), |button| {
                        button.tooltip("请等待安装完成后再断开")
                    })
                    .on_click(cx.listener(move |shell, _, _, cx| shell.remove_machine(id, cx))),
            )
        });

    let agents: Vec<_> = machine
        .agents
        .iter()
        .map(|agent| {
            let filtered =
                filter.is_some_and(|(host, kind)| *host == machine.host && *kind == agent.kind);
            let hint = version_hint(agent, shell.latest_version(agent.kind), cx);
            let armed = agent.next_operation().is_some_and(|operation| {
                shell.update_armed == Some((machine.id, agent.kind, operation))
            });
            agent_row(machine, agent, filtered, hint, armed, cx)
        })
        .collect();

    v_flex()
        .gap_3()
        .p_5()
        .rounded(px(14.))
        .bg(gpui::linear_gradient(
            180.,
            gpui::linear_color_stop(cx.theme().secondary, 0.),
            gpui::linear_color_stop(cx.theme().muted, 1.),
        ))
        .border_1()
        .border_color(cx.theme().border)
        .shadow_md()
        .child(header)
        .child(hc_row(machine, cx))
        .when_some(daemon_hint, |card, hint| {
            card.child(
                div()
                    .text_xs()
                    .text_color(cx.theme().muted_foreground)
                    .child(hint),
            )
        })
        .when_some(machine.daemon_check_error.clone(), |card, error| {
            card.child(
                div()
                    .text_xs()
                    .whitespace_normal()
                    .text_color(cx.theme().danger)
                    .child(format!("版本检查失败：{error}")),
            )
        })
        .when_some(machine.error.clone(), |card, error| {
            let error = if machine.daemon_missing() {
                "目标机的 login PATH 与 ~/.local/bin 里都找不到 agentdeckd，可点「安装」装上预编译二进制。".to_string()
            } else {
                error
            };
            card.child(
                div()
                    .text_xs()
                    .whitespace_normal()
                    .text_color(cx.theme().danger)
                    .child(error),
            )
        })
        .when_some(machine.install_result.clone(), |card, result| {
            let (text, color) = match result {
                Ok(version) => (format!("安装／升级完成：{version}"), cx.theme().muted_foreground),
                Err(error) => (format!("安装／升级失败：{error}"), cx.theme().danger),
            };
            card.child(
                div()
                    .text_xs()
                    .whitespace_normal()
                    .text_color(color)
                    .child(text),
            )
        })
        .child(
            v_flex()
                .gap_1()
                .pt_2()
                .border_t_1()
                .border_color(cx.theme().border)
                .children(agents),
        )
}

fn hc_row(machine: &Machine, cx: &mut Context<Shell>) -> impl IntoElement + use<> {
    let id = machine.id;
    let remote = machine.host.is_some();
    let mut action = remote.then_some("安装 hc 并加入 hc 网络");
    let mut detail = None;
    let status = match &machine.hc_status {
        Some(Ok(HcStatus::Local(Some(hc)))) => {
            detail = Some(hc.path.display().to_string());
            if hc.version < MIN_VERSION {
                if let Some(hint) = hc.update_hint {
                    detail = Some(format!("{} · {hint}", hc.path.display()));
                } else {
                    action = Some("升级 hc");
                }
            }
            format!("本机已安装 hc {}", hc.version)
        }
        Some(Ok(HcStatus::Local(None))) => {
            action = Some("安装 hc");
            "本机未安装 hc".into()
        }
        Some(Ok(HcStatus::Remote(Some(link)))) => match &link.version {
            Some(v) => format!("已连接的远端 core {v}（{}）", link.name),
            None => format!("远端 core 未连接（{} · {}）", link.name, link.state),
        },
        Some(Ok(HcStatus::Remote(None))) => "远端 core 尚未加入 hc 网络".into(),
        Some(Err(error)) => {
            detail = Some(error.clone());
            "hc 操作失败".into()
        }
        None => "herdr-core".into(),
    };
    let busy = machine.hc_operation.is_some();
    v_flex().gap_1().child(
        h_flex().gap_2().items_center()
            .child(div().flex_1().text_sm().child(match machine.hc_operation {
                Some(HcOperation::Check) => "正在检测 hc…".into(),
                Some(HcOperation::Install) if remote => "正在安装并连接远端 hc…".into(),
                Some(HcOperation::Install) => "正在安装或升级本机 hc…".into(),
                None => status,
            }))
            .child(Button::new(("check-hc", id)).ghost().xsmall().label("刷新")
                .disabled(busy).on_click(cx.listener(move |s, _, _, cx| s.hc_operation(id, HcOperation::Check, cx))))
            .when_some(action, |row, label| row.child(
                Button::new(("install-hc", id)).outline().xsmall().label(label)
                    .disabled(busy || machine.maintenance_busy())
                    .tooltip(if remote { "登记到当前 hc 网络，允许通过该账户访问远端终端和文件，掉线后自动重连" }
                             else { "使用当前账户安装或升级到 hc 0.1.23" })
                    .on_click(cx.listener(move |s, _, _, cx| s.hc_operation(id, HcOperation::Install, cx)))
            ))
    ).when_some(detail, |row, text| row.child(div().text_xs().whitespace_normal()
        .text_color(if matches!(machine.hc_status, Some(Err(_))) { cx.theme().danger } else { cx.theme().muted_foreground })
        .child(text)))
}

fn daemon_install_offer(machine: &Machine) -> (Option<&'static str>, Option<String>) {
    if machine.connecting || machine.daemon_checking {
        return (None, None);
    }
    if machine.host.is_none() {
        let hint = machine.daemon_version.as_deref().map(|version| {
            format!(
                "{}；本机 agentdeckd 随 AgentDeck 桌面应用一起更新",
                daemon_version_offer(version, machine.daemon_protocol).1
            )
        });
        return (None, hint);
    }
    if machine.daemon_missing() {
        return (Some("安装"), None);
    }
    match machine.daemon_version.as_deref() {
        Some(version) => {
            let (action, hint) = daemon_version_offer(version, machine.daemon_protocol);
            (action, Some(hint))
        }
        None => (None, None),
    }
}

fn daemon_version_offer(version: &str, protocol: Option<u64>) -> (Option<&'static str>, String) {
    let target = remotes::DAEMON_VERSION;
    match versions::extract(version).map(|version| versions::compare(version, target)) {
        Some(Ordering::Less) => (
            Some("升级 agentdeckd"),
            format!("可升级到桌面配套版本 v{target}"),
        ),
        Some(Ordering::Greater) => (
            None,
            "daemon 版本高于桌面配套版本，请先更新 AgentDeck 桌面应用".into(),
        ),
        Some(Ordering::Equal)
            if protocol == Some(u64::from(agentdeck_protocol::PROTOCOL_VERSION)) =>
        {
            (None, format!("已是桌面配套版本 v{target}"))
        }
        _ => (
            Some("重装 agentdeckd"),
            format!("版本未知或协议不兼容，可重装桌面配套版本 v{target}"),
        ),
    }
}

/// agent 一行：图标、名称、完整状态、警告与错误；点击只看该机器上该 agent 的会话。
fn agent_row(
    machine: &Machine,
    agent: &AgentHistory,
    filtered: bool,
    hint: Option<(String, gpui::Hsla)>,
    armed: bool,
    cx: &mut Context<Shell>,
) -> impl IntoElement + use<> {
    let kind = agent.kind;
    let (id, host) = (machine.id, machine.host.clone());
    let key = format!("{}-{}", machine_label(&host), kind.as_str());
    let status = match agent.list_hint() {
        Some(hint) => format!("{} · {hint}", agent.status()),
        None => agent.status(),
    };
    let error: Option<SharedString> = agent.error().map(|error| error.to_string().into());
    let failed = error.is_some();

    // 重试放在可点击行之外，避免同时触发筛选。
    let row = h_flex()
        .id(SharedString::from(format!("agent-{key}")))
        .flex_1()
        .min_w(px(0.))
        .px_3()
        .py_2()
        .gap_3()
        .items_start()
        .rounded_md()
        .border_1()
        .border_color(if filtered {
            cx.theme().ring
        } else {
            gpui::transparent_black()
        })
        .cursor_pointer()
        .when(filtered, |row| row.bg(cx.theme().accent))
        .hover(|style| style.bg(cx.theme().accent))
        .on_click(
            cx.listener(move |shell, _, _, cx| shell.toggle_agent_filter(host.clone(), kind, cx)),
        )
        .child(div().pt_0p5().child(sidebar::agent_icon(kind, false)))
        .child(
            v_flex()
                .flex_1()
                .min_w(px(0.))
                .gap_0p5()
                .child(
                    h_flex()
                        .gap_2()
                        .items_baseline()
                        .child(div().text_sm().child(agent_label(kind)))
                        .when_some(agent.version.as_deref().map(short_version), |line, v| {
                            line.child(
                                div()
                                    .text_xs()
                                    .text_color(cx.theme().muted_foreground)
                                    .child(v),
                            )
                        })
                        .when_some(hint, |line, (text, color)| {
                            line.child(div().text_xs().text_color(color).child(text))
                        })
                        .when(!agent.warnings.is_empty(), |line| {
                            line.child(compat_badge(&key, agent))
                        }),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(cx.theme().muted_foreground)
                        .child(if filtered {
                            format!("{status} · 已筛选")
                        } else {
                            status
                        }),
                )
                .when_some(
                    agent.operation_result.clone(),
                    |details, (operation, result)| {
                        let (text, color) = match result {
                            Ok(output) => (
                                operation_success(operation, &output),
                                cx.theme().muted_foreground,
                            ),
                            Err(error) => (
                                format!("{}失败：{error}", operation.label()),
                                cx.theme().danger,
                            ),
                        };
                        details.child(
                            div()
                                .text_xs()
                                .whitespace_normal()
                                .text_color(color)
                                .child(text),
                        )
                    },
                )
                .when_some(error, |details, error| {
                    details.child(
                        div()
                            .text_xs()
                            .whitespace_normal()
                            .text_color(cx.theme().danger)
                            .child(error),
                    )
                }),
        );

    let operation = agent.operation.or_else(|| agent.next_operation());
    let busy = agent.operation.is_some();
    let label = operation.map(AgentOperation::label).unwrap_or("查询中…");
    h_flex()
        .gap_1()
        .items_center()
        .child(row)
        .child(
            Button::new(SharedString::from(format!("update-{key}")))
                .ghost()
                .xsmall()
                .label(if busy {
                    format!("{label}中…")
                } else if armed {
                    format!("确认{label}")
                } else {
                    label.to_string()
                })
                .disabled(busy || operation.is_none() || !machine.can_update_agents())
                .when(armed, |button| button.text_color(cx.theme().success))
                .tooltip(if !machine.can_update_agents() {
                    if machine.daemon_checking {
                        "正在检查 daemon 版本，请稍候".to_string()
                    } else if machine.installing_software() {
                        "这台机器正在安装软件，请稍候".to_string()
                    } else if machine.daemon_version.is_none() {
                        "正在确认 daemon 协议".to_string()
                    } else {
                        "请先更新或重装 agentdeckd，再安装或更新 CLI".to_string()
                    }
                } else if operation.is_none() {
                    "正在查询 CLI 版本".to_string()
                } else if armed {
                    format!("再点一次确认{label}")
                } else if operation == Some(AgentOperation::Install) {
                    format!(
                        "尚未探测到可用版本，按官方推荐方式安装 {}；已有安装将由官方安装器处理",
                        agent_label(kind)
                    )
                } else {
                    format!("在该机器上运行 {} 自带的更新命令", agent_label(kind))
                })
                .on_hover({
                    let shell = cx.entity().downgrade();
                    move |hovered, _, cx| {
                        if !hovered {
                            shell
                                .update(cx, |shell, cx| shell.disarm_update(id, kind, cx))
                                .ok();
                        }
                    }
                })
                .on_click(cx.listener(move |shell, _, _, cx| shell.click_update(id, kind, cx))),
        )
        .when(failed, |row| {
            row.child(
                Button::new(SharedString::from(format!("retry-{key}")))
                    .ghost()
                    .xsmall()
                    .label("重试")
                    .on_click(cx.listener(move |shell, _, _, cx| shell.retry_agent(id, kind, cx))),
            )
        })
}

/// 兼容性警告收成「图标 + 兼容性」，完整内容放在悬停提示里。
fn compat_badge(key: &str, agent: &AgentHistory) -> impl IntoElement + use<> {
    let messages: Vec<String> = agent.warnings.iter().map(|w| w.message.clone()).collect();
    h_flex()
        .id(SharedString::from(format!("compat-{key}")))
        .gap_1()
        .items_center()
        .text_xs()
        .text_color(crate::theme_tokens::WARN)
        .child(Icon::empty().xsmall().path(crate::ALERT_ICON))
        .child("兼容性")
        .tooltip(move |window, cx| {
            let messages = messages.clone();
            Tooltip::element(move |_, _| {
                v_flex()
                    .max_w(px(420.))
                    .gap_1()
                    .whitespace_normal()
                    .child(div().font_semibold().child("兼容性警告"))
                    .children(messages.iter().map(|message| div().child(message.clone())))
            })
            .build(window, cx)
        })
}

/// "2.1.191 (Claude Code)" / "codex-cli 0.156.1" → "v…"；探测或查询失败（"… unknown"）→ "拿不到版本号"。
fn short_version(raw: &str) -> String {
    if raw.ends_with("unknown") {
        return "拿不到版本号".into();
    }
    versions::extract(raw).map_or_else(|| raw.into(), |v| format!("v{v}"))
}

/// 与 npm 最新版比较后的提示；安装版本未知或比最新还新（预览通道等）时不下结论。
fn version_hint(
    agent: &AgentHistory,
    latest: Option<&Result<String, String>>,
    cx: &Context<Shell>,
) -> Option<(String, gpui::Hsla)> {
    let installed = versions::extract(agent.version.as_deref()?)?;
    match latest? {
        Err(_) => Some(("无法获取最新版本".into(), cx.theme().muted_foreground)),
        Ok(latest) => match versions::compare(installed, latest) {
            Ordering::Less => Some((
                format!("可更新到 v{latest}"),
                crate::theme_tokens::WARN.into(),
            )),
            Ordering::Equal => Some(("已是最新".into(), cx.theme().success)),
            Ordering::Greater => None,
        },
    }
}

fn operation_success(operation: AgentOperation, output: &str) -> String {
    if operation == AgentOperation::Install {
        format!(
            "安装命令已完成：{}；如未登录，请在该机器的官方 CLI 中完成登录",
            last_line(output)
        )
    } else {
        format!("更新完成：{}", last_line(output))
    }
}

/// 命令的输出可能多行，只取最后一行非空内容作摘要。
fn last_line(output: &str) -> &str {
    output
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("无输出")
}

#[cfg(test)]
mod tests {
    #[test]
    fn daemon_upgrade_compares_versions_before_protocol_and_never_downgrades() {
        use super::{daemon_version_offer, remotes};
        let current_protocol = Some(u64::from(agentdeck_protocol::PROTOCOL_VERSION));
        let (action, hint) = daemon_version_offer("0.0.1", Some(6));
        assert_eq!(action, Some("升级 agentdeckd"));
        assert!(hint.contains(remotes::DAEMON_VERSION));
        let (action, hint) = daemon_version_offer(remotes::DAEMON_VERSION, current_protocol);
        assert_eq!(action, None);
        assert!(hint.starts_with("已是桌面配套版本"));
        assert_eq!(
            daemon_version_offer(remotes::DAEMON_VERSION, Some(0)).0,
            Some("重装 agentdeckd")
        );
        assert_eq!(
            daemon_version_offer("unknown", current_protocol).0,
            Some("重装 agentdeckd")
        );
        assert_eq!(daemon_version_offer("999.0.0", Some(999)).0, None);
    }

    #[test]
    fn install_result_preserves_action_and_explains_login() {
        let output = "downloading\n  installed v1.0\n\n";
        assert_eq!(
            super::operation_success(super::AgentOperation::Install, output),
            "安装命令已完成：installed v1.0；如未登录，请在该机器的官方 CLI 中完成登录"
        );
        assert_eq!(
            super::operation_success(super::AgentOperation::Update, output),
            "更新完成：installed v1.0"
        );
    }

    #[test]
    fn short_version_drops_product_suffix() {
        assert_eq!(super::short_version("2.1.191 (Claude Code)"), "v2.1.191");
        assert_eq!(super::short_version("codex-cli 0.156.1"), "v0.156.1");
        assert_eq!(super::short_version("codex unknown"), "拿不到版本号");
        assert_eq!(super::short_version("unknown"), "拿不到版本号");
    }
}
