//! Herdr 终端的只读视图：侧栏 “Herdr” 分组的行和点开后的主区。
//!
//! 数据来自各台机器 daemon 的 `TerminalList` / `TerminalRead`（daemon 再问该机器上的 hc）；
//! 这里只显示，没有发送、按键、新建或关闭。设计见
//! `docs/plans/2026-12-07-herdr-terminals-readonly-design.md`。

use std::rc::Rc;

use agentdeck_protocol::{AgentKind, TerminalInfo};
use gpui::{
    Context, Hsla, IntoElement, ListState, ParentElement, Pixels, SharedString, Window, div,
    prelude::*, px,
};
use gpui_component::{
    ActiveTheme, InteractiveElementExt, Selectable, StyledExt,
    button::{Button, ButtonVariants},
    h_flex, v_flex,
};

use crate::shell::{Host, Shell, machine_label, meta_chip, placeholder};
use crate::transcript;

/// 主区当前的终端视图。
pub enum TerminalView {
    Loading,
    /// 映射到 agent 历史：结构化记录，刷新时只换块，由 `transcript::render` 对账。
    History {
        blocks: Rc<[transcript::Block]>,
        agent: AgentKind,
        list: ListState,
        read_id: u64,
    },
    /// 映射不到或读历史失败：`hc read` 的屏幕文本。
    Screen(String),
    Failed(String),
}

/// 侧栏搜索：按 where、app 或地址匹配。
pub fn matches(terminal: &TerminalInfo, query: &str) -> bool {
    query.is_empty()
        || [&terminal.title, &terminal.app]
            .into_iter()
            .flatten()
            .chain([&terminal.address])
            .any(|text| text.to_lowercase().contains(query))
}

pub fn title(terminal: &TerminalInfo) -> String {
    terminal
        .title
        .clone()
        .unwrap_or_else(|| terminal.address.clone())
}

/// 状态原词转成侧栏文字；颜色与会话行的“工作中 / 待确认”一致。
pub fn state_label(state: Option<&str>, cx: &gpui::App) -> (SharedString, Hsla) {
    let theme = cx.theme();
    match state {
        Some("working") => ("工作中".into(), theme.success),
        Some("blocked") => ("待确认".into(), theme.warning),
        Some("error") => ("出错".into(), theme.danger),
        Some("done") => ("完成".into(), theme.muted_foreground),
        Some("idle") => ("空闲".into(), theme.muted_foreground),
        Some(other) => (other.to_string().into(), theme.muted_foreground),
        None => ("".into(), theme.muted_foreground),
    }
}

/// 识别不出 agent 的终端用 `>_` 字样占图标位。
fn icon(kind: Option<AgentKind>, cx: &gpui::App) -> gpui::AnyElement {
    match kind {
        Some(kind) => crate::sidebar::agent_icon(kind, false).into_any_element(),
        None => div()
            .size(px(16.))
            .flex_shrink_0()
            .flex()
            .items_center()
            .justify_center()
            .rounded_sm()
            .bg(cx.theme().muted)
            .text_color(cx.theme().muted_foreground)
            .font_family("Menlo")
            .text_size(px(8.))
            .child(">_")
            .into_any_element(),
    }
}

/// 侧栏一行：图标、where、机器标签（远端）、状态。
pub fn sidebar_row(
    host: Host,
    terminal: TerminalInfo,
    selected: bool,
    width: Pixels,
    window: &Window,
    cx: &mut Context<Shell>,
) -> impl IntoElement + use<> {
    let machine = machine_label(&host);
    let (state, color) = state_label(terminal.state.as_deref(), cx);
    let id: SharedString = format!("herdr-{machine}-{}", terminal.address).into();
    let host_badge = host.clone();
    let mut title_width = width - px(3. + 16. + 36.) - window.rem_size() * 4.5;
    if host_badge.is_some() {
        title_width -= px(40.) + window.rem_size() * 0.5;
    }
    let tooltip = format!(
        "{} · {} · {}{}",
        terminal.app.as_deref().unwrap_or("?"),
        terminal.address,
        machine,
        terminal
            .cwd
            .as_ref()
            .map(|cwd| format!(" · {}", cwd.display()))
            .unwrap_or_default(),
    );
    let address = terminal.address.clone();
    Button::new(id)
        .ghost()
        .selected(selected)
        .tab_stop(false)
        .w_full()
        .justify_start()
        .child(icon(terminal.agent_kind, cx))
        .child(
            div()
                .w(title_width)
                .when(selected, |title| title.font_medium())
                .whitespace_normal()
                .line_clamp(1)
                .text_ellipsis()
                .child(title(&terminal)),
        )
        .when_some(host_badge, |button, host| {
            button.child(
                div()
                    .w(px(40.))
                    .flex_shrink_0()
                    .whitespace_normal()
                    .line_clamp(1)
                    .text_ellipsis()
                    .text_right()
                    .text_xs()
                    .text_color(cx.theme().muted_foreground)
                    .child(host),
            )
        })
        .child(
            div()
                .w(px(36.))
                .flex_shrink_0()
                .whitespace_nowrap()
                .text_right()
                .text_xs()
                .text_color(color)
                .child(state),
        )
        .tooltip(tooltip)
        .on_click(cx.listener(move |shell, _, _, cx| {
            shell.open_terminal(host.clone(), address.clone(), cx);
        }))
}

/// 主区：标题栏（where + app/状态/机器标签）、只读内容、底部只读说明。
pub fn render_page(
    host: &Host,
    terminal: Option<&TerminalInfo>,
    address: &str,
    view: &TerminalView,
    window: &mut Window,
    cx: &mut Context<Shell>,
) -> impl IntoElement + use<> {
    let (state, color) = state_label(terminal.and_then(|t| t.state.as_deref()), cx);
    let blocked_kind = terminal
        .filter(|t| t.state.as_deref() == Some("blocked"))
        .and_then(|t| t.kind.clone());
    let body = match view {
        TerminalView::Loading => placeholder("正在读取终端…", cx).into_any_element(),
        TerminalView::Failed(message) => placeholder(message, cx).into_any_element(),
        TerminalView::History { blocks, .. } if blocks.is_empty() => {
            placeholder("这个会话还没有可显示的记录", cx).into_any_element()
        }
        TerminalView::History {
            blocks,
            agent,
            list,
            read_id,
        } => transcript::render(blocks.clone(), *agent, list.clone(), *read_id, window, cx)
            .into_any_element(),
        TerminalView::Screen(text) => div()
            .id("herdr-screen")
            .flex_1()
            .min_h(px(0.))
            .overflow_y_scroll()
            .px_5()
            .py_4()
            .font_family("Menlo")
            .text_xs()
            .children(text.lines().map(|line| {
                // 空行也要占一行高。
                div()
                    .whitespace_nowrap()
                    .overflow_hidden()
                    .child(if line.is_empty() { " " } else { line }.to_string())
            }))
            .into_any_element(),
    };
    let notice = match view {
        TerminalView::History { .. } => "只读 · 结构化记录来自 agent 历史，状态变化时刷新",
        _ => "只读 · 屏幕文本来自 herdr-core，每 3 秒刷新",
    };

    v_flex()
        .flex_1()
        .h_full()
        .overflow_hidden()
        .child(
            h_flex()
                .id("terminal-titlebar")
                .w_full()
                .h(px(52.))
                .flex_shrink_0()
                .px_5()
                .gap_3()
                .items_center()
                .justify_between()
                .border_b_1()
                .border_color(cx.theme().border)
                .on_double_click(|_, window: &mut Window, _| window.titlebar_double_click())
                .child(
                    div()
                        .flex_1()
                        .min_w(px(0.))
                        .whitespace_normal()
                        .line_clamp(1)
                        .text_ellipsis()
                        .text_sm()
                        .font_semibold()
                        .child(terminal.map_or_else(|| address.to_string(), title)),
                )
                .child(
                    h_flex()
                        .flex_shrink()
                        .min_w(px(0.))
                        .max_w(px(420.))
                        .gap_1p5()
                        .child(
                            meta_chip(cx)
                                .flex_shrink_0()
                                .child(icon(terminal.and_then(|t| t.agent_kind), cx))
                                .child(
                                    terminal
                                        .and_then(|t| t.app.clone())
                                        .unwrap_or_else(|| "已结束".into()),
                                ),
                        )
                        .when(!state.is_empty(), |chips| {
                            chips.child(meta_chip(cx).flex_shrink_0().text_color(color).child(
                                match blocked_kind {
                                    Some(kind) => format!("{state} · {kind}"),
                                    None => state.to_string(),
                                },
                            ))
                        })
                        .child(
                            meta_chip(cx).min_w(px(0.)).child(
                                div()
                                    .min_w(px(0.))
                                    .truncate()
                                    .child(format!("{} · {address}", machine_label(host))),
                            ),
                        ),
                ),
        )
        .child(body)
        .child(
            h_flex()
                .flex_shrink_0()
                .justify_center()
                .py_2()
                .border_t_1()
                .border_color(cx.theme().border)
                .text_xs()
                .text_color(cx.theme().muted_foreground)
                .child(notice),
        )
}

#[cfg(test)]
mod tests {
    use super::matches;
    use agentdeck_protocol::TerminalInfo;

    #[test]
    fn search_matches_where_app_or_address() {
        let terminal = TerminalInfo {
            address: "t5".into(),
            title: Some("AgentDeck / Leader".into()),
            app: Some("claude-code".into()),
            state: Some("done".into()),
            kind: None,
            cwd: None,
            agent_kind: None,
            thread_id: None,
        };
        assert!(matches(&terminal, ""));
        assert!(matches(&terminal, "leader"));
        assert!(matches(&terminal, "claude"));
        assert!(matches(&terminal, "t5"));
        assert!(!matches(&terminal, "codex"));
    }
}
