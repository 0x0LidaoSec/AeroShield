use yew::prelude::*;
use crate::components::app::ActiveView;

#[derive(Properties, PartialEq)]
pub struct SidebarProps {
    pub active_view: ActiveView,
    pub on_nav: Callback<ActiveView>,
    pub reports_count: usize,
    pub targets_count: usize,
}

#[function_component(Sidebar)]
pub fn sidebar(props: &SidebarProps) -> Html {
    let items = vec![
        (ActiveView::Dashboard, "📊", "Dashboard"),
        (ActiveView::Targets, "🎯", "Cibles"),
        (ActiveView::Scan, "🔍", "Scanner"),
        (ActiveView::Reports, "📋", "Rapports"),
    ];

    html! {
        <nav class="sidebar">
            <div class="sidebar__menu">
                { for items.iter().map(|(view, icon, label)| {
                    let view_clone = view.clone();
                    let on_nav = props.on_nav.clone();
                    let is_active = *view == props.active_view;
                    let class = if is_active {
                        "sidebar__item sidebar__item--active"
                    } else {
                        "sidebar__item"
                    };
                    let count = match view {
                        ActiveView::Targets => Some(props.targets_count),
                        ActiveView::Reports => Some(props.reports_count),
                        _ => None,
                    };
                    html! {
                        <button
                            class={class}
                            onclick={Callback::from(move |_| on_nav.emit(view_clone.clone()))}
                        >
                            <span class="sidebar__icon">{icon}</span>
                            <span class="sidebar__label">{label}</span>
                            if let Some(c) = count {
                                if c > 0 {
                                    <span class="sidebar__badge">{c}</span>
                                }
                            }
                        </button>
                    }
                })}
            </div>

            <div class="sidebar__footer">
                <div class="sidebar__version">{"v1.0.0 🦀"}</div>
                <div class="sidebar__version-sub">{"UNDERTAKER — CNISAI/AVSEC"}</div>
            </div>
        </nav>
    }
}
