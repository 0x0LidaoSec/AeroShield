use yew::prelude::*;
use yew_hooks::prelude::*;

use crate::api;
use crate::components::{
    header::Header,
    sidebar::Sidebar,
    dashboard::Dashboard,
    targets::TargetList,
    scan_panel::ScanPanel,
    report_detail::ReportDetail,
};
use crate::models::{ScanResult, Target};

#[derive(Clone, PartialEq)]
pub enum ActiveView {
    Dashboard,
    Targets,
    Scan,
    Reports,
}

#[function_component(AeroShieldApp)]
pub fn aeroshield_app() -> Html {
    let active_view = use_state(|| ActiveView::Dashboard);
    let targets: UseStateHandle<Vec<Target>> = use_state(Vec::new);
    let reports: UseStateHandle<Vec<ScanResult>> = use_state(Vec::new);
    let selected_report: UseStateHandle<Option<ScanResult>> = use_state(|| None);
    let is_scanning = use_state(|| false);
    let backend_status = use_state(|| "checking...".to_string());
    let error_msg: UseStateHandle<Option<String>> = use_state(|| None);

    // Load targets on mount
    {
        let targets = targets.clone();
        let backend_status = backend_status.clone();
        use_effect_once(move || {
            wasm_bindgen_futures::spawn_local(async move {
                // Health check
                match api::fetch_health().await {
                    Ok(h) => {
                        let status = h["status"].as_str().unwrap_or("ok").to_string();
                        backend_status.set(status);
                    }
                    Err(_) => backend_status.set("offline".to_string()),
                }
                // Load targets
                if let Ok(t) = api::fetch_targets().await {
                    targets.set(t);
                }
            });
            || ()
        });
    }

    // Load reports when switching to reports view
    {
        let reports = reports.clone();
        let active_view_val = (*active_view).clone();
        use_effect_with(active_view_val, move |view| {
            if *view == ActiveView::Reports {
                wasm_bindgen_futures::spawn_local(async move {
                    if let Ok(r) = api::fetch_reports().await {
                        reports.set(r);
                    }
                });
            }
            || ()
        });
    }

    let on_nav = {
        let active_view = active_view.clone();
        Callback::from(move |view: ActiveView| {
            active_view.set(view);
        })
    };

    let on_scan = {
        let is_scanning = is_scanning.clone();
        let reports = reports.clone();
        let active_view = active_view.clone();
        let selected_report = selected_report.clone();
        let error_msg = error_msg.clone();
        Callback::from(move |(target_ip, scan_type): (String, String)| {
            let is_scanning = is_scanning.clone();
            let reports = reports.clone();
            let active_view = active_view.clone();
            let selected_report = selected_report.clone();
            let error_msg = error_msg.clone();
            is_scanning.set(true);
            error_msg.set(None);
            wasm_bindgen_futures::spawn_local(async move {
                match api::start_scan(&target_ip, &scan_type).await {
                    Ok(result) => {
                        selected_report.set(Some(result.clone()));
                        let mut current = (*reports).clone();
                        current.insert(0, result);
                        reports.set(current);
                        active_view.set(ActiveView::Reports);
                    }
                    Err(e) => {
                        error_msg.set(Some(format!("Scan échoué : {}", e)));
                    }
                }
                is_scanning.set(false);
            });
        })
    };

    let on_select_report = {
        let selected_report = selected_report.clone();
        Callback::from(move |r: ScanResult| {
            selected_report.set(Some(r));
        })
    };

    html! {
        <div class="app">
            <div class="bg-grid"></div>
            <div class="bg-glow bg-glow--1"></div>
            <div class="bg-glow bg-glow--2"></div>

            <Header
                backend_status={(*backend_status).clone()}
                is_scanning={*is_scanning}
            />

            <div class="layout">
                <Sidebar
                    active_view={(*active_view).clone()}
                    on_nav={on_nav}
                    reports_count={(*reports).len()}
                    targets_count={(*targets).len()}
                />

                <main class="main-content">
                    if let Some(ref msg) = *error_msg {
                        <div class="alert alert--error">
                            <span>{"⚠️ "}{msg}</span>
                        </div>
                    }

                    { match *active_view {
                        ActiveView::Dashboard => html! {
                            <Dashboard
                                targets={(*targets).clone()}
                                reports={(*reports).clone()}
                            />
                        },
                        ActiveView::Targets => html! {
                            <TargetList
                                targets={(*targets).clone()}
                                on_scan={on_scan.clone()}
                                is_scanning={*is_scanning}
                            />
                        },
                        ActiveView::Scan => html! {
                            <ScanPanel
                                targets={(*targets).clone()}
                                on_scan={on_scan}
                                is_scanning={*is_scanning}
                            />
                        },
                        ActiveView::Reports => html! {
                            <div class="reports-layout">
                                <ReportDetail
                                    reports={(*reports).clone()}
                                    selected={(*selected_report).clone()}
                                    on_select={on_select_report}
                                />
                            </div>
                        },
                    }}
                </main>
            </div>
        </div>
    }
}
