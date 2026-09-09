use yew::prelude::*;
use crate::models::ScanResult;

#[derive(Properties, PartialEq)]
pub struct ReportDetailProps {
    pub reports: Vec<ScanResult>,
    pub selected: Option<ScanResult>,
    pub on_select: Callback<ScanResult>,
}

#[function_component(ReportDetail)]
pub fn report_detail(props: &ReportDetailProps) -> Html {
    html! {
        <div class="page">
            <div class="page__header">
                <h2 class="page__title">{"📋 Rapports d'Audit"}</h2>
                <p class="page__subtitle">{format!("{} rapport(s) disponible(s)", props.reports.len())}</p>
            </div>

            if props.reports.is_empty() {
                <div class="card">
                    <div class="empty-state">
                        <div class="empty-state__icon">{"📭"}</div>
                        <p>{"Aucun rapport disponible."}</p>
                        <p class="text-muted">{"Lancez un scan depuis la section Scanner."}</p>
                    </div>
                </div>
            } else {
                <div class="reports-split">
                    // Left: reports list
                    <div class="reports-list">
                        { for props.reports.iter().map(|r| {
                            let r_clone = r.clone();
                            let on_select = props.on_select.clone();
                            let is_selected = props.selected.as_ref().map(|s| s.scan_id == r.scan_id).unwrap_or(false);
                            let severity = r.ai_analysis.as_ref()
                                .and_then(|a| a["severity"].as_str())
                                .unwrap_or("N/A")
                                .to_string();
                            let sev_class = match severity.as_str() {
                                "CRITICAL" => "badge badge--red",
                                "HIGH" => "badge badge--orange",
                                "MEDIUM" => "badge badge--yellow",
                                "LOW" => "badge badge--green",
                                _ => "badge badge--gray",
                            };
                            let card_class = if is_selected {
                                "report-list-item report-list-item--active"
                            } else {
                                "report-list-item"
                            };
                            html! {
                                <div
                                    class={card_class}
                                    onclick={Callback::from(move |_| on_select.emit(r_clone.clone()))}
                                >
                                    <div class="report-list-item__target text-mono">{&r.target}</div>
                                    <div class="report-list-item__meta">
                                        <span class={sev_class}>{&severity}</span>
                                        <span class="text-muted text-small">
                                            {format!("{:.1}s", r.duration_seconds)}
                                        </span>
                                        <span class="text-muted text-small">
                                            {&r.timestamp[..r.timestamp.len().min(10)]}
                                        </span>
                                    </div>
                                </div>
                            }
                        })}
                    </div>

                    // Right: selected report detail
                    <div class="report-detail">
                        { if let Some(r) = &props.selected {
                            html! { <ReportView report={r.clone()} /> }
                        } else {
                            html! {
                                <div class="empty-state">
                                    <div class="empty-state__icon">{"👈"}</div>
                                    <p>{"Sélectionnez un rapport pour voir les détails"}</p>
                                </div>
                            }
                        }}
                    </div>
                </div>
            }
        </div>
    }
}

// ──────────────────────────────────────────────────────────
// Inner component: full report view
// ──────────────────────────────────────────────────────────
#[derive(Properties, PartialEq)]
struct ReportViewProps {
    report: ScanResult,
}

#[function_component(ReportView)]
fn report_view(props: &ReportViewProps) -> Html {
    let r = &props.report;

    let severity = r.ai_analysis.as_ref()
        .and_then(|a| a["severity"].as_str())
        .unwrap_or("N/A")
        .to_string();

    let summary_fr = r.ai_analysis.as_ref()
        .and_then(|a| a["executive_summary_fr"].as_str())
        .unwrap_or("Analyse IA non disponible.")
        .to_string();

    let summary_en = r.ai_analysis.as_ref()
        .and_then(|a| a["executive_summary_en"].as_str())
        .unwrap_or("AI analysis not available.")
        .to_string();

    let remediations: Vec<(String, String, String)> = r.ai_analysis.as_ref()
        .and_then(|a| a["remediation_plan"].as_array())
        .map(|arr| arr.iter().map(|step| {
            let fr = step["step_fr"].as_str().unwrap_or("").to_string();
            let en = step["step_en"].as_str().unwrap_or("").to_string();
            let prio = step["priority"].as_str().unwrap_or("MEDIUM").to_string();
            (fr, en, prio)
        }).collect())
        .unwrap_or_default();

    let sev_class = match severity.as_str() {
        "CRITICAL" => "severity-banner severity-banner--critical",
        "HIGH" => "severity-banner severity-banner--high",
        "MEDIUM" => "severity-banner severity-banner--medium",
        "LOW" => "severity-banner severity-banner--low",
        _ => "severity-banner severity-banner--unknown",
    };

    html! {
        <div class="report-view">
            // Header
            <div class={sev_class}>
                <span class="severity-banner__label">{"Sévérité Globale"}</span>
                <span class="severity-banner__value">{&severity}</span>
            </div>

            <div class="report-meta">
                <div class="report-meta__item">
                    <span class="text-muted">{"Cible"}</span>
                    <span class="text-mono">{&r.target}</span>
                </div>
                <div class="report-meta__item">
                    <span class="text-muted">{"Hôtes"}</span>
                    <span>{r.hosts_up}{"/"}{r.hosts_scanned}</span>
                </div>
                <div class="report-meta__item">
                    <span class="text-muted">{"Durée"}</span>
                    <span>{format!("{:.1}s", r.duration_seconds)}</span>
                </div>
                <div class="report-meta__item">
                    <span class="text-muted">{"Date"}</span>
                    <span>{&r.timestamp[..r.timestamp.len().min(19)]}</span>
                </div>
            </div>

            // Nmap command
            <div class="card">
                <div class="card__header"><h4 class="card__title">{"💻 Commande Nmap"}</h4></div>
                <div class="card__body">
                    <code class="code-block">{&r.nmap_command}</code>
                </div>
            </div>

            // AI Analysis
            if r.ai_analysis.is_some() {
                <div class="card">
                    <div class="card__header"><h4 class="card__title">{"🤖 Analyse IA (DeepSeek)"}</h4></div>
                    <div class="card__body">
                        <div class="tabs">
                            <div class="tab-content">
                                <div class="summary-block">
                                    <div class="summary-block__lang">{"🇫🇷 Français"}</div>
                                    <p>{&summary_fr}</p>
                                </div>
                                <div class="summary-block">
                                    <div class="summary-block__lang">{"🇬🇧 English"}</div>
                                    <p>{&summary_en}</p>
                                </div>
                            </div>
                        </div>
                    </div>
                </div>

                if !remediations.is_empty() {
                    <div class="card">
                        <div class="card__header"><h4 class="card__title">{"🔧 Plan de Remédiation"}</h4></div>
                        <div class="card__body">
                            <ol class="remediation-list">
                            { for remediations.iter().map(|(fr, en, prio)| {
                                let prio_class = match prio.as_str() {
                                    "HIGH" | "CRITICAL" => "badge badge--red",
                                    "MEDIUM" => "badge badge--yellow",
                                    _ => "badge badge--green",
                                };
                                html! {
                                    <li class="remediation-item">
                                        <span class={prio_class}>{prio}</span>
                                        <div class="remediation-item__content">
                                            <p>{"🇫🇷 "}{fr}</p>
                                            <p class="text-muted">{"🇬🇧 "}{en}</p>
                                        </div>
                                    </li>
                                }
                            })}
                            </ol>
                        </div>
                    </div>
                }
            }

            // Hosts & services
            { for r.hosts.iter().map(|host| html! {
                <div class="card">
                    <div class="card__header">
                        <h4 class="card__title">
                            {"🖥️ "}{&host.ip}
                            if !host.hostname.is_empty() {
                                <span class="text-muted text-small">{" — "}{&host.hostname}</span>
                            }
                        </h4>
                        <span class="badge badge--green">{&host.state}</span>
                    </div>
                    <div class="card__body">
                        if host.services.is_empty() {
                            <p class="text-muted">{"Aucun service détecté."}</p>
                        } else {
                            <table class="table">
                                <thead>
                                    <tr>
                                        <th>{"Port"}</th>
                                        <th>{"Proto"}</th>
                                        <th>{"État"}</th>
                                        <th>{"Service"}</th>
                                        <th>{"Version"}</th>
                                        <th>{"CVEs"}</th>
                                    </tr>
                                </thead>
                                <tbody>
                                { for host.services.iter().map(|svc| {
                                    let cve_count = svc.cves.as_ref().map(|c| c.len()).unwrap_or(0);
                                    html! {
                                        <tr>
                                            <td class="text-mono">{svc.port}</td>
                                            <td class="text-mono">{&svc.protocol}</td>
                                            <td>
                                                <span class={if svc.state == "open" { "badge badge--green" } else { "badge badge--gray" }}>
                                                    {&svc.state}
                                                </span>
                                            </td>
                                            <td>{&svc.service}</td>
                                            <td class="text-small">{&svc.version}</td>
                                            <td>
                                                if cve_count > 0 {
                                                    <span class="badge badge--red">{cve_count}{" CVE"}</span>
                                                } else {
                                                    <span class="text-muted">{"—"}</span>
                                                }
                                            </td>
                                        </tr>
                                    }
                                })}
                                </tbody>
                            </table>
                        }
                    </div>
                </div>
            })}
        </div>
    }
}
