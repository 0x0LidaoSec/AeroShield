use yew::prelude::*;
use crate::models::{ScanResult, Target};

#[derive(Properties, PartialEq)]
pub struct DashboardProps {
    pub targets: Vec<Target>,
    pub reports: Vec<ScanResult>,
}

#[function_component(Dashboard)]
pub fn dashboard(props: &DashboardProps) -> Html {
    let total_targets = props.targets.len();
    let total_scans = props.reports.len();

    let critical_count = props.reports.iter().filter(|r| {
        r.ai_analysis.as_ref()
            .and_then(|a| a["severity"].as_str())
            .map(|s| s == "CRITICAL" || s == "HIGH")
            .unwrap_or(false)
    }).count();

    let last_scan = props.reports.first()
        .map(|r| r.timestamp.clone())
        .unwrap_or_else(|| "Aucun scan".to_string());

    html! {
        <div class="page page--dashboard">
            <div class="page__header">
                <h2 class="page__title">{"📊 Dashboard"}</h2>
                <p class="page__subtitle">{"Vue d'ensemble de la sécurité du réseau aéroportuaire"}</p>
            </div>

            <div class="stats-grid">
                <div class="stat-card stat-card--blue">
                    <div class="stat-card__icon">{"🎯"}</div>
                    <div class="stat-card__value">{total_targets}</div>
                    <div class="stat-card__label">{"Cibles Actives"}</div>
                </div>
                <div class="stat-card stat-card--green">
                    <div class="stat-card__icon">{"🔍"}</div>
                    <div class="stat-card__value">{total_scans}</div>
                    <div class="stat-card__label">{"Scans Effectués"}</div>
                </div>
                <div class="stat-card stat-card--red">
                    <div class="stat-card__icon">{"⚠️"}</div>
                    <div class="stat-card__value">{critical_count}</div>
                    <div class="stat-card__label">{"Alertes Critiques"}</div>
                </div>
                <div class="stat-card stat-card--purple">
                    <div class="stat-card__icon">{"🕐"}</div>
                    <div class="stat-card__value truncate">{&last_scan[..last_scan.len().min(10)]}</div>
                    <div class="stat-card__label">{"Dernier Scan"}</div>
                </div>
            </div>

            if !props.reports.is_empty() {
                <div class="card">
                    <div class="card__header">
                        <h3 class="card__title">{"📋 Derniers Rapports"}</h3>
                    </div>
                    <div class="card__body">
                        <table class="table">
                            <thead>
                                <tr>
                                    <th>{"Cible"}</th>
                                    <th>{"Hôtes"}</th>
                                    <th>{"Durée"}</th>
                                    <th>{"Sévérité"}</th>
                                    <th>{"Date"}</th>
                                </tr>
                            </thead>
                            <tbody>
                            { for props.reports.iter().take(5).map(|r| {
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
                                html! {
                                    <tr>
                                        <td class="text-mono">{&r.target}</td>
                                        <td>{r.hosts_up}{"/"}{r.hosts_scanned}</td>
                                        <td>{format!("{:.1}s", r.duration_seconds)}</td>
                                        <td><span class={sev_class}>{&severity}</span></td>
                                        <td class="text-muted">{&r.timestamp[..r.timestamp.len().min(19)]}</td>
                                    </tr>
                                }
                            })}
                            </tbody>
                        </table>
                    </div>
                </div>
            } else {
                <div class="card">
                    <div class="empty-state">
                        <div class="empty-state__icon">{"🔍"}</div>
                        <p>{"Aucun scan réalisé pour le moment."}</p>
                        <p class="text-muted">{"Rendez-vous dans la section Scanner pour lancer votre premier audit."}</p>
                    </div>
                </div>
            }
        </div>
    }
}
