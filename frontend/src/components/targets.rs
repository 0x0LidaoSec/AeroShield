use yew::prelude::*;
use crate::models::Target;

#[derive(Properties, PartialEq)]
pub struct TargetListProps {
    pub targets: Vec<Target>,
    pub on_scan: Callback<(String, String)>,
    pub is_scanning: bool,
}

#[function_component(TargetList)]
pub fn target_list(props: &TargetListProps) -> Html {
    html! {
        <div class="page">
            <div class="page__header">
                <h2 class="page__title">{"🎯 Cibles Vulnérables"}</h2>
                <p class="page__subtitle">{"Équipements IoT/OT simulés avec de vraies CVE — réseau 172.28.0.0/24"}</p>
            </div>

            <div class="targets-grid">
                { for props.targets.iter().map(|target| {
                    let ip = target.ip.clone();
                    let on_scan = props.on_scan.clone();
                    let is_scanning = props.is_scanning;

                    html! {
                        <div class="target-card" key={target.id.clone()}>
                            <div class="target-card__header">
                                <div class="target-card__icon">{"🖥️"}</div>
                                <div>
                                    <div class="target-card__id">{&target.id}</div>
                                    <div class="target-card__hostname text-mono">{&target.hostname}</div>
                                </div>
                                <div class="target-card__ip badge badge--blue text-mono">{&target.ip}</div>
                            </div>

                            <div class="target-card__type">
                                <span class="badge badge--gray">{&target.target_type}</span>
                            </div>

                            <p class="target-card__desc">{&target.description}</p>

                            <div class="target-card__services">
                                <span class="text-muted text-small">{"Services: "}</span>
                                { for target.services_expected.iter().map(|s| html! {
                                    <span class="badge badge--dark">{s}</span>
                                })}
                            </div>

                            <div class="target-card__actions">
                                <button
                                    class="btn btn--primary btn--sm"
                                    disabled={is_scanning}
                                    onclick={Callback::from(move |_| {
                                        on_scan.emit((ip.clone(), "quick".to_string()))
                                    })}
                                >
                                    {"⚡ Scan Rapide"}
                                </button>
                                {
                                    let ip2 = target.ip.clone();
                                    let on_scan2 = props.on_scan.clone();
                                    html! {
                                        <button
                                            class="btn btn--secondary btn--sm"
                                            disabled={is_scanning}
                                            onclick={Callback::from(move |_| {
                                                on_scan2.emit((ip2.clone(), "full".to_string()))
                                            })}
                                        >
                                            {"🔬 Scan Complet"}
                                        </button>
                                    }
                                }
                            </div>
                        </div>
                    }
                })}
            </div>
        </div>
    }
}
