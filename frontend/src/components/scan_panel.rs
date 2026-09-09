use yew::prelude::*;
use crate::models::Target;

#[derive(Properties, PartialEq)]
pub struct ScanPanelProps {
    pub targets: Vec<Target>,
    pub on_scan: Callback<(String, String)>,
    pub is_scanning: bool,
}

#[function_component(ScanPanel)]
pub fn scan_panel(props: &ScanPanelProps) -> Html {
    let target_ip = use_state(|| "172.28.0.0/24".to_string());
    let scan_type = use_state(|| "quick".to_string());

    let on_target_change = {
        let target_ip = target_ip.clone();
        Callback::from(move |e: Event| {
            let input: web_sys::HtmlInputElement = e.target_unchecked_into();
            target_ip.set(input.value());
        })
    };

    let on_type_change = {
        let scan_type = scan_type.clone();
        Callback::from(move |e: Event| {
            let select: web_sys::HtmlSelectElement = e.target_unchecked_into();
            scan_type.set(select.value());
        })
    };

    let on_target_select = {
        let target_ip = target_ip.clone();
        Callback::from(move |ip: String| {
            target_ip.set(ip);
        })
    };

    let on_submit = {
        let on_scan = props.on_scan.clone();
        let target_ip = target_ip.clone();
        let scan_type = scan_type.clone();
        Callback::from(move |e: SubmitEvent| {
            e.prevent_default();
            on_scan.emit(((*target_ip).clone(), (*scan_type).clone()));
        })
    };

    html! {
        <div class="page">
            <div class="page__header">
                <h2 class="page__title">{"🔍 Scanner Réseau"}</h2>
                <p class="page__subtitle">{"Lancez un audit Nmap + analyse IA + enrichissement CVE"}</p>
            </div>

            <div class="scan-layout">
                <div class="card">
                    <div class="card__header">
                        <h3 class="card__title">{"Configuration du Scan"}</h3>
                    </div>
                    <div class="card__body">
                        <form onsubmit={on_submit}>
                            <div class="form-group">
                                <label class="form-label">{"Cible (IP ou CIDR)"}</label>
                                <input
                                    class="form-input text-mono"
                                    type="text"
                                    value={(*target_ip).clone()}
                                    onchange={on_target_change}
                                    placeholder="ex: 172.28.0.11 ou 172.28.0.0/24"
                                />
                            </div>

                            <div class="form-group">
                                <label class="form-label">{"Type de Scan"}</label>
                                <select class="form-select" onchange={on_type_change}>
                                    <option value="quick" selected={*scan_type == "quick"}>
                                        {"⚡ Quick — Top 100 ports + version (-sV --top-ports 100)"}
                                    </option>
                                    <option value="full" selected={*scan_type == "full"}>
                                        {"🔬 Full — Tous les ports + version (-sV -p-)"}
                                    </option>
                                    <option value="udp" selected={*scan_type == "udp"}>
                                        {"📡 UDP — Ports UDP courants (-sU --top-ports 50)"}
                                    </option>
                                </select>
                            </div>

                            <button
                                type="submit"
                                class="btn btn--primary btn--lg"
                                disabled={props.is_scanning}
                            >
                                if props.is_scanning {
                                    <span class="spinner"></span>
                                    {"  Scan en cours..."}
                                } else {
                                    {"🚀 Lancer l'Audit"}
                                }
                            </button>
                        </form>
                    </div>
                </div>

                <div class="card">
                    <div class="card__header">
                        <h3 class="card__title">{"🎯 Sélection Rapide des Cibles"}</h3>
                    </div>
                    <div class="card__body">
                        <div class="quick-targets">
                            <button
                                class="btn btn--outline btn--sm"
                                onclick={{
                                    let cb = on_target_select.clone();
                                    Callback::from(move |_| cb.emit("172.28.0.0/24".to_string()))
                                }}
                            >
                                {"🌐 Réseau complet"}
                            </button>
                            { for props.targets.iter().map(|t| {
                                let ip = t.ip.clone();
                                let cb = on_target_select.clone();
                                html! {
                                    <button
                                        key={t.id.clone()}
                                        class="btn btn--outline btn--sm"
                                        onclick={Callback::from(move |_| cb.emit(ip.clone()))}
                                    >
                                        {format!("{} ({})", t.id, t.ip)}
                                    </button>
                                }
                            })}
                        </div>
                    </div>
                </div>
            </div>
        </div>
    }
}
