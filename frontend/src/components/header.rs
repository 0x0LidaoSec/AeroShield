use yew::prelude::*;

#[derive(Properties, PartialEq)]
pub struct HeaderProps {
    pub backend_status: String,
    pub is_scanning: bool,
}

#[function_component(Header)]
pub fn header(props: &HeaderProps) -> Html {
    let status_class = if props.backend_status == "ok" {
        "status-dot status-dot--green"
    } else if props.backend_status == "checking..." {
        "status-dot status-dot--yellow"
    } else {
        "status-dot status-dot--red"
    };

    html! {
        <header class="header">
            <div class="header__brand">
                <div class="header__logo">{"🛡️"}</div>
                <div>
                    <h1 class="header__title">{"AeroShield"}</h1>
                    <p class="header__subtitle">{"IoT/OT Cybersecurity Audit Platform"}</p>
                </div>
            </div>

            <div class="header__status">
                if props.is_scanning {
                    <div class="scanning-badge">
                        <div class="scanning-badge__dot"></div>
                        <span>{"Scan en cours..."}</span>
                    </div>
                }
                <div class="status-indicator">
                    <span class={status_class}></span>
                    <span class="status-label">
                        { format!("Backend: {}", props.backend_status) }
                    </span>
                </div>
            </div>
        </header>
    }
}
