use yew::prelude::*;

#[function_component(App)]
fn app() -> Html {
    html! {
        <div class="app">
            <div class="bg-grid"></div>
            <div class="bg-glow bg-glow--1"></div>
            
            <header class="header">
                <div class="header__brand">
                    <div>
                        <h1 class="header__title">{ "AeroShield" }</h1>
                        <p class="header__subtitle">{ "IoT/OT Cybersecurity Audit Platform (Rust/WASM)" }</p>
                    </div>
                </div>
            </header>
            
            <main class="main-content">
                <div class="empty-state-centered">
                    <p class="empty-state-icon">{ "🦀" }</p>
                    <p>{ "AeroShield WebAssembly Interface" }</p>
                    <p class="text-small text-muted">{ "Migrating from React to Yew..." }</p>
                </div>
            </main>
        </div>
    }
}

fn main() {
    yew::Renderer::<App>::new().render();
}
