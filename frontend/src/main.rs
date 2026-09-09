mod models;
mod api;
mod components;

use yew::prelude::*;
use components::app::AeroShieldApp;

fn main() {
    yew::Renderer::<AeroShieldApp>::new().render();
}
