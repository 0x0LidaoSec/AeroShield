use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{delete, get, post},
    Json, Router,
};
use serde_json::json;
use std::collections::HashMap;
use std::env;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::RwLock;
use tower_http::cors::{Any, CorsLayer};
use tracing::{error, info};

use aeroshield_backend::models::{ScanRequest, ScanResult, Target};

#[derive(Clone)]
struct AppState {
    targets: Vec<Target>,
    scan_reports: Arc<RwLock<Vec<ScanResult>>>,
    active_scans: Arc<RwLock<HashMap<String, serde_json::Value>>>,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt::init();

    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);

    let targets = vec![
        Target {
            id: "target-1".into(),
            hostname: "target-1".into(),
            ip: "172.28.0.10".into(),
            target_type: "Portique de sécurité".into(),
            services_expected: vec!["telnet".into(), "http".into(), "snmp".into()],
            description: "Portique de contrôle — services vulnérables simulés".into(),
        },
        Target {
            id: "target-2".into(),
            hostname: "target-2".into(),
            ip: "172.28.0.11".into(),
            target_type: "Caméra IP CCTV".into(),
            services_expected: vec!["ssh".into(), "http".into(), "rtsp".into()],
            description: "Caméra de surveillance avec mot de passe faible et firmware obsolète".into(),
        },
        // ... (we can add all targets later, simplified for initial scaffold)
    ];

    let state = AppState {
        targets,
        scan_reports: Arc::new(RwLock::new(Vec::new())),
        active_scans: Arc::new(RwLock::new(HashMap::new())),
    };

    let app = Router::new()
        .route("/health", get(health_check))
        .route("/api/targets", get(list_targets))
        .route("/api/stats", get(get_dashboard_stats))
        .route("/api/scan", post(start_scan))
        .route("/api/scan/:scan_id", get(get_scan_status).delete(delete_scan))
        .route("/api/scan/sync", post(run_scan_sync))
        .route("/api/reports", get(get_reports).delete(clear_reports))
        .route("/api/reports/:scan_id", get(get_report))
        .route("/api/network-status", get(get_network_analysis))
        .layer(cors)
        .with_state(state);

    let addr = SocketAddr::from(([0, 0, 0, 0], 8000));
    info!("listening on {}", addr);
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}

async fn health_check() -> impl IntoResponse {
    let ai_enabled = env::var("DEEPSEEK_API_KEY").is_ok();
    let nvd_key_set = env::var("NVD_API_KEY").is_ok();

    Json(json!({
        "status": "ok",
        "service": "aeroshield-backend-rust",
        "version": "1.0.0",
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "environment": env::var("ENVIRONMENT").unwrap_or_else(|_| "development".into()),
        "ai_enabled": ai_enabled,
        "nvd_key_set": nvd_key_set,
    }))
}

async fn list_targets(State(state): State<AppState>) -> impl IntoResponse {
    Json(json!({
        "targets": state.targets,
        "count": state.targets.len()
    }))
}

async fn get_dashboard_stats() -> impl IntoResponse {
    Json(json!({ "message": "Not implemented yet" }))
}

async fn start_scan() -> impl IntoResponse {
    Json(json!({ "message": "Not implemented yet" }))
}

async fn get_scan_status() -> impl IntoResponse {
    Json(json!({ "message": "Not implemented yet" }))
}

async fn run_scan_sync() -> impl IntoResponse {
    Json(json!({ "message": "Not implemented yet" }))
}

async fn delete_scan() -> impl IntoResponse {
    Json(json!({ "message": "Not implemented yet" }))
}

async fn get_reports() -> impl IntoResponse {
    Json(json!({ "message": "Not implemented yet" }))
}

async fn get_report() -> impl IntoResponse {
    Json(json!({ "message": "Not implemented yet" }))
}

async fn clear_reports() -> impl IntoResponse {
    Json(json!({ "message": "Not implemented yet" }))
}

async fn get_network_analysis() -> impl IntoResponse {
    Json(json!({ "message": "Not implemented yet" }))
}
