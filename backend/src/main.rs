use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use serde_json::json;
use std::collections::HashMap;
use std::env;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::RwLock;
use tower_http::cors::{Any, CorsLayer};
use tower_http::services::ServeDir;
use tracing::{error, info};

use aeroshield_backend::models::{ScanRequest, ScanResult, Target};
use aeroshield_backend::scanner;
use aeroshield_backend::ai;

// ============================================================
// Application State
// ============================================================

#[derive(Clone)]
struct AppState {
    targets: Vec<Target>,
    scan_results: Arc<RwLock<HashMap<String, ScanResult>>>,
}

// ============================================================
// Main
// ============================================================

#[tokio::main]
async fn main() {
    dotenvy::dotenv().ok(); // Load .env file if present

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "aeroshield_backend=info,tower_http=info".into()),
        )
        .init();

    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);

    let targets = build_target_list();

    let state = AppState {
        targets,
        scan_results: Arc::new(RwLock::new(HashMap::new())),
    };

    // Serve static frontend files from ./static
    let static_service = ServeDir::new("static")
        .append_index_html_on_directories(true);

    let app = Router::new()
        // API routes
        .route("/health", get(health_check))
        .route("/api/targets", get(list_targets))
        .route("/api/stats", get(get_dashboard_stats))
        .route("/api/scan", post(start_scan))
        .route("/api/scan/:scan_id", get(get_scan_status).delete(delete_scan))
        .route("/api/scan/:scan_id/analyze", post(analyze_scan))
        .route("/api/reports", get(get_reports).delete(clear_reports))
        .route("/api/reports/:scan_id", get(get_report))
        // Static frontend
        .fallback_service(static_service)
        .layer(cors)
        .with_state(state);

    let addr = SocketAddr::from(([0, 0, 0, 0], 8000));
    info!("🚀 AeroShield backend listening on http://{}", addr);
    info!("📊 Dashboard: http://localhost:8000");
    info!("💡 API: http://localhost:8000/api/targets");
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}

// ============================================================
// Target definitions — 5 cibles aviation IoT/OT
// ============================================================

fn build_target_list() -> Vec<Target> {
    vec![
        Target {
            id: "target-1".into(),
            hostname: "gate-controller-01".into(),
            ip: "172.28.0.10".into(),
            target_type: "Portique de Sécurité Aéroportuaire".into(),
            services_expected: vec![
                "telnet/23".into(), "snmp/161".into(), "redis/6379".into(),
            ],
            description: "Contrôleur de portique — SNMPv1 public community (CVE-2002-0012/0013), \
                Telnet cleartext avec identifiants par défaut admin/admin, \
                Redis sans authentification (CVE-2022-0543 RCE)".into(),
            cves: vec![
                "CVE-2002-0012".into(), "CVE-2002-0013".into(), "CVE-2022-0543".into(),
            ],
        },
        Target {
            id: "target-2".into(),
            hostname: "maint-server-legacy".into(),
            ip: "172.28.0.11".into(),
            target_type: "Serveur de Maintenance Aviation (Legacy)".into(),
            services_expected: vec![
                "ftp/21".into(), "ssh/22".into(), "telnet/23".into(), "smtp/25".into(),
                "http/80".into(), "smb/139".into(), "smb/445".into(), "mysql/3306".into(),
                "postgresql/5432".into(), "irc/6667".into(),
            ],
            description: "Serveur Metasploitable2 — vsftpd 2.3.4 backdoor (CVE-2011-2523), \
                PHP-CGI RCE (CVE-2012-1823), SSLv3 POODLE (CVE-2014-3566), \
                Samba RCE (CVE-2010-1938), BIND9 DoS (CVE-2012-5166)".into(),
            cves: vec![
                "CVE-2011-2523".into(), "CVE-2012-1823".into(), "CVE-2014-3566".into(),
                "CVE-2010-1938".into(), "CVE-2012-5166".into(),
            ],
        },
        Target {
            id: "target-3".into(),
            hostname: "fids-backend-01".into(),
            ip: "172.28.0.12".into(),
            target_type: "Système d'Affichage des Vols (FIDS)".into(),
            services_expected: vec![
                "http/8080".into(), "mysql/3306".into(),
            ],
            description: "Serveur FIDS — Apache Tomcat RCE via PUT (CVE-2017-12617), \
                MySQL authentication bypass (CVE-2012-2122)".into(),
            cves: vec![
                "CVE-2017-12617".into(), "CVE-2012-2122".into(),
            ],
        },
        Target {
            id: "target-4".into(),
            hostname: "bhs-plc-storage".into(),
            ip: "172.28.0.13".into(),
            target_type: "Système de Tri Bagages (BHS)".into(),
            services_expected: vec![
                "smb/139".into(), "smb/445".into(), "http/8080".into(),
            ],
            description: "Automate de tri bagages — Apache Struts2 RCE (CVE-2017-5638, CVSS 10.0), \
                SambaCry RCE (CVE-2017-7494)".into(),
            cves: vec![
                "CVE-2017-5638".into(), "CVE-2017-7494".into(),
            ],
        },
        Target {
            id: "target-5".into(),
            hostname: "checkin-kiosk-01".into(),
            ip: "172.28.0.14".into(),
            target_type: "Borne d'Enregistrement / Contrôle d'Accès".into(),
            services_expected: vec![
                "ssh/22".into(), "http/80".into(), "elasticsearch/9200".into(),
            ],
            description: "Borne passager — Elasticsearch Groovy RCE (CVE-2015-1427, CVSS 9.8), \
                SSH user enumeration (CVE-2016-6210), DVWA OWASP Top 10".into(),
            cves: vec![
                "CVE-2015-1427".into(), "CVE-2016-6210".into(),
            ],
        },
    ]
}

// ============================================================
// Handlers
// ============================================================

async fn health_check() -> impl IntoResponse {
    let ai_enabled = env::var("DEEPSEEK_API_KEY").is_ok();
    let nvd_key_set = env::var("NVD_API_KEY").is_ok();

    Json(json!({
        "status": "ok",
        "service": "aeroshield-backend",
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

async fn get_dashboard_stats(State(state): State<AppState>) -> impl IntoResponse {
    let reports = state.scan_results.read().await;

    let total_scans = reports.len();
    let total_vulns: usize = reports.values()
        .flat_map(|r| r.hosts.iter())
        .flat_map(|h| h.services.iter())
        .filter(|s| s.state == "open")
        .count();

    let critical_count: usize = reports.values()
        .filter(|r| {
            r.hosts.iter().any(|h| {
                h.services.iter().any(|s| !s.cpe.is_empty())
            })
        })
        .count();

    Json(json!({
        "total_targets": state.targets.len(),
        "total_scans": total_scans,
        "open_ports_found": total_vulns,
        "scans_with_cpe": critical_count,
        "last_scan": reports.values()
            .max_by_key(|r| r.timestamp.clone())
            .map(|r| &r.timestamp),
    }))
}

async fn start_scan(
    State(state): State<AppState>,
    Json(req): Json<ScanRequest>,
) -> impl IntoResponse {
    let scan_id = uuid::Uuid::new_v4().to_string();
    let target_ip = req.target.unwrap_or_else(|| "172.28.0.0/24".into());
    let scan_type = req.scan_type.clone();
    let ports = req.ports.clone();

    info!("🔍 Starting {} scan on {} (id: {})", scan_type, target_ip, scan_id);

    // Insert a "running" placeholder
    {
        let mut results = state.scan_results.write().await;
        results.insert(scan_id.clone(), ScanResult {
            scan_id: Some(scan_id.clone()),
            status: "running".into(),
            timestamp: chrono::Utc::now().to_rfc3339(),
            duration_seconds: 0.0,
            target: target_ip.clone(),
            nmap_command: String::new(),
            hosts_scanned: 0,
            hosts_up: 0,
            hosts: Vec::new(),
            ai_analysis: None,
            error: None,
        });
    }

    // Clone target_ip for the response (before moving into async block)
    let response_target = target_ip.clone();

    // Spawn scan in background
    let state_clone = state.clone();
    let scan_id_clone = scan_id.clone();
    tokio::spawn(async move {
        let start = std::time::Instant::now();
        let ports_ref = ports.as_deref();

        match scanner::run_nmap_command(&target_ip, ports_ref, &scan_type).await {
            Ok(xml_output) => {
                let duration = start.elapsed().as_secs_f64();
                let hosts = scanner::parse_nmap_xml(&xml_output).unwrap_or_default();
                let hosts_up = hosts.iter().filter(|h| h.state == "up").count();

                info!("✅ Scan {} completed: {} hosts up in {:.1}s", scan_id_clone, hosts_up, duration);

                let mut results = state_clone.scan_results.write().await;
                if let Some(result) = results.get_mut(&scan_id_clone) {
                    result.status = "completed".into();
                    result.duration_seconds = duration;
                    result.hosts_scanned = hosts.len();
                    result.hosts_up = hosts_up;
                    result.hosts = hosts;
                    result.nmap_command = format!("nmap -sV {}", target_ip);
                }
            }
            Err(e) => {
                error!("❌ Scan {} failed: {}", scan_id_clone, e);
                let mut results = state_clone.scan_results.write().await;
                if let Some(result) = results.get_mut(&scan_id_clone) {
                    result.status = "error".into();
                    result.error = Some(e);
                    result.duration_seconds = start.elapsed().as_secs_f64();
                }
            }
        }
    });

    (StatusCode::ACCEPTED, Json(json!({
        "scan_id": scan_id,
        "status": "running",
        "message": format!("Scan started on {}", response_target),
    })))
}

async fn get_scan_status(
    State(state): State<AppState>,
    Path(scan_id): Path<String>,
) -> impl IntoResponse {
    let results = state.scan_results.read().await;
    match results.get(&scan_id) {
        Some(result) => (StatusCode::OK, Json(json!(result))),
        None => (StatusCode::NOT_FOUND, Json(json!({"error": "Scan not found"}))),
    }
}

async fn delete_scan(
    State(state): State<AppState>,
    Path(scan_id): Path<String>,
) -> impl IntoResponse {
    let mut results = state.scan_results.write().await;
    match results.remove(&scan_id) {
        Some(_) => Json(json!({"message": "Scan deleted"})),
        None => Json(json!({"error": "Scan not found"})),
    }
}

async fn get_reports(State(state): State<AppState>) -> impl IntoResponse {
    let results = state.scan_results.read().await;
    let reports: Vec<&ScanResult> = results.values()
        .filter(|r| r.status == "completed")
        .collect();

    Json(json!({
        "reports": reports,
        "count": reports.len()
    }))
}

async fn get_report(
    State(state): State<AppState>,
    Path(scan_id): Path<String>,
) -> impl IntoResponse {
    let results = state.scan_results.read().await;
    match results.get(&scan_id) {
        Some(result) if result.status == "completed" => {
            (StatusCode::OK, Json(json!(result)))
        }
        Some(result) => {
            (StatusCode::OK, Json(json!({
                "scan_id": scan_id,
                "status": result.status,
                "message": "Scan not yet completed"
            })))
        }
        None => (StatusCode::NOT_FOUND, Json(json!({"error": "Report not found"}))),
    }
}

async fn clear_reports(State(state): State<AppState>) -> impl IntoResponse {
    let mut results = state.scan_results.write().await;
    let count = results.len();
    results.clear();
    Json(json!({"message": format!("Cleared {} reports", count)}))
}

async fn analyze_scan(
    State(state): State<AppState>,
    Path(scan_id): Path<String>,
) -> impl IntoResponse {
    let api_key = match env::var("DEEPSEEK_API_KEY") {
        Ok(key) if !key.is_empty() => key,
        _ => return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "DEEPSEEK_API_KEY not configured"}))),
    };

    let nmap_results = {
        let results = state.scan_results.read().await;
        match results.get(&scan_id) {
            Some(result) if result.status == "completed" => {
                if let Some(ref ai_data) = result.ai_analysis {
                    return (StatusCode::OK, Json(json!(ai_data)));
                }
                json!(result.hosts)
            }
            Some(_) => return (StatusCode::BAD_REQUEST, Json(json!({"error": "Scan is not completed yet"}))),
            None => return (StatusCode::NOT_FOUND, Json(json!({"error": "Scan not found"}))),
        }
    };

    info!("🤖 Starting AI analysis for scan {}", scan_id);
    let client = reqwest::Client::new();
    // Pass empty object for Zeek results since we removed Zeek
    let zeek_results = json!({});

    let ai_model = env::var("AI_MODEL").unwrap_or_else(|_| "deepseek-chat".into());

    match ai::analyze_scan_results(&client, &api_key, &ai_model, &nmap_results, &zeek_results).await {
        Ok(analysis) => {
            let mut results = state.scan_results.write().await;
            if let Some(result) = results.get_mut(&scan_id) {
                result.ai_analysis = Some(analysis.clone());
            }
            (StatusCode::OK, Json(analysis))
        }
        Err(e) => {
            error!("❌ AI analysis failed for scan {}: {}", scan_id, e);
            (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": format!("AI Analysis failed: {}", e)})))
        }
    }
}
