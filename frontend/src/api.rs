use crate::models::{ScanResult, Target};
use gloo_net::http::Request;

const API_BASE: &str = "http://localhost:8000";

pub async fn fetch_targets() -> Result<Vec<Target>, String> {
    let resp = Request::get(&format!("{}/api/targets", API_BASE))
        .send()
        .await
        .map_err(|e| e.to_string())?;

    if !resp.ok() {
        return Err(format!("HTTP {}", resp.status()));
    }

    let json: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
    let targets: Vec<Target> = serde_json::from_value(json["targets"].clone())
        .map_err(|e| e.to_string())?;
    Ok(targets)
}

pub async fn fetch_reports() -> Result<Vec<ScanResult>, String> {
    let resp = Request::get(&format!("{}/api/reports", API_BASE))
        .send()
        .await
        .map_err(|e| e.to_string())?;

    if !resp.ok() {
        return Err(format!("HTTP {}", resp.status()));
    }

    let json: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
    let reports: Vec<ScanResult> = serde_json::from_value(json["reports"].clone())
        .unwrap_or_default();
    Ok(reports)
}

pub async fn start_scan(target_ip: &str, scan_type: &str) -> Result<ScanResult, String> {
    let body = serde_json::json!({
        "target": target_ip,
        "scan_type": scan_type
    });

    let resp = Request::post(&format!("{}/api/scan/sync", API_BASE))
        .header("Content-Type", "application/json")
        .body(body.to_string())
        .map_err(|e| e.to_string())?
        .send()
        .await
        .map_err(|e| e.to_string())?;

    if !resp.ok() {
        return Err(format!("Scan failed: HTTP {}", resp.status()));
    }

    resp.json::<ScanResult>().await.map_err(|e| e.to_string())
}

pub async fn fetch_health() -> Result<serde_json::Value, String> {
    let resp = Request::get(&format!("{}/health", API_BASE))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    resp.json().await.map_err(|e| e.to_string())
}
