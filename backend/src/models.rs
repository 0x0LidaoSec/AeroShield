use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ScanRequest {
    pub target: Option<String>,
    pub ports: Option<String>,
    pub scan_type: String, // "quick" or "full"
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ServiceInfo {
    pub port: u16,
    pub protocol: String,
    pub state: String,
    pub service: String,
    pub version: String,
    pub product: String,
    pub extra_info: String,
    pub cpe: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cves: Option<Vec<serde_json::Value>>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct HostInfo {
    pub ip: String,
    pub hostname: String,
    pub state: String,
    pub services: Vec<ServiceInfo>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ScanResult {
    pub status: String,
    pub timestamp: String,
    pub duration_seconds: f64,
    pub target: String,
    pub nmap_command: String,
    pub hosts_scanned: usize,
    pub hosts_up: usize,
    pub hosts: Vec<HostInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ai_analysis: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scan_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Target {
    pub id: String,
    pub hostname: String,
    pub ip: String,
    #[serde(rename = "type")]
    pub target_type: String,
    pub services_expected: Vec<String>,
    pub description: String,
    pub cves: Vec<String>,
}
