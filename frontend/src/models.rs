use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct ServiceInfo {
    pub port: u16,
    pub protocol: String,
    pub state: String,
    pub service: String,
    pub version: String,
    pub product: String,
    pub extra_info: String,
    pub cpe: String,
    pub cves: Option<Vec<serde_json::Value>>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct HostInfo {
    pub ip: String,
    pub hostname: String,
    pub state: String,
    pub services: Vec<ServiceInfo>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct ScanResult {
    pub status: String,
    pub timestamp: String,
    pub duration_seconds: f64,
    pub target: String,
    pub nmap_command: String,
    pub hosts_scanned: usize,
    pub hosts_up: usize,
    pub hosts: Vec<HostInfo>,
    pub ai_analysis: Option<serde_json::Value>,
    pub scan_id: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct Target {
    pub id: String,
    pub hostname: String,
    pub ip: String,
    #[serde(rename = "type")]
    pub target_type: String,
    pub services_expected: Vec<String>,
    pub description: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct DashboardStats {
    pub total_targets: usize,
    pub total_scans: usize,
    pub critical_findings: usize,
    pub last_scan: Option<String>,
}
