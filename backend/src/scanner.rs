use crate::models::{HostInfo, ServiceInfo};
use quick_xml::events::Event;
use quick_xml::reader::Reader;
use std::process::Stdio;
use tokio::process::Command;

/// Exécute Nmap et retourne la sortie XML brute
pub async fn run_nmap_command(
    target: &str,
    ports: Option<&str>,
    scan_type: &str,
) -> Result<String, String> {
    let mut args = vec![
        "run",
        "--rm",
        "--network",
        "aeroshield_aeroshield-net",
        "instrumentisto/nmap",
        "-oX",
        "-",
        "-sV",
        "--open",
    ];

    if scan_type == "full" {
        args.push("-p-");
    } else if let Some(p) = ports {
        args.push("-p");
        args.push(p);
    } else {
        args.push("--top-ports");
        args.push("1000");
    }
    args.push(target);

    tracing::info!("Running: docker {}", args.join(" "));

    let output = Command::new("docker")
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|e| format!("Failed to execute docker nmap: {}", e))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        // Nmap sometimes returns non-zero for partial results, check if we got XML output
        let stdout = String::from_utf8_lossy(&output.stdout);
        if stdout.contains("<nmaprun") {
            return Ok(stdout.to_string());
        }
        return Err(format!("Nmap error: {}", stderr));
    }

    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

/// Parse la sortie XML de Nmap en objets métier
pub fn parse_nmap_xml(xml_data: &str) -> Result<Vec<HostInfo>, String> {
    let mut hosts = Vec::new();
    let mut reader = Reader::from_str(xml_data);
    reader.trim_text(true);

    let mut buf = Vec::new();
    let mut current_host: Option<HostBuilder> = None;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) | Ok(Event::Empty(ref e)) => {
                let tag_name = e.name();
                match tag_name.as_ref() {
                    b"host" => {
                        current_host = Some(HostBuilder::default());
                    }
                    b"address" => {
                        if let Some(ref mut host) = current_host {
                            let mut addr_type = String::new();
                            let mut addr = String::new();
                            for attr in e.attributes().flatten() {
                                match attr.key.as_ref() {
                                    b"addr" => {
                                        addr =
                                            String::from_utf8_lossy(&attr.value).to_string();
                                    }
                                    b"addrtype" => {
                                        addr_type =
                                            String::from_utf8_lossy(&attr.value).to_string();
                                    }
                                    _ => {}
                                }
                            }
                            if addr_type == "ipv4" || addr_type == "ipv6" {
                                host.ip = addr;
                            }
                        }
                    }
                    b"hostname" => {
                        if let Some(ref mut host) = current_host {
                            for attr in e.attributes().flatten() {
                                if attr.key.as_ref() == b"name" {
                                    host.hostname =
                                        String::from_utf8_lossy(&attr.value).to_string();
                                }
                            }
                        }
                    }
                    b"status" => {
                        if let Some(ref mut host) = current_host {
                            for attr in e.attributes().flatten() {
                                if attr.key.as_ref() == b"state" {
                                    host.state =
                                        String::from_utf8_lossy(&attr.value).to_string();
                                }
                            }
                        }
                    }
                    b"port" => {
                        if let Some(ref mut host) = current_host {
                            let mut svc = ServiceBuilder::default();
                            for attr in e.attributes().flatten() {
                                match attr.key.as_ref() {
                                    b"protocol" => {
                                        svc.protocol =
                                            String::from_utf8_lossy(&attr.value).to_string();
                                    }
                                    b"portid" => {
                                        svc.port = String::from_utf8_lossy(&attr.value)
                                            .parse()
                                            .unwrap_or(0);
                                    }
                                    _ => {}
                                }
                            }
                            host.current_service = Some(svc);
                        }
                    }
                    b"state" => {
                        if let Some(ref mut host) = current_host {
                            if let Some(ref mut svc) = host.current_service {
                                for attr in e.attributes().flatten() {
                                    if attr.key.as_ref() == b"state" {
                                        svc.state =
                                            String::from_utf8_lossy(&attr.value).to_string();
                                    }
                                }
                            }
                        }
                    }
                    b"service" => {
                        if let Some(ref mut host) = current_host {
                            if let Some(ref mut svc) = host.current_service {
                                for attr in e.attributes().flatten() {
                                    match attr.key.as_ref() {
                                        b"name" => {
                                            svc.service = String::from_utf8_lossy(&attr.value)
                                                .to_string();
                                        }
                                        b"product" => {
                                            svc.product = String::from_utf8_lossy(&attr.value)
                                                .to_string();
                                        }
                                        b"version" => {
                                            svc.version = String::from_utf8_lossy(&attr.value)
                                                .to_string();
                                        }
                                        b"extrainfo" => {
                                            svc.extra_info =
                                                String::from_utf8_lossy(&attr.value).to_string();
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                    }
                    b"cpe" => {
                        // CPE is a text element, handle in Text event
                    }
                    _ => {}
                }
            }
            Ok(Event::Text(ref e)) => {
                if let Some(ref mut host) = current_host {
                    if let Some(ref mut svc) = host.current_service {
                        let text = e.unescape().unwrap_or_default().to_string();
                        if text.starts_with("cpe:") {
                            svc.cpe = text;
                        }
                    }
                }
            }
            Ok(Event::End(ref e)) => match e.name().as_ref() {
                b"port" => {
                    if let Some(ref mut host) = current_host {
                        if let Some(svc) = host.current_service.take() {
                            host.services.push(svc.build());
                        }
                    }
                }
                b"host" => {
                    if let Some(host) = current_host.take() {
                        hosts.push(host.build());
                    }
                }
                _ => {}
            },
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(format!(
                    "Error parsing XML at position {}: {:?}",
                    reader.buffer_position(),
                    e
                ));
            }
            _ => {}
        }
        buf.clear();
    }

    Ok(hosts)
}

// ============================================================
// Builder helpers
// ============================================================

#[derive(Default)]
struct HostBuilder {
    ip: String,
    hostname: String,
    state: String,
    services: Vec<ServiceInfo>,
    current_service: Option<ServiceBuilder>,
}

impl HostBuilder {
    fn build(self) -> HostInfo {
        HostInfo {
            ip: self.ip,
            hostname: self.hostname,
            state: if self.state.is_empty() {
                "up".into()
            } else {
                self.state
            },
            services: self.services,
        }
    }
}

#[derive(Default)]
struct ServiceBuilder {
    port: u16,
    protocol: String,
    state: String,
    service: String,
    product: String,
    version: String,
    extra_info: String,
    cpe: String,
}

impl ServiceBuilder {
    fn build(self) -> ServiceInfo {
        ServiceInfo {
            port: self.port,
            protocol: self.protocol,
            state: self.state,
            service: self.service,
            product: self.product,
            version: self.version,
            extra_info: self.extra_info,
            cpe: self.cpe,
            cves: None,
        }
    }
}

// ============================================================
// Tests
// ============================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_nmap_xml_with_services() {
        let sample_xml = r#"
            <?xml version="1.0" ?>
            <nmaprun scanner="nmap">
                <host>
                    <status state="up"/>
                    <address addr="172.28.0.10" addrtype="ipv4"/>
                    <hostnames>
                        <hostname name="target-1" type="PTR"/>
                    </hostnames>
                    <ports>
                        <port protocol="tcp" portid="23">
                            <state state="open"/>
                            <service name="telnet" product="Linux telnetd"/>
                        </port>
                        <port protocol="tcp" portid="6379">
                            <state state="open"/>
                            <service name="redis" product="Redis" version="6.0.16">
                                <cpe>cpe:/a:redis:redis:6.0.16</cpe>
                            </service>
                        </port>
                    </ports>
                </host>
            </nmaprun>
        "#;

        let hosts = parse_nmap_xml(sample_xml).unwrap();
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].ip, "172.28.0.10");
        assert_eq!(hosts[0].hostname, "target-1");
        assert_eq!(hosts[0].state, "up");
        assert_eq!(hosts[0].services.len(), 2);
        assert_eq!(hosts[0].services[0].port, 23);
        assert_eq!(hosts[0].services[0].service, "telnet");
        assert_eq!(hosts[0].services[1].port, 6379);
        assert_eq!(hosts[0].services[1].service, "redis");
        assert_eq!(hosts[0].services[1].version, "6.0.16");
    }

    #[test]
    fn test_parse_nmap_xml_empty() {
        let sample_xml = r#"<?xml version="1.0" ?><nmaprun scanner="nmap"></nmaprun>"#;
        let hosts = parse_nmap_xml(sample_xml).unwrap();
        assert_eq!(hosts.len(), 0);
    }

    #[test]
    fn test_parse_nmap_xml_multiple_hosts() {
        let sample_xml = r#"
            <?xml version="1.0" ?>
            <nmaprun>
                <host>
                    <address addr="172.28.0.10" addrtype="ipv4"/>
                    <status state="up"/>
                </host>
                <host>
                    <address addr="172.28.0.11" addrtype="ipv4"/>
                    <status state="up"/>
                </host>
            </nmaprun>
        "#;
        let hosts = parse_nmap_xml(sample_xml).unwrap();
        assert_eq!(hosts.len(), 2);
    }
}
