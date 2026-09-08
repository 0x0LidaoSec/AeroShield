use super::*;
use quick_xml::events::Event;
use quick_xml::reader::Reader;
use std::process::Stdio;
use tokio::process::Command;

/// Exécute Nmap et retourne la sortie XML brute
pub async fn run_nmap_command(target: &str, ports: Option<&str>, scan_type: &str) -> Result<String, String> {
    let mut args = vec!["-oX", "-", "-sV"];
    
    if scan_type == "full" {
        args.push("-p-");
    } else if let Some(p) = ports {
        args.push("-p");
        args.push(p);
    } else {
        args.push("--top-ports");
        args.push("100");
    }
    args.push(target);

    let output = Command::new("nmap")
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|e| format!("Failed to execute nmap: {}", e))?;

    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).to_string());
    }

    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

/// Parse la sortie XML de Nmap en objets métier
pub fn parse_nmap_xml(xml_data: &str) -> Result<Vec<models::HostInfo>, String> {
    // Implémentation simplifiée pour le moment
    let mut hosts = Vec::new();
    let mut reader = Reader::from_str(xml_data);
    reader.trim_text(true);
    
    let mut buf = Vec::new();
    let mut current_ip = String::new();
    let mut current_hostname = String::new();
    
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => {
                match e.name().as_ref() {
                    b"address" => {
                        for attr in e.attributes() {
                            let attr = attr.map_err(|e| e.to_string())?;
                            if attr.key.as_ref() == b"addr" {
                                current_ip = String::from_utf8_lossy(&attr.value).to_string();
                            }
                        }
                    }
                    b"hostname" => {
                        for attr in e.attributes() {
                            let attr = attr.map_err(|e| e.to_string())?;
                            if attr.key.as_ref() == b"name" {
                                current_hostname = String::from_utf8_lossy(&attr.value).to_string();
                            }
                        }
                    }
                    _ => (),
                }
            }
            Ok(Event::End(ref e)) => {
                if e.name().as_ref() == b"host" {
                    hosts.push(models::HostInfo {
                        ip: current_ip.clone(),
                        hostname: current_hostname.clone(),
                        state: "up".to_string(), // Simplifié
                        services: Vec::new(),
                    });
                    current_ip.clear();
                    current_hostname.clear();
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(format!("Error parsing XML at position {}: {:?}", reader.buffer_position(), e)),
            _ => (), // Ignore d'autres événements
        }
        buf.clear();
    }
    
    Ok(hosts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_nmap_xml_basic() {
        let sample_xml = r#"
            <?xml version="1.0" ?>
            <nmaprun scanner="nmap" args="nmap -oX - -sV 127.0.0.1">
                <host>
                    <address addr="127.0.0.1" addrtype="ipv4"/>
                    <hostnames>
                        <hostname name="localhost" type="user"/>
                    </hostnames>
                </host>
            </nmaprun>
        "#;
        
        let hosts = parse_nmap_xml(sample_xml).unwrap();
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].ip, "127.0.0.1");
        assert_eq!(hosts[0].hostname, "localhost");
    }
}
