use serde_json::Value;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

/// Parse le fichier notice.log de Zeek
pub fn parse_zeek_notices(log_path: &str) -> Result<Vec<Value>, String> {
    let path = Path::new(log_path);
    if !path.exists() {
        // Retourne un vecteur vide si le fichier n'existe pas encore
        return Ok(Vec::new());
    }

    let file = File::open(&path).map_err(|e| e.to_string())?;
    let reader = BufReader::new(file);
    let mut notices = Vec::new();

    for line in reader.lines() {
        if let Ok(l) = line {
            if l.trim().is_empty() {
                continue;
            }
            if let Ok(json_val) = serde_json::from_str::<Value>(&l) {
                notices.push(json_val);
            }
        }
    }

    Ok(notices)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn test_parse_zeek_notices() {
        let mut temp_file = NamedTempFile::new().unwrap();
        writeln!(temp_file, r#"{{"ts":1710000000.0, "note":"Scan", "msg":"Port scan detected"}}"#).unwrap();
        writeln!(temp_file, r#"{{"ts":1710000005.0, "note":"SSH::Password_Guessing", "msg":"Bruteforce"}}"#).unwrap();

        let notices = parse_zeek_notices(temp_file.path().to_str().unwrap()).unwrap();
        
        assert_eq!(notices.len(), 2);
        assert_eq!(notices[0]["note"], "Scan");
        assert_eq!(notices[1]["note"], "SSH::Password_Guessing");
    }

    #[test]
    fn test_parse_zeek_notices_missing_file() {
        let notices = parse_zeek_notices("/tmp/does_not_exist.log").unwrap();
        assert_eq!(notices.len(), 0);
    }
}
