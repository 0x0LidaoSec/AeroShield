use reqwest::Client;
use serde_json::Value;

/// Fait une requête vers l'API NVD pour trouver les CVEs associées à un CPE
pub async fn fetch_cves_for_cpe(client: &Client, cpe_name: &str, api_key: Option<&str>) -> Result<Vec<Value>, String> {
    if cpe_name.is_empty() {
        return Ok(Vec::new());
    }

    let url = format!("https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName={}", cpe_name);
    
    let mut req = client.get(&url);
    if let Some(key) = api_key {
        req = req.header("apiKey", key);
    }

    let resp = req.send().await.map_err(|e| e.to_string())?;
    
    if !resp.status().is_success() {
        return Err(format!("NVD API error: {}", resp.status()));
    }

    let json_resp: Value = resp.json().await.map_err(|e| e.to_string())?;
    
    let vulnerabilities = json_resp["vulnerabilities"].as_array()
        .cloned()
        .unwrap_or_default();

    Ok(vulnerabilities)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fetch_cves_empty_cpe() {
        let client = Client::new();
        // Since it's async, we use a simple block_on for unit test or Tokio test
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let res = fetch_cves_for_cpe(&client, "", None).await;
            assert!(res.is_ok());
            assert_eq!(res.unwrap().len(), 0);
        });
    }
}
