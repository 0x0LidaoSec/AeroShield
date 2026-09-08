use reqwest::Client;
use serde_json::{json, Value};

/// Envoie les résultats du scan et de Zeek à DeepSeek pour une analyse avancée
pub async fn analyze_scan_results(
    client: &Client,
    api_key: &str,
    model: &str,
    nmap_results: &Value,
    zeek_results: &Value,
) -> Result<Value, String> {
    let url = "https://api.deepseek.com/chat/completions";

    let system_prompt = r#"You are an elite IoT/OT cybersecurity expert for an airport security platform.
You will receive Nmap scan results and Zeek IDS network logs.
Your task is to analyze these inputs, identify risks, and suggest remediation steps in both FR and EN.
You MUST reply strictly in JSON matching this schema:
{
  "severity": "LOW|MEDIUM|HIGH|CRITICAL",
  "executive_summary_fr": "...",
  "executive_summary_en": "...",
  "remediation_plan": [
    { "step_fr": "...", "step_en": "...", "priority": "HIGH" }
  ],
  "recommended_scan_command": "nmap ..."
}"#;

    let user_prompt = format!(
        "NMAP RESULTS:\n{}\n\nZEEK LOGS:\n{}",
        serde_json::to_string_pretty(nmap_results).unwrap_or_default(),
        serde_json::to_string_pretty(zeek_results).unwrap_or_default()
    );

    let payload = json!({
        "model": model,
        "response_format": { "type": "json_object" },
        "messages": [
            { "role": "system", "content": system_prompt },
            { "role": "user", "content": user_prompt }
        ],
        "temperature": 0.2
    });

    let resp = client
        .post(url)
        .header("Authorization", format!("Bearer {}", api_key))
        .json(&payload)
        .send()
        .await
        .map_err(|e| e.to_string())?;

    if !resp.status().is_success() {
        return Err(format!("DeepSeek API error: {}", resp.status()));
    }

    let json_resp: Value = resp.json().await.map_err(|e| e.to_string())?;
    
    let content = json_resp["choices"][0]["message"]["content"]
        .as_str()
        .unwrap_or("{}");

    let parsed_analysis: Value = serde_json::from_str(content).map_err(|e| e.to_string())?;
    Ok(parsed_analysis)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ai_payload_formatting() {
        // We only test payload formatting in unit tests.
        // The actual API call is tested in integration tests.
        let nmap = json!({"hosts": []});
        let zeek = json!({"connections": []});
        
        let user_prompt = format!(
            "NMAP RESULTS:\n{}\n\nZEEK LOGS:\n{}",
            serde_json::to_string_pretty(&nmap).unwrap(),
            serde_json::to_string_pretty(&zeek).unwrap()
        );
        
        assert!(user_prompt.contains("NMAP RESULTS"));
        assert!(user_prompt.contains("ZEEK LOGS"));
    }
}
