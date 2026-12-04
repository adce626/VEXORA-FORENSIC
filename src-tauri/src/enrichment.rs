//! External hash enrichment: VirusTotal, MalwareBazaar and HashLookup.
//!
//! Results are cached in the case database; API keys come from the secrets
//! store and never enter the UI, reports, logs or audit details. A local
//! sliding-window limiter keeps each provider inside its free-tier budget.

use crate::case::{lock, AppState};
use crate::db;
use crate::secrets;
use crate::timefmt;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use tauri::{AppHandle, State};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnrichmentInput {
    pub case_id: String,
    pub provider: String,
    pub hashes: Vec<String>,
    /// Bypass the local cache for this lookup.
    #[serde(default)]
    pub refresh: bool,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct EnrichmentHit {
    pub provider: String,
    pub hash: String,
    pub status: String,
    pub verdict: String,
    pub detail: String,
    pub cached: bool,
    pub fetched_utc: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EnrichmentResult {
    pub provider: String,
    pub hits: Vec<EnrichmentHit>,
    pub queried: usize,
    pub cached: usize,
    pub rate_limited: bool,
    pub note: String,
}

fn limits(provider: &str) -> Option<(usize, Duration)> {
    match provider {
        // VirusTotal free tier: 4 lookups/minute.
        "virustotal" => Some((4, Duration::from_secs(60))),
        // Abuse.ch asks for gentle use; one request every two seconds.
        "malwarebazaar" => Some((1, Duration::from_secs(2))),
        "hashlookup" => Some((10, Duration::from_secs(1))),
        _ => None,
    }
}

static RATE: OnceLock<Mutex<HashMap<String, Vec<Instant>>>> = OnceLock::new();

fn try_acquire(provider: &str) -> bool {
    let Some((max, window)) = limits(provider) else {
        return false;
    };
    let map = RATE.get_or_init(|| Mutex::new(HashMap::new()));
    let Ok(mut map) = map.lock() else {
        return false;
    };
    let now = Instant::now();
    let calls = map.entry(provider.to_string()).or_default();
    calls.retain(|t| now.duration_since(*t) < window);
    if calls.len() >= max {
        return false;
    }
    calls.push(now);
    true
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64 && value.chars().all(|c| c.is_ascii_hexdigit())
}

async fn lookup_virustotal(
    client: &reqwest::Client,
    hash: &str,
    key: &str,
) -> Result<(String, String, String), String> {
    let resp = client
        .get(format!("https://www.virustotal.com/api/v3/files/{hash}"))
        .header("x-apikey", key)
        .send()
        .await
        .map_err(|e| format!("تعذر الاتصال بـ VirusTotal: {e}"))?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok((
            "not_found".into(),
            "unknown".into(),
            "لم تُرصد البصمة في VirusTotal.".into(),
        ));
    }
    if resp.status() == reqwest::StatusCode::UNAUTHORIZED
        || resp.status() == reqwest::StatusCode::FORBIDDEN
    {
        return Err("مفتاح VirusTotal مرفوض أو غير مخوّل.".into());
    }
    if resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
        return Ok((
            "rate_limited".into(),
            "unknown".into(),
            "VirusTotal رفض الطلب (429).".into(),
        ));
    }
    if !resp.status().is_success() {
        return Err(format!("VirusTotal أعاد الحالة {}", resp.status()));
    }
    let v: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("رد VirusTotal غير صالح: {e}"))?;
    let attrs = &v["data"]["attributes"];
    let stats = &attrs["last_analysis_stats"];
    let malicious = stats["malicious"].as_i64().unwrap_or(0);
    let suspicious = stats["suspicious"].as_i64().unwrap_or(0);
    let undetected = stats["undetected"].as_i64().unwrap_or(0);
    let name = attrs["meaningful_name"]
        .as_str()
        .or_else(|| attrs["type_description"].as_str())
        .unwrap_or("");
    let verdict = if malicious > 0 {
        "malicious"
    } else if suspicious > 0 {
        "suspicious"
    } else {
        "harmless"
    };
    Ok((
        "found".into(),
        verdict.into(),
        format!(
            "malicious={malicious} suspicious={suspicious} undetected={undetected}{}",
            if name.is_empty() {
                String::new()
            } else {
                format!(" name={name}")
            }
        ),
    ))
}

async fn lookup_malwarebazaar(
    client: &reqwest::Client,
    hash: &str,
    key: Option<&str>,
) -> Result<(String, String, String), String> {
    let mut req = client
        .post("https://mb-api.abuse.ch/api/v1/")
        .form(&[("query", "get_info"), ("hash", hash)]);
    if let Some(key) = key {
        req = req.header("Auth-Key", key);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("تعذر الاتصال بـ MalwareBazaar: {e}"))?;
    if resp.status() == reqwest::StatusCode::UNAUTHORIZED
        || resp.status() == reqwest::StatusCode::FORBIDDEN
    {
        return Err("مفتاح MalwareBazaar مرفوض أو غير مخوّل.".into());
    }
    if resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
        return Ok((
            "rate_limited".into(),
            "unknown".into(),
            "MalwareBazaar رفض الطلب (429).".into(),
        ));
    }
    if !resp.status().is_success() {
        return Err(format!("MalwareBazaar أعاد الحالة {}", resp.status()));
    }
    let v: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("رد MalwareBazaar غير صالح: {e}"))?;
    let status = v["query_status"].as_str().unwrap_or("");
    if status == "hash_not_found" || status == "no_results" || status == "illegal_hash" {
        return Ok((
            "not_found".into(),
            "unknown".into(),
            "البصمة غير موجودة في MalwareBazaar.".into(),
        ));
    }
    if status != "ok" {
        return Err(format!("MalwareBazaar أعاد query_status={status}"));
    }
    let row = &v["data"][0];
    let signature = row["signature"].as_str().unwrap_or("");
    let name = row["file_name"].as_str().unwrap_or("");
    let first = row["first_seen"].as_str().unwrap_or("");
    Ok((
        "found".into(),
        "malicious".into(),
        format!(
            "signature={}{}{}",
            if signature.is_empty() {
                "unknown"
            } else {
                signature
            },
            if name.is_empty() {
                String::new()
            } else {
                format!(" file={name}")
            },
            if first.is_empty() {
                String::new()
            } else {
                format!(" first_seen={first}")
            }
        ),
    ))
}

async fn lookup_hashlookup(
    client: &reqwest::Client,
    hash: &str,
) -> Result<(String, String, String), String> {
    let resp = client
        .get(format!("https://hashlookup.circl.lu/lookup/sha256/{hash}"))
        .send()
        .await
        .map_err(|e| format!("تعذر الاتصال بـ HashLookup: {e}"))?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok((
            "not_found".into(),
            "unknown".into(),
            "البصمة غير موجودة في HashLookup.".into(),
        ));
    }
    if resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
        return Ok((
            "rate_limited".into(),
            "unknown".into(),
            "HashLookup رفض الطلب (429).".into(),
        ));
    }
    if !resp.status().is_success() {
        return Err(format!("HashLookup أعاد الحالة {}", resp.status()));
    }
    let v: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("رد HashLookup غير صالح: {e}"))?;
    let name = v["FileName"].as_str().unwrap_or("");
    let trust = v["hashlookup:trust"].as_i64().unwrap_or(0);
    let known = &v["KnownMalicious"];
    let flagged = known
        .as_str()
        .map(|s| !s.trim().is_empty())
        .or_else(|| known.as_array().map(|a| !a.is_empty()))
        .unwrap_or(false);
    Ok((
        "found".into(),
        if flagged { "malicious" } else { "known" }.into(),
        format!(
            "trust={trust}{}{}",
            if name.is_empty() {
                String::new()
            } else {
                format!(" file={name}")
            },
            if flagged {
                format!(" known_malicious={known}")
            } else {
                String::new()
            }
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_sha256_hashes_are_accepted() {
        assert!(is_sha256(&"a".repeat(64)));
        assert!(!is_sha256(&"a".repeat(63)));
        assert!(!is_sha256("not-a-hash"));
        assert!(!is_sha256(&"z".repeat(64)));
    }

    #[test]
    fn provider_limits_match_the_free_tiers() {
        assert_eq!(limits("virustotal").unwrap().0, 4);
        assert_eq!(limits("malwarebazaar").unwrap().0, 1);
        assert_eq!(limits("hashlookup").unwrap().0, 10);
        assert!(limits("unknown").is_none());
    }
}

#[tauri::command]
pub async fn enrichment_lookup(
    app: AppHandle,
    state: State<'_, AppState>,
    input: EnrichmentInput,
) -> Result<EnrichmentResult, String> {
    let provider = input.provider.trim().to_lowercase();
    if limits(&provider).is_none() {
        return Err(format!("مزوّد إثراء غير مدعوم: {provider}"));
    }
    {
        let conn = lock(&state)?;
        db::ensure_open(&conn, &input.case_id)?;
        db::get_case(&conn, &input.case_id)?
            .ok_or_else(|| format!("القضية غير موجودة: {}", input.case_id))?;
    }
    let key = secrets::get(&app, &provider);
    if provider == "virustotal" && key.is_none() {
        return Err("مفتاح VirusTotal غير مضبوط. أضفه من الإعدادات → مفاتيح الإثراء.".into());
    }

    let mut seen = HashSet::new();
    let hashes: Vec<String> = input
        .hashes
        .iter()
        .map(|h| h.trim().to_lowercase())
        .filter(|h| is_sha256(h))
        .filter(|h| seen.insert(h.clone()))
        .take(200)
        .collect();
    if hashes.is_empty() {
        return Ok(EnrichmentResult {
            provider: provider.clone(),
            hits: Vec::new(),
            queried: 0,
            cached: 0,
            rate_limited: false,
            note: "لا بصمات SHA-256 صالحة للإثراء.".into(),
        });
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .user_agent(concat!("VEXORA/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| format!("تعذر تهيئة عميل HTTP: {e}"))?;

    let mut hits = Vec::new();
    let mut queried = 0usize;
    let mut cached = 0usize;
    let mut rate_limited = false;

    for hash in &hashes {
        if !input.refresh {
            let conn = lock(&state)?;
            if let Some(row) = db::enrichment_cached(&conn, &provider, hash)? {
                cached += 1;
                hits.push(EnrichmentHit {
                    provider: provider.clone(),
                    hash: hash.clone(),
                    status: row.status,
                    verdict: row.verdict,
                    detail: row.detail,
                    cached: true,
                    fetched_utc: row.fetched_utc,
                });
                continue;
            }
        }
        if !try_acquire(&provider) {
            rate_limited = true;
            break;
        }
        let result = match provider.as_str() {
            "virustotal" => lookup_virustotal(&client, hash, key.as_deref().unwrap_or("")).await,
            "malwarebazaar" => lookup_malwarebazaar(&client, hash, key.as_deref()).await,
            "hashlookup" => lookup_hashlookup(&client, hash).await,
            _ => unreachable!(),
        };
        queried += 1;
        match result {
            Ok((status, verdict, detail)) => {
                let fetched = timefmt::now_utc();
                if status != "rate_limited" {
                    let conn = lock(&state)?;
                    db::put_enrichment(
                        &conn,
                        &db::CachedEnrichment {
                            provider: provider.clone(),
                            hash: hash.clone(),
                            status: status.clone(),
                            verdict: verdict.clone(),
                            detail: detail.clone(),
                            fetched_utc: fetched.clone(),
                        },
                    )?;
                } else {
                    rate_limited = true;
                }
                hits.push(EnrichmentHit {
                    provider: provider.clone(),
                    hash: hash.clone(),
                    status,
                    verdict,
                    detail,
                    cached: false,
                    fetched_utc: fetched,
                });
                if rate_limited {
                    break;
                }
            }
            Err(error) => {
                hits.push(EnrichmentHit {
                    provider: provider.clone(),
                    hash: hash.clone(),
                    status: "error".into(),
                    verdict: "unknown".into(),
                    detail: error,
                    cached: false,
                    fetched_utc: timefmt::now_utc(),
                });
            }
        }
    }

    {
        let conn = lock(&state)?;
        db::audit(
            &conn,
            Some(&input.case_id),
            "enrichment.lookup",
            &format!(
                "provider={provider} hashes={} queried={queried} cached={cached} rate_limited={rate_limited}",
                hashes.len()
            ),
        )?;
    }

    Ok(EnrichmentResult {
        provider: provider.clone(),
        hits,
        queried,
        cached,
        rate_limited,
        note: format!(
            "{provider}: {queried} استعلاماً جديداً، {cached} من الذاكرة المحلية{}.",
            if rate_limited {
                " — توقف مؤقتاً بسبب حد المعدل"
            } else {
                ""
            }
        ),
    })
}
