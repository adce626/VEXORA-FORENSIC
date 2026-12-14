//! API keys for external enrichment.
//!
//! Keys live in the app's local data folder (`secrets.json`), never in the
//! project, the database, reports or the audit trail. The UI can set a key and
//! ask whether one is configured, but can never read it back.

use serde::Serialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use tauri::{AppHandle, Manager};

const FILE: &str = "secrets.json";

fn env_name(provider: &str) -> Option<&'static str> {
    match provider {
        "virustotal" => Some("VIRUSTOTAL_API_KEY"),
        "malwarebazaar" => Some("MALWAREBAZAAR_AUTH_KEY"),
        "hashlookup" => Some("HASHLOOKUP_API_KEY"),
        _ => None,
    }
}

fn secret_name(provider: &str) -> Option<&'static str> {
    match provider {
        "virustotal" => Some("virustotal_api_key"),
        "malwarebazaar" => Some("malwarebazaar_auth_key"),
        "hashlookup" => Some("hashlookup_api_key"),
        _ => None,
    }
}

fn path(app: &AppHandle) -> Result<PathBuf, String> {
    let dir = app
        .path()
        .app_local_data_dir()
        .map_err(|e| format!("تعذر تحديد مجلد بيانات التطبيق: {e}"))?;
    fs::create_dir_all(&dir).map_err(|e| format!("تعذر إنشاء مجلد الأسرار: {e}"))?;
    Ok(dir.join(FILE))
}

fn load(app: &AppHandle) -> BTreeMap<String, String> {
    let Ok(p) = path(app) else {
        return BTreeMap::new();
    };
    let Ok(bytes) = fs::read(&p) else {
        return BTreeMap::new();
    };
    if bytes.is_empty() {
        return BTreeMap::new();
    }
    // Legacy plaintext JSON: migrate to the encrypted form on Windows.
    if bytes.first() == Some(&b'{') {
        if let Ok(map) = serde_json::from_slice::<BTreeMap<String, String>>(&bytes) {
            let _ = save(app, &map);
            return map;
        }
        return BTreeMap::new();
    }
    #[cfg(windows)]
    {
        if let Ok(dec) = crate::dpapi::unprotect(&bytes) {
            if let Ok(map) = serde_json::from_slice::<BTreeMap<String, String>>(&dec) {
                return map;
            }
        }
    }
    BTreeMap::new()
}

fn save(app: &AppHandle, values: &BTreeMap<String, String>) -> Result<(), String> {
    let p = path(app)?;
    let text = serde_json::to_string_pretty(values).map_err(|e| e.to_string())?;
    #[cfg(windows)]
    let out =
        crate::dpapi::protect(text.as_bytes()).map_err(|e| format!("تعذر تشفير الأسرار: {e}"))?;
    #[cfg(not(windows))]
    let out = text.into_bytes();
    let tmp = p.with_extension("json.tmp");
    fs::write(&tmp, &out).map_err(|e| format!("تعذر حفظ الأسرار: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, &p).map_err(|e| format!("تعذر تثبيت ملف الأسرار: {e}"))?;
    Ok(())
}

/// Looks a key up: environment first (for CI/headless use), then the local store.
pub fn get(app: &AppHandle, provider: &str) -> Option<String> {
    if let Some(name) = env_name(provider) {
        if let Ok(value) = std::env::var(name) {
            if !value.trim().is_empty() {
                return Some(value.trim().to_string());
            }
        }
    }
    let name = secret_name(provider)?;
    let values = load(app);
    values.get(name).cloned().filter(|v| !v.trim().is_empty())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EnrichmentKeysStatus {
    pub virustotal: bool,
    pub malwarebazaar: bool,
    pub hashlookup: bool,
}

#[tauri::command]
pub fn enrichment_keys_status(app: AppHandle) -> Result<EnrichmentKeysStatus, String> {
    Ok(EnrichmentKeysStatus {
        virustotal: get(&app, "virustotal").is_some(),
        malwarebazaar: get(&app, "malwarebazaar").is_some(),
        hashlookup: get(&app, "hashlookup").is_some(),
    })
}

/// Empty key removes the stored value. The key is never echoed or audited.
#[tauri::command]
pub fn set_enrichment_key(app: AppHandle, provider: String, key: String) -> Result<(), String> {
    let name = secret_name(&provider).ok_or_else(|| format!("مزوّد غير معروف: {provider}"))?;
    let mut values = load(&app);
    let trimmed = key.trim();
    if trimmed.is_empty() {
        values.remove(name);
    } else {
        values.insert(name.to_string(), trimmed.to_string());
    }
    save(&app, &values)
}
