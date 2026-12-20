//! Manual, signed application updates. Nothing runs on launch: the Settings
//! page invokes these commands only after an explicit click by the analyst.
use serde::Serialize;
use tauri::AppHandle;
use tauri_plugin_updater::UpdaterExt;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateInfo {
    pub version: String,
    pub notes: String,
    pub date: Option<String>,
}

#[tauri::command]
pub async fn check_update(app: AppHandle) -> Result<Option<UpdateInfo>, String> {
    let updater = app
        .updater()
        .map_err(|e| format!("تعذر تهيئة التحديث: {e}"))?;
    let update = updater
        .check()
        .await
        .map_err(|e| format!("تعذر التحقق من التحديث: {e}"))?;
    Ok(update.map(|u| UpdateInfo {
        version: u.version,
        notes: u.body.unwrap_or_default(),
        date: u.date.map(|d| d.to_string()),
    }))
}

/// Re-checks the release, downloads it, verifies its signature against the
/// configured public key, installs it and relaunches the app.
#[tauri::command]
pub async fn install_update(app: AppHandle) -> Result<(), String> {
    let updater = app
        .updater()
        .map_err(|e| format!("تعذر تهيئة التحديث: {e}"))?;
    let Some(update) = updater
        .check()
        .await
        .map_err(|e| format!("تعذر التحقق من التحديث: {e}"))?
    else {
        return Err("لا يوجد تحديث متاح للتثبيت.".to_string());
    };
    update
        .download_and_install(|_, _| {}, || {})
        .await
        .map_err(|e| format!("تعذر تثبيت التحديث: {e}"))?;
    app.restart();
}
