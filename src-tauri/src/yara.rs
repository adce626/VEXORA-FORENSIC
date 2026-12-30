//! YARA scans: engine diagnosis, analyst-chosen rules, and stored matches.
use crate::case::{lock, AppState};
use crate::csv::csv_cell;
use crate::db;
use crate::{hash, timefmt, vol};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use tauri::{AppHandle, Emitter, Manager, State};

/// Streaming callback used for YARA progress lines.
type LineSink = Option<Box<dyn Fn(&str) + Send>>;

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct YaraStatus {
    pub available: bool,

    pub reason: String,

    /// `vol -vv -h` output (stdout+stderr) used to prove the diagnosis.
    pub raw: String,
}

/// Runs `vol -vv -h` and reports whether the YARA plugins could be imported.
#[tauri::command]
pub async fn yara_status(vol_path: String) -> Result<YaraStatus, String> {
    tauri::async_runtime::spawn_blocking(move || yara_status_blocking(vol_path))
        .await
        .map_err(|e| format!("فشل فحص حالة YARA: {e}"))?
}

fn yara_status_blocking(vol_path: String) -> Result<YaraStatus, String> {
    let text = vol::verbose_help(&vol_path)?;

    let missing = text.contains("Neither yara-x nor yara-python")
        || text.contains("No module named 'yara_x'")
        || text.contains("No module named 'yara'");

    let listed = text.contains("YaraScan") || text.contains("yarascan");

    let available = !missing && listed;

    let reason = if missing {
        "لم تُحمّل إضافات YARA: وحدة yara-x أو yara-python غير مثبّتة في بيئة Python التي يعمل بها Volatility (vol -vv -h يطبع: Neither yara-x nor yara-python module was found).".to_string()
    } else if !listed {
        "لم تظهر إضافة yarascan في قائمة vol -vv -h؛ تحقق من إصدار Volatility ومن مسار الإضافات."
            .to_string()
    } else {
        "إضافات YARA متاحة في المحرك.".to_string()
    };

    Ok(YaraStatus {
        available,

        reason,

        raw: text,
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct YaraScanInput {
    pub case_id: String,

    /// yarascan.YaraScan | windows.vadyarascan.VadYaraScan
    pub plugin: String,

    pub rules_path: String,

    pub vol_path: String,

    pub symbols_path: String,

    pub offline: bool,

    pub parallelism: String,

    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct YaraScanResult {
    pub plugin: String,

    pub rules_path: String,

    pub rows: Vec<serde_json::Value>,

    pub raw_path: String,

    /// SHA-256 of the rules file used, so the exact rules are citable later.
    pub rules_sha256: String,

    /// Matches written to `yara_matches` (capped) and whether the cap was hit.
    pub stored: usize,

    pub truncated: bool,

    pub counts: Vec<db::YaraRuleCount>,

    pub note: String,
}

/// What a CSV export wrote, what the case holds, and whether the cap was hit.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct YaraExport {
    pub rows: i64,

    pub total: i64,

    pub truncated: bool,
}

/// Writes every stored match of a case to a CSV file the analyst picked,
/// so YARA evidence can be cited outside the app.
#[tauri::command(async)]
pub fn yara_export_csv(
    state: State<'_, AppState>,

    case_id: String,

    path: String,
) -> Result<YaraExport, String> {
    let conn = lock(&state)?;

    let record =
        db::get_case(&conn, &case_id)?.ok_or_else(|| format!("القضية غير موجودة: {case_id}"))?;

    let total = db::yara_match_total(&conn, &case_id)?;

    // Bounded like the store; whatever is left over is reported, not dropped silently.

    let rows = db::yara_matches(&conn, &case_id, YARA_STORE_LIMIT as i64)?;

    let written = rows.len() as i64;

    let mut out = String::from(
        "rule,plugin,offset,pid,target,component,value,rules_path,rules_sha256,scanned_utc\n",
    );

    for matched in &rows {
        let pid = matched.pid.map(|p| p.to_string()).unwrap_or_default();

        let cells = [
            matched.rule.as_str(),
            matched.plugin.as_str(),
            matched.offset.as_deref().unwrap_or(""),
            pid.as_str(),
            matched.target.as_deref().unwrap_or(""),
            matched.component.as_deref().unwrap_or(""),
            matched.value.as_deref().unwrap_or(""),
            matched.rules_path.as_str(),
            matched.rules_sha256.as_str(),
            matched.scanned_utc.as_str(),
        ];

        out.push_str(
            &cells
                .iter()
                .map(|cell| csv_cell(cell))
                .collect::<Vec<_>>()
                .join(","),
        );

        out.push('\n');
    }

    let path = crate::fs_scope::ensure_export_path(&path, &conn)?;

    std::fs::write(&path, out.as_bytes()).map_err(|e| format!("تعذر كتابة ملف CSV: {e}"))?;

    db::audit(
        &conn,
        Some(&case_id),
        "yara.export",
        &format!("csv={} written={written} total={total}", path.display()),
    )?;

    // The plain-text trail must carry the export too, not only the database.

    let _ = db::append_audit_file(
        &PathBuf::from(&record.case_dir),
        &timefmt::now_utc(),
        &case_id,
        "yara.export",
        &format!("csv={} written={written} total={total}", path.display()),
    );

    Ok(export_result(total, written))
}

/// Reports a capped export instead of letting it look complete.
fn export_result(total: i64, written: i64) -> YaraExport {
    YaraExport {
        rows: written,
        total,
        truncated: total > written,
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct YaraFileScanInput {
    pub case_id: String,
    pub rules_path: String,
    pub root: String,
    #[serde(default)]
    pub vol_path: String,
    /// Relative paths under `root` to scan. Empty/absent walks the whole root.
    #[serde(default)]
    pub paths: Option<Vec<String>>,
    #[serde(default)]
    pub max_files: Option<usize>,
    /// Timeout in seconds for the file scan helper (default 300, clamped 5..3600).
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct YaraFileMatch {
    pub rule: String,
    pub namespace: Option<String>,
    pub tags: Vec<String>,
    pub path: String,
    pub rel: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct YaraFileScanResult {
    pub matches: Vec<YaraFileMatch>,
    pub scanned: usize,
    pub skipped: usize,
    pub stored: usize,
    pub truncated: bool,
    pub rules_path: String,
    pub rules_sha256: String,
    pub note: String,
}

/// The bundled engine runs on its own Python; a user-supplied `vol.exe` may not,
/// so fall back to `python` on PATH when the bundled interpreter is unavailable.
fn yara_python(vol_path: &str) -> Result<PathBuf, String> {
    if let Ok(engine) = vol::resolve_engine(vol_path) {
        if !engine.prefix.is_empty() {
            vol::check_engine_integrity(&engine)?;
            return Ok(engine.program);
        }
        if let Some(dir) = PathBuf::from(&engine.label).parent() {
            let sibling = dir.join("python").join("python.exe");
            if sibling.is_file() {
                return Ok(sibling);
            }
        }
    }
    for candidate in ["python", "python3"] {
        if std::process::Command::new(candidate)
            .arg("--version")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
        {
            return Ok(PathBuf::from(candidate));
        }
    }
    Err("تعذر العثور على Python مع yara-x لفحص الملفات؛ استخدم المحرك المضمّن.".to_string())
}

/// Runs YARA-X over extracted files (or a targeted list of persistence
/// artifacts) and stores the matches under the `filesystem` plugin.
#[tauri::command]
pub async fn yara_scan_files(
    state: State<'_, AppState>,
    input: YaraFileScanInput,
) -> Result<YaraFileScanResult, String> {
    let rules = PathBuf::from(input.rules_path.trim().trim_matches('"'));
    if !rules.is_file() {
        return Err("ملف قواعد YARA غير موجود أو ليس ملفاً.".to_string());
    }
    let root = PathBuf::from(input.root.trim().trim_matches('"'));
    if !root.is_dir() {
        return Err(format!("مجلد الاستخراج غير موجود: {}", root.display()));
    }
    {
        let conn = lock(&state)?;
        db::ensure_open(&conn, &input.case_id)?;
        db::get_case(&conn, &input.case_id)?
            .ok_or_else(|| format!("القضية غير موجودة: {}", input.case_id))?;
    }
    let control = state.scan.begin_aux("yara_files", &input.case_id)?;
    let python = yara_python(&input.vol_path)?;
    let temp = tempfile::Builder::new()
        .prefix("vexora-yara-")
        .tempdir()
        .map_err(|e| format!("تعذر إنشاء مجلد مؤقت لفحص YARA: {e}"))?;
    let script = temp.path().join("scan.py");
    let out = temp.path().join("out.json");
    let paths_file = input
        .paths
        .as_ref()
        .filter(|p| !p.is_empty())
        .map(|_| temp.path().join("paths.json"));
    std::fs::write(&script, YARA_FILE_SCAN_PY)
        .map_err(|e| format!("تعذر كتابة سكربت YARA: {e}"))?;
    if let (Some(file), Some(list)) = (&paths_file, &input.paths) {
        let absolute: Vec<String> = list
            .iter()
            .map(|rel| {
                let p = PathBuf::from(rel);
                if p.is_absolute() {
                    p.to_string_lossy().to_string()
                } else {
                    root.join(p).to_string_lossy().to_string()
                }
            })
            .collect();
        std::fs::write(
            file,
            serde_json::to_vec(&absolute).map_err(|e| e.to_string())?,
        )
        .map_err(|e| format!("تعذر كتابة قائمة ملفات YARA: {e}"))?;
    }
    let max_files = input.max_files.unwrap_or(5000).clamp(1, 20_000);
    let mut cmd = std::process::Command::new(&python);
    // `-B`: bytecode written into the engine folder is not in its manifest.
    cmd.arg("-B")
        .arg(&script)
        .arg(&rules)
        .arg(&root)
        .arg(&out)
        .arg(
            paths_file
                .as_ref()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|| "-".to_string()),
        )
        .arg(max_files.to_string())
        .env("PYTHONUTF8", "1")
        .env("PYTHONIOENCODING", "utf-8")
        .stdin(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let timeout_secs = input.timeout_secs.unwrap_or(300).clamp(5, 3600);
    let output = vol::run_captured(
        &mut cmd,
        std::time::Duration::from_secs(timeout_secs),
        Some(&control),
    )?;
    if output.timed_out {
        return Err(format!(
            "انتهت مهلة فحص YARA للملفات بعد {timeout_secs} ثانية."
        ));
    }
    if !output.status.success() {
        let tail: String = String::from_utf8_lossy(&output.stderr)
            .chars()
            .rev()
            .take(400)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        return Err(format!("فشل فحص YARA للملفات: {tail}"));
    }
    let text = std::fs::read_to_string(&out).map_err(|e| format!("تعذر قراءة نتيجة YARA: {e}"))?;
    let parsed: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("نتيجة YARA غير صالحة: {e}"))?;
    let scanned = parsed["scanned"].as_u64().unwrap_or(0) as usize;
    let skipped = parsed["skipped"].as_u64().unwrap_or(0) as usize;
    let matches: Vec<YaraFileMatch> = parsed["matches"]
        .as_array()
        .map(|rows| {
            rows.iter()
                .filter_map(|m| {
                    Some(YaraFileMatch {
                        rule: m["rule"].as_str()?.to_string(),
                        namespace: m["namespace"].as_str().map(|s| s.to_string()),
                        tags: m["tags"]
                            .as_array()
                            .map(|t| {
                                t.iter()
                                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                                    .collect()
                            })
                            .unwrap_or_default(),
                        path: m["path"].as_str().unwrap_or_default().to_string(),
                        rel: m["rel"].as_str().unwrap_or_default().to_string(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    let rules_sha256 = hash::sha256_file(&rules, |_, _| {}).unwrap_or_default();
    let scanned_utc = timefmt::now_utc();
    let rows: Vec<db::YaraMatchRow> = matches
        .iter()
        .take(YARA_STORE_LIMIT)
        .map(|m| db::YaraMatchRow {
            rule: m.rule.clone(),
            component: if m.tags.is_empty() {
                m.namespace.clone()
            } else {
                Some(m.tags.join(","))
            },
            target: Some(m.rel.clone()),
            pid: None,
            offset: None,
            value: None,
            plugin: "filesystem".to_string(),
            rules_path: rules.to_string_lossy().to_string(),
            rules_sha256: rules_sha256.clone(),
            scanned_utc: scanned_utc.clone(),
        })
        .collect();
    let stored = rows.len();
    let truncated = matches.len() > stored;
    {
        let mut conn = lock(&state)?;
        db::replace_yara_matches(&mut conn, &input.case_id, "filesystem", &rows)?;
        db::audit(
            &conn,
            Some(&input.case_id),
            "yara.files",
            &format!(
                "root={} rules={} scanned={} matches={}",
                root.display(),
                rules.display(),
                scanned,
                matches.len()
            ),
        )?;
    }
    Ok(YaraFileScanResult {
        matches,
        scanned,
        skipped,
        stored,
        truncated,
        rules_path: rules.to_string_lossy().to_string(),
        rules_sha256,
        note: format!(
            "فُحص {scanned} ملفاً من أصل الاستخراج؛ {stored} مطابقة YARA محفوظة{}.",
            if truncated {
                " (اقتُطع العدد عند الحد الأقصى)"
            } else {
                ""
            }
        ),
    })
}

const YARA_FILE_SCAN_PY: &str = r#"
import json, os, sys
import yara_x
rules_path, root, out_path, paths_path, max_files = sys.argv[1:6]
max_files = int(max_files)
source = open(rules_path, 'r', encoding='utf-8', errors='replace').read()
rules = yara_x.compile(source)
if paths_path != '-':
    targets = json.load(open(paths_path, encoding='utf-8'))
else:
    targets = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if not os.path.islink(os.path.join(dirpath, d))]
        for name in filenames:
            p = os.path.join(dirpath, name)
            if not os.path.islink(p) and os.path.isfile(p):
                targets.append(p)
matches = []
scanned = 0
skipped = 0
for p in targets:
    if scanned >= max_files:
        break
    try:
        if os.path.getsize(p) > 10 * 1024 * 1024:
            skipped += 1
            continue
        data = open(p, 'rb').read()
    except OSError:
        skipped += 1
        continue
    scanned += 1
    try:
        result = rules.scan(data)
        for m in result.matching_rules:
            matches.append({
                'rule': m.identifier,
                'namespace': m.namespace,
                'tags': list(m.tags),
                'path': p,
                'rel': os.path.relpath(p, root),
            })
    except Exception:
        skipped += 1
json.dump({'scanned': scanned, 'skipped': skipped, 'matches': matches}, open(out_path, 'w', encoding='utf-8'))
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_flags_the_cap_instead_of_hiding_it() {
        let full = export_result(17_005, 17_005);
        assert!(!full.truncated);
        assert_eq!((full.rows, full.total), (17_005, 17_005));

        let capped = export_result(40_000, YARA_STORE_LIMIT as i64);
        assert!(capped.truncated);
        assert_eq!((capped.rows, capped.total), (20_000, 40_000));
    }
}

/// Progress event sent to the UI while a scan runs.
#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct YaraProgress {
    pub case_id: String,

    pub plugin: String,

    pub percent: u32,

    pub line: String,
}

/// Volatility prints `Progress:  64.75` on stderr while it works.
fn vol_progress_percent(line: &str) -> Option<u32> {
    let rest = line.split("Progress:").nth(1)?;

    let number: String = rest
        .chars()
        .skip_while(|c| c.is_whitespace())
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();

    let value: f64 = number.parse().ok()?;

    Some(value.clamp(0.0, 100.0) as u32)
}

/// Matches kept per scan; the raw JSON under `raw/` keeps the full output.
const YARA_STORE_LIMIT: usize = 20_000;

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct YaraStored {
    pub rows: Vec<db::YaraMatchRow>,

    pub counts: Vec<db::YaraRuleCount>,

    pub total: i64,
}

/// Stored YARA matches for a case, so a scan stays available after the panel closes
/// and can be cited by the exported report.
#[tauri::command(async)]
pub fn yara_matches(
    state: State<'_, AppState>,

    case_id: String,

    limit: Option<i64>,
) -> Result<YaraStored, String> {
    let conn = lock(&state)?;

    db::get_case(&conn, &case_id)?.ok_or_else(|| format!("القضية غير موجودة: {case_id}"))?;

    Ok(YaraStored {
        rows: db::yara_matches(&conn, &case_id, limit.unwrap_or(500))?,

        counts: db::yara_counts(&conn, &case_id)?,

        total: db::yara_match_total(&conn, &case_id)?,
    })
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct YaraMerged {
    pub rules: Vec<db::MergedYaraRule>,

    pub total: i64,

    pub note: String,
}

/// Folded matches for a case, graded by how many independent scanners agree.
#[tauri::command(async)]
pub fn yara_merged(
    state: State<'_, AppState>,

    case_id: String,

    limit: Option<i64>,
) -> Result<YaraMerged, String> {
    let conn = lock(&state)?;

    db::get_case(&conn, &case_id)?.ok_or_else(|| format!("القضية غير موجودة: {case_id}"))?;

    Ok(YaraMerged {
        rules: db::merged_yara_rules(&conn, &case_id, limit.unwrap_or(200).min(2000))?,

        total: db::yara_match_total(&conn, &case_id)?,

        note: "الثقة من اتفاق المصادر لا من عدد الصفوف: مطابقة من إضافتين مستقلتين أقوى من ألف صف من ماسح واحد.".to_string(),
    })
}

/// Runs a YARA scan with analyst-chosen rules against the case image.
/// The raw JSON output is kept under `raw/`, and the run is written to the audit log.
#[tauri::command]
pub async fn yara_scan(app: AppHandle, input: YaraScanInput) -> Result<YaraScanResult, String> {
    tauri::async_runtime::spawn_blocking(move || yara_scan_blocking(app, input))
        .await
        .map_err(|e| format!("فشل تشغيل فحص YARA: {e}"))?
}

fn yara_scan_blocking(app: AppHandle, input: YaraScanInput) -> Result<YaraScanResult, String> {
    let state = app.state::<AppState>();

    let plugin = input.plugin.trim();

    if plugin != "yarascan.YaraScan" && plugin != "windows.vadyarascan.VadYaraScan" {
        return Err(format!("إضافة YARA غير مدعومة: {plugin}"));
    }

    let rules = PathBuf::from(input.rules_path.trim().trim_matches('"'));

    if !rules.is_file() {
        return Err("ملف قواعد YARA غير موجود أو ليس ملفاً.".to_string());
    }

    let record = {
        let conn = lock(&state)?;

        db::ensure_open(&conn, &input.case_id)?;

        db::get_case(&conn, &input.case_id)?
            .ok_or_else(|| format!("القضية غير موجودة: {}", input.case_id))?
    };

    crate::case::verify_image_matches(&record)?;

    let control = state.scan.begin_aux("yara", &record.id)?;

    // Refuse early with the exact `vol -vv -h` diagnosis instead of a bare import error.

    let help = vol::verbose_help(&input.vol_path)?;

    if help.contains("Neither yara-x nor yara-python")
        || help.contains("No module named 'yara_x'")
        || help.contains("No module named 'yara'")
    {
        return Err("إضافات YARA غير محمّلة في المحرك. تحقق vol -vv -h من أن yara-x أو yara-python غير مثبّتة في بيئة Python الخاصة بـ Volatility؛ ثبّت أحدهما ثم أعد المحاولة.".to_string());
    }

    let engine = vol::resolve_engine(&input.vol_path)?;

    let version = vol::probe(&input.vol_path).ok().map(|p| p.version);

    let case_dir = PathBuf::from(&record.case_dir);

    let safe = plugin.replace(['/', '\\', ':', '*', '?', '"', '<', '>', '|'], "_");

    let raw_path = case_dir.join("raw").join(format!("{safe}.txt"));

    let opts = vol::RunOpts {
        offline: input.offline,

        symbols: Some(input.symbols_path.clone()),

        parallelism: Some(input.parallelism.clone()),

        timeout_secs: input.timeout_secs,

        raw_out: Some(raw_path.clone()),
        raw_quota_bytes: None,
    };

    let image = PathBuf::from(&record.image_path);

    let started = timefmt::now_utc();

    let extra = vec![
        "--yara-file".to_string(),
        rules.to_string_lossy().to_string(),
    ];

    // Stream the engine's progress lines to the UI, one event per whole percent.

    let progress_app = app.clone();

    let progress_case = record.id.clone();

    let progress_plugin = plugin.to_string();

    let last_percent = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(u32::MAX));

    let sink: LineSink = Some(Box::new(move |line: &str| {
        let Some(percent) = vol_progress_percent(line) else {
            return;
        };

        if last_percent.swap(percent, std::sync::atomic::Ordering::Relaxed) == percent {
            return;
        }

        let _ = progress_app.emit(
            "fs://yara",
            YaraProgress {
                case_id: progress_case.clone(),

                plugin: progress_plugin.clone(),

                percent,

                line: line.to_string(),
            },
        );
    }));

    let out = vol::run_plugin_with_progress(
        &engine,
        plugin,
        &image,
        &opts,
        &extra,
        Some(&control),
        sink,
    )?;

    let finished = timefmt::now_utc();

    if out.timed_out {
        let secs = input.timeout_secs.unwrap_or(0);

        let message =
            format!("انتهت مهلة فحص YARA بعد {secs} ثانية وأُوقفت؛ يمكن رفع المهلة من الإعدادات.");

        let conn = lock(&state)?;

        let prov = vol::run_provenance(
            &engine,
            plugin,
            &image,
            &opts,
            &extra,
            version.as_deref(),
            Some(&out),
        );

        let _ = db::insert_run_provenance(
            &conn,
            &record.id,
            plugin,
            &started,
            &finished,
            -3,
            out.total_rows as i64,
            out.duration_ms as i64,
            false,
            false,
            Some(&message),
            &prov,
        );

        db::audit(&conn, Some(&record.id), "plugin.timeout", &message)?;

        return Err(message);
    }

    if out.code != 0 {
        let tail: String = out
            .stderr
            .chars()
            .rev()
            .take(400)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();

        let message = format!("فشل تشغيل YARA (exit={}): {tail}", out.code);
        let conn = lock(&state)?;
        let prov = vol::run_provenance(
            &engine,
            plugin,
            &image,
            &opts,
            &extra,
            version.as_deref(),
            Some(&out),
        );
        let _ = db::insert_run_provenance(
            &conn,
            &record.id,
            plugin,
            &started,
            &finished,
            out.code as i64,
            0,
            out.duration_ms as i64,
            false,
            false,
            Some(&message),
            &prov,
        );
        db::audit(&conn, Some(&record.id), "plugin.failed", &message)?;
        return Err(message);
    }

    let prov = vol::run_provenance(
        &engine,
        plugin,
        &image,
        &opts,
        &extra,
        version.as_deref(),
        Some(&out),
    );

    let rows = out.rows_json;

    let rules_sha256 = hash::sha256_file(&rules, |_, _| {}).unwrap_or_default();

    let mut stored_rows: Vec<db::YaraMatchRow> = Vec::new();

    for row in rows.iter().take(YARA_STORE_LIMIT) {
        let field = |keys: &[&str]| -> Option<String> {
            keys.iter().find_map(|key| {
                row.get(*key).and_then(|value| match value {
                    serde_json::Value::Null => None,

                    serde_json::Value::String(text) => Some(text.clone()),

                    other => Some(other.to_string()),
                })
            })
        };

        stored_rows.push(db::YaraMatchRow {
            rule: field(&["Rule", "rule"]).unwrap_or_else(|| "unknown".to_string()),

            component: field(&["Component", "component"]),

            target: field(&["ImageFileName", "imageFileName", "Process", "process"]),

            pid: field(&["PID", "pid"]).and_then(|text| text.trim().parse::<i64>().ok()),

            offset: field(&["Offset", "offset"]),

            value: field(&["Value", "value"]).map(|text| text.trim().to_string()),

            plugin: plugin.to_string(),

            rules_path: rules.to_string_lossy().to_string(),

            rules_sha256: rules_sha256.clone(),

            scanned_utc: started.clone(),
        });
    }

    let stored = stored_rows.len();

    let truncated = rows.len() > stored;

    let mut counts: Vec<db::YaraRuleCount> = Vec::new();

    for row in &stored_rows {
        match counts.iter_mut().find(|c| c.rule == row.rule) {
            Some(c) => c.count += 1,

            None => counts.push(db::YaraRuleCount {
                rule: row.rule.clone(),

                plugin: row.plugin.clone(),

                count: 1,
            }),
        }
    }

    counts.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.rule.cmp(&b.rule)));

    {
        let mut conn = lock(&state)?;

        db::replace_yara_matches(&mut conn, &record.id, plugin, &stored_rows)?;

        let _ = db::rebuild_search(&conn, &record.id);

        db::insert_run_provenance(
            &conn,
            &record.id,
            plugin,
            &started,
            &finished,
            out.code as i64,
            rows.len() as i64,
            out.duration_ms as i64,
            true,
            true,
            None,
            &prov,
        )?;

        db::audit(
            &conn,
            Some(&record.id),
            "yara.scan",
            &format!(
                "plugin={plugin} rules={} rows={} ms={}",
                rules.display(),
                rows.len(),
                out.duration_ms
            ),
        )?;
    }

    let _ = db::append_audit_file(
        &case_dir,
        &finished,
        &record.id,
        "yara.scan",
        &format!(
            "plugin={plugin} rules={} rows={}",
            rules.display(),
            rows.len()
        ),
    );

    Ok(YaraScanResult {

        plugin: plugin.to_string(),

        rules_path: rules.to_string_lossy().to_string(),

        rows,

        raw_path: raw_path.to_string_lossy().to_string(),

        rules_sha256,

        stored,

        truncated,

        counts,

        note: format!(

            "حُفظت {stored} مطابقة في قاعدة القضية ويمكن تضمينها في التقرير{}؛ مطابقات YARA مؤشرات تحتاج مراجعة المحلل، والمحتوى المستخرج من الذاكرة قد يختلف عن الأصل على القرص.",

            if truncated { " (اقتُطع العدد عند الحد الأقصى، والخرج الكامل في raw/)" } else { "" }

        ),

    })
}
