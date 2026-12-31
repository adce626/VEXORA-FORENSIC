//! Tauri commands: image hashing, cases, engine probing, plugin runs and scans.
use crate::db::{
    self, AssessmentRow, CaseDetail, CaseListItem, CaseRecord, MemRow, NetRow, ProcRow, TimelineRow,
};

use crate::listing;
use crate::{hash, parse, persistence, report, rules, seal, timefmt, vol};

use serde::{Deserialize, Serialize};

use std::cell::Cell;

use std::collections::{HashMap, HashSet};

use std::path::PathBuf;

use std::sync::Mutex;

use tauri::{AppHandle, Emitter, Manager, State};

pub struct AppState {
    // One connection behind a mutex: simple and safe, but it serialises every
    // database operation. WAL mode (see db::open) lets readers proceed while a
    // write is in flight only when a separate connection is used; a connection
    // pool is the real fix for large images and is deliberately deferred.
    pub conn: Mutex<rusqlite::Connection>,

    pub scan: vol::ScanControl,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct HashProgress {
    done: u64,

    total: u64,

    percent: f64,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct ScanProgress {
    case_id: String,

    plugin: String,

    index: usize,

    done: usize,

    total: usize,

    state: String,

    eta_seconds: Option<u64>,

    /// Volatility's own `Progress:` percentage for the running plugin.
    percent: Option<u32>,

    /// Plugins the resume skipped because they already succeeded in this case.
    skipped: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImageMeta {
    pub path: String,

    pub name: String,

    pub size: u64,
}

pub(crate) fn lock(
    state: &AppState,
) -> Result<std::sync::MutexGuard<'_, rusqlite::Connection>, String> {
    let conn = match state.conn.try_lock() {
        Err(std::sync::TryLockError::WouldBlock) => wait_off_worker(|| state.conn.lock()),
        Ok(conn) => Ok(conn),
        Err(std::sync::TryLockError::Poisoned(e)) => Err(e),
    };
    conn.map_err(|_| "تعذر الوصول إلى قاعدة البيانات.".to_string())
}

/// Runs a wait that can last as long as a report export. On a runtime worker it
/// hands the worker's queue to another thread first; otherwise a few waiting
/// commands would stop every other command.
fn wait_off_worker<T>(wait: impl FnOnce() -> T) -> T {
    use tokio::runtime::{Handle, RuntimeFlavor};
    match Handle::try_current() {
        Ok(rt) if rt.runtime_flavor() == RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(wait)
        }
        _ => wait(),
    }
}

fn detail(conn: &rusqlite::Connection, id: &str) -> Result<CaseDetail, String> {
    let record = db::get_case(conn, id)?.ok_or_else(|| format!("القضية غير موجودة: {id}"))?;

    Ok(CaseDetail {
        info: db::info_rows(conn, id)?,

        runs: db::runs(conn, id)?,

        procs: db::procs(conn, id)?,

        net: db::net(conn, id)?,

        timeline: db::timeline(conn, id)?,

        mem: db::mem(conn, id)?,

        findings: db::findings(conn, id)?,

        assessment: db::assessment(conn, id)?,

        contradictions: parse::read_case_contradictions(&record.case_dir),

        record,
    })
}

fn rules_dir<R: tauri::Runtime>(app: &tauri::AppHandle<R>) -> Result<PathBuf, String> {
    app.path()
        .app_config_dir()
        .map_err(|e| format!("تعذر تحديد مجلد الإعدادات: {e}"))
}

/// Re-evaluates the JSON rules against what is stored for the case.
/// Nothing is scored unless a plugin row supports it.
fn assess<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    conn: &mut rusqlite::Connection,
    case_id: &str,
) -> Result<(), String> {
    let rules = rules::load(&rules_dir(app)?)?;

    let procs = db::procs(conn, case_id)?;

    let net = db::net(conn, case_id)?;

    let mem = db::mem(conn, case_id)?;

    let os_family = db::get_case(conn, case_id)?.and_then(|c| c.os_family);

    // Zero means "checked, nothing raised it". When no plugin gave the rules
    // anything to check there is no score to show.

    let checked = !(procs.is_empty() && net.is_empty() && mem.is_empty())
        || db::latest_runs(&db::runs(conn, case_id)?)
            .iter()
            .any(|r| r.ok && r.analyzed && !db::UNSCORED_PLUGINS.contains(&r.plugin.as_str()));

    let evaluation = rules::evaluate(&rules, &procs, &net, &mem, os_family.as_deref());

    // Traceability: carry the raw source (plugin + line) of the row that

    // produced each finding so a reviewer can open it directly.

    let mut findings = evaluation.findings;

    for finding in &mut findings {
        match finding.kind.as_str() {
            "proc" => {
                if let Some(proc) = procs.iter().find(|p| p.pid == finding.pid) {
                    finding.source_plugin = proc.source_plugin.clone();

                    finding.source_line = proc.source_line;
                }
            }

            "net" => {
                let target = finding.target.clone().unwrap_or_default();

                let matched = net
                    .iter()
                    .find(|n| format!("{}:{}", n.foreign_addr, n.foreign_port) == target);

                if let Some(conn) = matched.or_else(|| net.iter().find(|n| n.pid == finding.pid)) {
                    finding.source_plugin = conn.source_plugin.clone();

                    finding.source_line = conn.source_line;
                }
            }

            _ => {}
        }
    }

    findings.extend(
        db::listing_findings(conn, case_id)?
            .into_iter()
            .filter(|f| f.tone != listing::CONTEXT),
    );

    let previous = db::assessment(conn, case_id)?;

    let matched = findings.iter().filter(|f| f.weight > 0).count() as i64;

    let row = AssessmentRow {
        score: evaluation.score,

        level: evaluation.level.clone(),

        matched,

        evaluated_utc: timefmt::now_utc(),

        rules_count: evaluation.rules_count as i64,

        warning: evaluation.warning.clone(),
    };

    db::replace_assessment(conn, case_id, checked.then_some(&row), &findings)?;

    if !checked {
        if previous.is_some() {
            db::audit(
                conn,
                Some(case_id),
                "rules.evaluated",
                "score=none reason=no-evidence-read",
            )?;
        }

        return Ok(());
    }

    let changed = previous
        .as_ref()
        .map(|p| p.score != row.score || p.matched != row.matched)
        .unwrap_or(true);

    if changed {
        let detail = format!(
            "score={} level={} findings={} rules={}",
            row.score,
            row.level,
            findings.len(),
            row.rules_count
        );

        db::audit(conn, Some(case_id), "rules.evaluated", &detail)?;

        if let Some(record) = db::get_case(conn, case_id)? {
            let _ = db::append_audit_file(
                std::path::Path::new(&record.case_dir),
                &row.evaluated_utc,
                case_id,
                "rules.evaluated",
                &detail,
            );
        }
    }

    Ok(())
}

fn raw_output_path(case_dir: &str, plugin: &str) -> PathBuf {
    let safe = plugin.replace(['/', '\\', ':', '*', '?', '"', '<', '>', '|'], "_");

    std::path::Path::new(case_dir)
        .join("raw")
        .join(format!("{safe}.txt"))
}

/// Fills in the executable header of regions stored before it was kept, from
/// the malfind output saved with the case. Returns whether anything was read.
///
/// The saved file is used only when it lists exactly the stored regions in the
/// stored order; otherwise it is not the output they came from, and they stay
/// marked as unread. Nothing but the header is taken from it.
fn reread_mem_headers(conn: &mut rusqlite::Connection, case_id: &str) -> Result<bool, String> {
    let mut stored = db::mem(conn, case_id)?;

    if stored.iter().all(|r| r.header_read) {
        return Ok(false);
    }

    let Some(record) = db::get_case(conn, case_id)?.filter(|c| c.sealed_utc.is_none()) else {
        return Ok(false);
    };

    let Some(plugin) = stored.iter().find_map(|r| r.source_plugin.clone()) else {
        return Ok(false);
    };

    let Ok(bytes) = std::fs::read(raw_output_path(&record.case_dir, &plugin)) else {
        return Ok(false);
    };

    let Ok(rows) = vol::parse_rows(&String::from_utf8_lossy(&bytes)) else {
        return Ok(false);
    };

    let saved = mem_rows(&parse::parse_malfind(&rows));

    let same = |a: &MemRow, b: &MemRow| {
        a.pid == b.pid
            && a.process == b.process
            && a.protection == b.protection
            && a.start_vpn == b.start_vpn
            && a.end_vpn == b.end_vpn
    };

    if saved.len() != stored.len() || !stored.iter().zip(&saved).all(|(a, b)| same(a, b)) {
        return Ok(false);
    }

    for (row, read) in stored.iter_mut().zip(&saved) {
        row.starts_mz = read.starts_mz;
        row.header_read = true;
    }

    db::replace_mem(conn, case_id, &stored)?;

    let detail = format!(
        "{plugin} regions={} executables={} raw_sha256={}",
        stored.len(),
        stored.iter().filter(|r| r.starts_mz).count(),
        crate::hash::sha256_hex(&bytes)
    );

    db::audit(conn, Some(case_id), "mem.headers_reread", &detail)?;

    let _ = db::append_audit_file(
        std::path::Path::new(&record.case_dir),
        &timefmt::now_utc(),
        case_id,
        "mem.headers_reread",
        &detail,
    );

    Ok(true)
}

/// Grades again, without a scan, every open case whose regions were stored
/// before their header was kept. Returns how many could be graded; the others
/// lack a matching saved output and need malfind to run again.
pub fn regrade_stored_cases<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    conn: &mut rusqlite::Connection,
) -> Result<usize, String> {
    let mut graded = 0;

    for id in db::cases_with_unread_headers(conn)? {
        // One damaged case must not keep the others from being graded.
        match reread_mem_headers(conn, &id) {
            Ok(true) => {
                assess(app, conn, &id)?;
                graded += 1;
            }
            Ok(false) => {}
            Err(err) => eprintln!("saved malfind output skipped for {id}: {err}"),
        }
    }

    Ok(graded)
}

fn to_node(row: &ProcRow) -> parse::ProcNode {
    parse::ProcNode {
        pid: row.pid,

        ppid: row.ppid,

        name: row.name.clone(),

        path: row.path.clone(),

        cmd: row.cmd.clone(),

        created: row.created_utc.clone(),

        exited: row.exited_utc.clone(),

        depth: row.depth,

        source: row.source_plugin.clone(),

        line: row.source_line.map(|n| n as usize),
    }
}

fn to_row(node: &parse::ProcNode) -> ProcRow {
    ProcRow {
        pid: node.pid,

        ppid: node.ppid,

        name: node.name.clone(),

        path: node.path.clone(),

        cmd: node.cmd.clone(),

        created_utc: node.created.clone(),

        exited_utc: node.exited.clone(),

        depth: node.depth,

        source_plugin: node.source.clone(),

        source_line: node.line.map(|n| n as i64),
    }
}

fn net_rows(conns: &[parse::NetConn]) -> Vec<NetRow> {
    conns
        .iter()
        .map(|c| NetRow {
            owner: c.owner.clone(),

            pid: c.pid,

            proto: c.proto.clone(),

            local_addr: c.local_addr.clone(),

            local_port: c.local_port,

            foreign_addr: c.foreign_addr.clone(),

            foreign_port: c.foreign_port,

            state: c.state.clone(),

            created_utc: c.created.clone(),

            source_plugin: c.source.clone(),

            source_line: c.line.map(|n| n as i64),
        })
        .collect()
}

fn mem_rows(regions: &[parse::MemRegion]) -> Vec<MemRow> {
    regions
        .iter()
        .map(|r| MemRow {
            pid: r.pid,

            process: r.process.clone(),

            protection: r.protection.clone(),

            start_vpn: r.start_vpn.clone(),

            end_vpn: r.end_vpn.clone(),

            starts_mz: r.starts_mz,

            header_read: true,

            source_plugin: r.source.clone(),

            source_line: r.line.map(|n| n as i64),
        })
        .collect()
}

fn timeline_rows(events: &[parse::TimelineEvent]) -> Vec<TimelineRow> {
    events
        .iter()
        .map(|e| TimelineRow {
            utc: e.utc.clone(),

            kind: e.kind.clone(),

            label: e.label.clone(),

            source: e.source.clone(),

            tone: e.tone.clone(),
        })
        .collect()
}

/// Commands marked `(async)` run off the window's thread: they read files or
/// wait for the database, which an export can hold for minutes.
#[tauri::command(async)]
pub fn image_meta(path: String) -> Result<ImageMeta, String> {
    let p = PathBuf::from(&path);

    if !p.is_file() {
        return Err("الملف غير موجود أو ليس ملفاً.".to_string());
    }

    let size = std::fs::metadata(&p)
        .map_err(|e| format!("تعذر قراءة الملف: {e}"))?
        .len();

    let name = p
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("image")
        .to_string();

    Ok(ImageMeta {
        path: p.to_string_lossy().to_string(),

        name,

        size,
    })
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct VerifyImageResult {
    pub case_id: String,
    pub expected: String,
    pub computed: String,
    pub matches: bool,
    pub size: u64,
}

/// Re-hashes the case image and compares it to the recorded SHA-256 (chain of custody).
#[tauri::command]
pub async fn verify_image_hash(
    app: AppHandle,
    case_id: String,
) -> Result<VerifyImageResult, String> {
    tauri::async_runtime::spawn_blocking(move || verify_image_hash_blocking(app, case_id))
        .await
        .map_err(|e| format!("فشل التحقق من الصورة: {e}"))?
}

fn verify_image_hash_blocking(
    app: AppHandle,
    case_id: String,
) -> Result<VerifyImageResult, String> {
    let state = app.state::<AppState>();
    let record = {
        let conn = lock(&state)?;
        db::ensure_open(&conn, &case_id)?;
        db::get_case(&conn, &case_id)?.ok_or_else(|| format!("القضية غير موجودة: {case_id}"))?
    };

    let image = PathBuf::from(&record.image_path);
    if !image.is_file() {
        return Err("صورة الذاكرة غير موجودة.".to_string());
    }
    let size = std::fs::metadata(&image)
        .map_err(|e| format!("تعذر قراءة بيانات الملف: {e}"))?
        .len();

    let computed = hash::sha256_file_stable(&image, |_, _| {})?;
    let matches = computed == record.sha256.to_ascii_lowercase();

    let verdict = if matches { "verified" } else { "mismatch" };
    {
        let conn = lock(&state)?;
        db::audit(
            &conn,
            Some(&case_id),
            "image.verify",
            &format!(
                "expected={} computed={} result={}",
                record.sha256, computed, verdict
            ),
        )?;
    }

    Ok(VerifyImageResult {
        case_id,
        expected: record.sha256,
        computed,
        matches,
        size,
    })
}

/// Streaming SHA-256 of the image; progress is streamed as `fs://hash` events.
#[tauri::command]
pub async fn hash_image(app: AppHandle, path: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || hash_image_blocking(app, path))
        .await
        .map_err(|e| format!("فشل حساب البصمة: {e}"))?
}

fn hash_image_blocking(app: AppHandle, path: String) -> Result<String, String> {
    let p = PathBuf::from(&path);

    if !p.is_file() {
        return Err("الملف غير موجود أو ليس ملفاً.".to_string());
    }

    let mut last = std::time::Instant::now();

    let digest = hash::sha256_file_stable(&p, |done, total| {
        if last.elapsed().as_millis() >= 100 || done == total {
            last = std::time::Instant::now();

            let percent = if total == 0 {
                0.0
            } else {
                (done as f64 / total as f64) * 100.0
            };

            let _ = app.emit(
                "fs://hash",
                HashProgress {
                    done,
                    total,
                    percent,
                },
            );
        }
    })?;

    Ok(digest)
}

#[tauri::command]
pub fn engine_integrity() -> vol::EngineIntegrity {
    vol::integrity_status()
}

#[tauri::command]
pub async fn probe_vol(configured: String) -> Result<vol::VolProbe, String> {
    tauri::async_runtime::spawn_blocking(move || vol::probe(&configured))
        .await
        .map_err(|e| format!("فشل فحص المحرك: {e}"))?
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateCaseInput {
    pub image_path: String,

    pub sha256: String,

    pub case_dir: String,

    pub analyst: String,

    pub vol_version: Option<String>,
}

#[tauri::command]
pub async fn create_case(app: AppHandle, input: CreateCaseInput) -> Result<CaseRecord, String> {
    tauri::async_runtime::spawn_blocking(move || create_case_blocking(app, input))
        .await
        .map_err(|e| format!("فشل إنشاء القضية: {e}"))?
}

/// Recomputes the image digest inside the backend and refuses a client-supplied
/// hash that does not match the bytes on disk.
fn verify_create_image_hash(image: &std::path::Path, expected: &str) -> Result<(), String> {
    let computed = hash::sha256_file_stable(image, |_, _| {})?;
    if computed != expected {
        return Err(format!(
            "بصمة صورة الذاكرة لا تطابق البصمة المحسوبة من الملف (المقدمة: {expected}، المحسوبة: {computed})؛ أعد حساب البصمة واختر الصورة الصحيحة."
        ));
    }
    Ok(())
}

/// Re-verifies a case image against the digest recorded at intake. Called
/// before scans and exports so work never runs on changed evidence.
pub(crate) fn verify_image_matches(record: &db::CaseRecord) -> Result<(), String> {
    let image = PathBuf::from(&record.image_path);
    if !image.is_file() {
        return Err("صورة الذاكرة غير موجودة؛ تعذر التحقق من سلامتها.".to_string());
    }
    let computed = hash::sha256_file_stable(&image, |_, _| {})?;
    if computed != record.sha256.trim().to_ascii_lowercase() {
        return Err(format!(
            "بصمة صورة الذاكرة لا تطابق البصمة المسجلة للقضية (المسجلة: {}، الحالية: {computed})؛ قد تكون الصورة تغيّرت بعد إنشاء القضية.",
            record.sha256
        ));
    }
    Ok(())
}

fn create_case_blocking(app: AppHandle, input: CreateCaseInput) -> Result<CaseRecord, String> {
    let state = app.state::<AppState>();

    let image = PathBuf::from(&input.image_path);

    if !image.is_file() {
        return Err("صورة الذاكرة غير موجودة.".to_string());
    }

    let size = std::fs::metadata(&image)
        .map_err(|e| format!("تعذر قراءة بيانات الملف: {e}"))?
        .len();

    let image_name = image
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("image")
        .to_string();

    let sha = input.sha256.trim().to_ascii_lowercase();

    if sha.len() != 64 || !sha.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("بصمة SHA-256 غير صالحة؛ أعد اختيار الملف.".to_string());
    }

    verify_create_image_hash(&image, &sha)?;

    let size_after = std::fs::metadata(&image)
        .map_err(|e| format!("تعذر التحقق من الصورة بعد الحساب: {e}"))?
        .len();
    if size_after != size {
        return Err("تغيّر حجم صورة الذاكرة أثناء إنشاء القضية؛ أعد المحاولة.".to_string());
    }

    let root = if input.case_dir.trim().is_empty() {
        app.path()
            .app_local_data_dir()
            .map_err(|e| format!("تعذر تحديد مجلد البيانات: {e}"))?
            .join("cases")
    } else {
        PathBuf::from(input.case_dir.trim().trim_matches('"'))
    };

    let id = timefmt::new_case_id();

    let case_dir = root.join(&id);

    std::fs::create_dir_all(&case_dir).map_err(|e| format!("تعذر إنشاء مجلد القضية: {e}"))?;

    let record = CaseRecord {
        id: id.clone(),

        image_path: image.to_string_lossy().to_string(),

        image_name,

        image_size: size,

        sha256: sha.clone(),

        created_utc: timefmt::now_utc(),

        analyst: input.analyst.trim().to_string(),

        case_dir: case_dir.to_string_lossy().to_string(),

        status: "created".to_string(),

        vol_version: input.vol_version.clone(),

        os_name: None,
        os_family: None,

        acquired_utc: Some(timefmt::now_utc()),
        acquisition_tool: Some("VEXORA".into()),
        image_format: image
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase()),

        sealed_utc: None,
    };

    {
        let conn = lock(&state)?;

        db::insert_case(&conn, &record)?;

        db::audit(
            &conn,
            Some(&id),
            "case.created",
            &format!("image={} size={} sha256={}", record.image_path, size, sha),
        )?;
    }

    db::append_audit_file(
        &case_dir,
        &record.created_utc,
        &id,
        "case.created",
        &format!(
            "image={} size={} sha256={} read_only=true",
            record.image_path, size, sha
        ),
    )?;

    Ok(record)
}

#[tauri::command(async)]
pub fn list_cases(state: State<'_, AppState>) -> Result<Vec<CaseListItem>, String> {
    let conn = lock(&state)?;

    db::list_cases(&conn)
}

#[tauri::command(async)]
pub fn get_case(
    app: AppHandle,

    state: State<'_, AppState>,

    id: String,
) -> Result<CaseDetail, String> {
    let mut conn = lock(&state)?;

    // Opening a case keeps its assessment in sync with the current rules file.

    // A case reopened after sealing gets its headers here.

    if let Err(err) = reread_mem_headers(&mut conn, &id).and_then(|_| assess(&app, &mut conn, &id))
    {
        eprintln!("rules evaluation skipped for {id}: {err}");
    }

    detail(&conn, &id)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RulesInfo {
    pub path: String,

    pub count: usize,

    pub warning: Option<String>,
}

#[tauri::command]
pub fn rules_info(app: AppHandle) -> Result<RulesInfo, String> {
    let rules = rules::load(&rules_dir(&app)?)?;

    Ok(RulesInfo {
        path: rules.path.to_string_lossy().to_string(),

        count: rules.count(),

        warning: rules.warning.clone(),
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunInput {
    pub case_id: String,

    pub plugin: String,

    pub vol_path: String,

    pub symbols_path: String,

    pub offline: bool,

    pub parallelism: String,

    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

fn info_pairs(rows: &[serde_json::Value]) -> Vec<(String, String)> {
    rows.iter()
        .filter_map(|row| {
            let obj = row.as_object()?;

            let key = obj
                .get("Variable")
                .and_then(|v| v.as_str())
                .or_else(|| obj.get("Key").and_then(|v| v.as_str()))?
                .trim()
                .to_string();

            let value = obj
                .get("Value")
                .map(|v| match v {
                    serde_json::Value::String(s) => s.clone(),

                    other => other.to_string().trim_matches('"').to_string(),
                })
                .unwrap_or_default();

            if key.is_empty() {
                None
            } else {
                Some((key, value))
            }
        })
        .collect()
}

/// Runs `windows.info.Info` for a case and stores its rows.
#[tauri::command]
pub async fn run_info(app: AppHandle, input: RunInput) -> Result<CaseDetail, String> {
    tauri::async_runtime::spawn_blocking(move || run_info_blocking(app, input))
        .await
        .map_err(|e| format!("فشل تشغيل الإضافة: {e}"))?
}

fn run_info_blocking(app: AppHandle, input: RunInput) -> Result<CaseDetail, String> {
    let state = app.state::<AppState>();

    if input.plugin != "windows.info.Info" {
        return Err("هذا الأمر مخصص لـ windows.info.Info فقط.".to_string());
    }

    let record = {
        let conn = lock(&state)?;

        db::ensure_open(&conn, &input.case_id)?;

        db::get_case(&conn, &input.case_id)?
            .ok_or_else(|| format!("القضية غير موجودة: {}", input.case_id))?
    };

    verify_image_matches(&record)?;

    let engine = vol::resolve_engine(&input.vol_path)?;

    let probe = vol::probe(&input.vol_path).ok();

    let opts = vol::RunOpts {
        offline: input.offline,

        symbols: Some(input.symbols_path.clone()),

        parallelism: Some(input.parallelism.clone()),

        timeout_secs: input.timeout_secs,

        // The engine's NDJSON goes straight to raw/ while it is parsed.
        raw_out: Some(
            PathBuf::from(&record.case_dir)
                .join("raw")
                .join("windows.info.Info.txt"),
        ),
        raw_quota_bytes: None,
    };

    let started = timefmt::now_utc();

    let image = PathBuf::from(&record.image_path);

    let result = vol::run_plugin(&engine, &input.plugin, &image, &opts, None);

    let finished = timefmt::now_utc();

    let case_dir = PathBuf::from(&record.case_dir);

    match result {
        Err(message) => {
            let conn = lock(&state)?;

            db::clear_plugin_results(&conn, &record.id, &input.plugin)?;

            let prov = vol::run_provenance(
                &engine,
                &input.plugin,
                &image,
                &opts,
                &[],
                probe.as_ref().map(|p| p.version.as_str()),
                None,
            );

            db::insert_run_provenance(
                &conn,
                &record.id,
                &input.plugin,
                &started,
                &finished,
                -1,
                0,
                0,
                false,
                false,
                Some(&message),
                &prov,
            )?;

            db::set_case_status(&conn, &record.id, "run_failed", None, None)?;

            db::audit(&conn, Some(&record.id), "plugin.failed", &message)?;

            let _ =
                db::append_audit_file(&case_dir, &finished, &record.id, "plugin.failed", &message);

            Err(message)
        }

        Ok(out) if out.timed_out => {
            let secs = input.timeout_secs.unwrap_or(0);

            let message =
                format!("انتهت مهلة الإضافة بعد {secs} ثانية وأُوقفت؛ يمكن رفع المهلة من الإعدادات.");

            let conn = lock(&state)?;

            db::clear_plugin_results(&conn, &record.id, &input.plugin)?;

            let prov = vol::run_provenance(
                &engine,
                &input.plugin,
                &image,
                &opts,
                &[],
                probe.as_ref().map(|p| p.version.as_str()),
                Some(&out),
            );

            db::insert_run_provenance(
                &conn,
                &record.id,
                &input.plugin,
                &started,
                &finished,
                -3,
                out.total_rows as i64,
                out.duration_ms as i64,
                false,
                false,
                Some(&message),
                &prov,
            )?;

            db::set_case_status(&conn, &record.id, "run_failed", None, None)?;

            db::audit(
                &conn,
                Some(&record.id),
                "plugin.timeout",
                &format!("{} {message}", input.plugin),
            )?;

            let _ =
                db::append_audit_file(&case_dir, &finished, &record.id, "plugin.timeout", &message);

            Err(message)
        }

        Ok(out) => {
            let prov = vol::run_provenance(
                &engine,
                &input.plugin,
                &image,
                &opts,
                &[],
                probe.as_ref().map(|p| p.version.as_str()),
                Some(&out),
            );

            let rows = out.rows_json;

            let pair_rows = info_pairs(&rows);

            let find = |key: &str| {
                pair_rows
                    .iter()
                    .find(|(k, _)| k == key)
                    .map(|(_, v)| v.clone())
            };

            let os_name = find("NtBuildLab")
                .or_else(|| find("NtBuildLabEx"))
                .or_else(|| match (find("NtMajorVersion"), find("NtMinorVersion")) {
                    (Some(major), Some(minor)) => Some(format!("Windows NT {major}.{minor}")),

                    (Some(major), None) => Some(format!("Windows NT {major}")),

                    _ => None,
                });

            let ok = out.code == 0 && !pair_rows.is_empty();

            let error = if ok {
                None
            } else {
                let tail: String = if out.stderr.trim().is_empty() {
                    out.stdout.chars().take(400).collect()
                } else {
                    out.stderr.chars().take(400).collect()
                };

                Some(tail)
            };

            {
                let mut conn = lock(&state)?;

                if ok {
                    db::insert_info_rows(&mut conn, &record.id, &pair_rows)?;
                } else {
                    db::clear_plugin_results(&conn, &record.id, &input.plugin)?;
                }

                db::insert_run_provenance(
                    &conn,
                    &record.id,
                    &input.plugin,
                    &started,
                    &finished,
                    out.code as i64,
                    pair_rows.len() as i64,
                    out.duration_ms as i64,
                    ok,
                    ok,
                    error.as_deref(),
                    &prov,
                )?;

                db::set_case_status(
                    &conn,
                    &record.id,
                    if ok { "info_done" } else { "run_failed" },
                    probe.as_ref().map(|p| p.version.as_str()),
                    os_name.as_deref(),
                )?;

                db::audit(
                    &conn,
                    Some(&record.id),
                    if ok { "plugin.run" } else { "plugin.failed" },
                    &format!(
                        "{} exit={} rows={} ms={}",
                        input.plugin,
                        out.code,
                        pair_rows.len(),
                        out.duration_ms
                    ),
                )?;
            }

            let _ = db::append_audit_file(
                &case_dir,
                &finished,
                &record.id,
                if ok { "plugin.run" } else { "plugin.failed" },
                &format!(
                    "{} exit={} rows={} ms={} argv=[{}] engine={}",
                    input.plugin,
                    out.code,
                    pair_rows.len(),
                    out.duration_ms,
                    vol::command_args(&input.plugin, &image, &opts, &[]).join(","),
                    vol::engine_id(&engine)
                ),
            );

            let conn = lock(&state)?;

            detail(&conn, &record.id)
        }
    }
    .inspect_err(|e: &String| {
        let _ = app.emit("fs://run-error", e);
    })
}

/// Volatility restarts its meter for every phase (caches, FileLayer, PDB) and
/// finishes each of them at 100, so a plugin that is still working can report
/// 100. A running plugin therefore never reads as done: the highest value seen
/// wins, capped one short of the end, and a restart to a lower value is ignored.
fn advance_percent(last: u32, reported: u32) -> Option<u32> {
    let next = reported.min(99);

    (next > last).then_some(next)
}

/// Reads Volatility's `Progress: 64.75` line, with or without a `%` sign.
fn progress_percent(line: &str) -> Option<u32> {
    let after = line.rsplit_once("Progress:")?.1;

    let token = after
        .trim()
        .trim_end_matches('%')
        .split_whitespace()
        .next()?;

    let value: f64 = token.parse().ok()?;

    if !value.is_finite() {
        return None;
    }

    Some(value.clamp(0.0, 100.0).round() as u32)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanInput {
    pub case_id: String,

    pub plugins: Vec<String>,

    pub vol_path: String,

    pub symbols_path: String,

    pub offline: bool,

    pub parallelism: String,

    #[serde(default)]
    pub timeout_secs: Option<u64>,

    /// Skip plugins that already have a successful run in this case.
    #[serde(default)]
    pub resume: bool,
}

fn tail_of(out: &vol::RunOutput) -> String {
    let source = if out.stderr.trim().is_empty() {
        &out.stdout
    } else {
        &out.stderr
    };

    source.chars().take(400).collect()
}

/// Splits the requested plugins into what a resume still has to run, plus how
/// many it skipped.
///
/// `runs` is ordered oldest first, as `db::runs` returns it, so the newest
/// attempt for a plugin decides: one whose latest run succeeded is skipped,
/// while one whose latest attempt failed, timed out or was cancelled is
/// retried.
/// Plugins whose output is turned into typed rows. Everything else is stored
/// as raw evidence only and must not read as "analyzed clean".
fn plugin_has_typed_parser(plugin: &str) -> bool {
    matches!(
        plugin,
        "windows.pstree.PsTree"
            | "windows.pslist.PsList"
            | "linux.pslist.PsList"
            | "mac.pslist.PsList"
            | "windows.cmdline.CmdLine"
            | "windows.netscan.NetScan"
            | "windows.netstat.NetStat"
            | "linux.sockstat.Sockstat"
            | "mac.netstat.Netstat"
            | "windows.info.Info"
            | listing::PSXVIEW
            | listing::LDRMODULES
    ) || plugin.to_ascii_lowercase().contains("malfind")
}

fn resume_pending(requested: &[String], runs: &[db::PluginRunRow]) -> (Vec<String>, usize) {
    let mut succeeded: HashSet<String> = HashSet::new();

    for run in runs {
        if run.ok {
            succeeded.insert(run.plugin.clone());
        } else {
            succeeded.remove(&run.plugin);
        }
    }

    let pending: Vec<String> = requested
        .iter()
        .filter(|p| !succeeded.contains(*p))
        .cloned()
        .collect();

    let skipped = requested.len().saturating_sub(pending.len());

    (pending, skipped)
}

fn stored_procs(
    conn: &rusqlite::Connection,
    case_id: &str,
) -> Result<Vec<parse::ProcNode>, String> {
    Ok(db::procs(conn, case_id)?.iter().map(to_node).collect())
}

/// Drops the rows of a plugin that did not finish and returns the processes
/// still stored, so a later plugin cannot write the dropped ones back.
fn clear_failed_plugin(
    conn: &rusqlite::Connection,
    case_id: &str,
    plugin: &str,
) -> Result<Vec<parse::ProcNode>, String> {
    db::clear_plugin_results(conn, case_id, plugin)?;
    stored_procs(conn, case_id)
}

/// Puts back the command lines CmdLine reported when a new process list replaces
/// the one that held them, as long as CmdLine still counts as analyzed. The
/// image is the same, so a process with the same PID and start time is too.
fn keep_cmdlines(
    conn: &rusqlite::Connection,
    case_id: &str,
    previous: &[parse::ProcNode],
    procs: &mut [parse::ProcNode],
) -> Result<(), String> {
    let history = db::runs(conn, case_id)?;
    if !db::latest_runs(&history)
        .iter()
        .any(|r| r.plugin == "windows.cmdline.CmdLine" && r.ok && r.analyzed)
    {
        return Ok(());
    }
    for proc in procs.iter_mut().filter(|p| p.cmd.is_none()) {
        proc.cmd = previous
            .iter()
            .find(|old| old.pid == proc.pid && old.created == proc.created)
            .and_then(|old| old.cmd.clone());
    }
    Ok(())
}

/// Runs a list of allow-listed plugins in order, storing typed rows.
/// Progress is streamed as `fs://scan`; `stop_scan` cancels it.
#[tauri::command]
pub async fn run_scan(app: AppHandle, input: ScanInput) -> Result<CaseDetail, String> {
    tauri::async_runtime::spawn_blocking(move || run_scan_blocking(app, input))
        .await
        .map_err(|e| format!("فشل تشغيل الفحص: {e}"))?
}

pub fn run_scan_blocking<R: tauri::Runtime>(
    app: tauri::AppHandle<R>,
    input: ScanInput,
) -> Result<CaseDetail, String> {
    let state = app.state::<AppState>();

    if input.plugins.is_empty() && !input.resume {
        return Err("لم تُحدَّد أي إضافة للتشغيل.".to_string());
    }

    let record = {
        let conn = lock(&state)?;

        db::ensure_open(&conn, &input.case_id)?;

        db::get_case(&conn, &input.case_id)?
            .ok_or_else(|| format!("القضية غير موجودة: {}", input.case_id))?
    };

    verify_image_matches(&record)?;

    // A resume with no explicit list reuses the plan the interrupted run saved.
    let requested: Vec<String> = if input.plugins.is_empty() {
        let conn = lock(&state)?;

        let saved = db::scan_plan(&conn, &record.id)?;

        if saved.is_empty() {
            return Err("لا توجد خطة فحص محفوظة لهذه القضية؛ اختر الإضافات أولاً.".to_string());
        }

        saved
    } else {
        input.plugins.clone()
    };

    for plugin in &requested {
        if !vol::plugin_allowed(plugin) {
            return Err(format!("الإضافة غير مسموحة: {plugin}"));
        }
    }

    // Resolved before the status changes: a bad engine path must not leave the
    // case marked as scanning.
    let engine = vol::resolve_engine(&input.vol_path)?;

    // One lease per case: a second scan of the same case is refused instead of
    // resetting the first scan's cancel flag and child pid.
    let scan = state.scan.begin(&record.id)?;

    {
        let conn = lock(&state)?;

        db::set_scan_plan(&conn, &record.id, &requested)?;

        // A crash leaves this status behind together with the saved plan, which
        // is what turns the UI's Resume button on after a restart.
        db::set_case_status(&conn, &record.id, "scanning", None, None)?;
    }

    let version = vol::probe(&input.vol_path).ok().map(|p| p.version);

    let image = PathBuf::from(&record.image_path);

    let case_dir = PathBuf::from(&record.case_dir);

    let opts = vol::RunOpts {
        offline: input.offline,

        symbols: Some(input.symbols_path.clone()),

        parallelism: Some(input.parallelism.clone()),

        timeout_secs: input.timeout_secs,

        raw_out: None,
        raw_quota_bytes: None,
    };

    // Resume: the newest run for a plugin decides whether it is still pending.
    // A failed or cancelled run is retried; a successful one is skipped.
    let (plan, skipped) = if input.resume {
        let conn = lock(&state)?;

        let runs = db::runs(&conn, &record.id)?;

        resume_pending(&requested, &runs)
    } else {
        (requested.clone(), 0)
    };

    if plan.is_empty() {
        let mut conn = lock(&state)?;

        db::set_case_status(&conn, &record.id, "scan_done", version.as_deref(), None)?;

        db::audit(
            &conn,
            Some(&record.id),
            "scan.resumed",
            &format!("nothing to do: {} plugin(s) already succeeded", skipped),
        )?;

        assess(&app, &mut conn, &record.id)?;

        return detail(&conn, &record.id);
    }

    // Historical per-plugin cost makes the ETA survive a fresh run and resume.
    let history: HashMap<String, f64> = {
        let conn = lock(&state)?;

        db::plugin_timings(&conn)?
            .into_iter()
            .map(|t| (t.plugin, t.secs))
            .collect()
    };

    let total = plan.len();

    let mut completed_durations_ms: Vec<u128> = Vec::new();

    let mut procs: Vec<parse::ProcNode> = {
        let conn = lock(&state)?;

        stored_procs(&conn, &record.id)?
    };

    let mut failed = 0usize;

    for (index, plugin) in plan.iter().enumerate() {
        if scan.should_stop() {
            break;
        }

        let fallback_secs = if completed_durations_ms.is_empty() {
            None
        } else {
            Some(
                completed_durations_ms.iter().sum::<u128>() as f64
                    / completed_durations_ms.len() as f64
                    / 1000.0,
            )
        };

        let predicted_current = history.get(plugin).copied().or(fallback_secs);

        let rest_after: Option<u64> = {
            let mut sum = 0.0f64;

            let mut known = 0usize;

            for id in plan.iter().skip(index + 1) {
                if let Some(secs) = history.get(id).copied().or(fallback_secs) {
                    sum += secs;

                    known += 1;
                }
            }

            if known > 0 {
                Some(sum.ceil() as u64)
            } else {
                None
            }
        };

        let running_eta = predicted_current
            .map(|secs| (secs.ceil() as u64).saturating_add(rest_after.unwrap_or(0)));

        let _ = app.emit(
            "fs://scan",
            ScanProgress {
                case_id: record.id.clone(),

                plugin: plugin.clone(),

                index,

                done: index,

                total,

                state: "running".to_string(),

                eta_seconds: running_eta,

                percent: None,

                skipped,
            },
        );

        let started = timefmt::now_utc();

        let safe = plugin.replace(['/', '\\', ':', '*', '?', '"', '<', '>', '|'], "_");

        // Each plugin streams its NDJSON into its own raw/ file.

        let mut plugin_opts = opts.clone();

        plugin_opts.raw_out = Some(case_dir.join("raw").join(format!("{safe}.txt")));

        let plugin_start = std::time::Instant::now();

        // Volatility prints `Progress: 64.75` on stderr; stream it as per-plugin
        // progress and refine the ETA with the time this plugin has already
        // spent. The last emitted percentage avoids an event per stderr line.
        let last_percent = Cell::new(0u32);

        let progress_app = app.clone();

        let progress_case = record.id.clone();

        let progress_plugin = plugin.clone();

        let outcome = vol::run_plugin_with_progress(
            &engine,
            plugin,
            &image,
            &plugin_opts,
            &[],
            Some(&scan),
            Some(Box::new(move |line| {
                let Some(reported) = progress_percent(line) else {
                    return;
                };

                let Some(percent) = advance_percent(last_percent.get(), reported) else {
                    return;
                };

                last_percent.set(percent);

                let elapsed = plugin_start.elapsed().as_secs_f64();

                let current_remaining = if percent > 0 {
                    elapsed * (100.0 - percent as f64) / percent as f64
                } else {
                    predicted_current.unwrap_or(0.0)
                };

                let eta = if percent > 0 || predicted_current.is_some() {
                    Some((current_remaining.ceil() as u64).saturating_add(rest_after.unwrap_or(0)))
                } else {
                    rest_after
                };

                let _ = progress_app.emit(
                    "fs://scan",
                    ScanProgress {
                        case_id: progress_case.clone(),

                        plugin: progress_plugin.clone(),

                        index,

                        done: index,

                        total,

                        state: "running".to_string(),

                        eta_seconds: eta,

                        percent: Some(percent),

                        skipped,
                    },
                );
            })),
        );

        let finished = timefmt::now_utc();

        let mut state_label = "ok";

        match outcome {
            Ok(out) if out.timed_out => {
                state_label = "timeout";

                failed += 1;

                let secs = input.timeout_secs.unwrap_or(0);

                let message = format!(
                    "انتهت مهلة الإضافة بعد {secs} ثانية وأُوقفت؛ يمكن رفع المهلة من الإعدادات."
                );

                let conn = lock(&state)?;

                procs = clear_failed_plugin(&conn, &record.id, plugin)?;

                let prov = vol::run_provenance(
                    &engine,
                    plugin,
                    &image,
                    &plugin_opts,
                    &[],
                    version.as_deref(),
                    Some(&out),
                );

                db::insert_run_provenance(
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
                )?;

                db::audit(
                    &conn,
                    Some(&record.id),
                    "plugin.timeout",
                    &format!("{plugin} {message}"),
                )?;
            }

            Ok(out) if out.code == 0 => {
                let prov = vol::run_provenance(
                    &engine,
                    plugin,
                    &image,
                    &plugin_opts,
                    &[],
                    version.as_deref(),
                    Some(&out),
                );

                let rows = out.rows_json;

                let mut conn = lock(&state)?;

                let mut comparable = true;

                match plugin.as_str() {
                    "windows.pstree.PsTree" => {
                        let previous = std::mem::replace(&mut procs, parse::parse_pstree(&rows));

                        keep_cmdlines(&conn, &record.id, &previous, &mut procs)?;

                        for p in &mut procs {
                            p.source = Some(plugin.clone());
                        }

                        parse::annotate_proc_lines(&out.stdout, &mut procs);

                        let mapped: Vec<ProcRow> = procs.iter().map(to_row).collect();

                        db::replace_procs(&mut conn, &record.id, &mapped)?;

                        db::replace_timeline(
                            &mut conn,
                            &record.id,
                            &timeline_rows(&parse::build_timeline(&procs)),
                        )?;
                    }

                    "windows.pslist.PsList" => {
                        // A tree stored by an earlier scan is richer, so it is
                        // kept unless this scan rebuilds it; if that rebuild
                        // fails, these fresh rows are what remains.
                        let tree_pending = plan
                            .iter()
                            .skip(index + 1)
                            .any(|p| p == "windows.pstree.PsTree");

                        if procs.is_empty() || tree_pending {
                            let previous =
                                std::mem::replace(&mut procs, parse::parse_pslist(&rows));

                            keep_cmdlines(&conn, &record.id, &previous, &mut procs)?;

                            for p in &mut procs {
                                p.source = Some(plugin.clone());
                            }

                            parse::annotate_proc_lines(&out.stdout, &mut procs);

                            let mapped: Vec<ProcRow> = procs.iter().map(to_row).collect();

                            db::replace_procs(&mut conn, &record.id, &mapped)?;

                            db::replace_timeline(
                                &mut conn,
                                &record.id,
                                &timeline_rows(&parse::build_timeline(&procs)),
                            )?;
                        }
                    }

                    "linux.pslist.PsList" => {
                        if procs.is_empty() {
                            procs = parse::parse_linux_pslist(&rows);

                            for p in &mut procs {
                                p.source = Some(plugin.clone());
                            }

                            let mapped: Vec<ProcRow> = procs.iter().map(to_row).collect();

                            db::replace_procs(&mut conn, &record.id, &mapped)?;

                            db::replace_timeline(
                                &mut conn,
                                &record.id,
                                &timeline_rows(&parse::build_timeline(&procs)),
                            )?;
                        }
                    }

                    "mac.pslist.PsList" => {
                        if procs.is_empty() {
                            procs = parse::parse_mac_pslist(&rows);

                            for p in &mut procs {
                                p.source = Some(plugin.clone());
                            }

                            let mapped: Vec<ProcRow> = procs.iter().map(to_row).collect();

                            db::replace_procs(&mut conn, &record.id, &mapped)?;

                            db::replace_timeline(
                                &mut conn,
                                &record.id,
                                &timeline_rows(&parse::build_timeline(&procs)),
                            )?;
                        }
                    }

                    "windows.cmdline.CmdLine" => {
                        if !procs.is_empty() {
                            parse::merge_cmdlines(&mut procs, &rows);

                            let mapped: Vec<ProcRow> = procs.iter().map(to_row).collect();

                            db::replace_procs(&mut conn, &record.id, &mapped)?;
                        }
                    }

                    "windows.netscan.NetScan" | "windows.netstat.NetStat" => {
                        let mut conns = parse::parse_netscan(&rows);

                        for c in &mut conns {
                            c.source = Some(plugin.clone());
                        }

                        parse::annotate_net_lines(&out.stdout, &mut conns);

                        db::replace_net(&mut conn, &record.id, plugin, &net_rows(&conns))?;
                    }

                    "linux.sockstat.Sockstat" => {
                        let mut conns = parse::parse_linux_sockstat(&rows);

                        for c in &mut conns {
                            c.source = Some(plugin.clone());
                        }

                        db::replace_net(&mut conn, &record.id, plugin, &net_rows(&conns))?;
                    }

                    "mac.netstat.Netstat" => {
                        let mut conns = parse::parse_mac_netstat(&rows);

                        for c in &mut conns {
                            c.source = Some(plugin.clone());
                        }

                        db::replace_net(&mut conn, &record.id, plugin, &net_rows(&conns))?;
                    }

                    // The shipped plugin id is windows.malware.malfind.Malfind;

                    // match on the suffix so a renamed build still stores regions.
                    other if other.to_ascii_lowercase().contains("malfind") => {
                        let mut regions = parse::parse_malfind(&rows);

                        for r in &mut regions {
                            r.source = Some(plugin.clone());
                        }

                        parse::annotate_mem_lines(&out.stdout, &mut regions);

                        db::replace_mem(&mut conn, &record.id, &mem_rows(&regions))?;
                    }

                    listing::PSXVIEW | listing::LDRMODULES => {
                        let found = listing::findings(plugin, &rows, &out.stdout);

                        comparable = found.is_some();

                        db::replace_listing_findings(
                            &mut conn,
                            &record.id,
                            plugin,
                            &found.unwrap_or_default(),
                        )?;
                    }

                    "windows.info.Info" => {
                        // Derive the system info and the OS identity from the same
                        // plugin output: no second engine run is needed.
                        let pair_rows = info_pairs(&rows);

                        if !pair_rows.is_empty() {
                            db::insert_info_rows(&mut conn, &record.id, &pair_rows)?;
                        }

                        let find = |key: &str| {
                            pair_rows
                                .iter()
                                .find(|(k, _)| k == key)
                                .map(|(_, v)| v.clone())
                        };

                        let os_name =
                            find("NtBuildLab")
                                .or_else(|| find("NtBuildLabEx"))
                                .or_else(|| {
                                    match (find("NtMajorVersion"), find("NtMinorVersion")) {
                                        (Some(major), Some(minor)) => {
                                            Some(format!("Windows NT {major}.{minor}"))
                                        }
                                        (Some(major), None) => Some(format!("Windows NT {major}")),
                                        _ => None,
                                    }
                                });

                        if let Some(name) = os_name.as_deref() {
                            db::set_case_os_name(&conn, &record.id, name)?;
                        }

                        // windows.info.Info only succeeds on a Windows image, and
                        // os_family is derived from the stored info rows only.
                        if !pair_rows.is_empty() {
                            db::set_case_os_family(&conn, &record.id, "windows")?;
                        }
                    }

                    _ => {}
                }

                // Command lines are stored on process rows; with none to hold
                // them the output stays raw evidence only. So do listings that
                // came back empty: comparing them says nothing.
                let analyzed = plugin_has_typed_parser(plugin)
                    && comparable
                    && !(plugin == "windows.cmdline.CmdLine" && procs.is_empty());
                db::insert_run_provenance(
                    &conn,
                    &record.id,
                    plugin,
                    &started,
                    &finished,
                    out.code as i64,
                    out.total_rows as i64,
                    out.duration_ms as i64,
                    true,
                    analyzed,
                    None,
                    &prov,
                )?;

                db::audit(
                    &conn,
                    Some(&record.id),
                    "plugin.run",
                    &format!(
                        "{} rows={} kept={} ms={} analyzed={}{}{}",
                        plugin,
                        out.total_rows,
                        rows.len(),
                        out.duration_ms,
                        analyzed,
                        if out.truncated { " truncated=true" } else { "" },
                        if out.raw_truncated {
                            " raw_truncated=true"
                        } else {
                            ""
                        }
                    ),
                )?;
            }

            Ok(out) => {
                state_label = "failed";

                failed += 1;

                let message = tail_of(&out);

                let conn = lock(&state)?;

                procs = clear_failed_plugin(&conn, &record.id, plugin)?;

                let prov = vol::run_provenance(
                    &engine,
                    plugin,
                    &image,
                    &plugin_opts,
                    &[],
                    version.as_deref(),
                    Some(&out),
                );

                db::insert_run_provenance(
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
                )?;

                db::audit(
                    &conn,
                    Some(&record.id),
                    "plugin.failed",
                    &format!("{plugin} exit={} {message}", out.code),
                )?;
            }

            Err(message) if message == vol::CANCELLED => {
                let conn = lock(&state)?;

                db::clear_plugin_results(&conn, &record.id, plugin)?;

                let prov = vol::run_provenance(
                    &engine,
                    plugin,
                    &image,
                    &plugin_opts,
                    &[],
                    version.as_deref(),
                    None,
                );

                db::insert_run_provenance(
                    &conn,
                    &record.id,
                    plugin,
                    &started,
                    &finished,
                    -2,
                    0,
                    0,
                    false,
                    false,
                    Some("stopped by user"),
                    &prov,
                )?;

                let _ = db::audit(
                    &conn,
                    Some(&record.id),
                    "scan.stopped",
                    &format!("{plugin} cancelled"),
                );

                let _ =
                    db::append_audit_file(&case_dir, &finished, &record.id, "scan.stopped", plugin);

                drop(conn);

                let _ = app.emit(
                    "fs://scan",
                    ScanProgress {
                        case_id: record.id.clone(),

                        plugin: plugin.clone(),

                        index,

                        done: index,

                        total,

                        state: "stopped".to_string(),

                        eta_seconds: None,

                        percent: None,

                        skipped,
                    },
                );

                break;
            }

            Err(message) => {
                state_label = "failed";

                failed += 1;

                let conn = lock(&state)?;

                procs = clear_failed_plugin(&conn, &record.id, plugin)?;

                let prov = vol::run_provenance(
                    &engine,
                    plugin,
                    &image,
                    &plugin_opts,
                    &[],
                    version.as_deref(),
                    None,
                );

                db::insert_run_provenance(
                    &conn,
                    &record.id,
                    plugin,
                    &started,
                    &finished,
                    -1,
                    0,
                    0,
                    false,
                    false,
                    Some(&message),
                    &prov,
                )?;

                db::audit(&conn, Some(&record.id), "plugin.failed", &message)?;
            }
        }

        completed_durations_ms.push(plugin_start.elapsed().as_millis());

        let done_eta: Option<u64> = {
            let fallback = completed_durations_ms.iter().sum::<u128>() as f64
                / completed_durations_ms.len() as f64
                / 1000.0;

            let mut sum = 0.0f64;

            let mut known = 0usize;

            for id in plan.iter().skip(index + 1) {
                if let Some(secs) = history.get(id).copied().or(Some(fallback)) {
                    sum += secs;

                    known += 1;
                }
            }

            if known > 0 {
                Some(sum.ceil() as u64)
            } else {
                None
            }
        };

        let _ = app.emit(
            "fs://scan",
            ScanProgress {
                case_id: record.id.clone(),

                plugin: plugin.clone(),

                index,

                done: index + 1,

                total,

                state: state_label.to_string(),

                eta_seconds: done_eta,

                percent: Some(100),

                skipped,
            },
        );

        let _ = db::append_audit_file(
            &case_dir,
            &finished,
            &record.id,
            "plugin.run",
            &format!(
                "{plugin} state={state_label} argv=[{}] engine={}",
                vol::command_args(plugin, &image, &plugin_opts, &[]).join(","),
                vol::engine_id(&engine)
            ),
        );
    }

    let stopped = scan.should_stop();

    let status = if stopped {
        "scan_stopped"
    } else if failed > 0 {
        "scan_partial"
    } else {
        "scan_done"
    };

    {
        let mut conn = lock(&state)?;

        db::set_case_status(&conn, &record.id, status, version.as_deref(), None)?;

        db::audit(
            &conn,
            Some(&record.id),
            "scan.finished",
            &format!(
                "status={status} plugins={} failed={failed} skipped={skipped}",
                total
            ),
        )?;

        assess(&app, &mut conn, &record.id)?;
    }

    let _ = db::append_audit_file(
        &case_dir,
        &timefmt::now_utc(),
        &record.id,
        "scan.finished",
        &format!(
            "status={status} plugins={} failed={failed} skipped={skipped}",
            total
        ),
    );

    let conn = lock(&state)?;

    // The search index is derived from the rows just written; a failure here
    // must not hide the finished scan, so it is recorded instead of returned.
    if let Err(e) = db::rebuild_search(&conn, &record.id) {
        let _ = db::audit(&conn, Some(&record.id), "search.index", &e);
    }

    detail(&conn, &record.id).inspect_err(|e: &String| {
        let _ = app.emit("fs://run-error", e);
    })
}

#[tauri::command]
pub fn stop_scan(state: State<'_, AppState>, case_id: Option<String>) -> Result<(), String> {
    match case_id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty())
    {
        Some(id) => {
            state.scan.cancel_case(id);
        }
        None => {
            state.scan.cancel_all();
        }
    }
    Ok(())
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct ScanEstimate {
    pub total_secs: f64,

    /// How many finished runs the longest-measured plugin averages over.
    pub samples: i64,

    pub per_plugin: Vec<db::PluginTiming>,

    /// Plugins with no finished run yet, so the caller knows the total is partial.
    pub unknown: Vec<String>,
}

/// Estimated duration of a plugin list, averaged from this machine's own
/// finished runs. A planning aid only: the UI says so beside the number.
#[tauri::command(async)]
pub fn scan_estimate(
    state: State<'_, AppState>,

    plugins: Vec<String>,
) -> Result<ScanEstimate, String> {
    let conn = lock(&state)?;

    let timings = db::plugin_timings(&conn)?;

    let mut total = 0.0;

    let mut per_plugin: Vec<db::PluginTiming> = Vec::new();

    let mut unknown: Vec<String> = Vec::new();

    for id in &plugins {
        match timings.iter().find(|t| &t.plugin == id) {
            Some(t) => {
                total += t.secs;

                per_plugin.push(t.clone());
            }

            None => unknown.push(id.clone()),
        }
    }

    let samples = per_plugin.iter().map(|t| t.samples).max().unwrap_or(0);

    Ok(ScanEstimate {
        total_secs: total,

        samples,

        per_plugin,

        unknown,
    })
}

#[tauri::command(async)]
pub fn audit_note(
    state: State<'_, AppState>,

    case_id: String,

    action: String,

    detail: String,
) -> Result<(), String> {
    let conn = lock(&state)?;
    if db::get_case(&conn, &case_id)?.is_none() {
        return Err(format!("القضية غير موجودة: {case_id}"));
    }
    db::ensure_open(&conn, &case_id)?;
    db::audit(&conn, Some(&case_id), &action, &detail).map(|_| ())
}

/// Walks the audit hash chain. A single edited or removed row is reported,
/// which is what makes the trail evidence rather than a log file.
#[tauri::command(async)]
pub fn audit_chain(state: State<'_, AppState>) -> Result<db::AuditChain, String> {
    let conn = lock(&state)?;
    db::verify_chain(&conn)
}

/// Writes a signed external audit-head checkpoint for a case.
#[tauri::command(async)]
pub fn export_audit_checkpoint_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    case_id: String,
) -> Result<seal::AuditCheckpoint, String> {
    let conn = lock(&state)?;
    let data_dir = app
        .path()
        .app_local_data_dir()
        .map_err(|e| format!("تعذر تحديد مجلد بيانات التطبيق: {e}"))?;
    seal::export_audit_checkpoint(&conn, &case_id, &data_dir)
}

/// Seal state, chain health and whether the reports still match the seal.
#[tauri::command(async)]
pub fn seal_state(state: State<'_, AppState>, case_id: String) -> Result<seal::SealInfo, String> {
    let conn = lock(&state)?;
    seal::state(&conn, &case_id)
}

/// Freezes a case that already has an exported report.
#[tauri::command(async)]
pub fn seal_case(
    state: State<'_, AppState>,
    app: AppHandle,
    case_id: String,
    signed: Option<bool>,
) -> Result<seal::SealInfo, String> {
    let conn = lock(&state)?;
    // Signing is on unless the analyst turned it off for this seal.
    if signed == Some(false) {
        return seal::seal_unsigned(&conn, &case_id);
    }
    let data_dir = app.path().app_local_data_dir().ok();
    seal::seal(&conn, &case_id, data_dir.as_deref())
}

/// Reopens a sealed case; the reason is mandatory and enters the chain.
#[tauri::command(async)]
pub fn reopen_case(
    state: State<'_, AppState>,
    case_id: String,
    reason: String,
) -> Result<seal::SealInfo, String> {
    let conn = lock(&state)?;
    seal::reopen(&conn, &case_id, &reason)
}

/// Builds a self-contained ZIP with the audit chain, the seal, the reports and
/// a manifest that hashes every part. The image itself is cited by hash only.
#[tauri::command]
pub async fn export_package(
    app: AppHandle,
    case_id: String,
) -> Result<seal::PackageResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        let conn = lock(&state)?;
        let data_dir = app
            .path()
            .app_local_data_dir()
            .map_err(|e| format!("تعذر تحديد مجلد بيانات التطبيق: {e}"))?;
        seal::package(&conn, &case_id, &data_dir)
    })
    .await
    .map_err(|e| format!("فشل بناء حزمة القضية: {e}"))?
}

/// Adds an analyst note (notebook) to a case or a specific process.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddNoteInput {
    pub case_id: String,

    pub target_kind: String,

    pub target_id: Option<String>,

    pub text: String,

    pub tag: Option<String>,

    pub status: String,
}

#[tauri::command(async)]
pub fn add_note(state: State<'_, AppState>, input: AddNoteInput) -> Result<i64, String> {
    let conn = lock(&state)?;

    db::ensure_open(&conn, &input.case_id)?;

    let id = db::insert_note(
        &conn,
        &input.case_id,
        &input.target_kind,
        input.target_id.as_deref(),
        &input.text,
        input.tag.as_deref(),
        &input.status,
    )?;

    db::audit(
        &conn,
        Some(&input.case_id),
        "note.add",
        &format!("id={id} status={}", input.status),
    )?;

    Ok(id)
}

#[tauri::command(async)]
pub fn list_notes(state: State<'_, AppState>, case_id: String) -> Result<Vec<db::NoteRow>, String> {
    let conn = lock(&state)?;

    db::notes(&conn, &case_id)
}

#[tauri::command(async)]
pub fn set_note_status(state: State<'_, AppState>, id: i64, status: String) -> Result<(), String> {
    let conn = lock(&state)?;

    if let Some(case_id) = db::note_case_id(&conn, id)? {
        db::ensure_open(&conn, &case_id)?;
    }

    db::set_note_status(&conn, id, &status)
}

#[tauri::command(async)]
pub fn delete_note(state: State<'_, AppState>, id: i64) -> Result<(), String> {
    let conn = lock(&state)?;

    if let Some(case_id) = db::note_case_id(&conn, id)? {
        db::ensure_open(&conn, &case_id)?;
    }

    db::delete_note(&conn, id)
}

/// Re-runs contradiction detection for a case from its stored raw plugin output.
#[tauri::command(async)]
pub fn detect_contradictions(
    state: State<'_, AppState>,

    case_id: String,
) -> Result<Vec<db::ContradictionRow>, String> {
    let conn = lock(&state)?;

    let record =
        db::get_case(&conn, &case_id)?.ok_or_else(|| format!("القضية غير موجودة: {case_id}"))?;

    Ok(parse::read_case_contradictions(&record.case_dir))
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct SearchHit {
    pub kind: String,

    pub case_id: String,

    pub title: String,

    pub detail: String,

    pub pid: Option<i64>,
}

/// Cross-case search: the FTS5 index answers ordinary words, while the old
/// substring scan is kept as a fallback for input the tokenizer cannot match
/// (a fragment in the middle of a hash, for example), so no query regresses.
#[tauri::command(async)]
pub fn global_search(
    state: State<'_, AppState>,

    query: String,

    limit: Option<usize>,
) -> Result<Vec<SearchHit>, String> {
    let needle = query.trim();

    if needle.is_empty() {
        return Ok(Vec::new());
    }

    let cap = limit.unwrap_or(60).min(200);

    let conn = lock(&state)?;

    let lower = needle.to_lowercase();

    let mut hits: Vec<SearchHit> = Vec::new();

    // Case metadata is not part of the row index.
    for case in db::list_cases(&conn)? {
        if hits.len() >= cap {
            break;
        }

        let meta_blob = format!(
            "{} {} {} {}",
            case.id,
            case.image_name,
            case.os_name.clone().unwrap_or_default(),
            case.sha256
        )
        .to_lowercase();

        if meta_blob.contains(&lower) {
            hits.push(SearchHit {
                kind: "case".into(),

                case_id: case.id.clone(),

                title: case.image_name.clone(),

                detail: format!(
                    "{} · {}",
                    case.id,
                    case.os_name.clone().unwrap_or_else(|| "—".into())
                ),

                pid: None,
            });
        }
    }

    for row in db::search_rows(&conn, needle, cap as i64)? {
        if hits.len() >= cap {
            break;
        }

        hits.push(SearchHit {
            kind: row.kind,

            case_id: row.case_id,

            title: row.title,

            detail: row.detail,

            pid: row.pid,
        });
    }

    if hits.is_empty() {
        hits = global_search_like(&conn, &lower, cap)?;
    }

    Ok(hits)
}

fn global_search_like(
    conn: &rusqlite::Connection,
    needle: &str,
    cap: usize,
) -> Result<Vec<SearchHit>, String> {
    let cases = db::list_cases(conn)?;

    let mut hits: Vec<SearchHit> = Vec::new();

    for case in cases {
        if hits.len() >= cap {
            break;
        }

        // Case metadata.

        let meta_blob = format!(
            "{} {} {} {}",
            case.id,
            case.image_name,
            case.os_name.clone().unwrap_or_default(),
            case.sha256
        )
        .to_lowercase();

        if meta_blob.contains(needle) {
            hits.push(SearchHit {
                kind: "case".into(),

                case_id: case.id.clone(),

                title: case.image_name.clone(),

                detail: format!(
                    "{} · {}",
                    case.id,
                    case.os_name.clone().unwrap_or_else(|| "—".into())
                ),

                pid: None,
            });
        }

        // Processes.

        for proc in db::procs(conn, &case.id)? {
            if hits.len() >= cap {
                break;
            }

            let blob = format!(
                "{} {} {} {}",
                proc.pid,
                proc.name,
                proc.path.clone().unwrap_or_default(),
                proc.cmd.clone().unwrap_or_default()
            )
            .to_lowercase();

            if blob.contains(needle) {
                hits.push(SearchHit {
                    kind: "process".into(),

                    case_id: case.id.clone(),

                    title: format!("{} (PID {})", proc.name, proc.pid),

                    detail: proc
                        .cmd
                        .clone()
                        .or(proc.path.clone())
                        .unwrap_or_else(|| "—".into()),

                    pid: Some(proc.pid),
                });
            }
        }

        // Network.

        for conn_row in db::net(conn, &case.id)? {
            if hits.len() >= cap {
                break;
            }

            let blob = format!(
                "{} {} {} {} {} {} {}",
                conn_row.owner,
                conn_row.pid,
                conn_row.proto,
                conn_row.local_addr,
                conn_row.local_port,
                conn_row.foreign_addr,
                conn_row.foreign_port
            )
            .to_lowercase();

            if blob.contains(needle) {
                hits.push(SearchHit {
                    kind: "network".into(),

                    case_id: case.id.clone(),

                    title: format!(
                        "{} · {}:{}",
                        conn_row.owner, conn_row.foreign_addr, conn_row.foreign_port
                    ),

                    detail: format!(
                        "{} · {}:{} -> {}:{} ({})",
                        conn_row.proto,
                        conn_row.local_addr,
                        conn_row.local_port,
                        conn_row.foreign_addr,
                        conn_row.foreign_port,
                        conn_row.state
                    ),

                    pid: Some(conn_row.pid),
                });
            }
        }

        // Notes.

        for note in db::notes(conn, &case.id)? {
            if hits.len() >= cap {
                break;
            }

            let blob = format!(
                "{} {} {}",
                note.text,
                note.tag.clone().unwrap_or_default(),
                note.target_id.clone().unwrap_or_default()
            )
            .to_lowercase();

            if blob.contains(needle) {
                hits.push(SearchHit {
                    kind: "note".into(),

                    case_id: case.id.clone(),

                    title: format!("Note #{}", note.id),

                    detail: note.text.clone(),

                    pid: note
                        .target_id
                        .as_deref()
                        .and_then(|s| s.parse::<i64>().ok()),
                });
            }
        }

        // Findings.

        for finding in db::findings(conn, &case.id)? {
            if hits.len() >= cap {
                break;
            }

            let blob = format!(
                "{} {} {}",
                finding.rule_id,
                finding.evidence,
                finding.target.clone().unwrap_or_default()
            )
            .to_lowercase();

            if blob.contains(needle) {
                hits.push(SearchHit {
                    kind: "finding".into(),

                    case_id: case.id.clone(),

                    title: format!("{} · PID {}", finding.rule_id, finding.pid),

                    detail: finding.evidence.clone(),

                    pid: Some(finding.pid),
                });
            }
        }

        // YARA matches stored for the case (rule, target, matched value).

        for matched in db::yara_matches(conn, &case.id, 500)? {
            if hits.len() >= cap {
                break;
            }

            let blob = format!(
                "{} {} {} {} {}",
                matched.rule,
                matched.target.clone().unwrap_or_default(),
                matched.value.clone().unwrap_or_default(),
                matched.offset.clone().unwrap_or_default(),
                matched.plugin
            )
            .to_lowercase();

            if blob.contains(needle) {
                hits.push(SearchHit {
                    kind: "yara".into(),

                    case_id: case.id.clone(),

                    title: format!(
                        "{} · {}",
                        matched.rule,
                        matched.target.clone().unwrap_or_else(|| "—".into())
                    ),

                    detail: format!(
                        "{} · {} · {}",
                        matched.plugin,
                        matched.offset.clone().unwrap_or_default(),
                        matched.value.clone().unwrap_or_default()
                    ),

                    pid: matched.pid,
                });
            }
        }

        // Files extracted from memory, with the hash of the extracted bytes.

        for dumped in db::file_hashes(conn, &case.id, 500)? {
            if hits.len() >= cap {
                break;
            }

            let blob = format!("{} {} {}", dumped.name, dumped.sha256, dumped.path).to_lowercase();

            if blob.contains(needle) {
                hits.push(SearchHit {
                    kind: "file".into(),

                    case_id: case.id.clone(),

                    title: format!("{} ({} B)", dumped.name, dumped.size),

                    detail: format!("sha256 {} · {}", dumped.sha256, dumped.path),

                    pid: None,
                });
            }
        }
    }

    Ok(hits)
}

#[derive(Serialize, Clone)]
pub struct GraphNode {
    pub id: String,

    pub kind: String,

    pub label: String,

    pub detail: String,

    pub pid: Option<i64>,
}

#[derive(Serialize, Clone)]
pub struct GraphEdge {
    pub from: String,

    pub to: String,

    pub kind: String,

    pub verified: bool,

    pub evidence: String,

    pub source_plugin: Option<String>,

    pub source_line: Option<i64>,
}

#[derive(Serialize, Clone)]
pub struct GraphData {
    pub nodes: Vec<GraphNode>,

    pub edges: Vec<GraphEdge>,
}

fn norm_path(value: &str) -> String {
    value
        .trim()
        .trim_matches('"')
        .replace('/', "\\")
        .to_lowercase()
}

fn basename(value: &str) -> String {
    value
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(value)
        .trim()
        .to_lowercase()
}

/// Builds an evidence-backed relationship graph for a case.
#[tauri::command(async)]
pub fn graph_data(state: State<'_, AppState>, case_id: String) -> Result<GraphData, String> {
    let conn = lock(&state)?;

    let record =
        db::get_case(&conn, &case_id)?.ok_or_else(|| format!("القضية غير موجودة: {case_id}"))?;

    let procs = db::procs(&conn, &case_id)?;

    let net = db::net(&conn, &case_id)?;

    // Read raw plugin outputs that describe files and scheduled tasks.

    let raw_dir = std::path::PathBuf::from(&record.case_dir).join("raw");

    let file_raw =
        std::fs::read_to_string(raw_dir.join("windows.filescan.FileScan.txt")).unwrap_or_default();

    let task_raw = std::fs::read_to_string(
        raw_dir.join("windows.registry.scheduled_tasks.ScheduledTasks.txt"),
    )
    .unwrap_or_default();

    let file_rows = crate::vol::parse_rows(&file_raw).unwrap_or_default();

    let task_rows = crate::vol::parse_rows(&task_raw).unwrap_or_default();

    let mut files = parse::parse_filescan(&file_rows);

    parse::annotate_file_lines(&file_raw, &mut files);

    let mut tasks = parse::parse_scheduled_tasks(&task_rows);

    parse::annotate_task_lines(&task_raw, &mut tasks);

    let proc_ids: std::collections::BTreeSet<i64> = procs.iter().map(|p| p.pid).collect();

    let mut nodes: Vec<GraphNode> = Vec::new();

    let mut edges: Vec<GraphEdge> = Vec::new();

    let mut node_ids: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();

    let add_node = |nodes: &mut Vec<GraphNode>,
                    ids: &mut std::collections::BTreeSet<String>,
                    node: GraphNode| {
        if ids.insert(node.id.clone()) {
            nodes.push(node);
        }
    };

    // Process nodes.

    for p in &procs {
        add_node(
            &mut nodes,
            &mut node_ids,
            GraphNode {
                id: format!("proc:{}", p.pid),

                kind: "process".into(),

                label: format!("{} (PID {})", p.name, p.pid),

                detail: p.path.clone().unwrap_or_default(),

                pid: Some(p.pid),
            },
        );
    }

    // Process -> process (parent), from pstree provenance.

    for p in &procs {
        if p.ppid != 0 && proc_ids.contains(&p.ppid) {
            edges.push(GraphEdge {
                from: format!("proc:{}", p.pid),

                to: format!("proc:{}", p.ppid),

                kind: "parent".into(),

                verified: true,

                evidence: format!(
                    "pstree PPID={} (source line {})",
                    p.ppid,
                    p.source_line
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "-".into())
                ),

                source_plugin: p.source_plugin.clone(),

                source_line: p.source_line,
            });
        }
    }

    // Connection nodes + process -> connection edges.

    for (i, c) in net.iter().enumerate() {
        let id = format!("conn:{}", i);

        add_node(
            &mut nodes,
            &mut node_ids,
            GraphNode {
                id: id.clone(),

                kind: "connection".into(),

                label: format!("{} -> {}:{}", c.owner, c.foreign_addr, c.foreign_port),

                detail: format!(
                    "{} {}:{} state={}",
                    c.proto, c.local_addr, c.local_port, c.state
                ),

                pid: Some(c.pid),
            },
        );

        if proc_ids.contains(&c.pid) {
            edges.push(GraphEdge {
                from: format!("proc:{}", c.pid),

                to: id,

                kind: "network".into(),

                verified: true,

                evidence: format!(
                    "{}:{} (source line {})",
                    c.foreign_addr,
                    c.foreign_port,
                    c.source_line
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "-".into())
                ),

                source_plugin: c.source_plugin.clone(),

                source_line: c.source_line,
            });
        }
    }

    // File nodes only where a process executable path is present in filescan (exact path match).

    let mut file_nodes_added: std::collections::BTreeSet<String> =
        std::collections::BTreeSet::new();

    for p in &procs {
        let path = match &p.path {
            Some(path) if !path.trim().is_empty() => path,

            _ => continue,
        };

        let wanted = norm_path(path);

        if let Some(file) = files.iter().find(|f| norm_path(&f.name) == wanted) {
            let fid = format!("file:{}", wanted);

            if file_nodes_added.insert(fid.clone()) {
                add_node(
                    &mut nodes,
                    &mut node_ids,
                    GraphNode {
                        id: fid.clone(),

                        kind: "file".into(),

                        label: basename(path),

                        detail: file.name.clone(),

                        pid: None,
                    },
                );
            }

            edges.push(GraphEdge {
                from: format!("proc:{}", p.pid),

                to: fid,

                kind: "file".into(),

                verified: true,

                evidence: format!(
                    "exact path match in FileScan (line {})",
                    file.line
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "-".into())
                ),

                source_plugin: Some("windows.filescan.FileScan".into()),

                source_line: file.line.map(|n| n as i64),
            });
        }
    }

    // Scheduled tasks -> processes. Full-path equality is treated as verified;

    // basename-only matches remain candidate (unverified) edges.

    for task in &tasks {
        let mut linked = false;

        let action = task.action.clone().unwrap_or_default();

        let expanded = action
            .replace("%windir%", "\\Windows")
            .replace("%systemroot%", "\\Windows")
            .replace("%SystemRoot%", "\\Windows");

        let action_base = basename(&action);

        for p in &procs {
            let verified = !action.trim().is_empty()
                && !p.path.as_deref().unwrap_or("").trim().is_empty()
                && norm_path(&expanded) == norm_path(p.path.as_deref().unwrap_or(""));

            let candidate = !verified
                && (!action_base.is_empty()
                    && (action_base == basename(p.name.as_str())
                        || p.path
                            .as_deref()
                            .unwrap_or("")
                            .to_lowercase()
                            .contains(&action_base)
                        || p.cmd
                            .as_deref()
                            .unwrap_or("")
                            .to_lowercase()
                            .contains(&action_base)));

            if verified || candidate {
                linked = true;

                let tid = format!("task:{}", task.name);

                add_node(
                    &mut nodes,
                    &mut node_ids,
                    GraphNode {
                        id: tid.clone(),

                        kind: "task".into(),

                        label: task.name.clone(),

                        detail: format!(
                            "action={} args={} principal={}",
                            action,
                            task.args.clone().unwrap_or_default(),
                            task.principal.clone().unwrap_or_default()
                        ),

                        pid: None,
                    },
                );

                edges.push(GraphEdge {
                    from: tid,

                    to: format!("proc:{}", p.pid),

                    kind: if verified {
                        "task".into()
                    } else {
                        "task-candidate".into()
                    },

                    verified,

                    evidence: if verified {
                        format!(
                            "action path equals process path (task line {})",
                            task.line
                                .map(|n| n.to_string())
                                .unwrap_or_else(|| "-".into())
                        )
                    } else {
                        format!(
                            "basename match only (task line {}) — needs review",
                            task.line
                                .map(|n| n.to_string())
                                .unwrap_or_else(|| "-".into())
                        )
                    },

                    source_plugin: Some("windows.registry.scheduled_tasks.ScheduledTasks".into()),

                    source_line: task.line.map(|n| n as i64),
                });
            }
        }

        // Avoid unused variable warning when no links.

        let _ = linked;
    }

    Ok(GraphData { nodes, edges })
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct DiffItem {
    pub key: String,
    pub label: String,
    pub detail: String,
    pub status: String,
    pub baseline_pid: Option<i64>,
    pub target_pid: Option<i64>,
    pub baseline_value: Option<String>,
    pub target_value: Option<String>,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct CompareResult {
    pub baseline_case_id: String,
    pub target_case_id: String,
    pub baseline_image: String,
    pub target_image: String,
    pub processes: Vec<DiffItem>,
    pub connections: Vec<DiffItem>,
    pub tasks: Vec<DiffItem>,
}

fn load_tasks_for_case(case_dir: &str) -> Vec<parse::TaskEntry> {
    let raw_dir = std::path::PathBuf::from(case_dir).join("raw");
    let raw = std::fs::read_to_string(
        raw_dir.join("windows.registry.scheduled_tasks.ScheduledTasks.txt"),
    )
    .unwrap_or_default();
    let rows = crate::vol::parse_rows(&raw).unwrap_or_default();
    let mut tasks = parse::parse_scheduled_tasks(&rows);
    parse::annotate_task_lines(&raw, &mut tasks);
    tasks
}

fn norm_text(value: &str) -> String {
    value.trim().to_lowercase()
}

fn proc_key(p: &db::ProcRow) -> String {
    let path = p.path.clone().unwrap_or_default();
    if !path.trim().is_empty() {
        path.replace('/', "\\").to_lowercase()
    } else {
        format!("name:{}", p.name.to_lowercase())
    }
}

fn net_key(c: &db::NetRow) -> String {
    format!(
        "{}|{}|{}",
        c.proto.to_lowercase(),
        c.foreign_addr.to_lowercase(),
        c.foreign_port
    )
}

/// Compares two cases by process path/command line, connections and scheduled tasks.
/// PIDs are never used as identity; matching relies on path/cmd and remote endpoint.
#[tauri::command(async)]
pub fn compare_cases(
    state: State<'_, AppState>,
    baseline_case_id: String,
    target_case_id: String,
) -> Result<CompareResult, String> {
    let conn = lock(&state)?;
    let base_record = db::get_case(&conn, &baseline_case_id)?
        .ok_or_else(|| format!("القضية غير موجودة: {baseline_case_id}"))?;
    let target_record = db::get_case(&conn, &target_case_id)?
        .ok_or_else(|| format!("القضية غير موجودة: {target_case_id}"))?;
    let base_procs = db::procs(&conn, &baseline_case_id)?;
    let target_procs = db::procs(&conn, &target_case_id)?;
    let base_net = db::net(&conn, &baseline_case_id)?;
    let target_net = db::net(&conn, &target_case_id)?;
    drop(conn);

    let base_tasks = load_tasks_for_case(&base_record.case_dir);
    let target_tasks = load_tasks_for_case(&target_record.case_dir);

    // Processes.
    let mut proc_items: Vec<DiffItem> = Vec::new();
    for t in &target_procs {
        let key = proc_key(t);
        let base = base_procs.iter().find(|b| proc_key(b) == key);
        match base {
            Some(b) => {
                let base_cmd = b.cmd.clone().unwrap_or_default();
                let target_cmd = t.cmd.clone().unwrap_or_default();
                if norm_text(&base_cmd) != norm_text(&target_cmd) {
                    proc_items.push(DiffItem {
                        key: key.clone(),
                        label: t.name.clone(),
                        detail: t.path.clone().unwrap_or_else(|| t.name.clone()),
                        status: "changed".into(),
                        baseline_pid: Some(b.pid),
                        target_pid: Some(t.pid),
                        baseline_value: Some(base_cmd),
                        target_value: Some(target_cmd),
                    });
                }
            }
            None => {
                proc_items.push(DiffItem {
                    key: key.clone(),
                    label: t.name.clone(),
                    detail: t.path.clone().unwrap_or_else(|| t.name.clone()),
                    status: "added".into(),
                    baseline_pid: None,
                    target_pid: Some(t.pid),
                    baseline_value: None,
                    target_value: t.cmd.clone(),
                });
            }
        }
    }
    for b in &base_procs {
        let key = proc_key(b);
        if !target_procs.iter().any(|t| proc_key(t) == key) {
            proc_items.push(DiffItem {
                key: key.clone(),
                label: b.name.clone(),
                detail: b.path.clone().unwrap_or_else(|| b.name.clone()),
                status: "removed".into(),
                baseline_pid: Some(b.pid),
                target_pid: None,
                baseline_value: b.cmd.clone(),
                target_value: None,
            });
        }
    }

    // Connections.
    let mut conn_items: Vec<DiffItem> = Vec::new();
    for t in &target_net {
        let key = net_key(t);
        let base = base_net.iter().find(|b| net_key(b) == key);
        match base {
            Some(b) => {
                let base_val = format!("{} · {}:{}", b.owner, b.local_addr, b.local_port);
                let target_val = format!("{} · {}:{}", t.owner, t.local_addr, t.local_port);
                if norm_text(&b.owner) != norm_text(&t.owner) || b.local_port != t.local_port {
                    conn_items.push(DiffItem {
                        key: key.clone(),
                        label: format!("{} -> {}:{}", t.owner, t.foreign_addr, t.foreign_port),
                        detail: format!(
                            "{} {}:{} ({})",
                            t.proto, t.local_addr, t.local_port, t.state
                        ),
                        status: "changed".into(),
                        baseline_pid: Some(b.pid),
                        target_pid: Some(t.pid),
                        baseline_value: Some(base_val),
                        target_value: Some(target_val),
                    });
                }
            }
            None => {
                conn_items.push(DiffItem {
                    key: key.clone(),
                    label: format!("{} -> {}:{}", t.owner, t.foreign_addr, t.foreign_port),
                    detail: format!(
                        "{} {}:{} ({})",
                        t.proto, t.local_addr, t.local_port, t.state
                    ),
                    status: "added".into(),
                    baseline_pid: None,
                    target_pid: Some(t.pid),
                    baseline_value: None,
                    target_value: Some(format!("{} · {}:{}", t.owner, t.local_addr, t.local_port)),
                });
            }
        }
    }
    for b in &base_net {
        let key = net_key(b);
        if !target_net.iter().any(|t| net_key(t) == key) {
            conn_items.push(DiffItem {
                key: key.clone(),
                label: format!("{} -> {}:{}", b.owner, b.foreign_addr, b.foreign_port),
                detail: format!(
                    "{} {}:{} ({})",
                    b.proto, b.local_addr, b.local_port, b.state
                ),
                status: "removed".into(),
                baseline_pid: Some(b.pid),
                target_pid: None,
                baseline_value: Some(format!("{} · {}:{}", b.owner, b.local_addr, b.local_port)),
                target_value: None,
            });
        }
    }

    // Scheduled tasks.
    let mut task_items: Vec<DiffItem> = Vec::new();
    for t in &target_tasks {
        let key = t.name.to_lowercase();
        let base = base_tasks.iter().find(|b| b.name.to_lowercase() == key);
        let target_val = format!(
            "action={} args={} principal={}",
            t.action.clone().unwrap_or_default(),
            t.args.clone().unwrap_or_default(),
            t.principal.clone().unwrap_or_default()
        );
        match base {
            Some(b) => {
                let base_val = format!(
                    "action={} args={} principal={}",
                    b.action.clone().unwrap_or_default(),
                    b.args.clone().unwrap_or_default(),
                    b.principal.clone().unwrap_or_default()
                );
                if norm_text(&base_val) != norm_text(&target_val) {
                    task_items.push(DiffItem {
                        key: key.clone(),
                        label: t.name.clone(),
                        detail: t.action.clone().unwrap_or_default(),
                        status: "changed".into(),
                        baseline_pid: None,
                        target_pid: None,
                        baseline_value: Some(base_val),
                        target_value: Some(target_val),
                    });
                }
            }
            None => {
                task_items.push(DiffItem {
                    key: key.clone(),
                    label: t.name.clone(),
                    detail: t.action.clone().unwrap_or_default(),
                    status: "added".into(),
                    baseline_pid: None,
                    target_pid: None,
                    baseline_value: None,
                    target_value: Some(target_val),
                });
            }
        }
    }
    for b in &base_tasks {
        let key = b.name.to_lowercase();
        if !target_tasks.iter().any(|t| t.name.to_lowercase() == key) {
            task_items.push(DiffItem {
                key: key.clone(),
                label: b.name.clone(),
                detail: b.action.clone().unwrap_or_default(),
                status: "removed".into(),
                baseline_pid: None,
                target_pid: None,
                baseline_value: Some(format!(
                    "action={} args={} principal={}",
                    b.action.clone().unwrap_or_default(),
                    b.args.clone().unwrap_or_default(),
                    b.principal.clone().unwrap_or_default()
                )),
                target_value: None,
            });
        }
    }

    Ok(CompareResult {
        baseline_case_id,
        target_case_id,
        baseline_image: base_record.image_name,
        target_image: target_record.image_name,
        processes: proc_items,
        connections: conn_items,
        tasks: task_items,
    })
}

/// Hit cap for one IOC search; hitting it marks the result as truncated.
/// Reads a raw plugin output file for a case (for traceability / line view).
#[tauri::command(async)]
pub fn read_raw_output(
    state: State<'_, AppState>,

    case_id: String,

    plugin: String,
) -> Result<String, String> {
    let conn = lock(&state)?;

    let record =
        db::get_case(&conn, &case_id)?.ok_or_else(|| format!("القضية غير موجودة: {case_id}"))?;

    let path = raw_output_path(&record.case_dir, &plugin);

    std::fs::read_to_string(&path)
        .map_err(|e| format!("تعذر قراءة المخرج الخام {}: {e}", path.display()))
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct CaseStorage {
    pub case_dir: String,
    pub raw_bytes: u64,
    pub dump_bytes: u64,
    pub reports_bytes: u64,
    pub total_bytes: u64,
    pub dump_files: usize,
    pub yara_matches: i64,
    pub file_hashes: i64,
}

/// Bytes and file count under one directory (recursive, no symlink following).
fn dir_usage(path: &std::path::Path) -> (u64, usize) {
    let mut bytes = 0u64;
    let mut files = 0usize;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() {
                stack.push(entry.path());
            } else if kind.is_file() {
                files += 1;
                bytes += entry.metadata().map(|m| m.len()).unwrap_or(0);
            }
        }
    }
    (bytes, files)
}

fn storage_of(conn: &rusqlite::Connection, record: &db::CaseRecord) -> Result<CaseStorage, String> {
    let dir = PathBuf::from(&record.case_dir);
    let (raw_bytes, _) = dir_usage(&dir.join("raw"));
    let (dump_bytes, dump_files) = dir_usage(&dir.join("dump"));
    let (reports_bytes, _) = dir_usage(&dir.join("reports"));
    Ok(CaseStorage {
        case_dir: record.case_dir.clone(),
        raw_bytes,
        dump_bytes,
        reports_bytes,
        total_bytes: raw_bytes + dump_bytes + reports_bytes,
        dump_files,
        yara_matches: db::yara_match_total(conn, &record.id)?,
        file_hashes: db::file_hash_count(conn, &record.id)?,
    })
}

/// Disk usage of a case (raw output, extracted files, reports) plus stored result counts.
#[tauri::command(async)]
pub fn case_storage(state: State<'_, AppState>, case_id: String) -> Result<CaseStorage, String> {
    let conn = lock(&state)?;
    let record =
        db::get_case(&conn, &case_id)?.ok_or_else(|| format!("القضية غير موجودة: {case_id}"))?;
    storage_of(&conn, &record)
}

/// Removes the extracted files of a case and the hashes computed from them.
/// `raw/` and `reports/` are kept, and the image itself is never touched.
#[tauri::command(async)]
pub fn clear_dumps(state: State<'_, AppState>, case_id: String) -> Result<CaseStorage, String> {
    let conn = lock(&state)?;
    let record =
        db::get_case(&conn, &case_id)?.ok_or_else(|| format!("القضية غير موجودة: {case_id}"))?;
    db::ensure_open(&conn, &case_id)?;
    let dump_dir = PathBuf::from(&record.case_dir).join("dump");
    if dump_dir.is_dir() {
        std::fs::remove_dir_all(&dump_dir).map_err(|e| format!("تعذر مسح مجلد الاستخراج: {e}"))?;
    }
    let _ = std::fs::create_dir_all(&dump_dir);
    db::delete_file_hashes(&conn, &case_id)?;
    db::audit(
        &conn,
        Some(&case_id),
        "files.clear",
        &format!("dir={}", dump_dir.display()),
    )?;
    storage_of(&conn, &record)
}

/// Runs the persistence analyzer over an extracted-files folder and, when a case
/// is supplied, stores the findings so reports and notes can cite them later.
#[tauri::command]
pub async fn analyze_persistence(
    state: State<'_, AppState>,
    root: String,
    case_id: Option<String>,
) -> Result<Vec<persistence::PersistenceFinding>, String> {
    let dir = PathBuf::from(&root);
    if !dir.is_dir() {
        return Err(format!("not a directory: {root}"));
    }
    let procs = match &case_id {
        Some(id) => {
            let conn = lock(&state)?;
            db::procs(&conn, id).unwrap_or_default()
        }
        None => Vec::new(),
    };
    let findings = persistence::analyze_dir_with_procs(&dir, &procs);
    if let Some(id) = case_id {
        let mut conn = lock(&state)?;
        db::ensure_open(&conn, &id)?;
        db::replace_persistence_findings(&mut conn, &id, &findings, &timefmt::now_utc())?;
        db::audit(
            &conn,
            Some(&id),
            "persistence.analyze",
            &format!("root={} findings={}", dir.display(), findings.len()),
        )?;
    }
    Ok(findings)
}

/// Deletes a case row (cascading to its results) and its case folder.
/// `confirm_id` must repeat the case id, and the image must live outside the folder.
#[tauri::command(async)]
pub fn delete_case(
    state: State<'_, AppState>,
    case_id: String,
    confirm_id: String,
) -> Result<(), String> {
    if confirm_id.trim() != case_id {
        return Err("للتأكيد اكتب رقم القضية نفسه بالحرف الواحد.".to_string());
    }
    let conn = lock(&state)?;
    let record =
        db::get_case(&conn, &case_id)?.ok_or_else(|| format!("القضية غير موجودة: {case_id}"))?;
    db::ensure_open(&conn, &case_id)?;
    let dir = PathBuf::from(&record.case_dir);
    if PathBuf::from(&record.image_path).starts_with(&dir) {
        return Err(
            "صورة الذاكرة تقع داخل مجلد القضية؛ لن يُحذف المجلد حمايةً للدليل. انقل الصورة ثم أعد المحاولة."
                .to_string(),
        );
    }
    conn.execute(
        "DELETE FROM cases WHERE id = ?1",
        rusqlite::params![case_id],
    )
    .map_err(|e| format!("تعذر حذف القضية: {e}"))?;
    // The index is derived; a deleted case must not stay searchable.
    db::forget_search(&conn, &case_id)?;
    db::audit(
        &conn,
        None,
        "case.delete",
        &format!("id={case_id} dir={}", record.case_dir),
    )?;
    if dir.exists() {
        std::fs::remove_dir_all(&dir)
            .map_err(|e| format!("حُذفت القضية من القاعدة لكن تعذر مسح مجلدها: {e}"))?;
    }
    Ok(())
}

/// Writes a report (JSON/DOCX/PDF) into the case folder and audits it.
#[tauri::command]
pub async fn export_report(
    app: AppHandle,

    input: report::ExportRequest,
) -> Result<report::ExportResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();

        let mut conn = lock(&state)?;

        db::ensure_open(&conn, &input.case_id)?;

        // Re-hashing the image for a full integrity check can take minutes; stream it.

        let emitter = app.clone();

        report::export(&mut conn, &input, |done, total| {
            let percent = if total == 0 {
                0.0
            } else {
                ((done as f64 / total as f64) * 100.0).clamp(0.0, 100.0)
            };

            let _ = emitter.emit(
                "fs://hash",
                HashProgress {
                    done,
                    total,
                    percent,
                },
            );
        })
    })
    .await
    .map_err(|e| format!("فشل تصدير التقرير: {e}"))?
}

#[tauri::command]
pub async fn verify_package_cmd(path: String) -> Result<seal::PackageVerifyResult, String> {
    tauri::async_runtime::spawn_blocking(move || seal::verify_package(&path))
        .await
        .map_err(|e| format!("فشل التحقق من الحزمة: {e}"))?
}

#[tauri::command]
pub async fn restore_package_cmd(
    app: AppHandle,
    path: String,
) -> Result<seal::RestoreResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        let conn = lock(&state)?;
        let data_dir = app
            .path()
            .app_local_data_dir()
            .map_err(|e| format!("تعذر تحديد مجلد البيانات: {e}"))?;
        seal::restore_package(&conn, &path, &data_dir)
    })
    .await
    .map_err(|e| format!("فشل استعادة الحزمة: {e}"))?
}

#[derive(serde::Deserialize)]
pub struct DetectOsInput {
    #[serde(default)]
    pub case_id: Option<String>,
    pub vol_path: String,
    pub image_path: String,
    pub offline: bool,
    pub symbols_path: String,
    #[serde(default)]
    pub parallelism: String,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

#[derive(serde::Serialize)]
pub struct OsDetection {
    pub family: String,
    pub banner: String,
    pub supported: bool,
}

#[tauri::command]
pub async fn detect_os(app: AppHandle, input: DetectOsInput) -> Result<OsDetection, String> {
    tauri::async_runtime::spawn_blocking(move || detect_os_blocking(app, input))
        .await
        .map_err(|e| format!("فشل كشف نظام التشغيل: {e}"))?
}

fn detect_os_blocking(app: AppHandle, input: DetectOsInput) -> Result<OsDetection, String> {
    let engine = vol::resolve_engine(&input.vol_path)?;
    let opts = vol::RunOpts {
        offline: input.offline,
        symbols: Some(input.symbols_path.clone()),
        parallelism: if input.parallelism.is_empty() {
            None
        } else {
            Some(input.parallelism.clone())
        },
        timeout_secs: input.timeout_secs,
        raw_out: None,
        raw_quota_bytes: None,
    };
    let image = std::path::PathBuf::from(&input.image_path);
    let out = vol::run_plugin(&engine, "banners.Banners", &image, &opts, None)?;
    let mut banners: Vec<String> = Vec::new();
    for row in &out.rows_json {
        if let Some(obj) = row.as_object() {
            if let Some(b) = obj.get("Banner").and_then(|v| v.as_str()) {
                banners.push(b.to_string());
            }
        }
    }
    let banner = banners.first().cloned().unwrap_or_default();
    let family = if banner.contains("Linux version") {
        "linux"
    } else if banner.contains("Darwin Kernel Version") {
        "macos"
    } else if banner.to_lowercase().contains("windows") {
        "windows"
    } else if !banners.is_empty() {
        // Heuristic: banners plugin also reports Windows banners via locate_windows_banners
        "windows"
    } else {
        "unknown"
    };
    let supported = family == "windows" || family == "linux" || family == "macos";
    if let Some(cid) = input.case_id.as_deref() {
        if let Some(state) = app.try_state::<AppState>() {
            if let Ok(conn) = lock(&state) {
                let _ = db::set_case_os_family(&conn, cid, family);
                if family != "windows" && !banner.is_empty() {
                    let _ = db::set_case_os_name(&conn, cid, &banner);
                }
            }
        }
    }
    Ok(OsDetection {
        family: family.to_string(),
        banner,
        supported,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        advance_percent, plugin_has_typed_parser, progress_percent, resume_pending,
        verify_create_image_hash, verify_image_matches,
    };

    #[test]
    fn volatility_progress_lines_are_parsed() {
        assert_eq!(progress_percent("Progress:  64.75"), Some(65));
        assert_eq!(progress_percent("Progress: 100.00%"), Some(100));
        assert_eq!(progress_percent("\rProgress: 0.4"), Some(0));
        assert_eq!(progress_percent("Progress: n/a"), None);
        assert_eq!(progress_percent("Scanning 50%"), None);
    }

    #[test]
    fn a_running_plugin_never_reads_as_finished() {
        // Volatility ends every phase at 100 and restarts the next one at 0, so
        // the bar advances on the highest value and stops one short of the end.
        assert_eq!(advance_percent(0, 15), Some(15));
        assert_eq!(advance_percent(15, 64), Some(64));
        assert_eq!(advance_percent(64, 100), Some(99));
        assert_eq!(advance_percent(99, 100), None);
        assert_eq!(advance_percent(99, 0), None);
        assert_eq!(advance_percent(97, 3), None);
    }

    #[test]
    fn create_case_rejects_a_client_hash_that_does_not_match_the_image() {
        let dir = std::env::temp_dir().join("fs-case-image-hash");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let image = dir.join("image.raw");
        std::fs::write(&image, vec![7u8; 4096]).unwrap();
        let good = crate::hash::sha256_file(&image, |_, _| {}).unwrap();

        verify_create_image_hash(&image, &good).unwrap();
        let err = verify_create_image_hash(&image, &"0".repeat(64)).unwrap_err();
        assert!(err.contains("لا تطابق"), "unexpected error: {err}");
        assert!(err.contains(&good), "the computed hash is missing: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn image_tampering_after_intake_is_rejected_before_analysis() {
        let dir = std::env::temp_dir().join("fs-case-image-tamper");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let image = dir.join("image.raw");
        std::fs::write(&image, b"original").unwrap();
        let record = crate::db::CaseRecord {
            id: "FS-TAMPER".into(),
            image_path: image.to_string_lossy().to_string(),
            image_name: "image.raw".into(),
            image_size: 8,
            sha256: crate::hash::sha256_hex(b"original"),
            created_utc: "2026-12-18T00:00:00Z".into(),
            analyst: "test".into(),
            case_dir: dir.to_string_lossy().to_string(),
            status: "created".into(),
            vol_version: None,
            os_name: None,
            os_family: None,
            acquired_utc: None,
            acquisition_tool: None,
            image_format: None,
            sealed_utc: None,
        };
        verify_image_matches(&record).unwrap();

        std::fs::write(&image, b"tampered").unwrap();
        let err = verify_image_matches(&record).unwrap_err();
        assert!(err.contains("لا تطابق"), "unexpected error: {err}");

        std::fs::remove_file(&image).unwrap();
        let err = verify_image_matches(&record).unwrap_err();
        assert!(err.contains("غير موجودة"), "unexpected error: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// One row of `db::runs`; only the plugin and the verdict decide a resume.
    fn run_row(plugin: &str, ok: bool) -> crate::db::PluginRunRow {
        crate::db::PluginRunRow {
            id: 0,
            plugin: plugin.to_string(),
            started_utc: String::new(),
            finished_utc: None,
            exit_code: Some(if ok { 0 } else { 1 }),
            rows: None,
            duration_ms: None,
            ok,
            analyzed: ok,
            error: None,
            argv: Vec::new(),
            engine_path: None,
            engine_sha256: None,
            engine_label: None,
            vol_version: None,
            symbols_dir: None,
            offline: false,
            parallelism: None,
            timeout_secs: None,
            raw_files: Vec::new(),
            rows_truncated: false,
            kept_rows: None,
            raw_truncated: false,
        }
    }

    fn names(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn only_plugins_with_typed_parsers_are_marked_analyzed() {
        for plugin in [
            "windows.info.Info",
            "windows.pstree.PsTree",
            "windows.pslist.PsList",
            "linux.pslist.PsList",
            "mac.pslist.PsList",
            "windows.cmdline.CmdLine",
            "windows.netscan.NetScan",
            "windows.netstat.NetStat",
            "linux.sockstat.Sockstat",
            "mac.netstat.Netstat",
            "windows.malware.malfind.Malfind",
            "windows.malware.psxview.PsXView",
            "windows.malware.ldrmodules.LdrModules",
        ] {
            assert!(plugin_has_typed_parser(plugin), "{plugin} has a parser");
        }
        for plugin in [
            "windows.psscan.PsScan",
            "windows.svcscan.SvcScan",
            "windows.handles.Handles",
            "windows.registry.userassist.UserAssist",
            "windows.registry.scheduled_tasks.ScheduledTasks",
            "windows.filescan.FileScan",
            "timeliner.Timeliner",
            "linux.pstree.PsTree",
            "linux.bash.Bash",
            "linux.lsof.Lsof",
            "linux.lsmod.Lsmod",
            "mac.pstree.PsTree",
            "mac.bash.Bash",
            "mac.list_files.List_Files",
            "mac.lsmod.Lsmod",
            "banners.Banners",
        ] {
            assert!(!plugin_has_typed_parser(plugin), "{plugin} is raw-only");
        }
    }

    #[test]
    fn resume_skips_plugins_whose_last_run_succeeded() {
        let requested = names(&["windows.pslist.PsList", "windows.netscan.NetScan"]);
        let runs = vec![
            run_row("windows.pslist.PsList", true),
            run_row("windows.netscan.NetScan", true),
        ];

        let (pending, skipped) = resume_pending(&requested, &runs);
        assert!(pending.is_empty());
        assert_eq!(skipped, 2);

        // A plugin outside the saved plan neither runs nor counts as skipped.
        let unrelated = vec![
            run_row("windows.pslist.PsList", true),
            run_row("windows.netscan.NetScan", true),
            run_row("windows.info.Info", true),
        ];
        let (pending, skipped) = resume_pending(&requested, &unrelated);
        assert!(pending.is_empty());
        assert_eq!(skipped, 2);
    }

    #[test]
    fn resume_retries_plugins_whose_last_run_failed() {
        let requested = names(&["windows.pslist.PsList", "windows.malfind.Malfind"]);
        // PsList succeeded earlier and then failed in the interrupted run, so its
        // newest attempt decides and it has to be retried.
        let runs = vec![
            run_row("windows.pslist.PsList", true),
            run_row("windows.pslist.PsList", false),
            run_row("windows.malfind.Malfind", false),
        ];

        let (pending, skipped) = resume_pending(&requested, &runs);
        assert_eq!(
            pending,
            names(&["windows.pslist.PsList", "windows.malfind.Malfind"])
        );
        assert_eq!(skipped, 0);

        // Once the retry succeeds the next resume skips it.
        let recovered = vec![
            run_row("windows.pslist.PsList", true),
            run_row("windows.pslist.PsList", false),
            run_row("windows.malfind.Malfind", false),
            run_row("windows.pslist.PsList", true),
        ];
        let (pending, skipped) = resume_pending(&requested, &recovered);
        assert_eq!(pending, names(&["windows.malfind.Malfind"]));
        assert_eq!(skipped, 1);
    }
}
