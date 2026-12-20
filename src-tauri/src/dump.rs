//! File extraction: dump cached file contents and hash what was recovered.

use crate::case::{lock, AppState};
use crate::db;
use crate::{hash, timefmt, vol};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use tauri::{AppHandle, Manager};

/// Files larger than this are left on disk but not hashed.
const DUMP_HASH_MAX_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DumpFilesInput {
    pub case_id: String,
    pub vol_path: String,
    pub symbols_path: String,
    pub offline: bool,
    pub parallelism: String,
    pub pid: Option<i64>,
    pub filter: Option<String>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct DumpFilesResult {
    pub dir: String,
    pub files: usize,
    pub bytes: u64,
    pub skipped: usize,
    pub rows: Vec<db::FileHashRow>,
    pub note: String,
}

/// Extracts cached file contents with `windows.dumpfiles.DumpFiles` into
/// `<case>/dump/` and records the SHA-256 of each extracted file, so hash IOCs
/// are matched against bytes actually recovered from memory.
#[tauri::command]
pub async fn dump_files(app: AppHandle, input: DumpFilesInput) -> Result<DumpFilesResult, String> {
    tauri::async_runtime::spawn_blocking(move || dump_files_blocking(app, input))
        .await
        .map_err(|e| format!("فشل استخراج الملفات: {e}"))?
}

fn dump_files_blocking(app: AppHandle, input: DumpFilesInput) -> Result<DumpFilesResult, String> {
    let state = app.state::<AppState>();
    let record = {
        let conn = lock(&state)?;
        let record = db::get_case(&conn, &input.case_id)?
            .ok_or_else(|| format!("القضية غير موجودة: {}", input.case_id))?;
        db::ensure_open(&conn, &input.case_id)?;
        record
    };
    crate::case::verify_image_matches(&record)?;
    let control = state.scan.begin_aux("dump", &record.id)?;
    let engine = vol::resolve_engine(&input.vol_path)?;
    let version = vol::probe(&input.vol_path).ok().map(|p| p.version);
    let opts = vol::RunOpts {
        offline: input.offline,
        symbols: Some(input.symbols_path.clone()),
        parallelism: Some(input.parallelism.clone()),
        timeout_secs: input.timeout_secs,
        raw_out: Some(
            PathBuf::from(&record.case_dir)
                .join("raw")
                .join("windows.dumpfiles.DumpFiles.txt"),
        ),
        raw_quota_bytes: None,
    };
    let image = PathBuf::from(&record.image_path);
    let case_dir = PathBuf::from(&record.case_dir);
    let dump_dir = case_dir.join("dump");
    let run_id = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let run_dir = case_dir.join(format!(".dump-run-{}-{run_id}", std::process::id()));
    std::fs::create_dir_all(&run_dir).map_err(|e| format!("تعذر إنشاء مجلد الاستخراج: {e}"))?;
    let raw_dir = case_dir.join("raw");
    let _ = std::fs::create_dir_all(&raw_dir);

    let mut extra: Vec<String> = Vec::new();
    if let Some(pid) = input.pid {
        extra.push("--pid".to_string());
        extra.push(pid.to_string());
    }
    if let Some(filter) = input
        .filter
        .as_deref()
        .map(str::trim)
        .filter(|f| !f.is_empty())
    {
        extra.push("--filter".to_string());
        extra.push(filter.to_string());
        extra.push("--ignore-case".to_string());
    }

    {
        let conn = lock(&state)?;
        db::delete_file_hashes(&conn, &record.id)?;
    }

    let started = timefmt::now_utc();
    // DumpFiles has no output-directory flag: it writes into the process cwd.
    let out = match vol::run_plugin_in_dir(
        &engine,
        "windows.dumpfiles.DumpFiles",
        &image,
        &opts,
        &extra,
        Some(&run_dir),
        Some(&control),
    ) {
        Ok(out) => out,
        Err(error) => {
            let _ = std::fs::remove_dir_all(&run_dir);
            return Err(error);
        }
    };
    let finished = timefmt::now_utc();

    if out.timed_out {
        let _ = std::fs::remove_dir_all(&run_dir);
        let secs = input.timeout_secs.unwrap_or(0);
        let message =
            format!("انتهت مهلة الاستخراج بعد {secs} ثانية وأُوقفت؛ يمكن رفع المهلة من الإعدادات.");
        let conn = lock(&state)?;
        let prov = vol::run_provenance(
            &engine,
            "windows.dumpfiles.DumpFiles",
            &image,
            &opts,
            &extra,
            version.as_deref(),
            Some(&out),
        );
        let _ = db::insert_run_provenance(
            &conn,
            &record.id,
            "windows.dumpfiles.DumpFiles",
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
        let _ = std::fs::remove_dir_all(&run_dir);
        let tail: String = out
            .stderr
            .chars()
            .rev()
            .take(400)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        let message = format!("فشل استخراج الملفات (exit={}): {tail}", out.code);
        let conn = lock(&state)?;
        let prov = vol::run_provenance(
            &engine,
            "windows.dumpfiles.DumpFiles",
            &image,
            &opts,
            &extra,
            version.as_deref(),
            Some(&out),
        );
        let _ = db::insert_run_provenance(
            &conn,
            &record.id,
            "windows.dumpfiles.DumpFiles",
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

    if dump_dir.exists() {
        std::fs::remove_dir_all(&dump_dir)
            .map_err(|e| format!("تعذر مسح مجلد التفريغ القديم: {e}"))?;
    }
    std::fs::rename(&run_dir, &dump_dir)
        .map_err(|e| format!("تعذر تثبيت مجلد التفريغ الجديد: {e}"))?;

    let mut paths: Vec<PathBuf> = std::fs::read_dir(&dump_dir)
        .map_err(|e| format!("تعذر قراءة مجلد الاستخراج: {e}"))?
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.is_file())
        .collect();
    paths.sort();

    let mut rows: Vec<db::FileHashRow> = Vec::new();
    let mut bytes = 0u64;
    let mut skipped = 0usize;
    for path in paths {
        if rows.len() >= 20_000 {
            skipped += 1;
            continue;
        }
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        if size > DUMP_HASH_MAX_BYTES {
            skipped += 1;
            continue;
        }
        let sha256 = match hash::sha256_file(&path, |_, _| {}) {
            Ok(digest) => digest,
            Err(_) => {
                skipped += 1;
                continue;
            }
        };
        bytes += size;
        rows.push(db::FileHashRow {
            name: path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("")
                .to_string(),
            path: path.to_string_lossy().to_string(),
            size: size as i64,
            sha256,
            dumped_utc: started.clone(),
        });
    }
    let files = rows.len();

    {
        let mut conn = lock(&state)?;
        db::replace_file_hashes(&mut conn, &record.id, &rows)?;
        let prov = vol::run_provenance(
            &engine,
            "windows.dumpfiles.DumpFiles",
            &image,
            &opts,
            &extra,
            version.as_deref(),
            Some(&out),
        );
        db::insert_run_provenance(
            &conn,
            &record.id,
            "windows.dumpfiles.DumpFiles",
            &started,
            &finished,
            out.code as i64,
            files as i64,
            out.duration_ms as i64,
            true,
            true,
            None,
            &prov,
        )?;
        db::audit(
            &conn,
            Some(&record.id),
            "files.dump",
            &format!(
                "dir={} files={} bytes={} skipped={}",
                dump_dir.display(),
                files,
                bytes,
                skipped
            ),
        )?;
    }
    let _ = db::append_audit_file(
        &case_dir,
        &finished,
        &record.id,
        "files.dump",
        &format!("files={files} bytes={bytes} skipped={skipped}"),
    );

    Ok(DumpFilesResult {
        dir: dump_dir.to_string_lossy().to_string(),
        files,
        bytes,
        skipped,
        // All hashes are in the DB; only the first rows go back over IPC.
        rows: rows.into_iter().take(2_000).collect(),
        note: "البصمات محسوبة من البايتات المستخرجة من الذاكرة، وقد تختلف عن بصمة الملف الأصلي على القرص. الملفات نفسها محفوظة في مجلد dump الخاص بالقضية.".to_string(),
    })
}
