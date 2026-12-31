//! Prepares Volatility symbol files so a case can be scanned with `--offline`.
//!
//! Volatility resolves a Windows kernel by downloading its PDB from Microsoft
//! and converting it to ISF (`windows/<name>.pdb/<hash>-N.json.xz`). With
//! `--offline` it refuses to do that, so a scan without that file dies with
//! `OfflineException`. Running `windows.info.Info` once with the network
//! allowed and `-s <dir>` makes Volatility write the ISF into `<dir>`; the
//! folder then serves every later offline run.

use std::path::{Path, PathBuf};

use crate::vol::{self, RunOpts};

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SymbolPrep {
    /// Folder that now holds the symbols (also the `-s` value to reuse).
    pub dir: String,
    pub files: usize,
    pub bytes: u64,
    /// Kernel ISF relative to `dir`, e.g. `windows/ntkrnlmp.pdb/8E33…-1.json.xz`.
    pub kernel: Option<String>,
    /// True when the folder already held symbols before this run.
    pub cached: bool,
    pub kernels: Vec<String>,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SymbolCache {
    pub dir: String,
    pub files: usize,
    pub bytes: u64,
    pub kernels: Vec<String>,
}

/// Read-only view of the symbol cache, used by Settings before a scan.
#[tauri::command(async)]
pub fn symbols_cache(symbols_dir: String) -> Result<SymbolCache, String> {
    let dir = vol::symbols_dir(Some(&symbols_dir))
        .ok_or_else(|| "تعذر تحديد مجلد الرموز؛ اختر مجلداً أولاً.".to_string())?;

    if !dir.is_dir() {
        return Ok(SymbolCache {
            dir: dir.to_string_lossy().to_string(),
            files: 0,
            bytes: 0,
            kernels: Vec::new(),
        });
    }

    let (files, bytes, kernels) =
        scan_all(&dir).map_err(|e| format!("تعذر قراءة مجلد الرموز {}: {e}", dir.display()))?;

    Ok(SymbolCache {
        dir: dir.to_string_lossy().to_string(),
        files,
        bytes,
        kernels,
    })
}

/// Downloads the symbols an image needs and stores them in a reusable folder.
#[tauri::command]
pub async fn prepare_symbols(
    image: String,
    vol_path: String,
    symbols_dir: String,
    timeout_secs: Option<u64>,
) -> Result<SymbolPrep, String> {
    tauri::async_runtime::spawn_blocking(move || {
        prepare_symbols_blocking(image, vol_path, symbols_dir, timeout_secs)
    })
    .await
    .map_err(|e| format!("فشل تجهيز الرموز: {e}"))?
}

fn prepare_symbols_blocking(
    image: String,
    vol_path: String,
    symbols_dir: String,
    timeout_secs: Option<u64>,
) -> Result<SymbolPrep, String> {
    let image = PathBuf::from(image.trim());
    if !image.is_file() {
        return Err("صورة الذاكرة غير موجودة.".to_string());
    }
    let dir = vol::symbols_dir(Some(&symbols_dir))
        .ok_or_else(|| "تعذر تحديد مجلد بيانات التطبيق؛ اختر مجلد الرموز يدوياً.".to_string())?;
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("تعذر إنشاء مجلد الرموز {}: {e}", dir.display()))?;

    let before =
        scan_all(&dir).map_err(|e| format!("تعذر قراءة مجلد الرموز {}: {e}", dir.display()))?;

    let engine = vol::resolve_engine(&vol_path)?;
    let opts = RunOpts {
        // The one run that is allowed to reach the symbol server.
        offline: false,
        symbols: Some(dir.to_string_lossy().to_string()),
        timeout_secs,
        ..RunOpts::default()
    };
    let started = std::time::Instant::now();
    let out = vol::run_plugin(&engine, "windows.info.Info", &image, &opts, None)?;

    if out.timed_out {
        let seconds = started.elapsed().as_secs();
        return Err(format!(
            "انتهت المهلة بعد {seconds} ثانية قبل اكتمال تنزيل الرموز."
        ));
    }
    let (files, bytes, kernels) =
        scan_all(&dir).map_err(|e| format!("تعذر قراءة مجلد الرموز {}: {e}", dir.display()))?;
    if files == 0 {
        return Err(format!(
            "لم يُكتب أي ملف رموز في {}. تحقق من اتصال الإنترنت ثم أعد المحاولة. {}",
            dir.display(),
            tail(&out.stderr)
        ));
    }
    Ok(SymbolPrep {
        dir: dir.to_string_lossy().to_string(),
        files,
        bytes,
        kernel: kernels.first().cloned(),
        cached: before.0 > 0 && files == before.0,
        kernels,
    })
}

/// Counts the ISF files under `dir` and names the first (the kernel's).
#[cfg(test)]
fn scan(dir: &Path) -> std::io::Result<(usize, u64, Option<String>)> {
    let (files, bytes, kernels) = scan_all(dir)?;
    Ok((files, bytes, kernels.into_iter().next()))
}

/// Counts every ISF under `dir` and lists them relative to it.
fn scan_all(dir: &Path) -> std::io::Result<(usize, u64, Vec<String>)> {
    let mut found: Vec<(PathBuf, u64)> = Vec::new();
    collect(dir, &mut found)?;
    found.sort();
    let bytes = found.iter().map(|(_, size)| *size).sum();
    let kernels = found.iter().map(|(path, _)| rel(dir, path)).collect();
    Ok((found.len(), bytes, kernels))
}

fn collect(dir: &Path, out: &mut Vec<(PathBuf, u64)>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = entry.metadata()?;
        if meta.is_dir() {
            collect(&path, out)?;
        } else if is_isf(&path) {
            out.push((path, meta.len()));
        }
    }
    Ok(())
}

/// Volatility writes ISF either plain (`.json`) or compressed (`.json.xz`).
fn is_isf(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|e| e.to_str()),
        Some("json") | Some("xz")
    )
}

fn rel(base: &Path, path: &Path) -> String {
    path.strip_prefix(base)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

/// The last stderr lines, where Volatility explains a failed download.
fn tail(stderr: &str) -> String {
    let lines: Vec<&str> = stderr
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    let text = lines[lines.len().saturating_sub(2)..].join(" · ");
    if text.chars().count() > 300 {
        text.chars().take(300).collect::<String>() + "…"
    } else {
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("fs-symbols-{tag}-{}", std::process::id()))
    }

    #[test]
    fn counts_isf_files_and_names_the_kernel() {
        let root = scratch("isf");
        let kernel = root.join("windows").join("ntkrnlmp.pdb");
        std::fs::create_dir_all(&kernel).unwrap();
        std::fs::write(kernel.join("8E33-1.json.xz"), b"abc").unwrap();
        std::fs::write(root.join("notes.txt"), b"ignored").unwrap();

        assert_eq!(
            scan(&root).unwrap(),
            (
                1,
                3,
                Some("windows/ntkrnlmp.pdb/8E33-1.json.xz".to_string())
            )
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn empty_folder_has_no_symbols() {
        let root = scratch("empty");
        std::fs::create_dir_all(&root).unwrap();
        assert_eq!(scan(&root).unwrap(), (0, 0, None));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn failure_tail_stays_one_short_line() {
        assert_eq!(
            tail("\r\n WARNING: x \r\n\r\n Unable to validate \n "),
            "WARNING: x · Unable to validate"
        );
        assert_eq!(tail(""), "");
    }
}
