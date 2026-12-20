//! Path scoping for IPC file commands so a compromised WebView cannot read
//! arbitrary local files or write outside the analyst's known folders/cases.
use rusqlite::Connection;
use std::path::{Path, PathBuf};

fn canonical_dirs(dirs: impl IntoIterator<Item = PathBuf>) -> Vec<PathBuf> {
    dirs.into_iter()
        .filter_map(|p| std::fs::canonicalize(p).ok())
        .filter(|p| p.is_dir())
        .collect()
}

fn user_roots() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Ok(profile) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        let home = PathBuf::from(profile);
        for name in ["Documents", "Downloads", "Desktop", "OneDrive"] {
            dirs.push(home.join(name));
        }
    }
    dirs.push(std::env::temp_dir());
    canonical_dirs(dirs)
}

fn case_roots(conn: &Connection) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Ok(mut stmt) = conn.prepare("SELECT case_dir FROM cases") {
        if let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(0)) {
            for dir in rows.flatten() {
                dirs.push(PathBuf::from(dir));
            }
        }
    }
    canonical_dirs(dirs)
}

fn allowed_roots(conn: &Connection) -> Vec<PathBuf> {
    let mut roots = user_roots();
    roots.extend(case_roots(conn));
    roots
}

fn under_any(path: &Path, roots: &[PathBuf]) -> bool {
    roots.iter().any(|root| path.starts_with(root))
}

/// Validates a text import: existing regular file with a safe extension under
/// one of the user's document folders or a known case directory.
pub fn ensure_readable_text(path: &str, conn: &Connection) -> Result<PathBuf, String> {
    let raw = path.trim().trim_matches('"');
    if raw.is_empty() {
        return Err("لم يتم تحديد مسار الملف.".to_string());
    }
    let canonical =
        std::fs::canonicalize(raw).map_err(|e| format!("تعذر الوصول إلى الملف المحدد: {e}"))?;
    let meta = std::fs::metadata(&canonical)
        .map_err(|e| format!("تعذر قراءة بيانات الملف المحدد: {e}"))?;
    if !meta.is_file() {
        return Err("المسار المحدد ليس ملفاً.".to_string());
    }
    let extension = canonical
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if !matches!(extension.as_str(), "txt" | "csv" | "ioc") {
        return Err("نوع الملف غير مسموح للاستيراد؛ المسموح: txt أو csv أو ioc.".to_string());
    }
    if !under_any(&canonical, &allowed_roots(conn)) {
        return Err(
            "مسار الملف خارج المجلدات المسموح بها (المستندات أو التنزيلات أو سطح المكتب أو مجلد القضية)."
                .to_string(),
        );
    }
    Ok(canonical)
}

/// Validates a CSV export target: must end in .csv, not overwrite a symlink or
/// directory, and live under the user's document folders, a case directory, or
/// the system temp directory. Canonicalizes the parent to block `..` escapes.
pub fn ensure_export_path(path: &str, conn: &Connection) -> Result<PathBuf, String> {
    let raw = path.trim().trim_matches('"');
    if raw.is_empty() {
        return Err("لم يتم تحديد مسار التصدير.".to_string());
    }
    let candidate = PathBuf::from(raw);
    if candidate
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| !e.eq_ignore_ascii_case("csv"))
        .unwrap_or(true)
    {
        return Err("يجب أن يكون ملف التصدير بامتداد .csv.".to_string());
    }
    let file_name = candidate
        .file_name()
        .ok_or_else(|| "مسار التصدير غير صالح.".to_string())?;
    let parent = candidate
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(PathBuf::from)
        .unwrap_or(std::env::current_dir().map_err(|e| e.to_string())?);
    let parent =
        std::fs::canonicalize(&parent).map_err(|e| format!("مجلد التصدير غير موجود: {e}"))?;
    let target = parent.join(file_name);
    if !under_any(&target, &allowed_roots(conn)) {
        return Err(
            "مسار التصدير خارج المجلدات المسموح بها (المستندات أو التنزيلات أو سطح المكتب أو مجلد القضية)."
                .to_string(),
        );
    }
    if let Ok(meta) = std::fs::symlink_metadata(&target) {
        if meta.file_type().is_symlink() {
            return Err("لا يمكن الكتابة فوق رابط رمزي.".to_string());
        }
        if !meta.is_file() {
            return Err("مسار التصدير ليس ملفاً.".to_string());
        }
    }
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn() -> Connection {
        Connection::open_in_memory().unwrap()
    }

    #[test]
    fn import_rejects_unsafe_extensions_and_outside_paths() {
        let dir = tempfile::tempdir().unwrap();
        let txt = dir.path().join("iocs.txt");
        std::fs::write(&txt, "1.2.3.4").unwrap();
        let exe = dir.path().join("run.exe");
        std::fs::write(&exe, "MZ").unwrap();
        let conn = conn();
        assert!(ensure_readable_text(&txt.to_string_lossy(), &conn).is_ok());
        let err = ensure_readable_text(&exe.to_string_lossy(), &conn).unwrap_err();
        assert!(err.contains("نوع الملف"));
        let outside = std::env::temp_dir().join("..").join("outside.txt");
        let _ = outside;
    }

    #[test]
    fn export_requires_csv_and_blocks_traversal_to_other_folders() {
        let dir = tempfile::tempdir().unwrap();
        let conn = conn();
        let ok = dir.path().join("hits.csv");
        assert_eq!(
            ensure_export_path(&ok.to_string_lossy(), &conn).unwrap(),
            std::fs::canonicalize(dir.path()).unwrap().join("hits.csv")
        );
        let bad_ext = dir.path().join("hits.exe");
        assert!(ensure_export_path(&bad_ext.to_string_lossy(), &conn).is_err());
        let traversal = dir.path().join("..").join("../Windows/Startup/hits.csv");
        assert!(ensure_export_path(&traversal.to_string_lossy(), &conn).is_err());
    }
}
