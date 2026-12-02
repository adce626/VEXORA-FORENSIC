//! IOC search: indicator normalisation/classification, cross-case matching, and list import.

use crate::case::{lock, AppState};
use crate::db;
use serde::{Deserialize, Serialize};
use tauri::State;

#[derive(Serialize, Deserialize, Clone)]

#[serde(rename_all = "camelCase")]

pub struct IocHit {

    pub ioc: String,

    pub ioc_type: String,

    pub case_id: String,

    pub kind: String,

    pub title: String,

    pub detail: String,

    pub pid: Option<i64>,

    pub source_plugin: Option<String>,

    pub source_line: Option<i64>,

}



#[derive(Serialize, Clone)]

#[serde(rename_all = "camelCase")]

pub struct IocSearchResult {

    pub iocs: Vec<String>,

    pub hits: Vec<IocHit>,

    pub cases_scanned: usize,

    /// True when the hit cap was reached, so the list is not complete evidence.

    pub truncated: bool,

    /// Extracted-file hashes available to match hash indicators against.

    pub hashed_files: usize,

    pub note: String,

}

const IOC_HIT_LIMIT: usize = 500;

/// Raw outputs larger than this are skipped by the IOC search instead of being
/// read whole into memory (they stay on disk under `raw/`).
const RAW_SCAN_MAX_BYTES: u64 = 64 * 1024 * 1024;

/// Real top-level domains, so `readme.txt` stays a filename and not a "domain".
const KNOWN_TLDS: [&str; 40] = [
    "com", "net", "org", "info", "biz", "edu", "gov", "mil", "int", "io", "co", "ai",
    "app", "dev", "me", "tv", "cc", "xyz", "top", "online", "site", "store", "cloud",
    "ru", "cn", "ir", "tr", "de", "fr", "uk", "nl", "pl", "ua", "br", "in", "jp",
    "kr", "sa", "ae", "eg",
];

/// Normalises defanged indicators (`hxxp://`, `[.]`, `[:]`) pasted from reports.
fn normalize_ioc(raw: &str) -> String {
    let text = raw
        .trim()
        .replace("[.]", ".")
        .replace("(.)", ".")
        .replace("{.}", ".")
        .replace("[dot]", ".")
        .replace("[:]", ":");
    let lower = text.to_ascii_lowercase();
    if lower.starts_with("hxxps://") {
        return format!("https://{}", &text[8..]);
    }
    if lower.starts_with("hxxp://") {
        return format!("http://{}", &text[7..]);
    }
    text
}

fn classify_ioc(s: &str) -> String {
    let t = normalize_ioc(s);
    if t.is_empty() {
        return "unknown".into();
    }
    let lower = t.to_lowercase();

    // MD5/SHA-1/SHA-256, optionally prefixed with the algorithm name.
    let bare = lower
        .strip_prefix("sha256:")
        .or_else(|| lower.strip_prefix("sha1:"))
        .or_else(|| lower.strip_prefix("md5:"))
        .unwrap_or(lower.as_str());
    if matches!(bare.len(), 32 | 40 | 64) && bare.chars().all(|c| c.is_ascii_hexdigit()) {
        return "hash".into();
    }

    // CIDR ranges are network indicators just like single addresses.
    if let Some((addr, prefix)) = t.split_once('/') {
        if addr.parse::<std::net::IpAddr>().is_ok()
            && prefix
                .parse::<u8>()
                .map(|bits| bits <= 128)
                .unwrap_or(false)
        {
            return "ip".into();
        }
    }
    if t.parse::<std::net::IpAddr>().is_ok() {
        return "ip".into();
    }

    // A path is a path, even when it ends with a dotted name.
    if t.contains('\\') || (t.contains('/') && !lower.starts_with("http")) {
        return "filename".into();
    }

    let exec_exts = [
        ".exe", ".dll", ".sys", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".scr", ".com",
        ".msi", ".jar", ".lnk",
    ];
    if exec_exts.iter().any(|e| lower.ends_with(e)) {
        return "filename".into();
    }

    // Strip `:port` before judging the host name.
    let host = match t.rsplit_once(':') {
        Some((head, port)) if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => head,
        _ => t.as_str(),
    };
    if let Some((_, tld)) = host.rsplit_once('.') {
        let tld = tld.to_lowercase();
        if KNOWN_TLDS.contains(&tld.as_str()) {
            return "domain".into();
        }
    }
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return "domain".into();
    }

    "filename".into()
}



/// Matches hash indicators against the SHA-256 of files already extracted from memory.

fn add_file_hash_hits(

    conn: &rusqlite::Connection,

    case_id: &str,

    iocs: &[(String, String)],

    hits: &mut Vec<IocHit>,

) {

    let hashes: Vec<(String, String)> = iocs

        .iter()

        .filter(|(_, kind)| kind == "hash")

        .map(|(ioc, kind)| (ioc.to_lowercase(), kind.clone()))

        .collect();

    if hashes.is_empty() {

        return;

    }

    let files = db::file_hashes(conn, case_id, 5000).unwrap_or_default();

    if files.is_empty() {

        return;

    }

    for (ioc, ioc_type) in &hashes {

        for file in &files {

            if hits.len() >= IOC_HIT_LIMIT {

                return;

            }

            if file.sha256.eq_ignore_ascii_case(ioc) {

                push_hit(

                    hits,

                    ioc,

                    ioc_type,

                    case_id,

                    "file",

                    format!("{} ({} بايت)", file.name, file.size),

                    file.path.clone(),

                    None,

                    Some("windows.dumpfiles.DumpFiles".to_string()),

                    None,

                );

            }

        }

    }

}

fn push_hit(

    hits: &mut Vec<IocHit>,

    ioc: &str,

    ioc_type: &str,

    case_id: &str,

    kind: &str,

    title: String,

    detail: String,

    pid: Option<i64>,

    source_plugin: Option<String>,

    source_line: Option<i64>,

) {

    if hits.len() >= 500 {

        return;

    }

    hits.push(IocHit {

        ioc: ioc.to_string(),

        ioc_type: ioc_type.to_string(),

        case_id: case_id.to_string(),

        kind: kind.to_string(),

        title,

        detail,

        pid,

        source_plugin,

        source_line,

    });

}



fn search_case(

    conn: &rusqlite::Connection,

    case_id: &str,

    iocs: &[(String, String)],

    hits: &mut Vec<IocHit>,

) {

    let record = match db::get_case(conn, case_id) {

        Ok(Some(r)) => r,

        _ => return,

    };

    let procs = db::procs(conn, case_id).unwrap_or_default();

    let net = db::net(conn, case_id).unwrap_or_default();

    let mem = db::mem(conn, case_id).unwrap_or_default();

    let findings = db::findings(conn, case_id).unwrap_or_default();



    for (ioc, ioc_type) in iocs {

        if hits.len() >= 500 {

            break;

        }

        let needle = ioc.to_lowercase();



        for p in &procs {

            if hits.len() >= 500 {

                break;

            }

            let blob = format!(

                "{} {} {} {}",

                p.pid,

                p.name,

                p.path.clone().unwrap_or_default(),

                p.cmd.clone().unwrap_or_default()

            )

            .to_lowercase();

            if blob.contains(&needle) {

                push_hit(

                    hits,

                    ioc,

                    ioc_type,

                    case_id,

                    "process",

                    format!("{} (PID {})", p.name, p.pid),

                    p.cmd.clone().or(p.path.clone()).unwrap_or_default(),

                    Some(p.pid),

                    p.source_plugin.clone(),

                    p.source_line,

                );

            }

        }



        for c in &net {

            if hits.len() >= 500 {

                break;

            }

            let blob = format!(

                "{} {} {} {} {} {} {}",

                c.owner,

                c.pid,

                c.proto,

                c.local_addr,

                c.local_port,

                c.foreign_addr,

                c.foreign_port

            )

            .to_lowercase();

            if blob.contains(&needle) {

                push_hit(

                    hits,

                    ioc,

                    ioc_type,

                    case_id,

                    "network",

                    format!("{} · {}:{}", c.owner, c.foreign_addr, c.foreign_port),

                    format!(

                        "{} {}:{} -> {}:{} ({})",

                        c.proto,

                        c.local_addr,

                        c.local_port,

                        c.foreign_addr,

                        c.foreign_port,

                        c.state

                    ),

                    Some(c.pid),

                    c.source_plugin.clone(),

                    c.source_line,

                );

            }

        }



        for m in &mem {

            if hits.len() >= 500 {

                break;

            }

            let blob = format!(

                "{} {} {} {} {}",

                m.pid,

                m.process,

                m.protection,

                m.start_vpn,

                m.end_vpn

            )

            .to_lowercase();

            if blob.contains(&needle) {

                push_hit(

                    hits,

                    ioc,

                    ioc_type,

                    case_id,

                    "memory",

                    format!("{} (PID {})", m.process, m.pid),

                    format!("{} {}-{}", m.protection, m.start_vpn, m.end_vpn),

                    Some(m.pid),

                    m.source_plugin.clone(),

                    m.source_line,

                );

            }

        }



        for f in &findings {

            if hits.len() >= 500 {

                break;

            }

            let blob = format!(

                "{} {} {} {}",

                f.rule_id,

                f.evidence,

                f.target.clone().unwrap_or_default(),

                f.pid

            )

            .to_lowercase();

            if blob.contains(&needle) {

                push_hit(

                    hits,

                    ioc,

                    ioc_type,

                    case_id,

                    "finding",

                    format!("{} · PID {}", f.rule_id, f.pid),

                    f.evidence.clone(),

                    Some(f.pid),

                    f.source_plugin.clone(),

                    f.source_line,

                );

            }

        }

    }



    // Raw plugin outputs: per matching line, with plugin + line for traceability.

    let raw_dir = std::path::PathBuf::from(&record.case_dir).join("raw");

    if let Ok(entries) = std::fs::read_dir(&raw_dir) {

        let mut files: Vec<std::path::PathBuf> = entries.flatten().map(|e| e.path()).filter(|p| p.is_file()).collect();

        files.sort();

        for path in files {

            if hits.len() >= 500 {

                break;

            }

            let plugin = path

                .file_stem()

                .and_then(|s| s.to_str())

                .unwrap_or("")

                .to_string();

            // Skip oversized raw outputs instead of reading them whole into memory.

            let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);

            if size > RAW_SCAN_MAX_BYTES {

                continue;

            }

            let content = match std::fs::read_to_string(&path) {

                Ok(c) => c,

                Err(_) => continue,

            };

            for (ioc, ioc_type) in iocs {

                if hits.len() >= 500 {

                    break;

                }

                let needle = ioc.to_lowercase();

                for (idx, line) in content.lines().enumerate() {

                    if hits.len() >= 500 {

                        break;

                    }

                    if line.to_lowercase().contains(&needle) {

                        push_hit(

                            hits,

                            ioc,

                            ioc_type,

                            case_id,

                            "raw",

                            format!("{}:{}", plugin, idx + 1),

                            line.trim().to_string(),

                            None,

                            Some(plugin.clone()),

                            Some((idx + 1) as i64),

                        );

                    }

                }

            }

        }

    }

}



#[tauri::command]

pub fn ioc_search(

    state: State<'_, AppState>,

    case_ids: Vec<String>,

    iocs_text: String,

) -> Result<IocSearchResult, String> {

    let mut iocs: Vec<String> = Vec::new();

    for part in iocs_text.split(|c: char| {

        c.is_whitespace() || c == ',' || c == ';' || c == '|'

    }) {

        let t = normalize_ioc(part.trim().trim_matches('"').trim_matches('\''));

        if !t.is_empty() && !iocs.iter().any(|x| x.eq_ignore_ascii_case(&t)) {

            iocs.push(t);

        }

    }

    if iocs.is_empty() {

        return Err("لم تُحدَّد مؤشرات للبحث.".to_string());

    }

    let classified: Vec<(String, String)> = iocs.iter().map(|s| (s.clone(), classify_ioc(s))).collect();



    let conn = lock(&state)?;

    let scan_ids: Vec<String> = if case_ids.is_empty() {

        db::list_cases(&conn)?.into_iter().map(|c| c.id).collect()

    } else {

        case_ids.clone()

    };

    let mut hits: Vec<IocHit> = Vec::new();

    let mut scanned = 0usize;

    let mut truncated = false;

    let mut hashed_files = 0usize;

    for cid in &scan_ids {

        if db::get_case(&conn, cid)?.is_none() {

            continue;

        }

        scanned += 1;

        hashed_files += db::file_hash_count(&conn, cid).unwrap_or(0) as usize;

        add_file_hash_hits(&conn, cid, &classified, &mut hits);

        search_case(&conn, cid, &classified, &mut hits);

        if hits.len() >= IOC_HIT_LIMIT {

            truncated = true;

            break;

        }

    }



    Ok(IocSearchResult {

        iocs,

        hits,

        cases_scanned: scanned,

        truncated,

        hashed_files,

        note: format!(

            "بصمات الملفات تُطابَق مقابل {hashed_files} ملفاً مستخرجاً من الذاكرة (dumpfiles)؛ بصمة الملف المستخرج من الذاكرة قد تختلف عن الأصل على القرص.{} لمطابقة بصمات جديدة استخدم「استخراج الملفات وحساب البصمات」أولاً.",

            if truncated {

                " النتائج مقتطعة عند الحد الأقصى، فقد توجد مطابقات إضافية."

            } else {

                ""

            }

        ),

    })

}



/// IOC lists exported from Excel or Windows tools are often UTF-16 with a BOM.

fn decode_text(bytes: &[u8]) -> String {

    if bytes.starts_with(&[0xFF, 0xFE]) {

        let units: Vec<u16> = bytes[2..]

            .chunks_exact(2)

            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))

            .collect();

        return String::from_utf16_lossy(&units);

    }

    if bytes.starts_with(&[0xFE, 0xFF]) {

        let units: Vec<u16> = bytes[2..]

            .chunks_exact(2)

            .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))

            .collect();

        return String::from_utf16_lossy(&units);

    }

    String::from_utf8_lossy(bytes)

        .trim_start_matches('\u{feff}')

        .to_string()

}

/// Reads an external IOC list (UTF-8 or UTF-16), capped so a stray binary file

/// cannot be pulled into the UI as one huge string.

#[tauri::command]

pub fn read_text_file(path: String) -> Result<String, String> {

    const MAX: u64 = 4 * 1024 * 1024;

    let path = std::path::PathBuf::from(path.trim().trim_matches('"'));

    let meta = std::fs::metadata(&path).map_err(|e| format!("تعذر قراءة الملف: {e}"))?;

    if !meta.is_file() {

        return Err("المسار ليس ملفاً.".to_string());

    }

    if meta.len() > MAX {

        return Err(format!(

            "الملف كبير جداً ({} بايت)؛ الحد الأقصى 4 ميغابايت لقائمة مؤشرات.",

            meta.len()

        ));

    }

    let bytes = std::fs::read(&path).map_err(|e| format!("تعذر قراءة الملف: {e}"))?;

    Ok(decode_text(&bytes))

}

/// Writes the hits of one IOC search as CSV so they can be shared or imported
/// elsewhere. The rows come from the UI's current result set: the search limit
/// still applies, and `truncated` stays visible in the page next to the button.
#[tauri::command]
pub fn ioc_export_csv(hits: Vec<IocHit>, path: String) -> Result<usize, String> {
    let mut out = String::from(
        "ioc,ioc_type,case_id,kind,title,detail,pid,source_plugin,source_line\n",
    );

    for hit in &hits {
        let pid = hit.pid.map(|p| p.to_string()).unwrap_or_default();
        let source_line = hit.source_line.map(|l| l.to_string()).unwrap_or_default();
        let cells = [
            hit.ioc.as_str(),
            hit.ioc_type.as_str(),
            hit.case_id.as_str(),
            hit.kind.as_str(),
            hit.title.as_str(),
            hit.detail.as_str(),
            pid.as_str(),
            hit.source_plugin.as_deref().unwrap_or(""),
            source_line.as_str(),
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

    let path = std::path::PathBuf::from(path.trim().trim_matches('"'));
    std::fs::write(&path, out.as_bytes()).map_err(|e| format!("تعذر كتابة ملف CSV: {e}"))?;

    Ok(hits.len())
}

/// Quotes a CSV cell when it holds a comma, quote or newline, doubling quotes.
fn csv_cell(value: &str) -> String {
    if value.contains(',') || value.contains('"') || value.contains('\n') || value.contains('\r') {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}
