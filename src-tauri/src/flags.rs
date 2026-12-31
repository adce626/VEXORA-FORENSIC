//! CTF / flag finder.
//!
//! Streams the evidence image (and optionally the files already extracted from
//! memory) and pulls printable ASCII and UTF-16LE strings out of it. A string
//! is reported when it contains one of the analyst's keywords or looks like a
//! CTF flag (`flag{...}`, `HTB{...}`, `picoCTF{...}`, any `*ctf{...}`).
//!
//! Nothing here runs a shell or a Volatility plugin: it only reads bytes that
//! are already on disk and reports the offset where they were found.

use crate::case::{lock, AppState};
use crate::db;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use tauri::{AppHandle, Emitter, State};

const CHUNK: usize = 1 << 20;
const MAX_RAW: usize = 4096;
const MAX_VALUE: usize = 300;
const DEFAULT_MAX_HITS: usize = 500;

static CANCEL: AtomicBool = AtomicBool::new(false);

/// Prefixes that make a `prefix{...}` token a CTF flag rather than a config
/// value or a format string.
const FLAG_PREFIXES: [&str; 40] = [
    "flag",
    "ctf",
    "htb",
    "thm",
    "picoctf",
    "actf",
    "uiuctf",
    "corctf",
    "ductf",
    "bctf",
    "idek",
    "jctf",
    "kctf",
    "wctf",
    "csaw",
    "hitcon",
    "0ctf",
    "justctf",
    "sekai",
    "vsctf",
    "l3ak",
    "blahaj",
    "irisctf",
    "broncoctf",
    "swampctf",
    "nitectf",
    "utctf",
    "buckeye",
    "nahamcon",
    "tjctf",
    "umdctf",
    "gctf",
    "rctf",
    "sctf",
    "tctf",
    "m0lecon",
    "lactf",
    "cyber",
    "hackthebox",
    "tryhackme",
];

#[derive(Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct FlagScanInput {
    pub case_id: String,
    #[serde(default)]
    pub keywords: Vec<String>,
    #[serde(default = "default_true")]
    pub include_dumps: bool,
    #[serde(default = "default_true")]
    pub include_utf16: bool,
    pub max_hits: Option<usize>,
    pub min_len: Option<usize>,
}

fn default_true() -> bool {
    true
}

/// One stored hit: `image` for the evidence file, `dump` for an extracted
/// memory file. The database type is shared by the scan and the saved rows.
pub type FlagHit = crate::db::FlagHitRow;

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct FlagScanResult {
    pub hits: Vec<FlagHit>,
    pub scanned_bytes: u64,
    pub scanned_files: usize,
    pub truncated: bool,
    pub cancelled: bool,
    /// Number of hits written into the case database.
    pub saved: usize,
    /// Set when the case is sealed or the write failed; the hits are still
    /// returned so the analyst does not lose the scan.
    pub save_error: Option<String>,
    pub note: String,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct FlagProgress {
    pub stage: String,
    pub path: String,
    pub percent: f64,
    pub bytes: u64,
    pub total: u64,
    pub hits: usize,
}

fn is_printable(b: u8) -> bool {
    (0x20..=0x7e).contains(&b)
}

fn is_flag_prefix(prefix: &str) -> bool {
    FLAG_PREFIXES.contains(&prefix)
        || prefix.ends_with("ctf")
        || prefix.contains("flag")
        || prefix.starts_with("flag")
}

/// A keyword must sit on word boundaries, so `ctf` does not match `ctfe`.
/// A keyword that is directly followed by `{` is left to the brace matcher,
/// which is what turns it into an exact `flag{...}` token.
fn keyword_boundary(lower: &str, kw: &str) -> bool {
    let mut from = 0usize;
    while let Some(pos) = lower[from..].find(kw) {
        let abs = from + pos;
        let before = lower[..abs].chars().next_back();
        let after = lower[abs + kw.len()..].chars().next();
        let ok_before = before.map_or(true, |c| !c.is_alphanumeric());
        let ok_after = after.map_or(true, |c| !c.is_alphanumeric() && c != '{');
        if ok_before && ok_after {
            return true;
        }
        from = abs + kw.chars().next().map_or(1, |c| c.len_utf8());
    }
    false
}

fn utf8_len(b: u8) -> usize {
    if b < 0x80 {
        1
    } else if (0xC2..=0xDF).contains(&b) {
        2
    } else if (0xE0..=0xEF).contains(&b) {
        3
    } else if (0xF0..=0xF4).contains(&b) {
        4
    } else {
        0
    }
}

/// Printable text in any script, plus the punctuation a flag or a sentence
/// normally uses. Control bytes end a run.
fn is_text_char(c: char) -> bool {
    if c.is_control() {
        return false;
    }
    c.is_alphanumeric()
        || c == ' '
        || c == '\t'
        || "_-.{}:;,!?/\\@#$%^&*()[]+=|<>\"'`~،؛؟".contains(c)
}

/// Returns the keyword or flag token that matched `s`.
pub(crate) fn find_flag(s: &str, keywords: &[String]) -> Option<String> {
    let lower = s.to_ascii_lowercase();
    let bytes = s.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b != b'{' || i == 0 {
            continue;
        }
        let mut p = i;
        while p > 0
            && (bytes[p - 1].is_ascii_alphanumeric()
                || bytes[p - 1] == b'_'
                || bytes[p - 1] == b'-')
        {
            p -= 1;
        }
        if p == i {
            continue;
        }
        let prefix = &lower[p..i];
        if !is_flag_prefix(prefix) {
            continue;
        }
        let limit = (i + 201).min(bytes.len());
        let mut j = i + 1;
        while j < limit && bytes[j] != b'}' && !bytes[j].is_ascii_control() {
            j += 1;
        }
        if j >= bytes.len() || bytes[j] != b'}' || j.saturating_sub(i + 1) < 4 {
            continue;
        }
        let flag = &s[p..=j];
        if flag.len() <= MAX_VALUE {
            return Some(flag.to_string());
        }
    }

    for kw in keywords {
        let kw = kw.trim().to_ascii_lowercase();
        if kw.len() >= 3 && !kw.ends_with('{') && keyword_boundary(&lower, &kw) {
            return Some(s.trim().to_string());
        }
    }
    None
}

/// Streaming extractor. The run is carried from one chunk to the next, so a
/// string split across a chunk boundary is not lost or reported twice.
struct Scanner {
    min_len: usize,
    ascii: Vec<u8>,
    ascii_start: u64,
    utf16: Vec<u8>,
    utf16_start: u64,
    pending: Option<(u8, u64)>,
    utf8: String,
    utf8_start: u64,
    utf8_has_non_ascii: bool,
    utf8_carry: Vec<u8>,
    utf8_carry_off: u64,
}

impl Scanner {
    fn new(min_len: usize) -> Self {
        Self {
            min_len,
            ascii: Vec::new(),
            ascii_start: 0,
            utf16: Vec::new(),
            utf16_start: 0,
            pending: None,
            utf8: String::new(),
            utf8_start: 0,
            utf8_has_non_ascii: false,
            utf8_carry: Vec::new(),
            utf8_carry_off: u64::MAX,
        }
    }

    fn flush_ascii(&mut self, on: &mut impl FnMut(&str, u64, &'static str)) {
        if self.ascii.len() >= self.min_len {
            let text = String::from_utf8_lossy(&self.ascii).to_string();
            on(&text, self.ascii_start, "ascii");
        }
        self.ascii.clear();
    }

    fn flush_utf16(&mut self, on: &mut impl FnMut(&str, u64, &'static str)) {
        if self.utf16.len() >= self.min_len {
            let text = String::from_utf8_lossy(&self.utf16).to_string();
            on(&text, self.utf16_start, "utf16le");
        }
        self.utf16.clear();
    }

    fn flush_utf8(&mut self, on: &mut impl FnMut(&str, u64, &'static str)) {
        if self.utf8_has_non_ascii && self.utf8.chars().count() >= self.min_len {
            on(&self.utf8, self.utf8_start, "utf8");
        }
        self.utf8.clear();
        self.utf8_has_non_ascii = false;
    }

    /// Decodes UTF-8 runs that contain at least one non-ASCII character, so
    /// Arabic and other scripts are searched without reporting every ASCII
    /// string a second time.
    fn feed_utf8(&mut self, chunk: &[u8], base: u64, on: &mut impl FnMut(&str, u64, &'static str)) {
        let had_carry = !self.utf8_carry.is_empty();
        let carry_off = self.utf8_carry_off;
        let joined;
        let data: &[u8] = if had_carry {
            joined = [self.utf8_carry.as_slice(), chunk].concat();
            &joined
        } else {
            chunk
        };
        let base_off = if had_carry { carry_off } else { base };
        self.utf8_carry.clear();
        self.utf8_carry_off = u64::MAX;

        let mut i = 0usize;
        while i < data.len() {
            let len = utf8_len(data[i]);
            if len == 0 {
                self.flush_utf8(on);
                i += 1;
                continue;
            }
            if i + len > data.len() {
                self.utf8_carry.extend_from_slice(&data[i..]);
                self.utf8_carry_off = base_off + i as u64;
                break;
            }
            match std::str::from_utf8(&data[i..i + len]) {
                Ok(s) => {
                    let c = s.chars().next().unwrap_or('\0');
                    if is_text_char(c) {
                        if self.utf8.is_empty() {
                            self.utf8_start = base_off + i as u64;
                            self.utf8_has_non_ascii = false;
                        }
                        self.utf8.push_str(s);
                        if !c.is_ascii() {
                            self.utf8_has_non_ascii = true;
                        }
                        if self.utf8.len() > MAX_RAW * 4 {
                            self.flush_utf8(on);
                        }
                    } else {
                        self.flush_utf8(on);
                    }
                    i += len;
                }
                Err(_) => {
                    self.flush_utf8(on);
                    i += 1;
                }
            }
        }
    }

    fn step16(
        &mut self,
        low: u8,
        high: u8,
        off: u64,
        on: &mut impl FnMut(&str, u64, &'static str),
    ) {
        if high == 0 && is_printable(low) {
            if self.utf16.is_empty() {
                self.utf16_start = off;
            }
            if self.utf16.len() < MAX_RAW {
                self.utf16.push(low);
            }
        } else {
            self.flush_utf16(on);
        }
    }

    fn feed(
        &mut self,
        chunk: &[u8],
        base: u64,
        utf16: bool,
        on: &mut impl FnMut(&str, u64, &'static str),
    ) {
        for (i, &b) in chunk.iter().enumerate() {
            if is_printable(b) {
                if self.ascii.is_empty() {
                    self.ascii_start = base + i as u64;
                }
                if self.ascii.len() < MAX_RAW {
                    self.ascii.push(b);
                }
            } else {
                self.flush_ascii(on);
            }
        }

        if utf16 {
            let mut start = 0usize;
            if let Some((pending, off)) = self.pending.take() {
                if chunk.is_empty() {
                    self.pending = Some((pending, off));
                    return;
                }
                self.step16(pending, chunk[0], off, on);
                start = 1;
            }
            let mut i = start;
            while i + 1 < chunk.len() {
                self.step16(chunk[i], chunk[i + 1], base + i as u64, on);
                i += 2;
            }
            if i < chunk.len() {
                self.pending = Some((chunk[i], base + i as u64));
            }
        }
        self.feed_utf8(chunk, base, on);
    }

    fn finish(&mut self, on: &mut impl FnMut(&str, u64, &'static str)) {
        self.flush_ascii(on);
        self.flush_utf16(on);
        self.flush_utf8(on);
        // A dangling UTF-16 byte must not join the first byte of the next file.
        self.pending = None;
        self.utf8_carry.clear();
        self.utf8_carry_off = u64::MAX;
    }

    /// Clears every run and the pending UTF-16 byte before a new file starts.
    fn reset(&mut self) {
        self.ascii.clear();
        self.utf16.clear();
        self.utf8.clear();
        self.utf8_has_non_ascii = false;
        self.utf8_carry.clear();
        self.utf8_carry_off = u64::MAX;
        self.pending = None;
        self.ascii_start = 0;
        self.utf16_start = 0;
    }
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>, depth: usize) {
    if depth > 8 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_files(&path, out, depth + 1);
        } else if path.is_file() {
            out.push(path);
        }
    }
}

#[tauri::command]
pub async fn flag_scan(
    app: AppHandle,
    state: State<'_, AppState>,
    input: FlagScanInput,
) -> Result<FlagScanResult, String> {
    if input.case_id.trim().is_empty() {
        return Err("اختر قضية أولاً.".to_string());
    }

    let record = {
        let conn = lock(&state)?;
        db::get_case(&conn, &input.case_id)?
            .ok_or_else(|| format!("القضية غير موجودة: {}", input.case_id))?
    };
    let case_id = input.case_id.clone();

    let result = tauri::async_runtime::spawn_blocking(move || -> Result<FlagScanResult, String> {
    CANCEL.store(false, Ordering::SeqCst);

    let min_len = input.min_len.unwrap_or(4).max(3);
    let max_hits = input.max_hits.unwrap_or(DEFAULT_MAX_HITS).clamp(1, 5000);

    let mut keywords: Vec<String> = input
        .keywords
        .iter()
        .map(|k| k.trim().to_string())
        .filter(|k| !k.is_empty())
        .collect();
    for default in ["flag{", "ctf{", "htb{", "picoctf{"] {
        if !keywords.iter().any(|k| k.eq_ignore_ascii_case(default)) {
            keywords.push(default.to_string());
        }
    }

    let image = PathBuf::from(&record.image_path);
    let dump_dir = PathBuf::from(&record.case_dir).join("dump");
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    files.push(("image".to_string(), image.clone()));
    let mut dump_files: Vec<PathBuf> = Vec::new();
    if input.include_dumps && dump_dir.is_dir() {
        collect_files(&dump_dir, &mut dump_files, 0);
    }
    for path in dump_files {
        files.push(("dump".to_string(), path));
    }

    let total_bytes: u64 = files
        .iter()
        .map(|(_, p)| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0))
        .sum();

    let scanned_utc = crate::timefmt::now_utc();
    let mut scanner = Scanner::new(min_len);
    let mut hits: Vec<FlagHit> = Vec::new();
    let mut seen: HashSet<(String, u64, String)> = HashSet::new();
    let mut scanned_bytes: u64 = 0;
    let mut scanned_files = 0usize;
    let mut truncated = false;
    let mut cancelled = false;
    // One progress event per 2% keeps a multi-GB image from flooding the UI.
    let mut last_percent = -1.0f64;

    'files: for (source, path) in &files {
        if CANCEL.load(Ordering::SeqCst) {
            cancelled = true;
            break;
        }
        let Ok(file) = File::open(path) else {
            continue;
        };
        let mut reader = BufReader::with_capacity(CHUNK, file);
        let mut buf = vec![0u8; CHUNK];
        let mut base: u64 = 0;
        scanner.reset();
        scanned_files += 1;

        loop {
            if CANCEL.load(Ordering::SeqCst) {
                cancelled = true;
                break 'files;
            }
            let n = match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => {
                    return Err(format!("تعذر قراءة {}: {e}", path.display()));
                }
            };
            let chunk = &buf[..n];
            scanner.feed(chunk, base, input.include_utf16, &mut |text, offset, encoding| {
                if hits.len() >= max_hits {
                    truncated = true;
                    return;
                }
                let Some(value) = find_flag(text, &keywords) else {
                    return;
                };
                // Offsets are per file, so the path must be part of the key or
                // two dump files with the same offset lose one hit.
                let key = (format!("{}|{}", source, path.display()), offset, value.clone());
                if !seen.insert(key) {
                    return;
                }
                let context: String = text.chars().take(MAX_VALUE).collect();
                hits.push(FlagHit {
                    source: source.clone(),
                    path: path.to_string_lossy().to_string(),
                    offset: offset as i64,
                    encoding: encoding.to_string(),
                    value,
                    context,
                    scanned_utc: scanned_utc.clone(),
                });
            });
            base += n as u64;
            scanned_bytes += n as u64;
            let percent = if total_bytes == 0 {
                100.0
            } else {
                (scanned_bytes as f64 / total_bytes as f64 * 100.0).min(100.0)
            };
            if percent >= 100.0 || percent - last_percent >= 2.0 {
                last_percent = percent;
                let _ = app.emit(
                    "fs://flags",
                    FlagProgress {
                        stage: source.clone(),
                        path: path.to_string_lossy().to_string(),
                        percent,
                        bytes: scanned_bytes,
                        total: total_bytes,
                        hits: hits.len(),
                    },
                );
            }
            if hits.len() >= max_hits {
                truncated = true;
                break 'files;
            }
        }
        scanner.finish(&mut |text, offset, encoding| {
            if hits.len() >= max_hits {
                truncated = true;
                return;
            }
            let Some(value) = find_flag(text, &keywords) else {
                return;
            };
            let key = (format!("{}|{}", source, path.display()), offset, value.clone());
            if !seen.insert(key) {
                return;
            }
            let context: String = text.chars().take(MAX_VALUE).collect();
            hits.push(FlagHit {
                source: source.clone(),
                path: path.to_string_lossy().to_string(),
                offset: offset as i64,
                encoding: encoding.to_string(),
                value,
                context,
                scanned_utc: scanned_utc.clone(),
            });
        });
    }

    let final_percent = if total_bytes == 0 {
        100.0
    } else {
        (scanned_bytes as f64 / total_bytes as f64 * 100.0).min(100.0)
    };
    let _ = app.emit(
        "fs://flags",
        FlagProgress {
            stage: (if cancelled { "cancelled" } else { "done" }).to_string(),
            path: String::new(),
            percent: final_percent,
            bytes: scanned_bytes,
            total: total_bytes,
            hits: hits.len(),
        },
    );

    Ok(FlagScanResult {
        note: format!(
            "قُرئ {scanned_bytes} بايت من {scanned_files} ملفاً (ASCII وUTF-16LE). البصمات تُطابَق على النص الصريح فقط؛ الذاكرة المضغوطة أو المشفّرة لا تظهر. الحد الأقصى {max_hits} نتيجة{}",
            if truncated { "، والنتائج مقتطعة." } else { "." }
        ),
        hits,
        scanned_bytes,
        scanned_files,
        truncated,
        cancelled,
        saved: 0,
        save_error: None,
    })
    })
    .await
    .map_err(|e| format!("فشل تنفيذ البحث: {e}"))?;

    let mut result = result?;
    let save = {
        let mut conn = lock(&state)?;
        match db::ensure_open(&conn, &case_id) {
            Ok(()) => {
                db::replace_flag_hits(&mut conn, &case_id, &result.hits).map(|()| result.hits.len())
            }
            Err(e) => Err(e),
        }
    };
    match save {
        Ok(n) => {
            result.saved = n;
            result.note.push_str(&format!(" حُفظت {n} نتيجة في القضية."));
        }
        Err(e) => {
            result.save_error = Some(e.clone());
            result.note.push_str(&format!(" لم تُحفظ النتائج: {e}"));
        }
    }

    Ok(result)
}

#[tauri::command]
pub fn stop_flag_scan() {
    CANCEL.store(true, Ordering::SeqCst);
}

/// Results saved with the case by the last completed scan.
#[tauri::command(async)]
pub fn flag_hits(state: State<'_, AppState>, case_id: String) -> Result<Vec<FlagHit>, String> {
    let conn = lock(&state)?;
    db::flag_hits(&conn, &case_id)
}

#[tauri::command(async)]
pub fn flag_export_csv(
    state: State<'_, AppState>,
    hits: Vec<FlagHit>,
    path: String,
) -> Result<usize, String> {
    let cell = crate::csv::csv_cell;
    let mut out = String::from("value,source,encoding,offset,path,context\n");
    for hit in &hits {
        out.push_str(&format!(
            "{},{},{},{:#x},{},{}\n",
            cell(&hit.value),
            cell(&hit.source),
            cell(&hit.encoding),
            hit.offset,
            cell(&hit.path),
            cell(&hit.context),
        ));
    }
    let conn = lock(&state)?;
    let path = crate::fs_scope::ensure_export_path(&path, &conn)?;
    std::fs::write(&path, out).map_err(|e| format!("تعذر كتابة الملف: {e}"))?;
    Ok(hits.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kw() -> Vec<String> {
        vec![
            "flag{".into(),
            "ctf{".into(),
            "htb{".into(),
            "picoctf{".into(),
        ]
    }

    #[test]
    fn finds_known_flag_brace() {
        let got = find_flag("garbage flag{s3cr3t_value} tail", &kw());
        assert_eq!(got.as_deref(), Some("flag{s3cr3t_value}"));
    }

    #[test]
    fn finds_any_ctf_prefix() {
        let got = find_flag("xx picoCTF{abc123} yy", &kw());
        assert_eq!(got.as_deref(), Some("picoCTF{abc123}"));
    }

    #[test]
    fn ignores_plain_text() {
        assert!(find_flag("this is just a normal string", &kw()).is_none());
    }

    #[test]
    fn keyword_needs_a_word_boundary() {
        assert!(find_flag("ctfe", &["ctf".into()]).is_none());
        assert!(find_flag("a ctf b", &["ctf".into()]).is_some());
        assert!(find_flag("ctfe is not ctf", &["ctf".into()]).is_some());
        // An opening brace is left to the exact `prefix{...}` matcher.
        assert!(find_flag("flag{", &["flag".into()]).is_none());
    }

    #[test]
    fn arabic_utf8_run_is_decoded() {
        let mut scanner = Scanner::new(3);
        let bytes = "سر flag عربي".as_bytes();
        let mut hits: Vec<(String, u64, &'static str)> = Vec::new();
        scanner.feed(bytes, 0, false, &mut |t, o, e| {
            hits.push((t.to_string(), o, e))
        });
        scanner.finish(&mut |t, o, e| hits.push((t.to_string(), o, e)));
        assert!(hits
            .iter()
            .any(|(t, _, e)| t.contains("عربي") && *e == "utf8"));
    }

    #[test]
    fn utf8_sequence_split_across_chunks_is_decoded() {
        let text = "x عربي";
        let bytes = text.as_bytes();
        let cut = bytes.iter().position(|b| *b >= 0x80).unwrap_or(1) + 1;
        let (first, second) = bytes.split_at(cut);
        let mut scanner = Scanner::new(3);
        let mut hits: Vec<(String, &'static str)> = Vec::new();
        scanner.feed(first, 0, false, &mut |t, _, e| {
            hits.push((t.to_string(), e))
        });
        scanner.feed(second, cut as u64, false, &mut |t, _, e| {
            hits.push((t.to_string(), e))
        });
        scanner.finish(&mut |t, _, e| hits.push((t.to_string(), e)));
        assert!(hits.iter().any(|(t, e)| t.contains("عربي") && *e == "utf8"));
    }

    #[test]
    fn keyword_hit_returns_whole_string() {
        assert_eq!(
            find_flag("the secret is here", &["secret".into()]).as_deref(),
            Some("the secret is here")
        );
    }

    #[test]
    fn utf16_run_is_decoded() {
        let mut scanner = Scanner::new(4);
        let bytes: Vec<u8> = "flag{utf16}".bytes().flat_map(|b| [b, 0]).collect();
        let mut hits: Vec<(String, u64, &'static str)> = Vec::new();
        scanner.feed(&bytes, 0, true, &mut |t, o, e| {
            hits.push((t.to_string(), o, e))
        });
        scanner.finish(&mut |t, o, e| hits.push((t.to_string(), o, e)));
        assert!(hits
            .iter()
            .any(|(t, _, e)| t == "flag{utf16}" && *e == "utf16le"));
    }

    #[test]
    fn reset_stops_runs_joining_between_files() {
        let mut scanner = Scanner::new(4);
        let mut hits: Vec<String> = Vec::new();
        scanner.feed(b"flag{abc", 0, false, &mut |t, _, _| {
            hits.push(t.to_string())
        });
        scanner.finish(&mut |t, _, _| hits.push(t.to_string()));
        scanner.reset();
        scanner.feed(b"def}", 0, false, &mut |t, _, _| hits.push(t.to_string()));
        scanner.finish(&mut |t, _, _| hits.push(t.to_string()));
        assert!(!hits.iter().any(|t| t == "flag{abcdef}"));
        assert!(hits.iter().any(|t| t == "flag{abc"));
        assert!(hits.iter().any(|t| t == "def}"));
    }

    #[test]
    fn ascii_run_split_across_chunks_is_kept() {
        let mut scanner = Scanner::new(4);
        let mut hits: Vec<String> = Vec::new();
        scanner.feed(b"flag{sp", 0, false, &mut |t, _, _| {
            hits.push(t.to_string())
        });
        scanner.feed(b"lit}", 6, false, &mut |t, _, _| hits.push(t.to_string()));
        scanner.finish(&mut |t, _, _| hits.push(t.to_string()));
        assert!(hits.iter().any(|t| t == "flag{split}"));
    }
}
