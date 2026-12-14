//! Forensic readiness: the audit chain, the case package, and the seal that
//! freezes a case once it has been exported.
//!
//! The seal is deliberately not cryptographic evidence of authorship — there is
//! no key in the product. It binds three things that can each be re-checked by
//! a third party: the exported report hashes, the head of the audit hash chain,
//! and the moment of sealing. Faking it requires editing the reports *and*
//! rebuilding every link after the fact, which `verify_chain` exposes.

use crate::db::{self, CaseRecord};
use crate::hash::sha256_file;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// One exported report, as it was hashed at seal time.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ReportFile {
    pub name: String,
    pub size: u64,
    pub sha256: String,
}

/// What the analyst sees about the case's readiness.
#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct SealInfo {
    pub sealed: bool,
    pub sealed_utc: Option<String>,
    pub seal_hash: Option<String>,
    pub chain_ok: bool,
    pub chain_entries: i64,
    pub chain_head: String,
    pub broken_at: Option<i64>,
    /// Reports recorded by the seal.
    pub reports: Vec<ReportFile>,
    /// `None` when the case is not sealed; otherwise whether the reports on
    /// disk still hash to what the seal recorded.
    pub reports_match: Option<bool>,
    /// Whether the stored seal hash still matches the current case (incl. image hash).
    pub seal_hash_matches: Option<bool>,
    pub reopen_reason: Option<String>,
    /// Hex-encoded Ed25519 signature over the seal preimage, if signed.
    pub signature: Option<String>,
    /// Hex-encoded public key that verifies the signature.
    pub public_key: Option<String>,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct PackageResult {
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
    pub files: usize,
    pub sealed: bool,
    pub created_utc: String,
    pub chain_head: String,
}

/// Reports are the exported PDF/DOCX/JSON files; the seal covers exactly these.
pub fn report_files(dir: &Path) -> Vec<ReportFile> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if !matches!(ext.as_str(), "pdf" | "docx" | "json") {
            continue;
        }
        let Ok(size) = path.metadata().map(|m| m.len()) else {
            continue;
        };
        let Ok(sha256) = sha256_file(&path, |_, _| {}) else {
            continue;
        };
        out.push(ReportFile {
            name: path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_string(),
            size,
            sha256,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

fn reports_dir(record: &CaseRecord) -> PathBuf {
    PathBuf::from(&record.case_dir).join("reports")
}

/// The seal binds the case, the moment, the chain head and the report hashes.
pub fn seal_hash(
    case_id: &str,
    sealed_utc: &str,
    chain_head: &str,
    reports: &str,
    image_sha256: &str,
) -> String {
    crate::hash::sha256_hex(
        format!("{case_id}\n{sealed_utc}\n{chain_head}\n{reports}\n{image_sha256}").as_bytes(),
    )
}

/// The bytes the seal signature covers. Signing and checking must build the
/// exact same string, so both go through here.
fn seal_preimage(case_id: &str, sealed_utc: &str, chain_head: &str, reports: &str) -> String {
    format!("{case_id}\n{sealed_utc}\n{chain_head}\n{reports}")
}

pub fn state(conn: &Connection, case_id: &str) -> Result<SealInfo, String> {
    let record =
        db::get_case(conn, case_id)?.ok_or_else(|| format!("القضية غير موجودة: {case_id}"))?;
    let chain = db::verify_chain(conn)?;
    let seal = db::open_seal(conn, case_id)?;
    let current = report_files(&reports_dir(&record));

    let (reports, reports_match, sealed_utc, stored_seal_hash, reason, signature, public_key) =
        match &seal {
            Some(row) => {
                let recorded: Vec<ReportFile> =
                    serde_json::from_str(&row.reports).unwrap_or_default();
                let same = recorded.len() == current.len()
                    && recorded.iter().zip(current.iter()).all(|(a, b)| a == b);
                (
                    recorded,
                    Some(same),
                    Some(row.sealed_utc.clone()),
                    Some(row.seal_hash.clone()),
                    row.reopen_reason.clone(),
                    row.signature.clone(),
                    row.public_key.clone(),
                )
            }
            None => (current, None, None, None, None, None, None),
        };

    let seal_hash_matches = match &seal {
        Some(row) => {
            // recompute with current record image hash
            let recomputed = seal_hash(
                case_id,
                row.sealed_utc.as_str(),
                &row.chain_head,
                &row.reports,
                &record.sha256,
            );
            Some(recomputed == row.seal_hash)
        }
        None => None,
    };
    Ok(SealInfo {
        sealed: seal.is_some(),
        sealed_utc,
        seal_hash: stored_seal_hash,
        seal_hash_matches,
        chain_ok: chain.ok,
        chain_entries: chain.entries,
        chain_head: chain.head,
        broken_at: chain.broken_at,
        reports,
        reports_match,
        reopen_reason: reason,
        signature,
        public_key,
    })
}

/// Freezes a case after its report was exported.
///
/// A case with no report has nothing to certify, and a broken chain must be
/// investigated rather than frozen — so both are refused with a message that
/// says which one it is.
pub fn seal(conn: &Connection, case_id: &str, key_dir: Option<&Path>) -> Result<SealInfo, String> {
    let record =
        db::get_case(conn, case_id)?.ok_or_else(|| format!("القضية غير موجودة: {case_id}"))?;
    if record.sealed_utc.is_some() {
        return Err("القضية مختومة بالفعل.".to_string());
    }
    let reports = report_files(&reports_dir(&record));
    if reports.is_empty() {
        return Err(
            "صدّر تقريراً (PDF أو DOCX أو JSON) قبل ختم القضية؛ الختم يثبّت مخرجاً لا نية.".to_string(),
        );
    }
    let chain = db::verify_chain(conn)?;
    if !chain.ok {
        return Err(format!(
            "سلسلة التدقيق مكسورة عند السطر {}؛ لن يُختم سجل لا يمكن إثباته.",
            chain.broken_at.unwrap_or(0)
        ));
    }

    let reports_json =
        serde_json::to_string(&reports).map_err(|e| format!("تعذر تسجيل التقارير: {e}"))?;
    let sealed_utc = crate::timefmt::now_utc();
    // The seal event itself joins the chain first, so the head it names covers
    // the fact of sealing.
    let head = db::audit(
        conn,
        Some(case_id),
        "case.sealed",
        &format!("reports={}", reports.len()),
    )?;
    let hash = seal_hash(case_id, &sealed_utc, &head, &reports_json, &record.sha256);
    // Sign the seal preimage with the analyst's key, if one is available.
    // The signature is optional: a missing key leaves the seal valid but
    // unsigned, so old databases and headless tests keep working.
    let (signature, public_key) = match key_dir {
        Some(dir) => match crate::sign::sign(
            dir,
            seal_preimage(case_id, &sealed_utc, &head, &reports_json).as_bytes(),
        ) {
            Ok((sig, pk)) => (Some(hex::encode(sig)), Some(hex::encode(pk))),
            Err(_) => (None, None),
        },
        None => (None, None),
    };
    db::insert_seal(
        conn,
        case_id,
        &sealed_utc,
        &head,
        &reports_json,
        &hash,
        signature.as_deref(),
        public_key.as_deref(),
    )?;
    db::set_sealed(conn, case_id, Some(&sealed_utc))?;
    let _ = db::append_audit_file(
        Path::new(&record.case_dir),
        &sealed_utc,
        case_id,
        "case.sealed",
        &format!("reports={} seal={}", reports.len(), hash),
    );
    state(conn, case_id)
}

/// Reopens a sealed case. A reason is mandatory and is written into the chain,
/// so reopening is part of the trail rather than a way around it.
pub fn reopen(conn: &Connection, case_id: &str, reason: &str) -> Result<SealInfo, String> {
    let reason = reason.trim();
    if reason.is_empty() {
        return Err("اكتب سبب إعادة الفتح؛ سيُسجَّل في سلسلة التدقيق.".to_string());
    }
    let record =
        db::get_case(conn, case_id)?.ok_or_else(|| format!("القضية غير موجودة: {case_id}"))?;
    let seal = db::open_seal(conn, case_id)?.ok_or_else(|| "القضية غير مختومة.".to_string())?;
    let utc = crate::timefmt::now_utc();
    db::audit(
        conn,
        Some(case_id),
        "case.reopen",
        &format!("seal={} reason={reason}", seal.seal_hash),
    )?;
    db::reopen_seal(conn, seal.id, &utc, reason)?;
    db::set_sealed(conn, case_id, None)?;
    let _ = db::append_audit_file(
        Path::new(&record.case_dir),
        &utc,
        case_id,
        "case.reopen",
        reason,
    );
    state(conn, case_id)
}

fn count(conn: &Connection, sql: &str, case_id: &str) -> i64 {
    conn.query_row(sql, rusqlite::params![case_id], |row| row.get(0))
        .unwrap_or(0)
}

/// Builds a self-contained package: the case record, the audit trail and its
/// chain, the seal, the exported reports, and a manifest that hashes each part.
///
/// The memory image is never copied — it can be gigabytes and usually lives on
/// evidence storage. The manifest records its path, size and SHA-256 instead,
/// which is what a third party needs to match the package to the image.
pub fn package(conn: &Connection, case_id: &str) -> Result<PackageResult, String> {
    let record =
        db::get_case(conn, case_id)?.ok_or_else(|| format!("القضية غير موجودة: {case_id}"))?;
    let chain = db::verify_chain(conn)?;
    let seal = db::open_seal(conn, case_id)?;
    let reports = report_files(&reports_dir(&record));
    let created_utc = crate::timefmt::now_utc();

    // The full chain, with case ids and links, so a third party can recompute
    // every hash without this application.
    let audit_rows = db::audit_chain_rows(conn)?;
    let summary = serde_json::json!({
        "runs": count(conn, "SELECT COUNT(*) FROM plugin_runs WHERE case_id = ?1", case_id),
        "processes": count(conn, "SELECT COUNT(*) FROM procs WHERE case_id = ?1", case_id),
        "connections": count(conn, "SELECT COUNT(*) FROM net WHERE case_id = ?1", case_id),
        "timeline": count(conn, "SELECT COUNT(*) FROM timeline WHERE case_id = ?1", case_id),
        "findings": count(conn, "SELECT COUNT(*) FROM findings WHERE case_id = ?1", case_id),
        "yaraMatches": count(conn, "SELECT COUNT(*) FROM yara_matches WHERE case_id = ?1", case_id),
        "notes": count(conn, "SELECT COUNT(*) FROM notes WHERE case_id = ?1", case_id),
        "evtxEvents": count(conn, "SELECT COUNT(*) FROM evtx_events WHERE case_id = ?1", case_id),
        "extractedFiles": count(conn, "SELECT COUNT(*) FROM file_hashes WHERE case_id = ?1", case_id),
        "assessment": db::assessment(conn, case_id)?,
    });

    let case_json =
        serde_json::to_vec_pretty(&record).map_err(|e| format!("تعذر تسجيل القضية: {e}"))?;
    let audit_json = serde_json::to_vec_pretty(&serde_json::json!({
        "chain": {
            "ok": chain.ok,
            "entries": chain.entries,
            "head": chain.head,
            "brokenAt": chain.broken_at,
        },
        "rows": audit_rows,
    }))
    .map_err(|e| format!("تعذر تسجيل التدقيق: {e}"))?;
    let results_json =
        serde_json::to_vec_pretty(&summary).map_err(|e| format!("تعذر تسجيل النتائج: {e}"))?;
    let seal_json = serde_json::to_vec_pretty(&serde_json::json!({
        "sealed": seal.is_some(),
        "caseId": record.id,
        "sealedUtc": seal.as_ref().map(|s| &s.sealed_utc),
        "sealHash": seal.as_ref().map(|s| &s.seal_hash),
        "chainHead": seal.as_ref().map(|s| &s.chain_head),
        "signature": seal.as_ref().and_then(|s| s.signature.clone()),
        "publicKey": seal.as_ref().and_then(|s| s.public_key.clone()),
        // The exact string the seal hash was computed over; a pretty-printed
        // copy of the same array would not reproduce the hash.
        "reportsJson": seal.as_ref().map(|s| &s.reports),
        "reports": serde_json::from_str::<Vec<ReportFile>>(seal.as_ref().map(|s| s.reports.as_str()).unwrap_or("[]")).unwrap_or_default(),
    }))
    .map_err(|e| format!("تعذر تسجيل الختم: {e}"))?;

    let mut entries: Vec<(String, Vec<u8>)> = vec![
        ("case.json".to_string(), case_json),
        ("results.json".to_string(), results_json),
        ("audit.json".to_string(), audit_json),
        ("seal.json".to_string(), seal_json),
    ];
    if let Ok(bytes) = std::fs::read(Path::new(&record.case_dir).join("audit.log")) {
        entries.push(("audit.log".to_string(), bytes));
    }
    for report in &reports {
        let path = reports_dir(&record).join(&report.name);
        if let Ok(bytes) = std::fs::read(&path) {
            entries.push((format!("reports/{}", report.name), bytes));
        }
    }

    let files: Vec<serde_json::Value> = entries
        .iter()
        .map(|(name, bytes)| {
            serde_json::json!({
                "path": name,
                "size": bytes.len(),
                "sha256": crate::hash::sha256_hex(bytes),
            })
        })
        .collect();

    let manifest = serde_json::json!({
        "tool": format!("VEXORA {} — FORENSIC INTELLIGENCE STUDIO", env!("CARGO_PKG_VERSION")),
        "createdUtc": created_utc,
        "case": {
            "id": record.id,
            "createdUtc": record.created_utc,
            "analyst": record.analyst,
            "status": record.status,
        },
        "image": {
            "included": false,
            "path": record.image_path,
            "name": record.image_name,
            "size": record.image_size,
            "sha256": record.sha256,
        },
        "auditChain": {
            "ok": chain.ok,
            "entries": chain.entries,
            "head": chain.head,
            "brokenAt": chain.broken_at,
        },
        "sealed": seal.is_some(),
        "sealHash": seal.as_ref().map(|s| &s.seal_hash),
        "sealSignature": seal.as_ref().and_then(|s| s.signature.clone()),
        "sealPublicKey": seal.as_ref().and_then(|s| s.public_key.clone()),
        "files": files,
    });
    let manifest_bytes =
        serde_json::to_vec_pretty(&manifest).map_err(|e| format!("تعذر بناء بيان الحزمة: {e}"))?;
    entries.push(("manifest.json".to_string(), manifest_bytes));

    let zip = crate::report::zip_store(&entries);
    let sha256 = crate::hash::sha256_hex(&zip);

    let out_dir = PathBuf::from(&record.case_dir).join("package");
    std::fs::create_dir_all(&out_dir).map_err(|e| format!("تعذر إنشاء مجلد الحزمة: {e}"))?;
    let stamp: String = created_utc
        .chars()
        .filter(|c| c.is_ascii_digit() || *c == 'T')
        .collect::<String>()
        .replace('T', "-");
    let path = out_dir.join(format!("{}-package-{stamp}.zip", record.id));
    std::fs::write(&path, &zip).map_err(|e| format!("تعذر كتابة الحزمة: {e}"))?;

    db::audit(
        conn,
        Some(case_id),
        "package.export",
        &format!(
            "file={} files={} bytes={} sha256={sha256}",
            path.display(),
            entries.len(),
            zip.len()
        ),
    )?;
    let _ = db::append_audit_file(
        Path::new(&record.case_dir),
        &created_utc,
        case_id,
        "package.export",
        &format!("sha256={sha256} files={}", entries.len()),
    );

    Ok(PackageResult {
        path: path.to_string_lossy().to_string(),
        bytes: zip.len() as u64,
        sha256,
        files: entries.len(),
        sealed: seal.is_some(),
        created_utc,
        chain_head: chain.head,
    })
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct PackageVerifyFile {
    pub path: String,
    pub size_ok: bool,
    pub hash_ok: bool,
    pub expected_size: u64,
    pub actual_size: u64,
    pub expected_sha256: String,
    pub actual_sha256: String,
}

/// One named check, so a refusal says which part of the package broke.
#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct PackageCheck {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct PackageVerifyResult {
    pub ok: bool,
    pub manifest_ok: bool,
    pub chain_ok: bool,
    pub seal_ok: bool,
    pub signature_ok: bool,
    pub files: Vec<PackageVerifyFile>,
    pub missing: Vec<String>,
    pub extra: Vec<String>,
    pub checks: Vec<PackageCheck>,
    pub message: String,
}

fn push_check(checks: &mut Vec<PackageCheck>, name: &str, ok: bool, detail: String) {
    checks.push(PackageCheck {
        name: name.to_string(),
        ok,
        detail,
    });
}

fn flag(checks: &[PackageCheck], name: &str) -> bool {
    checks
        .iter()
        .find(|c| c.name == name)
        .map(|c| c.ok)
        .unwrap_or(false)
}

fn build_result(
    checks: Vec<PackageCheck>,
    files: Vec<PackageVerifyFile>,
    missing: Vec<String>,
    extra: Vec<String>,
) -> PackageVerifyResult {
    let ok = checks.iter().all(|c| c.ok);
    let failures: Vec<String> = checks
        .iter()
        .filter(|c| !c.ok)
        .map(|c| format!("{}: {}", c.name, c.detail))
        .collect();
    let message = if ok {
        format!(
            "الأرشيف سليم: {} ملفات مطابقة؛ السلسلة والختم متطابقان.",
            files.len()
        )
    } else {
        format!(
            "الأرشيف لا تصمد: {} ملاحظة — {}",
            failures.len(),
            failures.join(" · ")
        )
    };
    PackageVerifyResult {
        ok,
        manifest_ok: flag(&checks, "البيان"),
        chain_ok: flag(&checks, "سلسلة التدقيق"),
        seal_ok: flag(&checks, "الختم"),
        signature_ok: flag(&checks, "التوقيع"),
        files,
        missing,
        extra,
        checks,
        message,
    }
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct RestoreResult {
    pub case_id: String,
    pub case_dir: String,
    pub files: usize,
    pub verified: bool,
}

/// Turns an entry name into a path under the case folder, or refuses it.
///
/// A package arrives from outside, so the name inside it is untrusted. An
/// entry called `..\..\Startup\evil.dll`, `/etc/passwd` or `C:\Windows\x.dll`
/// would write outside the fresh case folder, so only plain relative names
/// get through.
fn safe_relative_path(name: &str) -> Result<PathBuf, String> {
    let bad = |why: &str| format!("اسم مدخل غير آمن في الحزمة ({why}): {name}");
    if name.trim().is_empty() || name.contains('\0') {
        return Err(bad("اسم فارغ"));
    }
    // Backslash separates folders on Windows, so read both as one.
    let normalized = name.replace('\\', "/");
    if normalized.starts_with('/') {
        return Err(bad("مسار مطلق"));
    }
    // A drive letter or an alternate data stream: both point outside.
    if normalized.contains(':') {
        return Err(bad("مسار بمحرك أقراص"));
    }
    let mut out = PathBuf::new();
    for part in normalized.split('/') {
        // Windows drops trailing dots and spaces from a name, so `".. "`
        // is `..` when the file is opened. Check what Windows will use.
        let trimmed = part.trim_end_matches([' ', '.']);
        if trimmed.is_empty() {
            return Err(bad("مسار نسبي"));
        }
        if reserved_device(trimmed) {
            return Err(bad("اسم جهاز محجوز"));
        }
        out.push(trimmed);
    }
    Ok(out)
}

/// Windows device names are not files: `NUL` swallows writes and the data is
/// lost, so a package may not carry one.
fn reserved_device(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or_default().trim_end();
    let upper = stem.to_ascii_uppercase();
    if matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL") {
        return true;
    }
    (upper.starts_with("COM") || upper.starts_with("LPT"))
        && upper.len() == 4
        && matches!(upper.as_bytes()[3], b'1'..=b'9')
}

/// Walks the audit chain inside `audit.json` and compares it with the head the
/// manifest declares. Returns `(ok, head, detail)`.
fn verify_package_chain(
    audit_bytes: Option<&[u8]>,
    manifest: &serde_json::Value,
) -> (bool, String, String) {
    let chain = manifest
        .get("auditChain")
        .cloned()
        .unwrap_or(serde_json::Value::Null);
    let declared_head = chain
        .get("head")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    let declared_entries = chain.get("entries").and_then(|v| v.as_i64()).unwrap_or(-1);
    let declared_ok = chain.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
    let Some(raw) = audit_bytes else {
        return (false, String::new(), "audit.json غير موجود.".to_string());
    };
    let audit: serde_json::Value = match serde_json::from_slice(raw) {
        Ok(value) => value,
        Err(e) => return (false, String::new(), format!("audit.json غير مقروء: {e}")),
    };
    let rows = audit
        .get("rows")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    if rows.is_empty() {
        return (false, String::new(), "لا صفوف تدقيق في الحزمة.".to_string());
    }
    let mut prev = db::CHAIN_SEED.to_string();
    let mut ok = true;
    let mut detail = format!("{} رابطاً", rows.len());
    for row in &rows {
        let text = |key: &str| {
            row.get(key)
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string()
        };
        let id = row.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
        let expected = db::audit_hash(
            &prev,
            id,
            &text("utc"),
            &text("caseId"),
            &text("action"),
            &text("detail"),
        );
        if text("prevHash") != prev || text("hash") != expected {
            ok = false;
            detail = format!("السطر {id} لا يطابق رابطه؛ السلسلة مكسورة.");
            break;
        }
        prev = expected;
    }
    let head = prev;
    if ok && head != declared_head {
        ok = false;
        detail = "رأس السلسلة في البيان لا يطابق السلسلة المحسوبة.".to_string();
    }
    if ok && declared_entries != rows.len() as i64 {
        ok = false;
        detail = "عدد الروابط في البيان لا يطابق السلسلة.".to_string();
    }
    if ok && !declared_ok {
        ok = false;
        detail = "البيان يعلن أن السلسلة كانت مكسورة عند التصدير.".to_string();
    }
    (ok, head, detail)
}

/// Re-derives the seal hash from its parts, ties it to the chain, and checks
/// the Ed25519 signature when the package carries one.
/// Returns `(seal_ok, signature_ok, seal_detail, signature_detail)`.
fn verify_package_seal(
    seal: &serde_json::Value,
    manifest: &serde_json::Value,
    chain_head: &str,
) -> (bool, bool, String, String) {
    let sealed = seal
        .get("sealed")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if !sealed {
        return (
            true,
            true,
            "الحزمة غير مختومة؛ لا ختم يُفحص.".to_string(),
            "التوقيع: غير موقّعة (حزمة غير مختومة).".to_string(),
        );
    }
    let field = |key: &str| {
        seal.get(key)
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string()
    };
    let case_id = field("caseId");
    let sealed_utc = field("sealedUtc");
    let seal_head = field("chainHead");
    let reports_json = field("reportsJson");
    let stored = field("sealHash");
    let image_sha = manifest
        .get("image")
        .and_then(|i| i.get("sha256"))
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let expected = seal_hash(&case_id, &sealed_utc, &seal_head, &reports_json, image_sha);
    let mut ok = !case_id.is_empty() && !sealed_utc.is_empty() && !stored.is_empty();
    let mut detail = if ok {
        format!("الختم {sealed_utc}")
    } else {
        "بيانات الختم ناقصة.".to_string()
    };
    if ok && expected != stored {
        ok = false;
        detail = "بصمة الختم لا تُحسب من مكوناتها؛ الختم مُعدَّل.".to_string();
    }
    if ok && seal_head != chain_head {
        ok = false;
        detail = "الختم يشير إلى رأس سلسلة غير هذه.".to_string();
    }
    if ok {
        if let Some(declared) = manifest.get("sealHash").and_then(|v| v.as_str()) {
            if declared != stored {
                ok = false;
                detail = "ختم البيان يختلف عن ختم الحزمة.".to_string();
            }
        }
    }
    // A seal may be unsigned (older packages). A signature that is present
    // must verify over the exact preimage the application signed.
    let signature = seal.get("signature").and_then(|v| v.as_str());
    let public_key = seal.get("publicKey").and_then(|v| v.as_str());
    let (signature_ok, signature_detail) = match (signature, public_key) {
        (Some(sig_hex), Some(pk_hex)) => {
            let preimage = seal_preimage(&case_id, &sealed_utc, &seal_head, &reports_json);
            let sig = hex::decode(sig_hex).unwrap_or_default();
            let pk = hex::decode(pk_hex).unwrap_or_default();
            if crate::sign::verify(preimage.as_bytes(), &sig, &pk) {
                (
                    true,
                    format!("التوقيع: سليم بمفتاح {}", crate::sign::fingerprint(&pk)),
                )
            } else {
                (
                    false,
                    "التوقيع: لا يطابق (الختم مُعدَّل أو مفتاح خاطئ).".to_string(),
                )
            }
        }
        (None, None) => (
            true,
            "التوقيع: غير موقّعة (حزمة قديمة أو بلا مفتاح Analyst).".to_string(),
        ),
        _ => (false, "التوقيع: بيانات التوقيع ناقصة.".to_string()),
    };
    if !signature_ok {
        ok = false;
        detail = signature_detail.clone();
    }
    (ok, signature_ok, detail, signature_detail)
}

/// Verifies a case package (.zip) on disk.
pub fn verify_package(path: &str) -> Result<PackageVerifyResult, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("تعذر قراءة الأرشيف: {e}"))?;
    verify_package_bytes(&bytes)
}

/// Verifies a package that is already in memory: its entry names, the hashes
/// in its manifest, its audit chain and its seal — the same checks
/// `vexora-verify` runs.
///
/// The checks are written twice on purpose: `verify/` is a separate crate that
/// must build without this one, so it cannot call these functions. Change both
/// when a check changes.
fn verify_package_bytes(bytes: &[u8]) -> Result<PackageVerifyResult, String> {
    let entries = crate::report::zip_read(bytes)?;
    let map: std::collections::BTreeMap<String, Vec<u8>> = entries.into_iter().collect();
    let mut checks: Vec<PackageCheck> = Vec::new();

    // 1. Entry names must stay inside the case folder.
    let mut hostile: Vec<String> = map
        .keys()
        .filter(|name| safe_relative_path(name).is_err())
        .cloned()
        .collect();
    hostile.sort();
    push_check(
        &mut checks,
        "أسماء المداخل",
        hostile.is_empty(),
        if hostile.is_empty() {
            "كل اسم مسار نسبي آمن.".to_string()
        } else {
            format!("أسماء تكتب خارج مجلد القضية: {}", hostile.join(", "))
        },
    );

    // 2. The manifest is the package's own index; without it nothing is known.
    let Some(manifest) = map
        .get("manifest.json")
        .and_then(|raw| serde_json::from_slice::<serde_json::Value>(raw).ok())
    else {
        push_check(
            &mut checks,
            "البيان",
            false,
            "manifest.json غير موجود أو غير مقروء.".to_string(),
        );
        return Ok(build_result(checks, Vec::new(), Vec::new(), hostile));
    };
    let tool = manifest
        .get("tool")
        .and_then(|v| v.as_str())
        .unwrap_or("غير معروف");
    push_check(&mut checks, "البيان", true, tool.to_string());

    // 3. Every listed file must be present, byte-for-byte as listed.
    let listed = manifest
        .get("files")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let mut files = Vec::new();
    let mut missing = Vec::new();
    let mut hashes_ok = true;
    let mut hash_detail = format!("{} ملفاً مدرجاً", listed.len());
    for f in &listed {
        let p = f
            .get("path")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        if p.is_empty() {
            continue;
        }
        let expected_size = f.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
        let expected_sha = f
            .get("sha256")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        match map.get(&p) {
            Some(data) => {
                let actual_size = data.len() as u64;
                let actual_sha = crate::hash::sha256_hex(data);
                let size_ok = actual_size == expected_size;
                let hash_ok = actual_sha.eq_ignore_ascii_case(&expected_sha);
                if !size_ok || !hash_ok {
                    hashes_ok = false;
                    hash_detail = format!("الملف {p} لا يطابق بصمته في البيان.");
                }
                files.push(PackageVerifyFile {
                    path: p,
                    size_ok,
                    hash_ok,
                    expected_size,
                    actual_size,
                    expected_sha256: expected_sha,
                    actual_sha256: actual_sha,
                });
            }
            None => {
                hashes_ok = false;
                hash_detail = format!("الملف {p} مذكور في البيان وغير موجود.");
                missing.push(p);
            }
        }
    }
    if listed.is_empty() {
        hashes_ok = false;
        hash_detail = "البيان لا يذكر أي ملف.".to_string();
    }
    push_check(&mut checks, "بصمات الملفات", hashes_ok, hash_detail);

    // 4. Nothing inside the archive may be left out of the manifest.
    let listed_paths: std::collections::BTreeSet<&str> = listed
        .iter()
        .filter_map(|f| f.get("path").and_then(|v| v.as_str()))
        .collect();
    let mut extra: Vec<String> = map
        .keys()
        .filter(|name| name.as_str() != "manifest.json" && !listed_paths.contains(name.as_str()))
        .cloned()
        .collect();
    extra.sort();
    push_check(
        &mut checks,
        "لا أجزاء غير مدرجة",
        extra.is_empty(),
        if extra.is_empty() {
            "كل ملف داخل الحزمة مذكور ببصمته.".to_string()
        } else {
            format!("ملفات بلا بصمة في البيان: {}", extra.join(", "))
        },
    );

    // 5. Rebuild the audit chain link by link.
    let (chain_ok, chain_head, chain_detail) =
        verify_package_chain(map.get("audit.json").map(|v| v.as_slice()), &manifest);
    push_check(&mut checks, "سلسلة التدقيق", chain_ok, chain_detail);

    // 6. The seal must point at this chain and carry a valid signature.
    let seal = map
        .get("seal.json")
        .and_then(|raw| serde_json::from_slice::<serde_json::Value>(raw).ok())
        .unwrap_or(serde_json::Value::Null);
    let (seal_ok, signature_ok, seal_detail, signature_detail) =
        verify_package_seal(&seal, &manifest, &chain_head);
    push_check(&mut checks, "التوقيع", signature_ok, signature_detail);
    push_check(&mut checks, "الختم", seal_ok, seal_detail);

    // 7. The seal names the case it froze; case.json must be that case, or a
    // package could swap the id and the analyst while the seal stays valid.
    let sealed = seal
        .get("sealed")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if sealed {
        let case_json_id = map
            .get("case.json")
            .and_then(|raw| serde_json::from_slice::<serde_json::Value>(raw).ok())
            .and_then(|v| v.get("id").and_then(|x| x.as_str()).map(|s| s.to_string()));
        let seal_case_id = seal
            .get("caseId")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        let same = case_json_id.as_deref() == Some(seal_case_id);
        push_check(
            &mut checks,
            "القضية",
            same,
            if same {
                format!("معرّف القضية {seal_case_id}")
            } else {
                "معرّف case.json لا يطابق معرّف الختم.".to_string()
            },
        );
    }

    // 8. The image is cited, never copied.
    let included = manifest
        .get("image")
        .and_then(|i| i.get("included"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let image_sha = manifest
        .get("image")
        .and_then(|i| i.get("sha256"))
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    push_check(
        &mut checks,
        "الصورة",
        !included && image_sha.len() == 64,
        if included {
            "البيان يدّعي أن الصورة داخل الحزمة؛ الحزم لا تنسخ الصور.".to_string()
        } else {
            format!(
                "مُستشهد بها ببصمتها: {}…",
                &image_sha[..image_sha.len().min(16)]
            )
        },
    );

    Ok(build_result(checks, files, missing, extra))
}

/// Restores a case package into a fresh case directory and registers it in the DB.
pub fn restore_package(
    conn: &Connection,
    path: &str,
    app_data_dir: &Path,
) -> Result<RestoreResult, String> {
    // Read once and verify those same bytes, so the file cannot change
    // between the check and the restore.
    let bytes = std::fs::read(path).map_err(|e| format!("تعذر قراءة الأرشيف: {e}"))?;
    let verify = verify_package_bytes(&bytes)?;
    if !verify.ok {
        return Err(format!("فشل التحقق من الأرشيف: {}", verify.message));
    }
    let entries = crate::report::zip_read(&bytes)?;
    let mut map: std::collections::BTreeMap<String, Vec<u8>> = entries.into_iter().collect();

    let case_bytes = map
        .remove("case.json")
        .ok_or_else(|| "الأرشيف لا يحتوي case.json.".to_string())?;
    let mut record: db::CaseRecord =
        serde_json::from_slice(&case_bytes).map_err(|e| format!("case.json غير صالح: {e}"))?;

    let seal_bytes = map.remove("seal.json");

    // Choose a case id that does not collide.
    let base_id = record.id.clone();
    let mut new_id = base_id.clone();
    if db::get_case(conn, &new_id)?.is_some() {
        new_id = format!("{}-restored", base_id);
        let mut i = 2;
        while db::get_case(conn, &new_id)?.is_some() {
            new_id = format!("{}-restored-{}", base_id, i);
            i += 1;
        }
    }
    let root = app_data_dir.join("cases");
    std::fs::create_dir_all(&root).map_err(|e| format!("تعذر إنشاء مجلد القضايا: {e}"))?;
    let case_dir = root.join(&new_id);
    // Entry names come from the package, so check every one before a single
    // byte is written. `..`, absolute paths and drive letters are refused:
    // they would put files outside this case folder.
    let mut targets: Vec<(String, PathBuf)> = Vec::with_capacity(map.len());
    for name in map.keys() {
        targets.push((name.clone(), case_dir.join(safe_relative_path(name)?)));
    }
    if case_dir.exists() {
        let _ = std::fs::remove_dir_all(&case_dir);
    }
    std::fs::create_dir_all(&case_dir).map_err(|e| format!("تعذر إنشاء مجلد القضية: {e}"))?;

    // Write all extracted entries (reports/*, audit.log, audit.json, etc.).
    for (name, target) in &targets {
        let data = &map[name];
        if let Some(parent) = target.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        std::fs::write(target, data).map_err(|e| format!("تعذر كتابة {}: {e}", name))?;
    }

    // seal.json is what keeps a restored case chained to its original seal;
    // without the row the case would refuse changes while reading as unsealed.
    let seal_value = seal_bytes
        .as_ref()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(b).ok());
    let sealed_utc = seal_value
        .as_ref()
        .and_then(|v| v.get("sealedUtc").and_then(|x| x.as_str()))
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());

    record.id = new_id.clone();
    record.case_dir = case_dir.to_string_lossy().to_string();
    record.sealed_utc = sealed_utc.clone();
    db::insert_case(conn, &record)?;

    if let (Some(value), Some(utc)) = (&seal_value, sealed_utc.as_deref()) {
        let was_sealed = value
            .get("sealed")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if was_sealed {
            let reports_json = value
                .get("reportsJson")
                .and_then(|v| v.as_str())
                .unwrap_or("[]");
            let chain_head = value
                .get("chainHead")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            if let Some(seal_hash) = value.get("sealHash").and_then(|v| v.as_str()) {
                db::insert_seal(
                    conn,
                    &new_id,
                    utc,
                    chain_head,
                    reports_json,
                    seal_hash,
                    value.get("signature").and_then(|v| v.as_str()),
                    value.get("publicKey").and_then(|v| v.as_str()),
                )?;
                // `insert_case` does not carry sealed_utc, so freeze the
                // restored case explicitly.
                db::set_sealed(conn, &new_id, Some(utc))?;
            }
        }
    }

    // Audit entry for the restore (new chain link).
    let _ = db::audit(
        conn,
        Some(&new_id),
        "case.restored",
        &format!("from={} files={}", path, map.len() + 2),
    );

    Ok(RestoreResult {
        case_id: new_id,
        case_dir: case_dir.to_string_lossy().to_string(),
        files: map.len() + 2,
        verified: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{insert_case, CaseRecord};

    fn temp_case(tag: &str) -> (Connection, CaseRecord) {
        let dir = std::env::temp_dir().join(format!("fs-seal-{tag}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("reports")).unwrap();
        let conn = db::open(&dir.join("case.db")).unwrap();
        let record = CaseRecord {
            id: format!("FS-{tag}"),
            image_path: format!("C:\\images\\{tag}.raw"),
            image_name: format!("{tag}.raw"),
            image_size: 4096,
            sha256: "a".repeat(64),
            created_utc: "2026-12-03T10:00:00Z".to_string(),
            analyst: "analyst".to_string(),
            case_dir: dir.to_string_lossy().to_string(),
            status: "done".to_string(),
            vol_version: Some("2.28.2".to_string()),
            os_name: Some("Windows 11".to_string()),
            os_family: Some("windows".to_string()),
            acquired_utc: None,
            acquisition_tool: None,
            image_format: None,
            sealed_utc: None,
        };
        insert_case(&conn, &record).unwrap();
        (conn, record)
    }

    fn write_report(record: &CaseRecord, name: &str, body: &[u8]) {
        std::fs::write(reports_dir(record).join(name), body).unwrap();
    }

    #[test]
    fn sealing_requires_an_exported_report() {
        let (conn, _record) = temp_case("noreport");
        let err = seal(&conn, "FS-noreport", None).unwrap_err();
        assert!(err.contains("صدّر تقريراً"), "unexpected error: {err}");
        assert!(db::open_seal(&conn, "FS-noreport").unwrap().is_none());
    }

    #[test]
    fn a_sealed_case_freezes_changes_until_reopened_with_a_reason() {
        let (conn, record) = temp_case("freeze");
        write_report(&record, "FS-freeze-tech-1.pdf", b"%PDF-1.4 test");
        let info = seal(&conn, &record.id, None).unwrap();
        assert!(info.sealed && info.chain_ok);
        assert_eq!(
            info.reports_match,
            Some(true),
            "the report on disk is what was sealed"
        );
        assert_eq!(info.reports.len(), 1);

        let blocked = db::ensure_open(&conn, &record.id).unwrap_err();
        assert!(blocked.contains("مختومة"), "unexpected error: {blocked}");
        assert!(reopen(&conn, &record.id, "   ").is_err());
        assert!(db::ensure_open(&conn, &record.id).is_err());

        let after = reopen(&conn, &record.id, "تقرير إضافي لطلب المحكمة").unwrap();
        assert!(!after.sealed);
        assert!(db::ensure_open(&conn, &record.id).is_ok());
        let chain = db::verify_chain(&conn).unwrap();
        assert!(chain.ok);

        // Changing a report after reopening does not resurrect the old seal.
        write_report(&record, "FS-freeze-tech-1.pdf", b"%PDF-1.4 changed");
        let state = state(&conn, &record.id).unwrap();
        assert!(!state.sealed);
    }

    #[test]
    fn editing_a_report_after_sealing_is_visible() {
        let (conn, record) = temp_case("tamper");
        write_report(&record, "FS-tamper-tech-1.json", b"{\"score\":10}");
        seal(&conn, &record.id, None).unwrap();
        write_report(&record, "FS-tamper-tech-1.json", b"{\"score\":90}");
        let state = state(&conn, &record.id).unwrap();
        assert_eq!(state.reports_match, Some(false));
    }

    #[test]
    fn the_package_carries_every_part_and_its_hash() {
        let (conn, record) = temp_case("package");
        write_report(&record, "FS-package-tech-1.pdf", b"%PDF-1.4 test");
        seal(&conn, &record.id, None).unwrap();
        let result = package(&conn, &record.id).unwrap();
        assert!(result.files >= 6, "files: {}", result.files);
        assert!(result.sealed);
        assert_eq!(result.sha256.len(), 64);

        let bytes = std::fs::read(&result.path).unwrap();
        assert_eq!(&bytes[0..4], b"PK\x03\x04");
        assert_eq!(crate::hash::sha256_hex(&bytes), result.sha256);
        let text = String::from_utf8_lossy(&bytes);
        for part in [
            "manifest.json",
            "case.json",
            "audit.json",
            "seal.json",
            "results.json",
            "reports/FS-package-tech-1.pdf",
        ] {
            assert!(text.contains(part), "package is missing {part}");
        }
        assert!(text.contains("\"included\": false"));
    }

    /// Rewrites a package: the test changes one part, then the manifest is
    /// refreshed so the only thing wrong is what the test broke.
    fn repack(
        package: &Path,
        tag: &str,
        edit: impl FnOnce(&mut std::collections::BTreeMap<String, Vec<u8>>),
    ) -> PathBuf {
        let bytes = std::fs::read(package).unwrap();
        let mut map: std::collections::BTreeMap<String, Vec<u8>> = crate::report::zip_read(&bytes)
            .unwrap()
            .into_iter()
            .collect();
        edit(&mut map);
        let mut manifest: serde_json::Value =
            serde_json::from_slice(map.get("manifest.json").unwrap()).unwrap();
        if let Some(files) = manifest.get_mut("files").and_then(|v| v.as_array_mut()) {
            for file in files.iter_mut() {
                let path = file
                    .get("path")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                if let Some(data) = map.get(&path) {
                    file["size"] = serde_json::json!(data.len());
                    file["sha256"] = serde_json::json!(crate::hash::sha256_hex(data));
                }
            }
        }
        map.insert(
            "manifest.json".to_string(),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        );
        let entries: Vec<(String, Vec<u8>)> = map.into_iter().collect();
        let out = std::env::temp_dir().join(format!("fs-seal-{tag}-repack.zip"));
        std::fs::write(&out, crate::report::zip_store(&entries)).unwrap();
        out
    }

    fn hostile_package(package: &Path, tag: &str, name: &str) -> PathBuf {
        let evil = name.to_string();
        repack(package, tag, move |map| {
            map.insert(evil.clone(), b"pwned".to_vec());
            let mut manifest: serde_json::Value =
                serde_json::from_slice(map.get("manifest.json").unwrap()).unwrap();
            manifest["files"]
                .as_array_mut()
                .unwrap()
                .push(serde_json::json!({
                    "path": evil,
                    "size": 5,
                    "sha256": crate::hash::sha256_hex(b"pwned"),
                }));
            map.insert(
                "manifest.json".to_string(),
                serde_json::to_vec_pretty(&manifest).unwrap(),
            );
        })
    }

    #[test]
    fn a_package_entry_that_escapes_the_case_folder_is_refused() {
        let (conn, record) = temp_case("escape");
        write_report(&record, "FS-escape-tech-1.pdf", b"%PDF-1.4 test");
        seal(&conn, &record.id, None).unwrap();
        let package = package(&conn, &record.id).unwrap();

        for (tag, name) in [
            ("dotdot", "../fs-seal-escape-pwned.txt"),
            ("absolute", "C:\\Windows\\fs-seal-escape-pwned.txt"),
            // Windows reads a trailing space or dot as no character at all.
            ("trailing", ".. /fs-seal-escape-pwned.txt"),
            ("device", "NUL"),
        ] {
            let hostile = hostile_package(Path::new(&package.path), tag, name);
            let check = verify_package(hostile.to_str().unwrap()).unwrap();
            assert!(!check.ok, "a hostile name must fail the check: {name}");
            assert!(
                check.message.contains("خارج مجلد القضية"),
                "unexpected message: {}",
                check.message
            );

            let fresh = std::env::temp_dir().join(format!("fs-seal-escape-{tag}"));
            let _ = std::fs::remove_dir_all(&fresh);
            std::fs::create_dir_all(&fresh).unwrap();
            let fresh_conn = db::open(&fresh.join("case.db")).unwrap();
            let err = restore_package(&fresh_conn, hostile.to_str().unwrap(), &fresh).unwrap_err();
            assert!(
                err.contains("خارج مجلد القضية"),
                "unexpected error for {name}: {err}"
            );
            let escaped = fresh.join("cases").join("fs-seal-escape-pwned.txt");
            assert!(
                !escaped.exists() && !fresh.join("Windows").exists(),
                "no file may be written outside the case folder"
            );
            let case_dir = fresh.join("cases").join(&record.id);
            assert!(!case_dir.exists(), "a refused package must not make a case");
        }
    }

    #[test]
    fn a_package_whose_case_id_was_swapped_is_refused() {
        let (conn, record) = temp_case("idswap");
        write_report(&record, "FS-idswap-tech-1.pdf", b"%PDF-1.4 test");
        seal(&conn, &record.id, None).unwrap();
        let package = package(&conn, &record.id).unwrap();
        assert!(verify_package(&package.path).unwrap().ok);

        let hostile = repack(Path::new(&package.path), "idswap", |map| {
            let mut case: serde_json::Value =
                serde_json::from_slice(map.get("case.json").unwrap()).unwrap();
            case["id"] = serde_json::json!("FS-OTHER");
            map.insert(
                "case.json".to_string(),
                serde_json::to_vec_pretty(&case).unwrap(),
            );
        });
        let check = verify_package(hostile.to_str().unwrap()).unwrap();
        assert!(!check.ok, "a swapped case id must fail the check");
        assert!(
            check.message.contains("لا يطابق معرّف الختم"),
            "the failure must name the id: {}",
            check.message
        );

        let fresh = std::env::temp_dir().join("fs-seal-idswap-fresh");
        let _ = std::fs::remove_dir_all(&fresh);
        std::fs::create_dir_all(&fresh).unwrap();
        let fresh_conn = db::open(&fresh.join("case.db")).unwrap();
        let err = restore_package(&fresh_conn, hostile.to_str().unwrap(), &fresh).unwrap_err();
        assert!(err.contains("فشل التحقق"), "unexpected error: {err}");
    }

    #[test]
    fn the_in_app_check_refuses_a_broken_audit_chain() {
        let (conn, record) = temp_case("chaincheck");
        write_report(&record, "FS-chaincheck-tech-1.pdf", b"%PDF-1.4 test");
        seal(&conn, &record.id, None).unwrap();
        let package = package(&conn, &record.id).unwrap();
        let clean = verify_package(&package.path).unwrap();
        assert!(clean.ok, "a real package must pass: {}", clean.message);
        assert!(clean.chain_ok && clean.seal_ok, "{}", clean.message);

        let hostile = repack(Path::new(&package.path), "chain", |map| {
            let mut audit: serde_json::Value =
                serde_json::from_slice(map.get("audit.json").unwrap()).unwrap();
            let rows = audit.get_mut("rows").unwrap().as_array_mut().unwrap();
            let row = rows.last_mut().unwrap();
            row["detail"] = serde_json::json!("reports=99 edited");
            map.insert(
                "audit.json".to_string(),
                serde_json::to_vec_pretty(&audit).unwrap(),
            );
        });
        let check = verify_package(hostile.to_str().unwrap()).unwrap();
        assert!(!check.ok, "an edited row must fail the check");
        assert!(!check.chain_ok, "the chain must break: {}", check.message);
        assert!(
            check.message.contains("سلسلة التدقيق"),
            "the failure must name the chain: {}",
            check.message
        );
    }

    #[test]
    fn the_in_app_check_refuses_a_seal_with_a_bad_signature() {
        let (conn, record) = temp_case("sigcheck");
        write_report(&record, "FS-sigcheck-tech-1.pdf", b"%PDF-1.4 test");
        let key_dir = std::env::temp_dir().join("fs-seal-sigcheck");
        seal(&conn, &record.id, Some(&key_dir)).unwrap();
        let package = package(&conn, &record.id).unwrap();
        let clean = verify_package(&package.path).unwrap();
        assert!(
            clean.ok && clean.signature_ok,
            "a signed package must pass: {}",
            clean.message
        );

        let hostile = repack(Path::new(&package.path), "sig", |map| {
            let mut seal_value: serde_json::Value =
                serde_json::from_slice(map.get("seal.json").unwrap()).unwrap();
            let sig = seal_value
                .get("signature")
                .and_then(|v| v.as_str())
                .unwrap()
                .to_string();
            let flipped = format!(
                "{}{}",
                &sig[..sig.len() - 1],
                if sig.ends_with('0') { '1' } else { '0' }
            );
            seal_value["signature"] = serde_json::json!(flipped);
            map.insert(
                "seal.json".to_string(),
                serde_json::to_vec_pretty(&seal_value).unwrap(),
            );
        });
        let check = verify_package(hostile.to_str().unwrap()).unwrap();
        assert!(!check.ok, "a bad signature must fail the check");
        assert!(!check.signature_ok, "{}", check.message);
    }
}
