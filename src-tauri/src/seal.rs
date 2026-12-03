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
pub fn seal_hash(case_id: &str, sealed_utc: &str, chain_head: &str, reports: &str) -> String {
    crate::hash::sha256_hex(format!("{case_id}\n{sealed_utc}\n{chain_head}\n{reports}").as_bytes())
}

pub fn state(conn: &Connection, case_id: &str) -> Result<SealInfo, String> {
    let record =
        db::get_case(conn, case_id)?.ok_or_else(|| format!("القضية غير موجودة: {case_id}"))?;
    let chain = db::verify_chain(conn)?;
    let seal = db::open_seal(conn, case_id)?;
    let current = report_files(&reports_dir(&record));

    let (reports, reports_match, sealed_utc, seal_hash, reason, signature, public_key) = match &seal
    {
        Some(row) => {
            let recorded: Vec<ReportFile> = serde_json::from_str(&row.reports).unwrap_or_default();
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

    Ok(SealInfo {
        sealed: seal.is_some(),
        sealed_utc,
        seal_hash,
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
    let hash = seal_hash(case_id, &sealed_utc, &head, &reports_json);
    // Sign the seal preimage with the analyst's key, if one is available.
    // The signature is optional: a missing key leaves the seal valid but
    // unsigned, so old databases and headless tests keep working.
    let (signature, public_key) = match key_dir {
        Some(dir) => match crate::sign::sign(
            dir,
            format!("{case_id}\n{sealed_utc}\n{head}\n{reports_json}").as_bytes(),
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
}
