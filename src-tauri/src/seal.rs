//! Forensic readiness: the audit chain, the case package, and the seal that
//! freezes a case once it has been exported.
//!
//! The seal is signed with the analyst's Ed25519 key, unless the analyst turns
//! signing off for that seal, and binds the case, the
//! moment of sealing, the audit chain head, the image fingerprint and the
//! exported report hashes. Packages carry a second signature over the manifest
//! so every included file and metadata field is covered as well.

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
    /// SHA-256 of the canonical run records bound by the seal.
    pub runs_sha256: Option<String>,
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

/// A signed snapshot of the global and per-case audit heads, written outside
/// the database so later edits to the chain can be compared with an external
/// anchor.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct AuditCheckpoint {
    pub version: u32,
    pub exported_utc: String,
    pub case_id: String,
    pub case_entries: i64,
    pub case_head: String,
    pub global_entries: i64,
    pub global_head: String,
    pub path: String,
    pub signature: String,
    pub public_key: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
struct AuditCheckpointBody {
    version: u32,
    exported_utc: String,
    case_id: String,
    case_entries: i64,
    case_head: String,
    global_entries: i64,
    global_head: String,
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

/// Domain separators keep a signature made for one structure from being
/// replayed as a signature for another.
pub const SEAL_HASH_DOMAIN: &str = "VEXORA-SEAL-HASH-V3";
const SEAL_DOMAIN: &str = "VEXORA-SEAL-V3";
const PACKAGE_DOMAIN: &str = "VEXORA-PACKAGE-V2";
const CHECKPOINT_DOMAIN: &str = "VEXORA-AUDIT-CHECKPOINT-V1";

/// The seal binds the case, the moment, the chain head, the image fingerprint,
/// the run records and the report hashes.
pub fn seal_hash(
    case_id: &str,
    sealed_utc: &str,
    chain_head: &str,
    reports: &str,
    image_sha256: &str,
    runs_sha256: &str,
) -> String {
    crate::hash::sha256_hex(
        format!(
            "{SEAL_HASH_DOMAIN}\n{case_id}\n{sealed_utc}\n{chain_head}\n{reports}\n{image_sha256}\n{runs_sha256}"
        )
        .as_bytes(),
    )
}

/// Canonical hash of every plugin run recorded for a case.
pub fn runs_sha256(conn: &Connection, case_id: &str) -> Result<String, String> {
    let runs = db::runs(conn, case_id)?;
    let json =
        serde_json::to_string(&runs).map_err(|e| format!("تعذر ترتيب سجل التشغيل للختم: {e}"))?;
    Ok(crate::hash::sha256_hex(json.as_bytes()))
}

/// The bytes the seal signature covers. Signing and checking must build the
/// exact same string, so both go through here. The image fingerprint is part
/// of the signed preimage, not only of the unsigned hash input.
fn seal_preimage(
    case_id: &str,
    sealed_utc: &str,
    chain_head: &str,
    reports: &str,
    image_sha256: &str,
    runs_sha256: &str,
) -> String {
    format!("{SEAL_DOMAIN}\n{case_id}\n{sealed_utc}\n{chain_head}\n{image_sha256}\n{reports}\n{runs_sha256}")
}

/// Canonical bytes the package signature covers: the manifest without the
/// two signature fields, prefixed with its own domain. `serde_json::Value`
/// objects use a sorted map, so re-serializing after parsing is deterministic.
fn package_manifest_signing_bytes(manifest: &serde_json::Value) -> Result<Vec<u8>, String> {
    let mut unsigned = manifest.clone();
    if let Some(obj) = unsigned.as_object_mut() {
        obj.remove("packageSignature");
        obj.remove("packagePublicKey");
    }
    let body = serde_json::to_vec(&unsigned).map_err(|e| format!("تعذر توقيع بيان الحزمة: {e}"))?;
    let mut out = Vec::with_capacity(PACKAGE_DOMAIN.len() + 1 + body.len());
    out.extend_from_slice(PACKAGE_DOMAIN.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(&body);
    Ok(out)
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
                &row.runs_sha256,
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
        runs_sha256: seal.as_ref().map(|row| row.runs_sha256.clone()),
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
    // Never fall back to an unsigned seal because the key is missing: that has
    // to be the analyst's choice, made through `seal_unsigned`.
    let key_dir = key_dir.ok_or_else(|| "مفتاح Analyst غير متاح لتوقيع الختم.".to_string())?;
    seal_with(conn, case_id, Some(key_dir))
}

/// Freezes a case without signing the seal. The seal still binds the reports,
/// the runs and the image, but anyone who edits the package can recompute it,
/// so the audit trail, the package and both checkers all say it is unsigned.
pub fn seal_unsigned(conn: &Connection, case_id: &str) -> Result<SealInfo, String> {
    seal_with(conn, case_id, None)
}

fn seal_with(conn: &Connection, case_id: &str, key_dir: Option<&Path>) -> Result<SealInfo, String> {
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

    // Load or create the key before the audit row is written, so a missing or
    // unreadable key cannot leave a `case.sealed` event without a seal.
    if let Some(dir) = key_dir {
        crate::sign::load_or_create(dir).map_err(|e| format!("تعذر تحميل مفتاح Analyst: {e}"))?;
    }
    let reports_json =
        serde_json::to_string(&reports).map_err(|e| format!("تعذر تسجيل التقارير: {e}"))?;
    let runs_hash = runs_sha256(conn, case_id)?;
    let sealed_utc = crate::timefmt::now_utc();
    // The seal event itself joins the chain first, so the head it names covers
    // the fact of sealing.
    let head = db::audit(
        conn,
        Some(case_id),
        "case.sealed",
        &match key_dir {
            Some(_) => format!("reports={}", reports.len()),
            None => format!("reports={} {UNSIGNED_MARK}", reports.len()),
        },
    )?;
    let hash = seal_hash(
        case_id,
        &sealed_utc,
        &head,
        &reports_json,
        &record.sha256,
        &runs_hash,
    );
    let preimage = seal_preimage(
        case_id,
        &sealed_utc,
        &head,
        &reports_json,
        &record.sha256,
        &runs_hash,
    );
    let (signature, public_key) = match key_dir {
        Some(dir) => {
            let (sig, pk) = crate::sign::sign(dir, preimage.as_bytes())
                .map_err(|e| format!("تعذر توقيع الختم: {e}"))?;
            (Some(hex::encode(sig)), Some(hex::encode(pk)))
        }
        None => (None, None),
    };
    db::insert_seal(
        conn,
        case_id,
        &sealed_utc,
        &head,
        &reports_json,
        &hash,
        &runs_hash,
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
pub fn package(conn: &Connection, case_id: &str, key_dir: &Path) -> Result<PackageResult, String> {
    let record =
        db::get_case(conn, case_id)?.ok_or_else(|| format!("القضية غير موجودة: {case_id}"))?;
    crate::case::verify_image_matches(&record)?;
    let chain = db::verify_chain(conn)?;
    let seal = db::open_seal(conn, case_id)?;
    let reports = report_files(&reports_dir(&record));
    // A seal whose signature was deleted from the database is not an unsigned
    // one: the audit trail of the sealing tells them apart.
    let unsigned = match &seal {
        Some(s) if s.signature.is_none() && s.public_key.is_none() => {
            db::audit_case_chain_rows(conn, case_id)?
                .iter()
                .rfind(|row| matches!(row.action.as_str(), "case.sealed" | "case.restored"))
                .is_some_and(|row| row.detail.ends_with(UNSIGNED_MARK))
        }
        _ => false,
    };
    // A sealed package must carry exactly the reports the seal signed. Fail
    // here instead of producing a package that can never verify.
    if let Some(s) = &seal {
        let recorded: Vec<ReportFile> = serde_json::from_str(&s.reports)
            .map_err(|_| "قائمة تقارير الختم غير مقروءة؛ لا يمكن بناء الحزمة.".to_string())?;
        if recorded != reports {
            return Err(
                "ملفات التقارير تغيّرت بعد الختم؛ أعد فتح القضية قبل بناء الحزمة.".to_string(),
            );
        }
        if runs_sha256(conn, case_id)? != s.runs_sha256 {
            return Err(
                "سجل تشغيل الإضافات تغيّر بعد الختم؛ أعد فتح القضية قبل بناء الحزمة.".to_string(),
            );
        }
        // A package of an old or broken seal could never verify. Refuse here
        // with an actionable message instead of exporting a dead package.
        let preimage = seal_preimage(
            case_id,
            &s.sealed_utc,
            &s.chain_head,
            &s.reports,
            &record.sha256,
            &s.runs_sha256,
        );
        let sig = s
            .signature
            .as_deref()
            .and_then(|x| hex::decode(x).ok())
            .unwrap_or_default();
        let pk = s
            .public_key
            .as_deref()
            .and_then(|x| hex::decode(x).ok())
            .unwrap_or_default();
        let hash_ok = seal_hash(
            case_id,
            &s.sealed_utc,
            &s.chain_head,
            &s.reports,
            &record.sha256,
            &s.runs_sha256,
        ) == s.seal_hash;
        if !hash_ok || !(unsigned || crate::sign::verify(preimage.as_bytes(), &sig, &pk)) {
            return Err(
                "الختم الحالي لا يطابق بيانات القضية أو ليس موقّعاً بالإصدار 3؛ أعد فتح القضية ثم أعد ختمها قبل تصدير الحزمة."
                    .to_string(),
            );
        }
    }
    let created_utc = crate::timefmt::now_utc();

    // The full chain, with case ids and links, so a third party can recompute
    // every hash without this application.
    // Only this case's rows leave the database. They are re-linked from the
    // seed so a third party can verify the subchain without the global chain.
    let audit_rows = db::audit_case_chain_rows(conn, case_id)?;
    let case_chain_head = audit_rows
        .last()
        .map(|row| row.hash.clone())
        .unwrap_or_else(|| db::CHAIN_SEED.to_string());
    let case_chain_entries = audit_rows.len() as i64;
    let summary = serde_json::json!({
        "runs": count(conn, "SELECT COUNT(*) FROM plugin_runs WHERE case_id = ?1", case_id),
        "runsSha256": seal.as_ref().map(|s| &s.runs_sha256),
        "runRecords": db::runs(conn, case_id)?,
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
            "scope": "case",
            "ok": chain.ok,
            "entries": case_chain_entries,
            "head": case_chain_head,
            "brokenAt": chain.broken_at,
            "globalHead": chain.head,
            "sealedGlobalHead": seal.as_ref().map(|s| s.chain_head.clone()),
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
        "runsSha256": seal.as_ref().map(|s| &s.runs_sha256),
        "chainHead": seal.as_ref().map(|s| &s.chain_head),
        "signatureVersion": seal.as_ref().filter(|_| !unsigned).map(|_| 3u32),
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
        let bytes =
            std::fs::read(&path).map_err(|e| format!("تعذر قراءة التقرير {}: {e}", report.name))?;
        entries.push((format!("reports/{}", report.name), bytes));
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

    let mut manifest = serde_json::json!({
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
            "scope": "case",
            "ok": chain.ok,
            "entries": case_chain_entries,
            "head": case_chain_head,
            "brokenAt": chain.broken_at,
            "globalHead": chain.head,
            "sealedGlobalHead": seal.as_ref().map(|s| s.chain_head.clone()),
        },
        "sealed": seal.is_some(),
        "sealHash": seal.as_ref().map(|s| &s.seal_hash),
        "runsSha256": seal.as_ref().map(|s| &s.runs_sha256),
        "sealSignatureVersion": seal.as_ref().filter(|_| !unsigned).map(|_| 3u32),
        "sealSignature": seal.as_ref().and_then(|s| s.signature.clone()),
        "sealPublicKey": seal.as_ref().and_then(|s| s.public_key.clone()),
        "packageSignatureVersion": (!unsigned).then_some(2u32),
        "files": files,
    });
    // Sign every manifest field (case, image, chain head, file hashes, seal
    // fields) and, through those hashes, every byte in the package.
    // A package around an unsigned seal is unsigned too: signing it would read
    // as a guarantee the analyst chose not to give.
    if !unsigned {
        let signing_bytes = package_manifest_signing_bytes(&manifest)?;
        let (pkg_sig, pkg_pk) = crate::sign::sign(key_dir, &signing_bytes)
            .map_err(|e| format!("تعذر توقيع بيان الحزمة: {e}"))?;
        if let Some(obj) = manifest.as_object_mut() {
            obj.insert(
                "packageSignature".to_string(),
                serde_json::json!(hex::encode(pkg_sig)),
            );
            obj.insert(
                "packagePublicKey".to_string(),
                serde_json::json!(hex::encode(pkg_pk)),
            );
        }
    }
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
    /// The case was sealed without a signature: nothing here was altered by
    /// accident, but whoever edits the package can recompute it.
    pub unsigned: bool,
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
        unsigned: false,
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

/// The fields a seal and its manifest carry when they are signed.
const SEAL_SIGNATURE_FIELDS: [&str; 3] = ["signatureVersion", "signature", "publicKey"];
const MANIFEST_SIGNATURE_FIELDS: [&str; 6] = [
    "sealSignatureVersion",
    "sealSignature",
    "sealPublicKey",
    "packageSignatureVersion",
    "packageSignature",
    "packagePublicKey",
];

/// Marks the audit row of a seal made without a signature.
const UNSIGNED_MARK: &str = "signature=none";

/// Whether the package was sealed without a signature, as opposed to having
/// lost one: no field may hint at a signature, and the audit trail must not
/// record a signed seal. An editor who also recomputes the audit chain passes,
/// which is why an unsigned package is always reported as such.
fn declared_unsigned(
    seal: &serde_json::Value,
    manifest: &serde_json::Value,
    audit: Option<&[u8]>,
) -> bool {
    let sealed = |v: &serde_json::Value| v.get("sealed").and_then(|x| x.as_bool()) == Some(true);
    let absent = |v: &serde_json::Value, keys: &[&str]| {
        keys.iter()
            .all(|k| v.get(k).unwrap_or(&serde_json::Value::Null).is_null())
    };
    let audit_agrees = || {
        let audit = audit.and_then(|raw| serde_json::from_slice::<serde_json::Value>(raw).ok())?;
        let rows = audit.get("rows")?.as_array()?;
        // A restored case keeps its seal but starts a new trail, whose restore
        // row says how the seal was made.
        let last = rows.iter().rfind(|r| {
            matches!(
                r.get("action").and_then(|a| a.as_str()),
                Some("case.sealed" | "case.restored")
            )
        });
        Some(last.is_some_and(|r| {
            r.get("detail")
                .and_then(|d| d.as_str())
                .is_some_and(|d| d.ends_with(UNSIGNED_MARK))
        }))
    };
    sealed(seal)
        && sealed(manifest)
        && absent(seal, &SEAL_SIGNATURE_FIELDS)
        && absent(manifest, &MANIFEST_SIGNATURE_FIELDS)
        && audit_agrees() == Some(true)
}

/// Verifies the package-level Ed25519 signature over the manifest. It covers
/// every manifest field and, through the file hashes, every byte in the ZIP.
fn verify_manifest_signature(manifest: &serde_json::Value, unsigned: bool) -> (bool, String) {
    if unsigned {
        return (true, "الحزمة غير موقّعة، كما أُعلن عند ختمها.".to_string());
    }
    if manifest
        .get("packageSignatureVersion")
        .and_then(|v| v.as_u64())
        != Some(2)
    {
        return (false, "إصدار توقيع الحزمة غير مدعوم.".to_string());
    }
    let sig_hex = manifest
        .get("packageSignature")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let pk_hex = manifest
        .get("packagePublicKey")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let sig = hex::decode(sig_hex).unwrap_or_default();
    let pk = hex::decode(pk_hex).unwrap_or_default();
    let msg = match package_manifest_signing_bytes(manifest) {
        Ok(msg) => msg,
        Err(e) => return (false, e),
    };
    if crate::sign::verify(&msg, &sig, &pk) {
        (
            true,
            format!("توقيع الحزمة سليم بمفتاح {}", crate::sign::fingerprint(&pk)),
        )
    } else {
        (
            false,
            "توقيع الحزمة مفقود أو لا يطابق محتوى البيان.".to_string(),
        )
    }
}

/// Re-derives the seal hash from its parts, ties it to the chain, and requires
/// a valid Ed25519 signature over the v2 preimage (including image hash).
/// Returns `(seal_ok, signature_ok, seal_detail, signature_detail)`.
fn verify_package_seal(
    seal: &serde_json::Value,
    manifest: &serde_json::Value,
    _chain_head: &str,
    unsigned: bool,
) -> (bool, bool, String, String) {
    let sealed = seal
        .get("sealed")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if !sealed {
        if manifest
            .get("sealed")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            return (
                false,
                false,
                "seal.json يقول غير مختوم بينما البيان يقول مختوم.".to_string(),
                "التوقيع: الختم غير متسق مع البيان.".to_string(),
            );
        }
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
    let runs_sha = field("runsSha256");
    let stored = field("sealHash");
    let image_sha = manifest
        .get("image")
        .and_then(|i| i.get("sha256"))
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let expected = seal_hash(
        &case_id,
        &sealed_utc,
        &seal_head,
        &reports_json,
        image_sha,
        &runs_sha,
    );
    let mut ok = !case_id.is_empty()
        && !sealed_utc.is_empty()
        && !reports_json.is_empty()
        && !runs_sha.is_empty()
        && !stored.is_empty();
    let mut detail = if ok {
        format!("الختم {sealed_utc}")
    } else {
        "بيانات الختم ناقصة.".to_string()
    };
    if ok && expected != stored {
        ok = false;
        detail = "بصمة الختم لا تُحسب من مكوناتها؛ الختم مُعدَّل.".to_string();
    }
    // The seal binds the global chain head at sealing time. The package only
    // carries the case subchain for privacy, so compare the seal with the
    // manifest's signed record of that head.
    let sealed_global_head = manifest
        .get("auditChain")
        .and_then(|c| c.get("sealedGlobalHead"))
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    if ok && seal_head != sealed_global_head {
        ok = false;
        detail = "الختم يشير إلى رأس سلسلة غير هذا المحتوى.".to_string();
    }
    if ok {
        let declared = manifest
            .get("sealHash")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        if declared != stored {
            ok = false;
            detail = "ختم البيان يختلف عن ختم الحزمة.".to_string();
        }
    }
    if ok {
        let manifest_runs = manifest
            .get("runsSha256")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        if manifest_runs != runs_sha {
            ok = false;
            detail = "بصمة سجل التشغيل في الحزمة لا تطابق الختم.".to_string();
        }
    }
    if ok && !unsigned && seal.get("signatureVersion").and_then(|v| v.as_u64()) != Some(3) {
        ok = false;
        detail = "إصدار توقيع الختم غير مدعوم؛ أعد ختم القضية.".to_string();
    }
    // A seal must carry a valid signature unless it was declared unsigned.
    let signature = seal.get("signature").and_then(|v| v.as_str());
    let public_key = seal.get("publicKey").and_then(|v| v.as_str());
    let (signature_ok, signature_detail) = match (signature, public_key) {
        _ if unsigned => (
            true,
            "التوقيع: الختم غير موقّع؛ يكشف التعديل العارض، ولا يمنع من يعيد حساب البصمات."
                .to_string(),
        ),
        (Some(sig_hex), Some(pk_hex)) => {
            let preimage = seal_preimage(
                &case_id,
                &sealed_utc,
                &seal_head,
                &reports_json,
                image_sha,
                &runs_sha,
            );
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
        _ => (
            false,
            "التوقيع: الختم بلا توقيع صالح، ولم يُسجَّل أنه خُتم دون توقيع.".to_string(),
        ),
    };
    if !signature_ok {
        ok = false;
        detail = signature_detail.clone();
    }
    if ok {
        let manifest_sig = manifest
            .get("sealSignature")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        let manifest_pk = manifest
            .get("sealPublicKey")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        let manifest_sealed = manifest
            .get("sealed")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let manifest_version_ok = manifest
            .get("sealSignatureVersion")
            .and_then(|v| v.as_u64())
            == Some(3)
            || unsigned;
        if !manifest_sealed
            || !manifest_version_ok
            || manifest_sig != signature.unwrap_or_default()
            || manifest_pk != public_key.unwrap_or_default()
        {
            ok = false;
            detail = "بيان الحزمة لا يطابق ختمها.".to_string();
        }
    }
    (ok, signature_ok, detail, signature_detail)
}

/// Checks that the reports actually inside the ZIP are exactly the files the
/// signed seal recorded, byte for byte.
fn verify_sealed_reports(
    seal: &serde_json::Value,
    map: &std::collections::BTreeMap<String, Vec<u8>>,
) -> (bool, String) {
    let sealed = seal
        .get("sealed")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if !sealed {
        return (
            true,
            "الحزمة غير مختومة؛ لا قائمة تقارير مختومة.".to_string(),
        );
    }
    let reports_json = seal
        .get("reportsJson")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let reports: Vec<serde_json::Value> = match serde_json::from_str(reports_json) {
        Ok(v) => v,
        Err(_) => return (false, "قائمة تقارير الختم غير مقروءة.".to_string()),
    };
    if reports.is_empty() {
        return (false, "قائمة تقارير الختم فارغة.".to_string());
    }
    let mut expected = std::collections::BTreeSet::new();
    for report in &reports {
        let name = report
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        let safe = safe_relative_path(name)
            .map(|p| p.components().count() == 1)
            .unwrap_or(false);
        if !safe {
            return (false, format!("اسم تقرير غير آمن في الختم: {name}"));
        }
        if !expected.insert(name.to_string()) {
            return (false, format!("تقرير مكرر في الختم: {name}"));
        }
        let entry = format!("reports/{name}");
        let Some(bytes) = map.get(&entry) else {
            return (false, format!("التقرير الموقّع مفقود من الحزمة: {entry}"));
        };
        let size = report.get("size").and_then(|v| v.as_u64());
        let sha = report.get("sha256").and_then(|v| v.as_str());
        let matches = size == Some(bytes.len() as u64)
            && sha
                .map(|s| s.eq_ignore_ascii_case(&crate::hash::sha256_hex(bytes)))
                .unwrap_or(false);
        if !matches {
            return (false, format!("التقرير {entry} لا يطابق بصمته في الختم."));
        }
    }
    for key in map.keys().filter(|k| k.starts_with("reports/")) {
        let name = key.trim_start_matches("reports/");
        if !expected.contains(name) {
            return (false, format!("تقرير غير مدرج في الختم: {key}"));
        }
    }
    (
        true,
        format!("{} تقريراً مطابقاً لقائمة الختم.", expected.len()),
    )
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

    // 1b. The case id becomes a directory name on restore, so it must be a
    // safe single path component even when the package is unsealed.
    let case_id = map
        .get("case.json")
        .and_then(|raw| serde_json::from_slice::<serde_json::Value>(raw).ok())
        .and_then(|v| v.get("id").and_then(|x| x.as_str()).map(|s| s.to_string()));
    let case_id_ok = case_id
        .as_deref()
        .map(validate_case_id)
        .map(|r| r.is_ok())
        .unwrap_or(false);
    push_check(
        &mut checks,
        "معرّف القضية",
        case_id_ok,
        if case_id_ok {
            "معرّف القضية في case.json آمن.".to_string()
        } else {
            "case.json مفقود أو معرّف القضية غير صالح.".to_string()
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
    let seal = map
        .get("seal.json")
        .and_then(|raw| serde_json::from_slice::<serde_json::Value>(raw).ok())
        .unwrap_or(serde_json::Value::Null);
    let unsigned = declared_unsigned(
        &seal,
        &manifest,
        map.get("audit.json").map(|v| v.as_slice()),
    );
    let (package_signature_ok, package_signature_detail) =
        verify_manifest_signature(&manifest, unsigned);
    push_check(
        &mut checks,
        "توقيع الحزمة",
        package_signature_ok,
        package_signature_detail,
    );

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
    // Core parts must be present and covered by the manifest.
    let required_parts = ["case.json", "results.json", "audit.json", "seal.json"];
    let missing_core: Vec<&str> = required_parts
        .iter()
        .filter(|name| !map.contains_key(**name) || !listed_paths.contains(**name))
        .copied()
        .collect();
    push_check(
        &mut checks,
        "الأجزاء الأساسية",
        missing_core.is_empty(),
        if missing_core.is_empty() {
            "case.json وresults.json وaudit.json وseal.json حاضرة ومفهرسة.".to_string()
        } else {
            format!(
                "أجزاء أساسية مفقودة أو غير مفهرسة: {}",
                missing_core.join(", ")
            )
        },
    );

    // 5. Rebuild the audit chain link by link.
    let (chain_ok, chain_head, chain_detail) =
        verify_package_chain(map.get("audit.json").map(|v| v.as_slice()), &manifest);
    push_check(&mut checks, "سلسلة التدقيق", chain_ok, chain_detail);

    // 6. The seal must point at this chain, and its signature must hold.
    let (seal_ok, signature_ok, seal_detail, signature_detail) =
        verify_package_seal(&seal, &manifest, &chain_head, unsigned);
    push_check(&mut checks, "التوقيع", signature_ok, signature_detail);
    push_check(&mut checks, "الختم", seal_ok, seal_detail);
    let (reports_ok, reports_detail) = verify_sealed_reports(&seal, &map);
    push_check(&mut checks, "تقارير الختم", reports_ok, reports_detail);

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
        let manifest_case_id = manifest
            .get("case")
            .and_then(|c| c.get("id"))
            .and_then(|x| x.as_str())
            .unwrap_or_default();
        let same =
            case_json_id.as_deref() == Some(seal_case_id) && manifest_case_id == seal_case_id;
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
    let case_image_sha = map
        .get("case.json")
        .and_then(|raw| serde_json::from_slice::<serde_json::Value>(raw).ok())
        .and_then(|v| {
            v.get("sha256")
                .and_then(|x| x.as_str())
                .map(|s| s.to_string())
        })
        .unwrap_or_default();
    let image_hex = image_sha.len() == 64 && image_sha.bytes().all(|b| b.is_ascii_hexdigit());
    let image_same = image_hex && image_sha.eq_ignore_ascii_case(&case_image_sha);
    push_check(
        &mut checks,
        "الصورة",
        !included && image_same,
        if included {
            "البيان يدّعي أن الصورة داخل الحزمة؛ الحزم لا تنسخ الصور.".to_string()
        } else if !image_same {
            "بصمة الصورة في البيان لا تطابق بصمة الصورة في case.json.".to_string()
        } else {
            format!(
                "مُستشهد بها ببصمتها: {}…",
                &image_sha[..image_sha.len().min(16)]
            )
        },
    );

    let mut result = build_result(checks, files, missing, extra);
    result.unsigned = unsigned;
    if unsigned && result.ok {
        result.message = format!(
            "الأرشيف متماسك لكنه غير موقّع: {} ملفات مطابقة، ولا يثبت ذلك أن أحدًا لم يعدّلها ويُعِد حساب بصماتها.",
            result.files.len()
        );
    }
    Ok(result)
}

/// Case ids become directory names and are supplied by an untrusted package.
/// Keep the policy deliberately narrow: ASCII letters, digits, underscore and
/// dash only, with an explicit Windows device-name block list.
fn validate_case_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > 64 {
        return Err(format!("معرّف القضية غير صالح في الحزمة: {id}"));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(format!("معرّف القضية غير صالح في الحزمة: {id}"));
    }
    let upper = id.to_ascii_uppercase();
    const RESERVED: [&str; 22] = [
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    if RESERVED.contains(&upper.as_str()) {
        return Err(format!("معرّف القضية غير صالح في الحزمة: {id}"));
    }
    Ok(())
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

    // The case id comes from the package, so never use it as a path until it
    // passes a strict allow-list. It must not support separators, drive
    // letters, ADS, traversal or Windows device names.
    let base_id = record.id.clone();
    validate_case_id(&base_id)?;
    let sealed_package = seal_bytes
        .as_ref()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(b).ok())
        .and_then(|v| v.get("sealed").and_then(|x| x.as_bool()))
        .unwrap_or(false);
    let root = app_data_dir.join("cases");
    std::fs::create_dir_all(&root).map_err(|e| format!("تعذر إنشاء مجلد القضايا: {e}"))?;

    // Prefer the original id so a sealed package keeps its identity. If the id
    // is taken by a database row or an orphan directory, restore under a new
    // suffixed id instead of deleting anything.
    let mut new_id = base_id.clone();
    let mut suffix = 0;
    loop {
        validate_case_id(&new_id)?;
        let case_dir = root.join(&new_id);
        if db::get_case(conn, &new_id)?.is_none() && !case_dir.exists() {
            break;
        }
        if sealed_package {
            return Err("لا يمكن استعادة حزمة مختومة لأن معرّف القضية مستخدم مسبقاً.".to_string());
        }
        suffix += 1;
        new_id = if suffix == 1 {
            format!("{base_id}-restored")
        } else {
            format!("{base_id}-restored-{suffix}")
        };
        if suffix > 1000 {
            return Err("تعذر إيجاد معرّف قضية فريد للاستعادة.".to_string());
        }
    }
    let case_dir = root.join(&new_id);
    if !case_dir.starts_with(&root) {
        return Err("مسار القضية المستعادة خارج مجلد القضايا.".to_string());
    }
    // Entry names come from the package, so check every one before a single
    // byte is written. `..`, absolute paths and drive letters are refused:
    // they would put files outside this case folder.
    let mut targets: Vec<(String, PathBuf)> = Vec::with_capacity(map.len());
    for name in map.keys() {
        targets.push((name.clone(), case_dir.join(safe_relative_path(name)?)));
    }
    // The loop above only selects a path that does not exist. create_dir also
    // fails safely if another process creates it in the meantime; we never
    // delete an existing directory here.
    std::fs::create_dir(&case_dir).map_err(|e| format!("تعذر إنشاء مجلد القضية: {e}"))?;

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
                    value
                        .get("runsSha256")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default(),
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
        &format!(
            "from={} files={}{}",
            path,
            map.len() + 2,
            if verify.unsigned {
                format!(" {UNSIGNED_MARK}")
            } else {
                String::new()
            }
        ),
    );

    Ok(RestoreResult {
        case_id: new_id,
        case_dir: case_dir.to_string_lossy().to_string(),
        files: map.len() + 2,
        verified: true,
    })
}

fn checkpoint_signing_bytes(body: &AuditCheckpointBody) -> Result<Vec<u8>, String> {
    let json =
        serde_json::to_vec(body).map_err(|e| format!("تعذر ترتيب checkpoint التدقيق: {e}"))?;
    let mut out = Vec::with_capacity(CHECKPOINT_DOMAIN.len() + 1 + json.len());
    out.extend_from_slice(CHECKPOINT_DOMAIN.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(&json);
    Ok(out)
}

/// Writes a signed audit-head checkpoint under the case folder. The file is
/// independent of the database, so a rewritten chain can be compared with a
/// copy kept elsewhere (printed, emailed, or stored offline).
pub fn export_audit_checkpoint(
    conn: &Connection,
    case_id: &str,
    key_dir: &Path,
) -> Result<AuditCheckpoint, String> {
    let record =
        db::get_case(conn, case_id)?.ok_or_else(|| format!("القضية غير موجودة: {case_id}"))?;
    let chain = db::verify_chain(conn)?;
    if !chain.ok {
        return Err("سلسلة التدقيق مكسورة؛ لا يمكن إنشاء checkpoint موثوق.".to_string());
    }
    let case_rows = db::audit_case_chain_rows(conn, case_id)?;
    let case_entries = case_rows.len() as i64;
    let case_head = case_rows
        .last()
        .map(|row| row.hash.clone())
        .unwrap_or_else(|| db::CHAIN_SEED.to_string());
    let exported_utc = crate::timefmt::now_utc();
    let body = AuditCheckpointBody {
        version: 1,
        exported_utc: exported_utc.clone(),
        case_id: case_id.to_string(),
        case_entries,
        case_head: case_head.clone(),
        global_entries: chain.entries,
        global_head: chain.head.clone(),
    };
    let signing_bytes = checkpoint_signing_bytes(&body)?;
    let (sig, pk) = crate::sign::sign(key_dir, &signing_bytes)
        .map_err(|e| format!("تعذر توقيع checkpoint التدقيق: {e}"))?;
    let out_dir = PathBuf::from(&record.case_dir).join("checkpoints");
    std::fs::create_dir_all(&out_dir).map_err(|e| format!("تعذر إنشاء مجلد checkpoints: {e}"))?;
    let stamp: String = exported_utc
        .chars()
        .filter(|c| c.is_ascii_digit() || *c == 'T')
        .collect::<String>()
        .replace('T', "-");
    let path = out_dir.join(format!("audit-head-{stamp}.json"));
    let checkpoint = AuditCheckpoint {
        version: body.version,
        exported_utc: body.exported_utc,
        case_id: body.case_id,
        case_entries: body.case_entries,
        case_head: body.case_head,
        global_entries: body.global_entries,
        global_head: body.global_head,
        path: path.to_string_lossy().to_string(),
        signature: hex::encode(sig),
        public_key: hex::encode(pk),
    };
    let bytes = serde_json::to_vec_pretty(&checkpoint)
        .map_err(|e| format!("تعذر ترتيب checkpoint التدقيق: {e}"))?;
    std::fs::write(&path, bytes).map_err(|e| format!("تعذر كتابة checkpoint التدقيق: {e}"))?;
    Ok(checkpoint)
}

/// Checks a checkpoint object's Ed25519 signature and domain separation.
pub fn verify_audit_checkpoint(checkpoint: &serde_json::Value) -> bool {
    let field = |key: &str| {
        checkpoint
            .get(key)
            .and_then(|v| v.as_str())
            .unwrap_or_default()
    };
    let number = |key: &str| checkpoint.get(key).and_then(|v| v.as_i64()).unwrap_or(-1);
    if number("version") != 1 {
        return false;
    }
    let body = AuditCheckpointBody {
        version: 1,
        exported_utc: field("exportedUtc").to_string(),
        case_id: field("caseId").to_string(),
        case_entries: number("caseEntries"),
        case_head: field("caseHead").to_string(),
        global_entries: number("globalEntries"),
        global_head: field("globalHead").to_string(),
    };
    if body.exported_utc.is_empty()
        || body.case_id.is_empty()
        || body.case_head.is_empty()
        || body.global_head.is_empty()
    {
        return false;
    }
    let Ok(message) = checkpoint_signing_bytes(&body) else {
        return false;
    };
    let sig = hex::decode(field("signature")).unwrap_or_default();
    let pk = hex::decode(field("publicKey")).unwrap_or_default();
    crate::sign::verify(&message, &sig, &pk)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{insert_case, CaseRecord};

    fn temp_case(tag: &str) -> (Connection, CaseRecord) {
        let dir = std::env::temp_dir().join(format!("fs-seal-{tag}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("reports")).unwrap();
        let image = dir.join(format!("{tag}.raw"));
        std::fs::write(&image, vec![0u8; 4096]).unwrap();
        let conn = db::open(&dir.join("case.db")).unwrap();
        let record = CaseRecord {
            id: format!("FS-{tag}"),
            image_path: image.to_string_lossy().to_string(),
            image_name: format!("{tag}.raw"),
            image_size: 4096,
            sha256: crate::hash::sha256_hex(&[0u8; 4096]),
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

    fn test_key(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("fs-seal-key-{tag}"))
    }

    #[test]
    fn audit_checkpoint_is_signed_and_tamper_evident() {
        let (conn, record) = temp_case("checkpoint");
        db::audit(&conn, Some(&record.id), "note.add", "first").unwrap();
        let key = test_key("checkpoint");
        let checkpoint = export_audit_checkpoint(&conn, &record.id, &key).unwrap();
        assert_eq!(checkpoint.version, 1);
        assert_eq!(checkpoint.case_entries, 1);
        assert_eq!(checkpoint.global_entries, 1);
        assert!(!checkpoint.signature.is_empty());
        let mut value = serde_json::to_value(&checkpoint).unwrap();
        assert!(verify_audit_checkpoint(&value));
        value["globalHead"] = serde_json::json!("f".repeat(64));
        assert!(!verify_audit_checkpoint(&value));
    }

    #[test]
    fn sealing_requires_an_exported_report() {
        let (conn, _record) = temp_case("noreport");
        let key = test_key("noreport");
        let err = seal(&conn, "FS-noreport", Some(&key)).unwrap_err();
        assert!(err.contains("صدّر تقريراً"), "unexpected error: {err}");
        assert!(db::open_seal(&conn, "FS-noreport").unwrap().is_none());
    }

    #[test]
    fn a_sealed_case_freezes_changes_until_reopened_with_a_reason() {
        let (conn, record) = temp_case("freeze");
        write_report(&record, "FS-freeze-tech-1.pdf", b"%PDF-1.4 test");
        let key = test_key("freeze");
        let info = seal(&conn, &record.id, Some(&key)).unwrap();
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
        let key = test_key("tamper");
        seal(&conn, &record.id, Some(&key)).unwrap();
        write_report(&record, "FS-tamper-tech-1.json", b"{\"score\":90}");
        let state = state(&conn, &record.id).unwrap();
        assert_eq!(state.reports_match, Some(false));
    }

    #[test]
    fn the_package_carries_every_part_and_its_hash() {
        let (conn, record) = temp_case("package");
        write_report(&record, "FS-package-tech-1.pdf", b"%PDF-1.4 test");
        let key = test_key("package");
        seal(&conn, &record.id, Some(&key)).unwrap();
        let result = package(&conn, &record.id, &key).unwrap();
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
        let key = test_key("escape");
        seal(&conn, &record.id, Some(&key)).unwrap();
        let package = package(&conn, &record.id, &key).unwrap();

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
        let key = test_key("idswap");
        seal(&conn, &record.id, Some(&key)).unwrap();
        let package = package(&conn, &record.id, &key).unwrap();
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
    fn case_id_policy_rejects_paths_and_device_names() {
        for id in [
            "",
            ".",
            "..",
            "../victim",
            "..\\victim",
            "C:\\victim",
            "a/b",
            "a\\b",
            "a:b",
            "CON",
            "com1",
            "LPT9",
            "a b",
        ] {
            assert!(validate_case_id(id).is_err(), "accepted unsafe id: {id}");
        }
        let long = "x".repeat(65);
        assert!(validate_case_id(&long).is_err(), "accepted an overlong id");
        for id in ["FS-20261215-ABCD", "case_1", "a-b"] {
            assert!(validate_case_id(id).is_ok(), "rejected safe id: {id}");
        }
    }

    #[test]
    fn restore_refuses_a_traversal_case_id_without_touching_the_target() {
        let (conn, record) = temp_case("badid");
        write_report(&record, "FS-badid-tech-1.pdf", b"%PDF-1.4 test");
        db::audit(&conn, Some(&record.id), "case.created", "test").unwrap();
        let key = test_key("badid");
        let package = package(&conn, &record.id, &key).unwrap();
        assert!(!package.sealed);

        let hostile = repack(Path::new(&package.path), "badid", |map| {
            let mut case: serde_json::Value =
                serde_json::from_slice(map.get("case.json").unwrap()).unwrap();
            case["id"] = serde_json::json!("..\\victim");
            map.insert(
                "case.json".to_string(),
                serde_json::to_vec_pretty(&case).unwrap(),
            );
        });
        let check = verify_package(hostile.to_str().unwrap()).unwrap();
        assert!(
            !check.ok,
            "an unsafe case id must fail verification: {}",
            check.message
        );
        assert!(
            check.message.contains("معرّف القضية غير صالح") || check.message.contains("غير صالح"),
            "the failure must name the case id: {}",
            check.message
        );

        let fresh = std::env::temp_dir().join("fs-seal-badid-fresh");
        let _ = std::fs::remove_dir_all(&fresh);
        std::fs::create_dir_all(fresh.join("victim")).unwrap();
        std::fs::write(fresh.join("victim").join("keep.txt"), b"keep").unwrap();
        let fresh_conn = db::open(&fresh.join("case.db")).unwrap();
        let err = restore_package(&fresh_conn, hostile.to_str().unwrap(), &fresh).unwrap_err();
        assert!(
            err.contains("فشل التحقق"),
            "restore must refuse the package: {err}"
        );
        assert!(
            fresh.join("victim").join("keep.txt").exists(),
            "restore must reject before deleting anything"
        );
    }

    #[test]
    fn restore_uses_a_fresh_directory_instead_of_deleting_an_orphan() {
        let (conn, record) = temp_case("collision");
        write_report(&record, "FS-collision-tech-1.pdf", b"%PDF-1.4 test");
        db::audit(&conn, Some(&record.id), "case.created", "test").unwrap();
        let key = test_key("collision");
        let package = package(&conn, &record.id, &key).unwrap();
        let fresh = std::env::temp_dir().join("fs-seal-collision-fresh");
        let _ = std::fs::remove_dir_all(&fresh);
        let orphan = fresh.join("cases").join(&record.id);
        std::fs::create_dir_all(&orphan).unwrap();
        std::fs::write(orphan.join("keep.txt"), b"keep").unwrap();
        let fresh_conn = db::open(&fresh.join("case.db")).unwrap();

        let restored = restore_package(&fresh_conn, &package.path, &fresh).unwrap();
        assert_ne!(restored.case_id, record.id, "must avoid the orphan path");
        assert!(
            orphan.join("keep.txt").exists(),
            "an existing directory must never be deleted"
        );
        assert!(
            db::get_case(&fresh_conn, &restored.case_id)
                .unwrap()
                .is_some(),
            "the restored row must exist under the new id"
        );
    }

    #[test]
    fn a_sealed_package_is_not_renamed_to_dodge_a_collision() {
        let (conn, record) = temp_case("sealedcollision");
        write_report(&record, "FS-sealedcollision-tech-1.pdf", b"%PDF-1.4 test");
        db::audit(&conn, Some(&record.id), "case.created", "test").unwrap();
        let key = test_key("sealedcollision");
        seal(&conn, &record.id, Some(&key)).unwrap();
        let package = package(&conn, &record.id, &key).unwrap();
        assert!(package.sealed);

        let fresh = std::env::temp_dir().join("fs-seal-sealedcollision-fresh");
        let _ = std::fs::remove_dir_all(&fresh);
        let orphan = fresh.join("cases").join(&record.id);
        std::fs::create_dir_all(&orphan).unwrap();
        std::fs::write(orphan.join("keep.txt"), b"keep").unwrap();
        let fresh_conn = db::open(&fresh.join("case.db")).unwrap();

        let err = restore_package(&fresh_conn, &package.path, &fresh).unwrap_err();
        assert!(err.contains("حزمة مختومة"), "unexpected error: {err}");
        assert!(
            orphan.join("keep.txt").exists(),
            "the existing directory must survive"
        );
        assert!(
            db::get_case(&fresh_conn, &record.id).unwrap().is_none(),
            "a refused sealed restore must not register a case"
        );
    }

    #[test]
    fn the_database_refuses_writes_to_a_sealed_case() {
        let (conn, record) = temp_case("triggers");
        db::set_sealed(&conn, &record.id, Some("2026-12-15T00:00:00Z")).unwrap();

        let err = db::audit(&conn, Some(&record.id), "note.edit", "tamper").unwrap_err();
        assert!(err.contains("مختومة"), "unexpected audit error: {err}");
        let err = conn
            .execute(
                "UPDATE cases SET status = 'closed' WHERE id = ?1",
                [record.id.as_str()],
            )
            .unwrap_err();
        assert!(
            err.to_string().contains("مختومة"),
            "unexpected cases error: {err}"
        );

        // Reopening is the explicit escape hatch and must stay auditable.
        db::audit(&conn, Some(&record.id), "case.reopen", "court order").unwrap();
    }

    #[test]
    fn a_package_carries_only_its_own_audit_rows() {
        let (conn, record) = temp_case("leak");
        write_report(&record, "FS-leak-tech-1.pdf", b"%PDF-1.4 test");
        db::audit(
            &conn,
            Some("FS-SECRET-OTHER"),
            "case.created",
            "secret detail",
        )
        .unwrap();
        db::audit(&conn, Some(&record.id), "case.created", "test").unwrap();

        let key = test_key("leak");
        seal(&conn, &record.id, Some(&key)).unwrap();
        let package = package(&conn, &record.id, &key).unwrap();
        let bytes = std::fs::read(&package.path).unwrap();
        let map: std::collections::BTreeMap<String, Vec<u8>> = crate::report::zip_read(&bytes)
            .unwrap()
            .into_iter()
            .collect();
        let audit_bytes = map.get("audit.json").unwrap();
        let audit: serde_json::Value = serde_json::from_slice(audit_bytes).unwrap();
        let rows = audit.get("rows").and_then(|v| v.as_array()).unwrap();
        assert!(!rows.is_empty(), "the case must have audit rows");
        for row in rows {
            assert_eq!(
                row.get("caseId").and_then(|v| v.as_str()),
                Some(record.id.as_str()),
                "a package may only carry this case's rows"
            );
        }
        let text = String::from_utf8_lossy(audit_bytes);
        assert!(!text.contains("FS-SECRET-OTHER"));
        assert!(!text.contains("secret detail"));
        assert!(
            verify_package(&package.path).unwrap().ok,
            "the per-case package must still verify"
        );
    }

    #[test]
    fn the_in_app_check_refuses_a_broken_audit_chain() {
        let (conn, record) = temp_case("chaincheck");
        write_report(&record, "FS-chaincheck-tech-1.pdf", b"%PDF-1.4 test");
        let key = test_key("chaincheck");
        seal(&conn, &record.id, Some(&key)).unwrap();
        let package = package(&conn, &record.id, &key).unwrap();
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
    fn sealing_without_a_key_is_refused_without_touching_audit() {
        let (conn, record) = temp_case("nokey");
        write_report(&record, "FS-nokey-tech-1.pdf", b"%PDF-1.4 test");
        let err = seal(&conn, &record.id, None).unwrap_err();
        assert!(err.contains("مفتاح Analyst"), "unexpected error: {err}");
        assert!(db::open_seal(&conn, &record.id).unwrap().is_none());
        let chain = db::verify_chain(&conn).unwrap();
        assert_eq!(
            chain.entries, 0,
            "a failed seal must not append an audit row"
        );
    }

    #[test]
    fn a_seal_missing_its_claimed_signature_is_refused_by_the_checker() {
        let image_sha = "a".repeat(64);
        let case_id = "FS-UNSIGNED";
        let sealed_utc = "2026-12-15T10:00:00Z";
        let chain_head = "head";
        let reports_json = "[]";
        let runs_sha = crate::hash::sha256_hex(b"[]");
        let hash = seal_hash(
            case_id,
            sealed_utc,
            chain_head,
            reports_json,
            &image_sha,
            &runs_sha,
        );
        let manifest = serde_json::json!({
            "sealed": true,
            "sealHash": hash,
            "runsSha256": runs_sha,
            "sealSignatureVersion": 3,
            "auditChain": {"sealedGlobalHead": chain_head},
            "image": {"sha256": image_sha},
        });
        let seal = serde_json::json!({
            "sealed": true,
            "caseId": case_id,
            "sealedUtc": sealed_utc,
            "chainHead": chain_head,
            "reportsJson": reports_json,
            "runsSha256": runs_sha,
            "sealHash": hash,
            "signatureVersion": 3,
        });
        let (seal_ok, sig_ok, seal_detail, sig_detail) =
            verify_package_seal(&seal, &manifest, chain_head, false);
        assert!(!seal_ok && !sig_ok, "unsigned seal must be refused");
        assert!(
            seal_detail.contains("التوقيع") && sig_detail.contains("التوقيع"),
            "unexpected detail: {seal_detail} / {sig_detail}"
        );
    }

    #[test]
    fn a_one_byte_change_in_any_sealed_part_is_refused() {
        let (conn, record) = temp_case("byteflip");
        write_report(&record, "FS-byteflip-tech-1.pdf", b"%PDF-1.4 authentic");
        let key = test_key("byteflip");
        seal(&conn, &record.id, Some(&key)).unwrap();
        let package = package(&conn, &record.id, &key).unwrap();
        assert!(verify_package(&package.path).unwrap().ok);

        let bytes = std::fs::read(&package.path).unwrap();
        let entries = crate::report::zip_read(&bytes).unwrap();
        for (index, (name, _)) in entries.iter().enumerate() {
            if name == "audit.log" || name == "manifest.json" {
                continue;
            }
            let mut changed = entries.clone();
            changed[index].1.push(b' ');
            let hostile = std::env::temp_dir().join(format!("fs-seal-byteflip-{index}.zip"));
            std::fs::write(&hostile, crate::report::zip_store(&changed)).unwrap();
            let check = verify_package(hostile.to_str().unwrap()).unwrap();
            assert!(
                !check.ok,
                "changing {name} must fail verification: {}",
                check.message
            );
        }

        // Adding a field to the manifest must break its own signature even
        // though its file hashes still match every entry in the ZIP.
        let mut changed = entries.clone();
        let index = changed
            .iter()
            .position(|(name, _)| name == "manifest.json")
            .unwrap();
        let mut manifest: serde_json::Value = serde_json::from_slice(&changed[index].1).unwrap();
        manifest["injected"] = serde_json::json!("forged");
        changed[index].1 = serde_json::to_vec(&manifest).unwrap();
        let hostile = std::env::temp_dir().join("fs-seal-byteflip-manifest.zip");
        std::fs::write(&hostile, crate::report::zip_store(&changed)).unwrap();
        let check = verify_package(hostile.to_str().unwrap()).unwrap();
        assert!(!check.ok, "a changed manifest must fail verification");
        assert!(
            check.message.contains("توقيع الحزمة"),
            "the manifest signature must fail: {}",
            check.message
        );
    }

    #[test]
    fn forged_sealed_package_with_a_swapped_image_and_edited_parts_is_refused() {
        let (conn, record) = temp_case("forgev2");
        write_report(&record, "FS-forgev2-tech-1.pdf", b"%PDF-1.4 authentic");
        let key = test_key("forgev2");
        let _ = std::fs::remove_dir_all(&key);
        seal(&conn, &record.id, Some(&key)).unwrap();
        let package = package(&conn, &record.id, &key).unwrap();
        assert!(verify_package(&package.path).unwrap().ok);

        let forged_image = "b".repeat(64);
        let hostile = repack(Path::new(&package.path), "forgev2", |map| {
            let mut seal: serde_json::Value =
                serde_json::from_slice(map.get("seal.json").unwrap()).unwrap();
            let mut case: serde_json::Value =
                serde_json::from_slice(map.get("case.json").unwrap()).unwrap();
            let mut results: serde_json::Value =
                serde_json::from_slice(map.get("results.json").unwrap()).unwrap();
            let mut manifest: serde_json::Value =
                serde_json::from_slice(map.get("manifest.json").unwrap()).unwrap();
            let case_id = seal["caseId"].as_str().unwrap().to_string();
            let sealed_utc = seal["sealedUtc"].as_str().unwrap().to_string();
            let chain_head = seal["chainHead"].as_str().unwrap().to_string();
            let reports_json = seal["reportsJson"].as_str().unwrap().to_string();
            let runs_sha = seal["runsSha256"].as_str().unwrap().to_string();
            let hash = seal_hash(
                &case_id,
                &sealed_utc,
                &chain_head,
                &reports_json,
                &forged_image,
                &runs_sha,
            );
            // Rewrites every unsigned field and keeps the original signatures.
            case["sha256"] = serde_json::json!(forged_image);
            case["analyst"] = serde_json::json!("mallory");
            results["processes"] = serde_json::json!(999);
            seal["sealHash"] = serde_json::json!(hash);
            manifest["image"]["sha256"] = serde_json::json!(forged_image);
            manifest["sealHash"] = serde_json::json!(hash);
            map.insert(
                "case.json".to_string(),
                serde_json::to_vec_pretty(&case).unwrap(),
            );
            map.insert(
                "results.json".to_string(),
                serde_json::to_vec_pretty(&results).unwrap(),
            );
            map.insert(
                "seal.json".to_string(),
                serde_json::to_vec_pretty(&seal).unwrap(),
            );
            map.insert(
                "manifest.json".to_string(),
                serde_json::to_vec_pretty(&manifest).unwrap(),
            );
            if let Some((_, bytes)) = map
                .iter_mut()
                .find(|(name, _)| name.starts_with("reports/"))
            {
                bytes.extend_from_slice(b" forged");
            }
        });
        let check = verify_package(hostile.to_str().unwrap()).unwrap();
        assert!(!check.ok, "forged package must fail: {}", check.message);
        assert!(
            !check.signature_ok,
            "seal signature must fail: {}",
            check.message
        );
        assert!(
            check.message.contains("توقيع الحزمة"),
            "package signature must fail: {}",
            check.message
        );
        assert!(
            check.message.contains("تقارير الختم"),
            "report binding must fail: {}",
            check.message
        );
        let _ = forged_image;
    }

    #[test]
    fn the_seal_binds_the_current_runs_provenance_hash() {
        let (conn, record) = temp_case("runshash");
        write_report(&record, "FS-runshash-tech-1.pdf", b"%PDF-1.4 test");
        let before = runs_sha256(&conn, &record.id).unwrap();
        assert_eq!(before, crate::hash::sha256_hex(b"[]"));

        let prov = crate::vol::RunProvenance {
            argv: vec![
                "-r".into(),
                "jsonl".into(),
                "-f".into(),
                "image.raw".into(),
                "windows.info.Info".into(),
            ],
            engine_path: Some("C:\\tools\\vol.exe".into()),
            engine_sha256: Some("a".repeat(64)),
            engine_label: Some("external".into()),
            vol_version: Some("2.28.2".into()),
            symbols_dir: None,
            offline: false,
            parallelism: None,
            timeout_secs: Some(600),
            raw_files: vec![],
            rows_truncated: false,
            kept_rows: None,
            raw_truncated: false,
        };
        db::insert_run_provenance(
            &conn,
            &record.id,
            "windows.info.Info",
            "t0",
            "t1",
            0,
            3,
            10,
            true,
            true,
            None,
            &prov,
        )
        .unwrap();
        let after = runs_sha256(&conn, &record.id).unwrap();
        assert_ne!(before, after, "provenance must change the runs hash");

        let key = test_key("runshash");
        seal(&conn, &record.id, Some(&key)).unwrap();
        let info = state(&conn, &record.id).unwrap();
        assert_eq!(info.runs_sha256.as_deref(), Some(after.as_str()));
        let package = package(&conn, &record.id, &key).unwrap();
        assert!(verify_package(&package.path).unwrap().ok);
    }

    #[test]
    fn the_in_app_check_refuses_a_seal_with_a_bad_signature() {
        let (conn, record) = temp_case("sigcheck");
        write_report(&record, "FS-sigcheck-tech-1.pdf", b"%PDF-1.4 test");
        let key_dir = test_key("sigcheck");
        let _ = std::fs::remove_dir_all(&key_dir);
        seal(&conn, &record.id, Some(&key_dir)).unwrap();
        let package = package(&conn, &record.id, &key_dir).unwrap();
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

    /// A real unsigned package and the folder of a key nobody should create.
    fn unsigned_package(tag: &str) -> (Connection, CaseRecord, PathBuf, PackageResult) {
        let (conn, record) = temp_case(tag);
        write_report(&record, &format!("FS-{tag}-tech-1.pdf"), b"%PDF-1.4 test");
        let key = test_key(tag);
        let _ = std::fs::remove_dir_all(&key);
        let info = seal_unsigned(&conn, &record.id).unwrap();
        assert!(info.sealed && info.signature.is_none() && info.public_key.is_none());
        let built = package(&conn, &record.id, &key).unwrap();
        (conn, record, key, built)
    }

    fn edit_json(
        map: &mut std::collections::BTreeMap<String, Vec<u8>>,
        name: &str,
        edit: impl FnOnce(&mut serde_json::Value),
    ) {
        let mut value: serde_json::Value = serde_json::from_slice(&map[name]).unwrap();
        edit(&mut value);
        map.insert(name.to_string(), serde_json::to_vec_pretty(&value).unwrap());
    }

    fn strip_signatures(map: &mut std::collections::BTreeMap<String, Vec<u8>>) {
        edit_json(map, "seal.json", |s| {
            for key in ["signatureVersion", "signature", "publicKey"] {
                s[key] = serde_json::Value::Null;
            }
        });
        edit_json(map, "manifest.json", |m| {
            for key in [
                "sealSignatureVersion",
                "sealSignature",
                "sealPublicKey",
                "packageSignatureVersion",
                "packageSignature",
                "packagePublicKey",
            ] {
                m[key] = serde_json::Value::Null;
            }
        });
    }

    #[test]
    fn an_unsigned_seal_is_accepted_and_says_so_everywhere() {
        let (conn, record, key, built) = unsigned_package("unsigned");
        assert!(!key.exists(), "sealing unsigned must not create a key");
        assert!(db::ensure_open(&conn, &record.id).is_err(), "still frozen");
        let audit = db::audit_rows(&conn, &record.id).unwrap();
        let sealed = audit.iter().find(|a| a.action == "case.sealed").unwrap();
        assert!(sealed.detail.contains("signature=none"));

        let check = verify_package(&built.path).unwrap();
        assert!(check.ok && check.unsigned, "{}", check.message);
        assert!(check.message.contains("غير موقّع"), "{}", check.message);

        // It travels: restored elsewhere it is sealed, unsigned, and packable.
        let fresh = std::env::temp_dir().join("fs-seal-unsigned-fresh");
        let _ = std::fs::remove_dir_all(&fresh);
        std::fs::create_dir_all(&fresh).unwrap();
        let other = db::open(&fresh.join("case.db")).unwrap();
        let restored = restore_package(&other, &built.path, &fresh).unwrap();
        let info = state(&other, &restored.case_id).unwrap();
        assert!(info.sealed && info.signature.is_none());
        assert_eq!(info.seal_hash_matches, Some(true));
        let again = package(&other, &restored.case_id, &key).unwrap();
        assert!(verify_package(&again.path).unwrap().unsigned);
    }

    #[test]
    fn a_signed_package_is_not_reported_as_unsigned() {
        let (conn, record) = temp_case("signedflag");
        write_report(&record, "FS-signedflag-tech-1.pdf", b"%PDF-1.4 test");
        let key = test_key("signedflag");
        seal(&conn, &record.id, Some(&key)).unwrap();
        let built = package(&conn, &record.id, &key).unwrap();
        let check = verify_package(&built.path).unwrap();
        assert!(check.ok && check.signature_ok && !check.unsigned);
    }

    #[test]
    fn an_edited_unsigned_package_still_fails() {
        let (_conn, _record, _key, built) = unsigned_package("unsignededit");
        let entries = crate::report::zip_read(&std::fs::read(&built.path).unwrap()).unwrap();
        for part in ["results.json", "seal.json", "case.json", "audit.json"] {
            let mut changed = entries.clone();
            changed
                .iter_mut()
                .find(|(name, _)| name == part)
                .unwrap()
                .1
                .push(b' ');
            let check = verify_package_bytes(&crate::report::zip_store(&changed)).unwrap();
            assert!(!check.ok, "changing {part} must fail");
        }
        // `repack` recomputes the manifest, as a careful editor would. The
        // seal still binds the reports.
        let hostile = repack(Path::new(&built.path), "unsignedreport", |map| {
            let mut reports = map.iter_mut().filter(|(k, _)| k.starts_with("reports/"));
            reports.next().unwrap().1.push(b'!');
        });
        assert!(!verify_package(hostile.to_str().unwrap()).unwrap().ok);
        // What nothing binds without a signature. This is the price of an
        // unsigned seal, and why the result is never shown as plainly intact.
        let hostile = repack(Path::new(&built.path), "unsignedresults", |map| {
            map.get_mut("results.json").unwrap().push(b' ');
        });
        let check = verify_package(hostile.to_str().unwrap()).unwrap();
        assert!(check.ok && check.unsigned);
        assert!(check.message.contains("غير موقّع"));
    }

    #[test]
    fn removing_the_signatures_of_a_signed_package_is_caught() {
        let (conn, record) = temp_case("strip");
        write_report(&record, "FS-strip-tech-1.pdf", b"%PDF-1.4 test");
        let key = test_key("strip");
        seal(&conn, &record.id, Some(&key)).unwrap();
        let built = package(&conn, &record.id, &key).unwrap();

        // Everything removed: the audit trail still says it was signed.
        let hostile = repack(Path::new(&built.path), "strip-all", strip_signatures);
        let check = verify_package(hostile.to_str().unwrap()).unwrap();
        assert!(!check.ok && !check.unsigned, "{}", check.message);

        // The same after a round trip through another workspace.
        let fresh = std::env::temp_dir().join("fs-seal-strip-fresh");
        let _ = std::fs::remove_dir_all(&fresh);
        std::fs::create_dir_all(&fresh).unwrap();
        let other = db::open(&fresh.join("case.db")).unwrap();
        let restored = restore_package(&other, &built.path, &fresh).unwrap();
        let again = package(&other, &restored.case_id, &key).unwrap();
        assert!(verify_package(&again.path).unwrap().ok);
        let hostile = repack(Path::new(&again.path), "strip-restored", strip_signatures);
        assert!(!verify_package(hostile.to_str().unwrap()).unwrap().ok);

        // Only one of the two removed.
        let hostile = repack(Path::new(&built.path), "strip-package", |map| {
            edit_json(map, "manifest.json", |m| {
                for key in [
                    "packageSignatureVersion",
                    "packageSignature",
                    "packagePublicKey",
                ] {
                    m[key] = serde_json::Value::Null;
                }
            });
        });
        let check = verify_package(hostile.to_str().unwrap()).unwrap();
        assert!(!check.ok && !check.unsigned, "{}", check.message);
    }

    #[test]
    fn a_signature_deleted_from_the_database_is_not_packaged_as_unsigned() {
        let (conn, record) = temp_case("dbstrip");
        write_report(&record, "FS-dbstrip-tech-1.pdf", b"%PDF-1.4 test");
        let key = test_key("dbstrip");
        seal(&conn, &record.id, Some(&key)).unwrap();
        conn.execute(
            "UPDATE case_seals SET signature = NULL, public_key = NULL",
            [],
        )
        .unwrap();
        assert!(package(&conn, &record.id, &key).is_err());
    }
}
