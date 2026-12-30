//! Independent verifier for a VEXORA case package.
//!
//! It reads only the ZIP an analyst was given: no database, no engine, no
//! network. It recomputes every SHA-256 in the manifest, rebuilds the audit
//! hash chain link by link, and re-derives the seal hash. Exit code 0 means
//! every check passed; 1 means the package does not hold together; 2 means the
//! file could not be read at all.

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::process::ExitCode;

/// The all-zero first link, identical to the one the application uses.
const CHAIN_SEED: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// One link of the trail: `SHA-256(prev \n id \n utc \n case \n action \n detail)`.
fn audit_hash(prev: &str, id: i64, utc: &str, case_id: &str, action: &str, detail: &str) -> String {
    sha256_hex(format!("{prev}\n{id}\n{utc}\n{case_id}\n{action}\n{detail}").as_bytes())
}

/// Domain separators mirrored from the application's seal module.
const SEAL_HASH_DOMAIN: &str = "VEXORA-SEAL-HASH-V3";
const SEAL_DOMAIN: &str = "VEXORA-SEAL-V3";
const PACKAGE_DOMAIN: &str = "VEXORA-PACKAGE-V2";

/// The seal hash binds the case, the moment, the chain head, the image
/// fingerprint and the exact report list string the application stored.
fn seal_hash(
    case_id: &str,
    sealed_utc: &str,
    chain_head: &str,
    reports: &str,
    image_sha256: &str,
    runs_sha256: &str,
) -> String {
    sha256_hex(
        format!(
            "{SEAL_HASH_DOMAIN}\n{case_id}\n{sealed_utc}\n{chain_head}\n{reports}\n{image_sha256}\n{runs_sha256}"
        )
        .as_bytes(),
    )
}

/// The signed seal preimage; the image fingerprint is inside the signature.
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

/// Canonical bytes covered by the package signature: the manifest without
/// the signature fields, prefixed with its domain.
fn package_manifest_signing_bytes(manifest: &Value) -> Result<Vec<u8>, String> {
    let mut unsigned = manifest.clone();
    if let Some(obj) = unsigned.as_object_mut() {
        obj.remove("packageSignature");
        obj.remove("packagePublicKey");
    }
    let body = serde_json::to_vec(&unsigned).map_err(|e| format!("تعذر قراءة البيان: {e}"))?;
    let mut out = Vec::with_capacity(PACKAGE_DOMAIN.len() + 1 + body.len());
    out.extend_from_slice(PACKAGE_DOMAIN.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(&body);
    Ok(out)
}

/// Checks an Ed25519 signature whose bytes are hex-encoded; returns the raw
/// public key on success.
fn verify_ed25519(message: &[u8], sig_hex: &str, pk_hex: &str) -> Option<Vec<u8>> {
    let sig_bytes = hex::decode(sig_hex).ok()?;
    let pk_bytes = hex::decode(pk_hex).ok()?;
    if sig_bytes.len() != 64 || pk_bytes.len() != 32 {
        return None;
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_bytes);
    let mut pk_arr = [0u8; 32];
    pk_arr.copy_from_slice(&pk_bytes);
    let vk = VerifyingKey::from_bytes(&pk_arr).ok()?;
    let signature = Signature::from_bytes(&sig_arr);
    vk.verify(message, &signature).ok()?;
    Some(pk_bytes)
}

fn signature_fingerprint(pk_bytes: &[u8]) -> String {
    sha256_hex(pk_bytes)[..16].to_string()
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for byte in data {
        crc ^= *byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

struct Entry {
    name: String,
    data: Vec<u8>,
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

/// Reads stored (uncompressed) entries and checks each one's CRC, so a damaged
/// file is reported as damage rather than as a hash mismatch.
fn read_zip(bytes: &[u8]) -> Result<Vec<Entry>, String> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at + 30 <= bytes.len() {
        if &bytes[at..at + 4] != b"PK\x03\x04" {
            break;
        }
        let method = u16_at(bytes, at + 8);
        let crc = u32_at(bytes, at + 14);
        let compressed = u32_at(bytes, at + 18) as usize;
        let name_len = u16_at(bytes, at + 26) as usize;
        let extra_len = u16_at(bytes, at + 28) as usize;
        let name_at = at + 30;
        if name_at + name_len > bytes.len() {
            return Err("رأس ملف داخل الحزمة مبتور.".to_string());
        }
        let name = String::from_utf8_lossy(&bytes[name_at..name_at + name_len]).to_string();
        let data_at = name_at + name_len + extra_len;
        let data_end = data_at.saturating_add(compressed);
        if data_end > bytes.len() {
            return Err(format!("بيانات الملف {name} مبتورة."));
        }
        if method != 0 {
            return Err(format!(
                "الملف {name} مضغوط بطريقة {method}؛ المدقق يقرأ الحزم غير المضغوطة فقط."
            ));
        }
        let data = bytes[data_at..data_end].to_vec();
        if crc32(&data) != crc {
            return Err(format!("تلف بيانات الملف {name} (CRC غير مطابق)."));
        }
        out.push(Entry { name, data });
        at = data_end;
    }
    if out.is_empty() {
        return Err("لا يحتوي الملف على أي مدخل ZIP صالح.".to_string());
    }
    Ok(out)
}

fn text(value: &Value, key: &str) -> Option<String> {
    value
        .get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
}

fn num(value: &Value, key: &str) -> Option<i64> {
    value.get(key).and_then(|v| v.as_i64())
}

/// Mirrors validate_case_id in the app: a package's case id becomes a
/// directory name on restore, so it must be one safe path component.
fn valid_case_id(id: &str) -> bool {
    if id.is_empty() || id.len() > 64 {
        return false;
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return false;
    }
    let upper = id.to_ascii_uppercase();
    const RESERVED: [&str; 22] = [
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    !RESERVED.contains(&upper.as_str())
}

#[derive(Default)]
struct Report {
    checks: Vec<(String, bool, String)>,
    failures: Vec<String>,
    /// Sealed, and declared to carry no signature.
    unsigned: bool,
}

impl Report {
    fn record(&mut self, name: &str, ok: bool, detail: String) {
        if !ok {
            self.failures.push(format!("{name}: {detail}"));
        }
        self.checks.push((name.to_string(), ok, detail));
    }

    fn ok(&self) -> bool {
        self.failures.is_empty()
    }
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
fn declared_unsigned(seal: &Value, manifest: &Value, audit: Option<&[u8]>) -> bool {
    let sealed = |v: &Value| v.get("sealed").and_then(|x| x.as_bool()) == Some(true);
    let absent = |v: &Value, keys: &[&str]| {
        keys.iter()
            .all(|k| v.get(k).unwrap_or(&Value::Null).is_null())
    };
    let audit_agrees = || {
        let audit = audit.and_then(|raw| serde_json::from_slice::<Value>(raw).ok())?;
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

fn verify_manifest_signature(manifest: &Value, unsigned: bool) -> (bool, String) {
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
    let sig = text(manifest, "packageSignature").unwrap_or_default();
    let pk = text(manifest, "packagePublicKey").unwrap_or_default();
    let msg = match package_manifest_signing_bytes(manifest) {
        Ok(msg) => msg,
        Err(e) => return (false, e),
    };
    match verify_ed25519(&msg, &sig, &pk) {
        Some(pk_bytes) => (
            true,
            format!(
                "توقيع الحزمة سليم بمفتاح {}",
                signature_fingerprint(&pk_bytes)
            ),
        ),
        None => (
            false,
            "توقيع الحزمة مفقود أو لا يطابق محتوى البيان.".to_string(),
        ),
    }
}

fn safe_report_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 255 || name.trim() != name {
        return false;
    }
    if name.contains(['/', '\\', ':', '\0']) || name.trim_end_matches([' ', '.']) != name {
        return false;
    }
    let stem = name.split('.').next().unwrap_or_default().trim_end();
    let upper = stem.to_ascii_uppercase();
    if matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL") {
        return false;
    }
    !(upper.starts_with("COM") || upper.starts_with("LPT"))
        || upper.len() != 4
        || !matches!(upper.as_bytes()[3], b'1'..=b'9')
}

fn verify_sealed_reports(
    seal: &Value,
    by_name: &std::collections::BTreeMap<&str, &[u8]>,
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
    let reports_json = text(seal, "reportsJson").unwrap_or_default();
    let reports: Vec<Value> = match serde_json::from_str(&reports_json) {
        Ok(v) => v,
        Err(_) => return (false, "قائمة تقارير الختم غير مقروءة.".to_string()),
    };
    if reports.is_empty() {
        return (false, "قائمة تقارير الختم فارغة.".to_string());
    }
    let mut expected = std::collections::BTreeSet::new();
    for report in &reports {
        let name = text(report, "name").unwrap_or_default();
        if !safe_report_name(&name) {
            return (false, format!("اسم تقرير غير آمن في الختم: {name}"));
        }
        if !expected.insert(name.clone()) {
            return (false, format!("تقرير مكرر في الختم: {name}"));
        }
        let entry = format!("reports/{name}");
        let Some(bytes) = by_name.get(entry.as_str()) else {
            return (false, format!("التقرير الموقّع مفقود من الحزمة: {entry}"));
        };
        let size = report.get("size").and_then(|v| v.as_u64());
        let sha = text(report, "sha256").unwrap_or_default();
        if size != Some(bytes.len() as u64) || !sha.eq_ignore_ascii_case(&sha256_hex(bytes)) {
            return (false, format!("التقرير {entry} لا يطابق بصمته في الختم."));
        }
    }
    for key in by_name.keys().filter(|k| k.starts_with("reports/")) {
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

fn verify(bytes: &[u8]) -> Report {
    let mut report = Report::default();

    let entries = match read_zip(bytes) {
        Ok(entries) => {
            report.record("الحزمة", true, format!("{} ملفاً", entries.len()));
            entries
        }
        Err(err) => {
            report.record("الحزمة", false, err);
            return report;
        }
    };
    let by_name: std::collections::BTreeMap<&str, &[u8]> = entries
        .iter()
        .map(|e| (e.name.as_str(), e.data.as_slice()))
        .collect();

    let Some(manifest_bytes) = by_name.get("manifest.json") else {
        report.record("البيان", false, "manifest.json غير موجود.".to_string());
        return report;
    };
    let manifest: Value = match serde_json::from_slice(manifest_bytes) {
        Ok(value) => value,
        Err(err) => {
            report.record("البيان", false, format!("بيان غير مقروء: {err}"));
            return report;
        }
    };
    let tool = text(&manifest, "tool").unwrap_or_else(|| "غير معروف".to_string());
    report.record("البيان", true, tool);
    let seal = by_name
        .get("seal.json")
        .and_then(|raw| serde_json::from_slice::<Value>(raw).ok())
        .unwrap_or(Value::Null);
    let unsigned = declared_unsigned(&seal, &manifest, by_name.get("audit.json").copied());
    report.unsigned = unsigned;
    let (package_sig_ok, package_sig_detail) = verify_manifest_signature(&manifest, unsigned);
    report.record("توقيع الحزمة", package_sig_ok, package_sig_detail);

    // The case id is used as a directory name on restore, so refuse unsafe
    // ids even when the package is unsealed.
    let case_id = by_name
        .get("case.json")
        .and_then(|raw| serde_json::from_slice::<Value>(raw).ok())
        .and_then(|v| text(&v, "id"));
    let case_id_ok = case_id.as_deref().map(valid_case_id).unwrap_or(false);
    report.record(
        "معرّف القضية",
        case_id_ok,
        if case_id_ok {
            "معرّف القضية في case.json آمن.".to_string()
        } else {
            "case.json مفقود أو معرّف القضية غير صالح.".to_string()
        },
    );

    // 1. Every listed file must be present, byte-for-byte as listed.
    let files = manifest
        .get("files")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let mut listed: Vec<String> = Vec::new();
    let mut hash_ok = true;
    let mut detail = format!("{} ملفاً مدرجاً", files.len());
    for file in &files {
        let path = text(file, "path").unwrap_or_default();
        let size = num(file, "size").unwrap_or(-1);
        let expected = text(file, "sha256").unwrap_or_default();
        listed.push(path.clone());
        match by_name.get(path.as_str()) {
            Some(data) => {
                let actual = sha256_hex(data);
                if actual != expected || data.len() as i64 != size {
                    hash_ok = false;
                    detail = format!("الملف {path} لا يطابق بصمته في البيان.");
                    break;
                }
            }
            None => {
                hash_ok = false;
                detail = format!("الملف {path} مذكور في البيان وغير موجود.");
                break;
            }
        }
    }
    if files.is_empty() {
        hash_ok = false;
        detail = "البيان لا يذكر أي ملف.".to_string();
    }
    report.record("بصمات الملفات", hash_ok, detail);

    // 2. A package must not carry extra parts that the manifest never covered.
    let mut extra: Vec<&str> = entries
        .iter()
        .map(|e| e.name.as_str())
        .filter(|name| *name != "manifest.json" && !listed.iter().any(|p| p == name))
        .collect();
    extra.sort_unstable();
    report.record(
        "لا أجزاء غير مدرجة",
        extra.is_empty(),
        if extra.is_empty() {
            "كل ملف داخل الحزمة مذكور ببصمته.".to_string()
        } else {
            format!("ملفات بلا بصمة في البيان: {}", extra.join(", "))
        },
    );
    let required_parts = ["case.json", "results.json", "audit.json", "seal.json"];
    let missing_core: Vec<&str> = required_parts
        .iter()
        .filter(|name| {
            !by_name.contains_key(**name) || !listed.iter().any(|p| p.as_str() == **name)
        })
        .copied()
        .collect();
    report.record(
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

    // 3. Rebuild the audit chain from its rows.
    let chain = manifest.get("auditChain").cloned().unwrap_or(Value::Null);
    let declared_head = text(&chain, "head").unwrap_or_default();
    let declared_entries = num(&chain, "entries").unwrap_or(-1);
    let declared_ok = chain.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);

    let (chain_ok, chain_head, chain_entries, chain_detail) = match by_name.get("audit.json") {
        Some(raw) => match serde_json::from_slice::<Value>(raw) {
            Ok(audit) => {
                let rows = audit
                    .get("rows")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                let mut prev = CHAIN_SEED.to_string();
                let mut ok = true;
                let mut detail = format!("{} رابطاً", rows.len());
                for row in &rows {
                    let id = num(row, "id").unwrap_or(0);
                    let case_id = text(row, "caseId").unwrap_or_default();
                    let utc = text(row, "utc").unwrap_or_default();
                    let action = text(row, "action").unwrap_or_default();
                    let entry_detail = text(row, "detail").unwrap_or_default();
                    let prev_hash = text(row, "prevHash").unwrap_or_default();
                    let hash = text(row, "hash").unwrap_or_default();
                    let expect = audit_hash(&prev, id, &utc, &case_id, &action, &entry_detail);
                    if prev_hash != prev || hash != expect {
                        ok = false;
                        detail = format!("السطر {id} لا يطابق رابطه؛ السلسلة مكسورة.");
                        break;
                    }
                    prev = hash;
                }
                if ok && rows.is_empty() {
                    ok = false;
                    detail = "لا صفوف تدقيق في الحزمة.".to_string();
                }
                if ok {
                    let head = prev.clone();
                    if head != declared_head {
                        ok = false;
                        detail = "رأس السلسلة في البيان لا يطابق السلسلة المحسوبة.".to_string();
                    } else if declared_entries != rows.len() as i64 {
                        ok = false;
                        detail = "عدد الروابط في البيان لا يطابق السلسلة.".to_string();
                    } else if !declared_ok {
                        ok = false;
                        detail = "البيان نفسه يعلن أن السلسلة كانت مكسورة عند التصدير.".to_string();
                    }
                    (ok, head, rows.len() as i64, detail)
                } else {
                    (false, prev, rows.len() as i64, detail)
                }
            }
            Err(err) => (
                false,
                String::new(),
                0,
                format!("audit.json غير مقروء: {err}"),
            ),
        },
        None => (false, String::new(), 0, "audit.json غير موجود.".to_string()),
    };
    report.record("سلسلة التدقيق", chain_ok, chain_detail);

    // 4. The seal must point at this chain and at these reports.
    let sealed = seal
        .get("sealed")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if sealed {
        let case_id = text(&seal, "caseId").unwrap_or_default();
        let sealed_utc = text(&seal, "sealedUtc").unwrap_or_default();
        let seal_head = text(&seal, "chainHead").unwrap_or_default();
        let reports_json = text(&seal, "reportsJson").unwrap_or_default();
        let runs_sha = text(&seal, "runsSha256").unwrap_or_default();
        let stored = text(&seal, "sealHash").unwrap_or_default();
        let image_sha = manifest
            .get("image")
            .and_then(|i| i.get("sha256"))
            .and_then(|s| s.as_str())
            .unwrap_or_default()
            .to_string();
        let expect = seal_hash(
            &case_id,
            &sealed_utc,
            &seal_head,
            &reports_json,
            &image_sha,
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
        if ok && expect != stored {
            ok = false;
            detail = "بصمة الختم لا تُحسب من مكوناتها؛ الختم مُعدَّل.".to_string();
        }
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
            let declared = text(&manifest, "sealHash").unwrap_or_default();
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
                detail = "manifest runs hash differs from seal".to_string();
            }
        }
        if ok && !unsigned && seal.get("signatureVersion").and_then(|v| v.as_u64()) != Some(3) {
            ok = false;
            detail = "إصدار توقيع الختم غير مدعوم؛ أعد ختم القضية.".to_string();
        }
        // A seal must carry a valid signature unless it was declared unsigned.
        let signature = text(&seal, "signature");
        let public_key = text(&seal, "publicKey");
        let (sig_ok, sig_detail) = match (signature.as_deref(), public_key.as_deref()) {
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
                    &image_sha,
                    &runs_sha,
                );
                match verify_ed25519(preimage.as_bytes(), sig_hex, pk_hex) {
                    Some(pk_bytes) => (
                        true,
                        format!("التوقيع: سليم بمفتاح {}", signature_fingerprint(&pk_bytes)),
                    ),
                    None => (
                        false,
                        "التوقيع: لا يطابق (الختم مُعدَّل أو مفتاح خاطئ).".to_string(),
                    ),
                }
            }
            _ => (
                false,
                "التوقيع: الختم بلا توقيع صالح، ولم يُسجَّل أنه خُتم دون توقيع.".to_string(),
            ),
        };
        if !sig_ok {
            ok = false;
            detail = sig_detail.clone();
        }
        if ok {
            let manifest_sig = text(&manifest, "sealSignature").unwrap_or_default();
            let manifest_pk = text(&manifest, "sealPublicKey").unwrap_or_default();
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
                || manifest_sig != signature.clone().unwrap_or_default()
                || manifest_pk != public_key.clone().unwrap_or_default()
            {
                ok = false;
                detail = "بيان الحزمة لا يطابق ختمها.".to_string();
            }
        }
        // The seal names the case it froze; case.json and the manifest must
        // both carry that case.
        let case_json_id = by_name
            .get("case.json")
            .and_then(|raw| serde_json::from_slice::<Value>(raw).ok())
            .and_then(|v| text(&v, "id"));
        let manifest_case_id = manifest
            .get("case")
            .and_then(|c| c.get("id"))
            .and_then(|v| v.as_str());
        let identity_ok = case_json_id.as_deref() == Some(case_id.as_str())
            && manifest_case_id == Some(case_id.as_str());
        report.record(
            "القضية",
            identity_ok,
            if identity_ok {
                format!("معرّف القضية {case_id}")
            } else {
                "معرّف case.json لا يطابق معرّف الختم.".to_string()
            },
        );
        report.record("التوقيع", sig_ok, sig_detail);
        report.record("الختم", ok, detail);
    } else {
        if manifest
            .get("sealed")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            report.record(
                "الختم",
                false,
                "seal.json يقول غير مختوم بينما البيان يقول مختوم.".to_string(),
            );
            report.record(
                "التوقيع",
                false,
                "التوقيع: الختم غير متسق مع البيان.".to_string(),
            );
        } else {
            report.record(
                "الختم",
                true,
                "الحزمة غير مختومة؛ لم يُصدَّر تقرير نهائي عند بنائها.".to_string(),
            );
        }
        let _ = chain_entries;
        let _ = chain_head;
    }
    let (reports_ok, reports_detail) = verify_sealed_reports(&seal, &by_name);
    report.record("تقارير الختم", reports_ok, reports_detail);

    // 5. The image is cited, never copied.
    let included = manifest
        .get("image")
        .and_then(|v| v.get("included"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let image_sha = manifest
        .get("image")
        .and_then(|v| v.get("sha256"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let case_image_sha = by_name
        .get("case.json")
        .and_then(|raw| serde_json::from_slice::<Value>(raw).ok())
        .and_then(|v| text(&v, "sha256"))
        .unwrap_or_default();
    let image_hex = image_sha.len() == 64 && image_sha.bytes().all(|b| b.is_ascii_hexdigit());
    let image_same = image_hex && image_sha.eq_ignore_ascii_case(&case_image_sha);
    report.record(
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

    report
}

fn usage() {
    println!(
        "vexora-verify — مدقق مستقل لحزم VEXORA\n\
         \n\
         الاستخدام:\n  vexora-verify <package.zip> [--json]\n\
         \n\
         يفحص بلا قاعدة بيانات ولا محرك ولا شبكة: بصمات كل جزء في البيان،\n\
         سلسلة التدقيق رابطاً رابطاً، وبصمة الختم من مكوناتها.\n\
         \n\
         رموز الخروج: 0 سليمة (ويُذكر إن كانت غير موقّعة) · 1 لا تصمد · 2 تعذّرت القراءة."
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        usage();
        return ExitCode::from(if args.is_empty() { 2 } else { 0 });
    }
    let json = args.iter().any(|a| a == "--json");
    let path = &args[0];

    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) => {
            eprintln!("تعذّر قراءة {path}: {err}");
            return ExitCode::from(2);
        }
    };
    let report = verify(&bytes);

    if json {
        let checks: Vec<Value> = report
            .checks
            .iter()
            .map(
                |(name, ok, detail)| serde_json::json!({"check": name, "ok": ok, "detail": detail}),
            )
            .collect();
        let out = serde_json::json!({
            "file": path,
            "ok": report.ok(),
            "unsigned": report.unsigned,
            "sha256": sha256_hex(&bytes),
            "checks": checks,
        });
        println!("{out}");
    } else {
        println!("حزمة: {path}");
        println!("بصمة الملف: {}", sha256_hex(&bytes));
        for (name, ok, detail) in &report.checks {
            let mark = match ok {
                false => "✘",
                true if report.unsigned && name.contains("توقيع") => "⚠",
                true => "✔",
            };
            println!("{mark} {name}: {detail}");
        }
        if report.ok() && report.unsigned {
            println!("\nالنتيجة: الحزمة متماسكة لكنها غير موقّعة؛ لا يثبت ذلك أن أحدًا لم يعدّلها ويُعِد حساب بصماتها.");
        } else if report.ok() {
            println!("\nالنتيجة: الحزمة سليمة؛ كل بصمة تُحسب وكل رابط يتصل.");
        } else {
            println!(
                "\nالنتيجة: الحزمة لا تصمد — {} ملاحظة.",
                report.failures.len()
            );
            for failure in &report.failures {
                println!("  • {failure}");
            }
        }
    }

    ExitCode::from(if report.ok() { 0 } else { 1 })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zip_store(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        let mut central: Vec<u8> = Vec::new();
        for (name, data) in entries {
            let offset = out.len() as u32;
            let crc = crc32(data);
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0x0800u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0x0021u16.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(data);

            central.extend_from_slice(b"PK\x01\x02");
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&0x0800u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0x0021u16.to_le_bytes());
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let dir_at = out.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&dir_at.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    struct Fixture {
        rows: Vec<Value>,
        head: String,
    }

    fn chain_with(sealed_detail: &str) -> Fixture {
        let mut prev = CHAIN_SEED.to_string();
        let mut rows = Vec::new();
        for (id, action, detail) in [
            (1i64, "case.created", "sha256=aa"),
            (2, "plugin.run", "windows.info.Info"),
            (3, "case.sealed", sealed_detail),
        ] {
            let hash = audit_hash(&prev, id, "2026-12-03T10:00:00Z", "FS-TEST", action, detail);
            rows.push(serde_json::json!({
                "id": id,
                "caseId": "FS-TEST",
                "utc": "2026-12-03T10:00:00Z",
                "action": action,
                "detail": detail,
                "prevHash": prev,
                "hash": hash,
            }));
            prev = hash;
        }
        Fixture { rows, head: prev }
    }

    use ed25519_dalek::{Signer, SigningKey};

    fn signing_key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn hex_of(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Signing {
        Full,
        /// Claims a signature it does not carry.
        SealMissing,
        /// Declares no signature, as an unsigned seal does.
        None,
    }

    fn build(sealed: bool, report: &[u8]) -> Vec<u8> {
        build_package(sealed, report, "FS-TEST", Signing::Full)
    }

    /// Same package, but `case.json` carries a different id than the seal.
    fn build_with_case_id(sealed: bool, report: &[u8], case_id: &str) -> Vec<u8> {
        build_package(sealed, report, case_id, Signing::Full)
    }

    /// Builds a complete package, signed as `signing_mode` says.
    fn build_package(sealed: bool, report: &[u8], case_id: &str, signing_mode: Signing) -> Vec<u8> {
        let chain = chain_with(if signing_mode == Signing::None {
            "reports=1 signature=none"
        } else {
            "reports=1"
        });
        let signing = signing_key();
        let pk_hex = hex_of(&signing.verifying_key().to_bytes());
        let sealed_utc = "2026-12-03T10:05:00Z";
        let image_sha = "a".repeat(64);
        let report_name = "FS-TEST-tech-1.pdf";
        let reports_json = serde_json::json!([{
            "name": report_name,
            "size": report.len(),
            "sha256": sha256_hex(report),
        }])
        .to_string();
        let runs_sha = sha256_hex(b"test-runs");
        let seal_hash_value = seal_hash(
            "FS-TEST",
            sealed_utc,
            &chain.head,
            &reports_json,
            &image_sha,
            &runs_sha,
        );
        let (seal_sig, seal_pk) = if sealed && signing_mode == Signing::Full {
            let preimage = seal_preimage(
                "FS-TEST",
                sealed_utc,
                &chain.head,
                &reports_json,
                &image_sha,
                &runs_sha,
            );
            (
                Some(hex_of(&signing.sign(preimage.as_bytes()).to_bytes())),
                Some(pk_hex.clone()),
            )
        } else {
            (None, None)
        };
        let audit = serde_json::json!({
            "chain": {"ok": true, "entries": 3, "head": chain.head, "brokenAt": null},
            "rows": chain.rows,
        })
        .to_string();
        let seal = serde_json::json!({
            "sealed": sealed,
            "caseId": "FS-TEST",
            "sealedUtc": sealed_utc,
            "sealHash": seal_hash_value,
            "runsSha256": runs_sha,
            "chainHead": chain.head,
            "signatureVersion": if sealed && signing_mode != Signing::None { Some(3u32) } else { None },
            "signature": seal_sig,
            "publicKey": seal_pk,
            "reportsJson": reports_json,
        })
        .to_string();
        let case = serde_json::json!({
            "id": case_id,
            "sha256": image_sha,
            "sealedUtc": if sealed { Some(sealed_utc) } else { None },
        })
        .to_string();
        let results = serde_json::json!({"runs": 1, "processes": 0}).to_string();
        let mut entries: Vec<(String, Vec<u8>)> = vec![
            ("case.json".to_string(), case.into_bytes()),
            ("results.json".to_string(), results.into_bytes()),
            ("audit.json".to_string(), audit.into_bytes()),
            ("seal.json".to_string(), seal.into_bytes()),
            (format!("reports/{report_name}"), report.to_vec()),
        ];
        let files: Vec<Value> = entries
            .iter()
            .map(|(name, data)| {
                serde_json::json!({
                    "path": name,
                    "size": data.len(),
                    "sha256": sha256_hex(data),
                })
            })
            .collect();
        let mut manifest = serde_json::json!({
            "tool": "VEXORA 2.1.1 — FORENSIC INTELLIGENCE STUDIO",
            "createdUtc": "2026-12-03T10:06:00Z",
            "case": {"id": "FS-TEST"},
            "image": {"included": false, "sha256": image_sha},
            "auditChain": {"ok": true, "entries": 3, "head": chain.head, "brokenAt": null, "sealedGlobalHead": if sealed { Some(chain.head.clone()) } else { None }},
            "sealed": sealed,
            "sealHash": seal_hash_value,
            "runsSha256": runs_sha,
            "sealSignatureVersion": if sealed && signing_mode != Signing::None { Some(3u32) } else { None },
            "sealSignature": seal_sig,
            "sealPublicKey": seal_pk,
            "packageSignatureVersion": if signing_mode == Signing::None { None } else { Some(2u32) },
            "files": files,
        });
        if signing_mode != Signing::None {
            let msg = package_manifest_signing_bytes(&manifest).unwrap();
            manifest["packageSignature"] =
                serde_json::json!(hex_of(&signing.sign(&msg).to_bytes()));
            manifest["packagePublicKey"] = serde_json::json!(pk_hex);
        }
        entries.push((
            "manifest.json".to_string(),
            manifest.to_string().into_bytes(),
        ));
        zip_store(&entries)
    }

    #[test]
    fn a_well_formed_package_verifies() {
        let bytes = build(true, b"%PDF-1.4");
        let report = verify(&bytes);
        assert!(report.ok(), "failures: {:?}", report.failures);
        assert_eq!(report.checks.len(), 13);
    }

    #[test]
    fn a_seal_declared_unsigned_is_accepted_and_reported() {
        let report = verify(&build_package(true, b"%PDF-1.4", "FS-TEST", Signing::None));
        assert!(report.ok(), "failures: {:?}", report.failures);
        assert!(report.unsigned);
        assert!(!verify(&build(true, b"%PDF-1.4")).unsigned);
    }

    #[test]
    fn stripped_signatures_do_not_pass_as_unsigned() {
        let clean = build(true, b"%PDF-1.4");
        let mut entries: Vec<(String, Vec<u8>)> = read_zip(&clean)
            .unwrap()
            .into_iter()
            .map(|e| (e.name, e.data))
            .collect();
        let edit = |entries: &mut Vec<(String, Vec<u8>)>, name: &str, f: &dyn Fn(&mut Value)| {
            let part = entries.iter_mut().find(|(n, _)| n == name).unwrap();
            let mut value: Value = serde_json::from_slice(&part.1).unwrap();
            f(&mut value);
            part.1 = value.to_string().into_bytes();
        };
        edit(&mut entries, "seal.json", &|s| {
            for key in ["signatureVersion", "signature", "publicKey"] {
                s[key] = Value::Null;
            }
        });
        let seal = entries
            .iter()
            .find(|(n, _)| n == "seal.json")
            .unwrap()
            .1
            .clone();
        edit(&mut entries, "manifest.json", &|m| {
            for key in [
                "sealSignatureVersion",
                "sealSignature",
                "sealPublicKey",
                "packageSignatureVersion",
                "packageSignature",
                "packagePublicKey",
            ] {
                m[key] = Value::Null;
            }
            for file in m["files"].as_array_mut().unwrap() {
                if file["path"] == "seal.json" {
                    file["size"] = serde_json::json!(seal.len());
                    file["sha256"] = serde_json::json!(sha256_hex(&seal));
                }
            }
        });
        let report = verify(&zip_store(&entries));
        assert!(!report.ok() && !report.unsigned);
    }

    #[test]
    fn a_seal_missing_its_claimed_signature_is_refused() {
        let report = verify(&build_package(
            true,
            b"%PDF-1.4",
            "FS-TEST",
            Signing::SealMissing,
        ));
        assert!(!report.ok());
        assert!(
            report.failures.iter().any(|f| f.contains("التوقيع")),
            "failures: {:?}",
            report.failures
        );
    }

    #[test]
    fn a_case_edit_with_a_refreshed_manifest_hash_breaks_the_package_signature() {
        let clean = build(true, b"%PDF-1.4");
        let entries_clean = read_zip(&clean).unwrap();
        let mut map: std::collections::BTreeMap<String, Vec<u8>> = entries_clean
            .into_iter()
            .map(|e| (e.name, e.data))
            .collect();
        let mut case: Value = serde_json::from_slice(map.get("case.json").unwrap()).unwrap();
        case["analyst"] = serde_json::json!("mallory");
        let case_bytes = serde_json::to_vec(&case).unwrap();
        map.insert("case.json".to_string(), case_bytes.clone());
        let mut manifest: Value =
            serde_json::from_slice(map.get("manifest.json").unwrap()).unwrap();
        for file in manifest.get_mut("files").unwrap().as_array_mut().unwrap() {
            if file.get("path").and_then(|v| v.as_str()) == Some("case.json") {
                file["size"] = serde_json::json!(case_bytes.len());
                file["sha256"] = serde_json::json!(sha256_hex(&case_bytes));
            }
        }
        map.insert(
            "manifest.json".to_string(),
            serde_json::to_vec(&manifest).unwrap(),
        );
        let entries: Vec<(String, Vec<u8>)> = map.into_iter().collect();
        let report = verify(&zip_store(&entries));
        assert!(!report.ok());
        assert!(
            report.failures.iter().any(|f| f.contains("توقيع الحزمة")),
            "failures: {:?}",
            report.failures
        );
    }

    #[test]
    fn an_unsafe_case_id_is_caught() {
        let report = verify(&build_with_case_id(false, b"%PDF-1.4", "..\\victim"));
        assert!(!report.ok());
        assert!(
            report.failures.iter().any(|f| f.contains("معرّف القضية")),
            "failures: {:?}",
            report.failures
        );
    }

    #[test]
    fn a_swapped_case_id_is_caught() {
        let report = verify(&build_with_case_id(true, b"%PDF-1.4", "FS-OTHER"));
        assert!(!report.ok());
        assert!(
            report.failures.iter().any(|f| f.contains("معرّف case.json")),
            "failures: {:?}",
            report.failures
        );
    }

    #[test]
    fn an_edited_report_is_caught_by_its_hash() {
        // Rebuilt with a different report but the same manifest hashes would be
        // an attacker's move; here the manifest still lists the old bytes.
        let clean = build(true, b"%PDF-1.4");
        let report = verify(&clean);
        assert!(report.ok());

        let mut tampered = clean.clone();
        let needle = b"%PDF-1.4";
        let at = tampered
            .windows(needle.len())
            .position(|w| w == needle)
            .unwrap();
        tampered[at + 5] = b'9';
        let report = verify(&tampered);
        assert!(!report.ok());
        assert!(report
            .failures
            .iter()
            .any(|f| f.contains("CRC") || f.contains("بصمته")));
    }

    #[test]
    fn an_edited_audit_row_breaks_the_chain() {
        let clean = build(true, b"%PDF-1.4");
        let mut entries = read_zip(&clean).unwrap();
        for entry in entries.iter_mut() {
            if entry.name == "audit.json" {
                let text = String::from_utf8(entry.data.clone()).unwrap();
                entry.data = text
                    .replace("windows.info.Info", "windows.netscan.NetScan")
                    .into_bytes();
            }
        }
        let pairs: Vec<(String, Vec<u8>)> = entries.into_iter().map(|e| (e.name, e.data)).collect();
        let report = verify(&zip_store(&pairs));
        assert!(!report.ok());
        assert!(
            report
                .failures
                .iter()
                .any(|f| f.contains("سلسلة") || f.contains("السطر")),
            "failures: {:?}",
            report.failures
        );
    }

    #[test]
    fn a_rewritten_seal_is_caught() {
        let clean = build(true, b"%PDF-1.4");
        let mut entries = read_zip(&clean).unwrap();
        for entry in entries.iter_mut() {
            if entry.name == "seal.json" {
                entry.data = String::from_utf8(entry.data.clone())
                    .unwrap()
                    .replace("2026-12-03T10:05:00Z", "2026-12-04T10:05:00Z")
                    .into_bytes();
            }
        }
        let pairs: Vec<(String, Vec<u8>)> = entries.into_iter().map(|e| (e.name, e.data)).collect();
        let report = verify(&zip_store(&pairs));
        assert!(!report.ok());
        assert!(
            report.failures.iter().any(|f| f.contains("الختم")),
            "failures: {:?}",
            report.failures
        );
    }

    #[test]
    fn an_extra_file_is_reported() {
        let clean = build(true, b"%PDF-1.4");
        let mut entries = read_zip(&clean).unwrap();
        entries.push(Entry {
            name: "notes.txt".to_string(),
            data: b"added later".to_vec(),
        });
        let pairs: Vec<(String, Vec<u8>)> = entries.into_iter().map(|e| (e.name, e.data)).collect();
        let report = verify(&zip_store(&pairs));
        assert!(!report.ok());
        assert!(report.failures.iter().any(|f| f.contains("notes.txt")));
    }
}
