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

/// The seal binds the case, the moment, the chain head and the exact report
/// list string the application stored.
fn seal_hash(
    case_id: &str,
    sealed_utc: &str,
    chain_head: &str,
    reports: &str,
    image_sha256: &str,
) -> String {
    sha256_hex(
        format!("{case_id}\n{sealed_utc}\n{chain_head}\n{reports}\n{image_sha256}").as_bytes(),
    )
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

#[derive(Default)]
struct Report {
    checks: Vec<(String, bool, String)>,
    failures: Vec<String>,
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
    let seal = by_name
        .get("seal.json")
        .and_then(|raw| serde_json::from_slice::<Value>(raw).ok())
        .unwrap_or(Value::Null);
    let sealed = seal
        .get("sealed")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if sealed {
        let case_id = text(&seal, "caseId").unwrap_or_default();
        let sealed_utc = text(&seal, "sealedUtc").unwrap_or_default();
        let seal_head = text(&seal, "chainHead").unwrap_or_default();
        let reports_json = text(&seal, "reportsJson").unwrap_or_default();
        let stored = text(&seal, "sealHash").unwrap_or_default();
        let image_sha = by_name
            .get("manifest.json")
            .and_then(|raw| serde_json::from_slice::<Value>(raw).ok())
            .and_then(|v| {
                v.get("image")
                    .and_then(|i| i.get("sha256"))
                    .and_then(|s| s.as_str())
                    .map(|s| s.to_string())
            })
            .unwrap_or_default();
        let expect = seal_hash(&case_id, &sealed_utc, &seal_head, &reports_json, &image_sha);
        let mut ok = !case_id.is_empty() && !stored.is_empty();
        let mut detail = if ok {
            format!("الختم {sealed_utc}")
        } else {
            "بيانات الختم ناقصة.".to_string()
        };
        if ok && expect != stored {
            ok = false;
            detail = "بصمة الختم لا تُحسب من مكوناتها؛ الختم مُعدَّل.".to_string();
        }
        if ok && seal_head != chain_head {
            ok = false;
            detail = "الختم يشير إلى رأس سلسلة غير هذه.".to_string();
        }
        if ok {
            if let Some(declared) = text(&manifest, "sealHash") {
                if declared != stored {
                    ok = false;
                    detail = "ختم البيان يختلف عن ختم الحزمة.".to_string();
                }
            }
        }
        // Signature check (optional): a seal may be unsigned (older packages),
        // but a present signature must verify against its embedded public key.
        let signature = text(&seal, "signature");
        let public_key = text(&seal, "publicKey");
        let sig_ok = match (signature.as_deref(), public_key.as_deref()) {
            (Some(sig_hex), Some(pk_hex)) => {
                let sig_bytes = hex::decode(sig_hex).unwrap_or_default();
                let pk_bytes = hex::decode(pk_hex).unwrap_or_default();
                if sig_bytes.len() == 64 && pk_bytes.len() == 32 {
                    let mut sig_arr = [0u8; 64];
                    sig_arr.copy_from_slice(&sig_bytes);
                    let mut pk_arr = [0u8; 32];
                    pk_arr.copy_from_slice(&pk_bytes);
                    if let Ok(vk) = VerifyingKey::from_bytes(&pk_arr) {
                        let signature = Signature::from_bytes(&sig_arr);
                        let preimage =
                            format!("{case_id}\n{sealed_utc}\n{seal_head}\n{reports_json}");
                        vk.verify(preimage.as_bytes(), &signature).is_ok()
                    } else {
                        false
                    }
                } else {
                    false
                }
            }
            (None, None) => true, // unsigned, acceptable
            _ => false,           // half-present
        };
        let sig_detail = match (signature.as_deref(), public_key.as_deref(), sig_ok) {
            (Some(_), Some(pk), true) => {
                let fp = sha256_hex(&hex::decode(pk).unwrap_or_default());
                format!("التوقيع: سليم بمفتاح {}", &fp[..16])
            }
            (Some(_), Some(_), false) => "التوقيع: لا يطابق (الختم مُعدَّل أو مفتاح خاطئ).".to_string(),
            (None, None, _) => "التوقيع: غير موقّعة (حزمة قديمة أو بلا مفتاح Analyst).".to_string(),
            _ => "التوقيع: بيانات التوقيع ناقصة.".to_string(),
        };
        if !sig_ok {
            ok = false;
            detail = sig_detail.clone();
        }
        // The seal names the case it froze; case.json must be that case, or a
        // package could swap the id and the analyst while the seal stays valid.
        let case_json_id = by_name
            .get("case.json")
            .and_then(|raw| serde_json::from_slice::<Value>(raw).ok())
            .and_then(|v| text(&v, "id"));
        let identity_ok = case_json_id.as_deref() == Some(case_id.as_str());
        report.record(
            "القضية",
            identity_ok,
            if identity_ok {
                format!("معرّف القضية {case_id}")
            } else {
                "معرّف case.json لا يطابق معرّف الختم.".to_string()
            },
        );
        // Record signature as its own check line.
        report.record("التوقيع", sig_ok, sig_detail);
        report.record("الختم", ok, detail);
    } else {
        report.record(
            "الختم",
            true,
            "الحزمة غير مختومة؛ لم يُصدَّر تقرير نهائي عند بنائها.".to_string(),
        );
        let _ = chain_entries;
        let _ = chain_head;
    }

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
    report.record(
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
         رموز الخروج: 0 سليمة · 1 لا تصمد · 2 تعذّرت القراءة."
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
            "sha256": sha256_hex(&bytes),
            "checks": checks,
        });
        println!("{out}");
    } else {
        println!("حزمة: {path}");
        println!("بصمة الملف: {}", sha256_hex(&bytes));
        for (name, ok, detail) in &report.checks {
            println!("{} {name}: {detail}", if *ok { "✔" } else { "✘" });
        }
        if report.ok() {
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

    fn chain() -> Fixture {
        let mut prev = CHAIN_SEED.to_string();
        let mut rows = Vec::new();
        for (id, action, detail) in [
            (1i64, "case.created", "sha256=aa"),
            (2, "plugin.run", "windows.info.Info"),
            (3, "report.export", "format=pdf"),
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

    fn build(sealed: bool, report: &[u8]) -> Vec<u8> {
        build_with_case_id(sealed, report, "FS-TEST")
    }

    /// Same package, but `case.json` carries a different id than the seal.
    fn build_with_case_id(sealed: bool, report: &[u8], case_id: &str) -> Vec<u8> {
        let chain = chain();
        let reports_json = r#"[{"name":"FS-TEST-tech-1.pdf","size":9,"sha256":"x"}]"#;
        let seal_hash_value = seal_hash(
            "FS-TEST",
            "2026-12-03T10:05:00Z",
            &chain.head,
            reports_json,
            &"a".repeat(64),
        );
        let audit = serde_json::json!({
            "chain": {"ok": true, "entries": 3, "head": chain.head, "brokenAt": null},
            "rows": chain.rows,
        })
        .to_string();
        let seal = serde_json::json!({
            "sealed": sealed,
            "caseId": "FS-TEST",
            "sealedUtc": "2026-12-03T10:05:00Z",
            "sealHash": seal_hash_value,
            "chainHead": chain.head,
            "reportsJson": reports_json,
        })
        .to_string();
        let case = serde_json::json!({"id": case_id, "sealedUtc": null}).to_string();
        let mut entries: Vec<(String, Vec<u8>)> = vec![
            ("case.json".to_string(), case.into_bytes()),
            ("audit.json".to_string(), audit.into_bytes()),
            ("seal.json".to_string(), seal.into_bytes()),
            ("reports/FS-TEST-tech-1.pdf".to_string(), report.to_vec()),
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
        let manifest = serde_json::json!({
            "tool": "VEXORA 2.0.8 — FORENSIC INTELLIGENCE STUDIO",
            "createdUtc": "2026-12-03T10:06:00Z",
            "case": {"id": "FS-TEST"},
            "image": {"included": false, "sha256": "a".repeat(64)},
            "auditChain": {"ok": true, "entries": 3, "head": chain.head, "brokenAt": null},
            "sealed": sealed,
            "sealHash": seal_hash_value,
            "files": files,
        })
        .to_string();
        entries.push(("manifest.json".to_string(), manifest.into_bytes()));
        zip_store(&entries)
    }

    #[test]
    fn a_well_formed_package_verifies() {
        let bytes = build(true, b"%PDF-1.4");
        let report = verify(&bytes);
        assert!(report.ok(), "failures: {:?}", report.failures);
        assert_eq!(report.checks.len(), 9);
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
