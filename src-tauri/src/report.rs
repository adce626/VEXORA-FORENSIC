//! Report export: JSON, DOCX and PDF, every export written into the case
//! folder and recorded in the audit trail with the hash of the produced file.
//!
//! PDF is produced by the installed Edge in headless print mode, so Arabic
//! shaping and the local fonts come from the same engine the app renders with.
//! DOCX is written here as a stored-entry OOXML package, with no extra crate.

use crate::db::{
    self, AssessmentRow, AuditRow, CaseRecord, FindingRow, InfoRow, NetRow, NoteRow, PluginRunRow,
    ProcRow, TimelineRow,
};
use crate::{hash, parse, timefmt};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Upper bound for the stored lists a report renders (YARA matches and
/// extracted files). The per-case counts block still reports the real totals,
/// so a longer list is visibly summarised rather than silently shortened.
const REPORT_LIST_LIMIT: i64 = 20_000;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportRequest {
    pub case_id: String,
    /// json | docx | pdf
    pub format: String,
    /// exec | tech | custody
    pub template: String,
    #[serde(default)]
    pub include_tree: bool,
    #[serde(default)]
    pub include_mitre: bool,
    #[serde(default)]
    pub include_ioc: bool,
    #[serde(default)]
    pub include_yara: bool,
    #[serde(default)]
    pub include_files: bool,
    /// Re-hashes the whole image at export time (slow, but proves the bytes are unchanged).
    #[serde(default)]
    pub verify_image: bool,
    /// Report language: "ar" (RTL) or "en" (LTR). Independent of UI language.
    #[serde(default = "default_report_lang")]
    pub report_lang: String,
}

fn default_report_lang() -> String {
    "ar".to_string()
}

/// Pick an Arabic or English literal based on the report language.
fn l<'a>(data: &ReportData, ar: &'a str, en: &'a str) -> &'a str {
    if data.report_lang == "en" {
        en
    } else {
        ar
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportResult {
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
    pub format: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AttackSummary {
    id: String,
    name: String,
    tactic: String,
    status: String,
    evidence: Vec<String>,
}

/// Everything an exported report may cite, all of it read from the case DB.
struct ReportData {
    case: CaseRecord,
    info: Vec<InfoRow>,
    runs: Vec<PluginRunRow>,
    procs: Vec<ProcRow>,
    net: Vec<NetRow>,
    timeline: Vec<TimelineRow>,
    /// Event log records imported for this case, with their process link.
    events: Vec<db::EvtxRow>,
    findings: Vec<FindingRow>,
    notes: Vec<NoteRow>,
    persistence: Vec<db::PersistenceRow>,
    contradictions: Vec<db::ContradictionRow>,
    assessment: Option<AssessmentRow>,
    /// Memory regions stored before their first bytes were checked: the score
    /// says nothing about an executable in them.
    unread_regions: usize,
    audit: Vec<AuditRow>,
    attack: Vec<AttackSummary>,
    exported_utc: String,
    template: String,
    report_lang: String,
    include_tree: bool,
    include_mitre: bool,
    include_ioc: bool,
    include_yara: bool,
    yara: Vec<db::YaraMatchRow>,
    yara_counts: Vec<db::YaraRuleCount>,
    include_files: bool,
    verify_image: bool,
    image_sha256_now: Option<String>,
    files: Vec<db::FileHashRow>,
    image_size_now: Option<u64>,
    /// Head of the audit hash chain at the moment of this export.
    chain_head: String,
    chain_entries: i64,
    chain_ok: bool,
    seal_utc: Option<String>,
    seal_hash: Option<String>,
    seal_reopen_reason: Option<String>,
    seal_signature: Option<String>,
    seal_public_key: Option<String>,
}

fn verdict_ar(verdict: &str) -> &'static str {
    match verdict {
        "matched" => "مرتبط بعملية",
        "before-process" => "قبل إنشاء العملية (إعادة استخدام PID)",
        _ => "بلا عملية مطابقة",
    }
}

fn verdict_label(lang: &str, verdict: &str) -> &'static str {
    if lang == "en" {
        match verdict {
            "matched" => "matched to a process",
            "before-process" => "before process creation (PID reuse)",
            _ => "no matching process",
        }
    } else {
        verdict_ar(verdict)
    }
}

fn os_display(case: &CaseRecord) -> String {
    match (case.os_name.clone(), case.os_family.clone()) {
        (Some(name), Some(fam)) if !name.to_lowercase().contains(&fam) => format!("{name} ({fam})"),
        (Some(name), _) => name,
        (None, Some(fam)) => fam,
        _ => "—".to_string(),
    }
}

fn level_ar(level: &str) -> &'static str {
    match level {
        "high" => "خطر عالٍ",
        "sus" => "مشبوه",
        _ => "لا مؤشرات",
    }
}

fn level_label(lang: &str, level: &str) -> &'static str {
    if lang == "en" {
        match level {
            "high" => "High",
            "sus" => "Suspicious",
            _ => "No indicators",
        }
    } else {
        level_ar(level)
    }
}

fn collect(
    conn: &rusqlite::Connection,
    req: &ExportRequest,
    on_progress: &mut dyn FnMut(u64, u64),
) -> Result<ReportData, String> {
    let case = db::get_case(conn, &req.case_id)?
        .ok_or_else(|| format!("القضية غير موجودة: {}", req.case_id))?;
    let findings = db::findings(conn, &req.case_id)?;
    let notes = db::notes(conn, &req.case_id)?;
    let contradictions = parse::read_case_contradictions(&case.case_dir);

    let mut attack: Vec<AttackSummary> = Vec::new();
    for finding in &findings {
        let (Some(id), Some(name), Some(tactic)) = (
            finding.attack_id.as_ref(),
            finding.attack_name.as_ref(),
            finding.attack_tactic.as_ref(),
        ) else {
            continue;
        };
        let evidence = format!("{} · {}", finding.rule_id, finding.evidence);
        match attack.iter_mut().find(|a| &a.id == id) {
            Some(card) => {
                if card.evidence.len() < 4 && !card.evidence.contains(&evidence) {
                    card.evidence.push(evidence);
                }
            }
            None => attack.push(AttackSummary {
                id: id.clone(),
                name: name.clone(),
                tactic: tactic.clone(),
                status: "candidate".to_string(),
                evidence: vec![evidence],
            }),
        }
    }

    // Only read the stored matches when the report asks for them.
    let (yara, yara_counts) = if req.include_yara {
        (
            db::yara_matches(conn, &req.case_id, REPORT_LIST_LIMIT)?,
            db::yara_counts(conn, &req.case_id)?,
        )
    } else {
        (Vec::new(), Vec::new())
    };

    let files = if req.include_files {
        db::file_hashes(conn, &req.case_id, REPORT_LIST_LIMIT)?
    } else {
        Vec::new()
    };

    let image_sha256_now = if req.verify_image {
        hash::sha256_file(Path::new(&case.image_path), |done, total| {
            on_progress(done, total);
        })
        .ok()
    } else {
        None
    };

    let image_size_now = std::fs::metadata(Path::new(&case.image_path))
        .ok()
        .map(|m| m.len());

    // The chain is read here, before this export joins it: the report names the
    // head its own `report.export` entry will sit on top of.
    let chain = db::verify_chain(conn)?;
    let seal = db::open_seal(conn, &req.case_id)?;

    Ok(ReportData {
        info: db::info_rows(conn, &req.case_id)?,
        runs: db::runs(conn, &req.case_id)?,
        procs: db::procs(conn, &req.case_id)?,
        net: db::net(conn, &req.case_id)?,
        timeline: db::timeline(conn, &req.case_id)?,
        events: db::evtx_events(conn, &req.case_id, 500)?,
        assessment: db::assessment(conn, &req.case_id)?,
        unread_regions: db::mem(conn, &req.case_id)?
            .iter()
            .filter(|m| !m.header_read)
            .count(),
        audit: db::audit_rows(conn, &req.case_id)?,
        findings,
        notes,
        persistence: db::persistence_rows(conn, &req.case_id, REPORT_LIST_LIMIT)?,
        contradictions,
        attack,
        exported_utc: timefmt::now_utc(),
        template: req.template.clone(),
        report_lang: req.report_lang.clone(),
        include_tree: req.include_tree,
        include_mitre: req.include_mitre,
        include_ioc: req.include_ioc,
        include_yara: req.include_yara,
        yara,
        yara_counts,
        include_files: req.include_files,
        verify_image: req.verify_image,
        image_sha256_now,
        files,
        image_size_now,
        chain_head: chain.head,
        chain_entries: chain.entries,
        chain_ok: chain.ok,
        seal_utc: seal.as_ref().map(|s| s.sealed_utc.clone()),
        seal_hash: seal.as_ref().map(|s| s.seal_hash.clone()),
        seal_reopen_reason: seal.as_ref().and_then(|s| s.reopen_reason.clone()),
        seal_signature: seal.as_ref().and_then(|s| s.signature.clone()),
        seal_public_key: seal.as_ref().and_then(|s| s.public_key.clone()),
        case,
    })
}

/// The seal, in one line, for the cover and the method page. Saying "not
/// sealed" with the reason is better than an empty field: the seal is created
/// *after* an export, so a report exported before sealing can only cite the
/// chain, and must say so.
fn seal_line(data: &ReportData) -> String {
    let Some(hash) = &data.seal_hash else {
        return l(
            data,
            "لم تُختم القضية وقت هذا التصدير؛ يُنشأ الختم بعد التصدير ويُحفظ في seal.json داخل الحزمة.",
            "The case was not sealed at this export; the seal is created after the export and stored in seal.json inside the package.",
        )
        .to_string();
    };
    let mut line = format!(
        "{} {} · {}",
        l(data, "الختم", "Seal"),
        data.seal_utc.clone().unwrap_or_default(),
        hash
    );
    if let Some(reason) = &data.seal_reopen_reason {
        line.push_str(&if data.report_lang == "en" {
            format!(" · case reopened, reason: {reason} - the earlier seal remains a reference")
        } else {
            format!(" · أُعيد فتح القضية بسبب: {reason} — الختم السابق يبقى مرجعاً")
        });
    }
    match &data.seal_public_key {
        Some(pk) => line.push_str(&format!(
            " · {} {}",
            l(data, "موقّعة بمفتاح", "signed with key"),
            &pk[..16]
        )),
        None => line.push_str(l(data, " · غير موقّعة", " · not signed")),
    }
    line
}

/// Why a run failed, in the report's language. A message this cannot translate
/// is quoted as recorded rather than dropped: it is part of the evidence.
fn run_error(data: &ReportData, run: &PluginRunRow) -> String {
    let message = run.error.as_deref().unwrap_or("—");
    let arabic = message
        .chars()
        .any(|c| ('\u{0600}'..='\u{06FF}').contains(&c));
    if data.report_lang != "en" || !arabic {
        return message.to_string();
    }
    match (run.exit_code, run.timeout_secs) {
        // -3 is how every runner records a timeout.
        (Some(-3), Some(secs)) => {
            format!("timed out after {secs} seconds and was stopped")
        }
        (Some(-3), None) => "timed out and was stopped".to_string(),
        (code, _) => format!(
            "could not finish (exit {}); recorded message: {message}",
            code.map(|c| c.to_string()).unwrap_or_else(|| "—".into())
        ),
    }
}

fn cover_html(data: &ReportData) -> String {
    let l_case = l(data, "رقم القضية", "Case ID");
    let l_image = l(data, "الصورة", "Image");
    let l_exported = l(data, "وقت التصدير (UTC)", "Exported (UTC)");
    let l_version = l(data, "الإصدار", "Version");
    let l_sha = l(data, "بصمة الصورة SHA-256", "Image SHA-256");
    let l_chain_head = l(data, "رأس سلسلة التدقيق", "Audit chain head");
    let l_links = l(data, "رابطاً", "links");
    let l_footer = l(data, "هذا الرأس يُعاد حسابه من الحزمة وحدها — انظر «كيف يُعاد الحساب» في آخر التقرير.",
        "This head is recomputed from the package alone - see \"How to recompute\" at the end of the report.");
    let state = if data.chain_ok {
        l(
            data,
            if data.report_lang == "en" {
                "intact"
            } else {
                "سليمة"
            },
            "intact",
        )
    } else {
        l(
            data,
            if data.report_lang == "en" {
                "broken"
            } else {
                "مكسورة"
            },
            "broken",
        )
    };
    let seal = esc(&seal_line(data));
    format!(
        r#"<section class="cover">
  <div class="cover-grid">
    <div><span>{l_case}</span><b class="mono">{id}</b></div>
    <div><span>{l_image}</span><b>{image}</b></div>
    <div><span>{l_exported}</span><b class="mono">{exported}</b></div>
    <div><span>{l_version}</span><b>VEXORA {version} — FORENSIC INTELLIGENCE STUDIO</b></div>
    <div class="wide"><span>{l_sha}</span><b class="mono">{sha}</b></div>
  </div>
  <div class="cover-chain">
    <span>{l_chain_head} · {entries} {l_links} · {state}</span>
    <b class="mono">{head}</b>
    <span class="muted">{seal}</span>
    <span class="muted">{l_footer}</span>
  </div>
</section>"#,
        l_case = l_case,
        id = esc(&data.case.id),
        l_image = l_image,
        image = esc(&data.case.image_name),
        l_exported = l_exported,
        exported = esc(&data.exported_utc),
        l_version = l_version,
        version = env!("CARGO_PKG_VERSION"),
        l_sha = l_sha,
        sha = esc(&data.case.sha256),
        l_chain_head = l_chain_head,
        entries = data.chain_entries,
        state = state,
        head = esc(&data.chain_head),
        seal = seal,
        l_links = l_links,
        l_footer = l_footer,
    )
}

/// The page a reader needs to check this report without trusting it. The two
/// formulas are the exact ones in `db::audit_hash` and `seal::seal_hash`, and
/// the same ones `vexora-verify` recomputes.
fn how_html(data: &ReportData) -> String {
    let head = esc(&data.chain_head);
    let entries = data.chain_entries;
    let seal = esc(&seal_line(data));
    let exported = esc(&data.exported_utc);
    if data.report_lang == "en" {
        format!(
            r#"<section><h2>How to recompute (for a third party)</h2>
<p>This report does not ask for trust: every value in it is recomputed from the package files with common tools, without VEXORA. The raw inputs are <span class="mono">audit.json</span> (the full chain rows), <span class="mono">seal.json</span> (the seal and its components) and <span class="mono">manifest.json</span> (the hash of every part).</p>
<ol>
<li><b>Part hashes:</b> for every entry in <span class="mono">manifest.json</span> compute SHA-256 of its bytes as stored in the package and compare with the listed hash; then check that no file inside the package lacks a hash in the manifest.</li>
<li><b>Audit chain:</b> start from 64 zeros; for each row in order verify <span class="mono">prevHash</span> and that <span class="mono">hash</span> equals the formula below; then compare the final head with <span class="mono">auditChain.head</span> in the manifest and with the link count.</li>
<li><b>Seal:</b> recompute its hash with the formula below and compare with <span class="mono">sealHash</span>; check that <span class="mono">chainHead</span> in it equals <span class="mono">auditChain.sealedGlobalHead</span> in the manifest.</li>
<li><b>Image:</b> not inside the package; compare <span class="mono">image.sha256</span> and <span class="mono">image.size</span> in the manifest against the original image (e.g. <span class="mono">Get-FileHash -Algorithm SHA256</span>).</li>
</ol>
<pre class="mono">Chain link:
SHA-256(prev + "
" + id + "
" + utc + "
" + case + "
" + action + "
" + detail)

Seal hash:
SHA-256("VEXORA-SEAL-HASH-V3" + "
" + caseId + "
" + sealedUtc + "
" + chainHead + "
" + reportsJson + "
" + image.sha256 + "
" + runsSha256)</pre>
<p>The tool <span class="mono">vexora-verify.exe package.zip</span> runs steps 1-3 and prints one check per line: <b>exit 0</b> package intact · <b>1</b> does not hold together · <b>2</b> unreadable. No network, no database, no engine.</p>
<p class="muted">What the seal proves: these files were together at this moment. If the package is <b>signed</b>, it carries the signature and the public key, and no one can change it without the private key. If it is <b>not signed</b>, whoever edits it can recompute its hashes. Neither says who the person was.</p>
<p class="muted">Values of this export: chain head <span class="mono">{head}</span> · {entries} links · {seal} · exported {exported}</p>
</section>"#,
            head = head,
            entries = entries,
            seal = seal,
            exported = exported,
        )
    } else {
        format!(
            r#"<section><h2>كيف يُعاد الحساب (للطرف الثالث)</h2>
<p>هذا التقرير لا يطلب الثقة: كل قيمة فيه تُعاد من ملفات الحزمة بأدوات عامة، بلا VEXORA. المدخلات الخام هي <span class="mono">audit.json</span> (صفوف السلسلة كاملة)، و<span class="mono">seal.json</span> (الختم ومكوناته)، و<span class="mono">manifest.json</span> (بصمة كل جزء).</p>
<ol>
<li><b>بصمات الأجزاء:</b> لكل مدخل في <span class="mono">manifest.json</span> احسب SHA-256 لبايتاته كما هي في الحزمة وقارنه بالبصمة المدرجة، ثم تأكد أنه لا ملف داخل الحزمة بلا بصمة في البيان.</li>
<li><b>سلسلة التدقيق:</b> ابدأ من 64 صفراً، ولكل صف بالترتيب تحقق من <span class="mono">prevHash</span> ومن أن <span class="mono">hash</span> هو ناتج الصيغة أدناه، ثم قارن الرأس النهائي بـ <span class="mono">auditChain.head</span> في البيان وبعدد الروابط.</li>
<li><b>الختم:</b> أعِد حساب بصمته بالصيغة أدناه وقارنها بـ <span class="mono">sealHash</span>، وتأكد أن <span class="mono">chainHead</span> فيه يطابق <span class="mono">auditChain.sealedGlobalHead</span> في البيان.</li>
<li><b>الصورة:</b> ليست داخل الحزمة؛ قارن <span class="mono">image.sha256</span> و<span class="mono">image.size</span> في البيان ببصمة الصورة الأصلية (مثلاً <span class="mono">Get-FileHash -Algorithm SHA256</span>).</li>
</ol>
<pre class="mono">رابط السلسلة:
SHA-256(prev + "
" + id + "
" + utc + "
" + case + "
" + action + "
" + detail)

بصمة الختم:
SHA-256("VEXORA-SEAL-HASH-V3" + "
" + caseId + "
" + sealedUtc + "
" + chainHead + "
" + reportsJson + "
" + image.sha256 + "
" + runsSha256)</pre>
<p>الأداة <span class="mono">vexora-verify.exe package.zip</span> تنفّذ الخطوات 1–3 وتطبع كل فحص في سطر: <b>exit 0</b> الحزمة سليمة · <b>1</b> لا تصمد · <b>2</b> تعذّرت القراءة. لا تتصل بالشبكة، ولا تفتح قاعدة بيانات، ولا تحتاج المحرك.</p>
<p class="muted">ما يثبته الختم: أن هذه الملفات كانت معًا في هذه اللحظة. إن كانت الحزمة <b>موقّعة</b> فهي تحمل التوقيع والمفتاح العام، ولا يمكن تعديلها دون المفتاح الخاص. وإن كانت <b>غير موقّعة</b> فمن يعدّلها يستطيع إعادة حساب بصماتها. وفي الحالتين لا يثبت الختم هوية الشخص.</p>
<p class="muted">قيم هذا التصدير: رأس السلسلة <span class="mono">{head}</span> · الروابط {entries} · {seal} · التصدير {exported}</p>
</section>"#,
            head = head,
            entries = entries,
            seal = seal,
            exported = exported,
        )
    }
}

fn how_docx(out: &mut Vec<String>, data: &ReportData) {
    docx_heading(
        out,
        l(
            data,
            "كيف يُعاد الحساب (للطرف الثالث)",
            "How to recompute (for a third party)",
        ),
    );
    docx_line(
        out,
        l(data, "هذا التقرير لا يطلب الثقة: كل قيمة فيه تُعاد من ملفات الحزمة (audit.json وseal.json وmanifest.json) بأدوات عامة، بلا VEXORA.", "This report does not ask for trust: every value in it is recomputed from the package files (audit.json, seal.json and manifest.json) with common tools, without VEXORA."),
    );
    docx_line(
        out,
        l(data, "1) بصمات الأجزاء: احسب SHA-256 لكل مدخل في manifest.json وقارنه، وتأكد أنه لا ملف داخل الحزمة بلا بصمة.", "1) Part hashes: compute SHA-256 for every entry in manifest.json and compare; check that no file inside the package lacks a hash."),
    );
    docx_line(
        out,
        l(data, "2) سلسلة التدقيق: ابدأ من 64 صفراً، وتحقق من prevHash ومن صيغة hash لكل صف، ثم طابق auditChain.head وعدد الروابط في البيان.", "2) Audit chain: start from 64 zeros and check prevHash and the hash formula for every row, then match auditChain.head and the link count in the manifest."),
    );
    docx_line(
        out,
        l(data, "3) الختم: أعِد حساب بصمته بالصيغة أدناه وقارنها بـ sealHash، وتأكد أن chainHead يطابق auditChain.sealedGlobalHead في البيان.", "3) Seal: recompute its hash with the formula below and compare with sealHash; check that chainHead equals auditChain.sealedGlobalHead in the manifest."),
    );
    docx_line(
        out,
        l(data, "4) الصورة: ليست في الحزمة؛ قارن image.sha256 وimage.size في البيان بالصورة الأصلية.", "4) Image: not inside the package; compare image.sha256 and image.size in the manifest with the original image."),
    );
    docx_mono(
        out,
        "chain: SHA-256(prev \\n id \\n utc \\n case \\n action \\n detail)",
    );
    docx_mono(
        out,
        "seal:  SHA-256(VEXORA-SEAL-HASH-V3 \\n caseId \\n sealedUtc \\n chainHead \\n reportsJson \\n image.sha256 \\n runsSha256)",
    );
    docx_line(
        out,
        l(data, "الأداة: vexora-verify.exe package.zip — exit 0 سليمة · 1 لا تصمد · 2 تعذّرت القراءة.", "Tool: vexora-verify.exe package.zip - exit 0 intact · 1 does not hold together · 2 unreadable."),
    );
    docx_line(
        out,
        l(data, "الختم يثبت أن هذه الملفات كانت معًا في هذه اللحظة. الحزمة الموقّعة لا تُعدَّل دون المفتاح الخاص، وغير الموقّعة يمكن إعادة حساب بصماتها. ولا يثبت أي منهما هوية الشخص.", "The seal proves these files were together at this moment. A signed package cannot be changed without the private key; the hashes of an unsigned one can be recomputed. Neither proves who the person was."),
    );
    docx_mono(out, &format!("chainHead: {}", data.chain_head));
    docx_mono(
        out,
        &format!(
            "chainEntries: {} · exported_utc: {}",
            data.chain_entries, data.exported_utc
        ),
    );
    docx_line(out, &seal_line(data));
}

fn esc(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

fn is_tech(data: &ReportData) -> bool {
    data.template == "tech"
}

fn is_custody(data: &ReportData) -> bool {
    data.template == "custody"
}

fn source_suffix(finding: &FindingRow, evidence: &str) -> String {
    match &finding.source_plugin {
        Some(plugin) => format!(
            "{} [{}:{}]",
            evidence,
            plugin,
            finding
                .source_line
                .map(|n| n.to_string())
                .unwrap_or_else(|| "-".into())
        ),
        None => evidence.to_string(),
    }
}

fn ioc_targets(data: &ReportData) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for finding in &data.findings {
        if finding.kind == "net" && finding.tone == "danger" {
            if let Some(target) = &finding.target {
                let line = format!("{target} · {}", finding.evidence);
                if !out.contains(&line) {
                    out.push(line);
                }
            }
        }
    }
    out
}

fn html_table(data: &ReportData, headers: &[&str], rows: Vec<Vec<String>>) -> String {
    if rows.is_empty() {
        return format!(
            "<p class=\"empty\">{}</p>",
            l(data, "لا صفوف لعرضها.", "No rows to display.")
        );
    }
    let mut out = String::from("<table><thead><tr>");
    for header in headers {
        out.push_str(&format!("<th>{}</th>", esc(header)));
    }
    out.push_str("</tr></thead><tbody>");
    for row in rows {
        out.push_str("<tr>");
        for cell in row {
            out.push_str(&format!("<td>{}</td>", esc(&cell)));
        }
        out.push_str("</tr>");
    }
    out.push_str("</tbody></table>");
    out
}

/// ATT&CK coverage map for persistence findings: technique -> count.
fn persistence_attack(data: &ReportData) -> Vec<(String, usize)> {
    let mut map: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for row in &data.persistence {
        if let Some(id) = &row.mitre {
            *map.entry(id.clone()).or_insert(0) += 1;
        }
    }
    map.into_iter().collect()
}

/// Printed beside the score, so a low one is not read as a clean memory.
fn unread_regions_notice(data: &ReportData) -> Option<String> {
    let n = data.unread_regions;
    if n == 0 {
        return None;
    }
    Some(if data.report_lang == "en" {
        format!("Note: {n} memory regions were not checked for an executable, so the score does not cover them. Run malfind again to include them.")
    } else {
        format!("تنبيه: لم تُفحص {n} من مناطق الذاكرة بحثًا عن ملف تنفيذي، فالدرجة لا تشملها. أعد تشغيل malfind لتشملها.")
    })
}

fn report_title(data: &ReportData) -> &'static str {
    match (data.report_lang.as_str(), data.template.as_str()) {
        ("en", "exec") => "Executive report",
        ("en", "custody") => "Chain of custody",
        ("en", _) => "Technical forensic report",
        (_, "exec") => "تقرير تنفيذي",
        (_, "custody") => "سجل حيازة الدليل",
        _ => "التقرير الجنائي التقني",
    }
}

fn report_html(data: &ReportData) -> String {
    let case = &data.case;
    let score = data.assessment.as_ref().map(|a| a.score);
    let level = data
        .assessment
        .as_ref()
        .map(|a| level_label(&data.report_lang, &a.level))
        .unwrap_or("—");
    let title = report_title(data);
    let size_changed = match data.image_size_now {
        Some(now) if now != case.image_size => true,
        None => true,
        _ => false,
    };

    let mut body = String::new();

    // Summary
    if data.report_lang == "en" {
        body.push_str("<section><h2>Summary</h2>");
    } else {
        body.push_str("<section><h2>الملخص</h2>");
    }
    match &data.assessment {
        Some(a) => {
            if data.report_lang == "en" {
                body.push_str(&format!(
                    "<p>Applied <b>{}</b> heuristic rules to stored Volatility rows: <b>{}</b> findings with evidence, <b>{}</b> of them weighted as risk, score <b>{}/100</b> ({}).</p><p class=\"muted\">Cards and rules are exploratory candidates requiring analyst review, not confirmation.</p>",
                    a.rules_count,
                    data.findings.len(),
                    a.matched,
                    a.score,
                    level_label(&data.report_lang, &a.level)
                ));
            } else {
                body.push_str(&format!(
                    "<p>طُبّقت <b>{}</b> قاعدة استكشافية على صفوف Volatility المخزّنة: <b>{}</b> ملاحظة بأدلة، بلغ <b>{}</b> منها وزن الخطر، والدرجة <b>{}/100</b> ({}).</p><p class=\"muted\">البطاقات والقواعد استكشافية مرشّحة تحتاج مراجعة المحلل، وليست تأكيداً.</p>",
                    a.rules_count,
                    data.findings.len(),
                    a.matched,
                    a.score,
                    level_label(&data.report_lang, &a.level)
                ));
            }
        }
        None => {
            if data.report_lang == "en" {
                body.push_str(
                    "<p>This evidence has not been evaluated with detection rules yet.</p>",
                );
            } else {
                body.push_str("<p>لم يُقيَّم هذا الدليل بعد بقواعد الكشف.</p>");
            }
        }
    }
    if let Some(notice) = unread_regions_notice(data) {
        body.push_str(&format!("<p><b>{notice}</b></p>"));
    }
    body.push_str("</section>");

    // Coverage
    if data.report_lang == "en" {
        body.push_str("<section><h2>Coverage status</h2>");
    } else {
        body.push_str("<section><h2>حالة التغطية</h2>");
    }
    // Coverage is where each plugin stands now; every run is in the provenance table.
    let latest = db::latest_runs(&data.runs);
    let failed_runs = latest.iter().filter(|r| !r.ok).count();
    let raw_runs: Vec<&PluginRunRow> = latest
        .iter()
        .copied()
        .filter(|r| r.ok && !r.analyzed)
        .collect();
    let truncated_runs: Vec<&PluginRunRow> = latest
        .iter()
        .copied()
        .filter(|r| r.rows_truncated || r.raw_truncated)
        .collect();
    let run_ids: std::collections::HashSet<&str> =
        latest.iter().map(|r| r.plugin.as_str()).collect();
    const KNOWN_PLUGINS: &[&str] = &[
        "windows.info.Info",
        "windows.svcscan.SvcScan",
        "windows.pslist.PsList",
        "windows.psscan.PsScan",
        "windows.pstree.PsTree",
        "windows.cmdline.CmdLine",
        "windows.handles.Handles",
        "windows.malware.malfind.Malfind",
        "windows.malware.psxview.PsXView",
        "windows.malware.ldrmodules.LdrModules",
        "windows.netscan.NetScan",
        "windows.netstat.NetStat",
        "windows.registry.userassist.UserAssist",
        "windows.registry.scheduled_tasks.ScheduledTasks",
        "windows.filescan.FileScan",
        "linux.lsof.Lsof",
        "linux.lsmod.Lsmod",
        "mac.list_files.List_Files",
        "mac.lsmod.Lsmod",
        "timeliner.Timeliner",
        "windows.dumpfiles.DumpFiles",
    ];
    let not_run: Vec<&str> = KNOWN_PLUGINS
        .iter()
        .copied()
        .filter(|p| !run_ids.contains(p))
        .collect();
    if data.report_lang == "en" {
        body.push_str(&format!(
            "<p>Ran <b>{}</b> plugins, <b>{}</b> failed, <b>{}</b> raw-only (stored but not parsed), <b>{}</b> not run (of {} in the library). \"No indicators\" means: within what was analyzed only - absence of evidence is not evidence of absence.</p>",
            latest.len(),
            failed_runs,
            raw_runs.len(),
            not_run.len(),
            KNOWN_PLUGINS.len()
        ));
    } else {
        body.push_str(&format!(
            "<p>شُغّلت <b>{}</b> إضافة، فشلت <b>{}</b>، خام فقط بلا تحليل <b>{}</b>، لم تُشغّل <b>{}</b> (من {} إضافة في المكتبة). «لا مؤشرات» تعني: ضمن ما فُحص فقط — غياب الدليل ليس دليلاً على سلامة الجهاز.</p>",
            latest.len(),
            failed_runs,
            raw_runs.len(),
            not_run.len(),
            KNOWN_PLUGINS.len()
        ));
    }
    if !raw_runs.is_empty() {
        if data.report_lang == "en" {
            body.push_str("<p style=\"font-size:12px\"><b>Raw only (not analyzed):</b> output is saved under raw/ and was not parsed into typed rows, so it must not be read as a clean result.</p><ul class=\"mono\" style=\"font-size:11px\">");
        } else {
            body.push_str("<p style=\"font-size:12px\"><b>خام فقط (غير محلل):</b> الخرج محفوظ تحت raw/ ولم يُحلَّل إلى صفوف، فلا يُقرأ كنتيجة نظيفة.</p><ul class=\"mono\" style=\"font-size:11px\">");
        }
        for run in &raw_runs {
            body.push_str(&format!("<li>{}</li>", esc(&run.plugin)));
        }
        body.push_str("</ul>");
    }
    if !truncated_runs.is_empty() {
        if data.report_lang == "en" {
            body.push_str("<p style=\"font-size:12px\"><b>Truncated results:</b> a plugin hit the row cap or raw-output quota, so the stored results are incomplete and must not be read as a full list.</p><ul class=\"mono\" style=\"font-size:11px\">");
        } else {
            body.push_str("<p style=\"font-size:12px\"><b>نتائج مقصوصة:</b> بلغت إحدى الإضافات حد الصفوف أو حصة الخرج الخام، لذلك النتائج المخزّنة ناقصة ولا تُقرأ كقائمة كاملة.</p><ul class=\"mono\" style=\"font-size:11px\">");
        }
        for run in &truncated_runs {
            let mut parts: Vec<String> = Vec::new();
            if run.rows_truncated {
                match (run.kept_rows, run.rows) {
                    (Some(kept), Some(total)) => {
                        parts.push(format!("rows=truncated kept={kept} total={total}"))
                    }
                    _ => parts.push("rows=truncated".to_string()),
                }
            }
            if run.raw_truncated {
                parts.push("raw=truncated".to_string());
            }
            body.push_str(&format!(
                "<li>{} · {}</li>",
                esc(&run.plugin),
                esc(&parts.join(" · "))
            ));
        }
        body.push_str("</ul>");
    }
    if failed_runs > 0 {
        if data.report_lang == "en" {
            body.push_str("<p style=\"font-size:12px\"><b>Failed:</b></p><ul class=\"mono\" style=\"font-size:11px\">");
        } else {
            body.push_str("<p style=\"font-size:12px\"><b>فشلت:</b></p><ul class=\"mono\" style=\"font-size:11px\">");
        }
        for run in latest.iter().filter(|r| !r.ok) {
            body.push_str(&format!(
                "<li>{} · {}</li>",
                esc(&run.plugin),
                esc(&run_error(data, run))
            ));
        }
        body.push_str("</ul>");
    }
    if !not_run.is_empty() {
        body.push_str(&format!(
            "<p style=\"font-size:12px\"><b>{}</b> <span class=\"mono\">{}</span></p>",
            l(data, "لم تُشغّل:", "Not run:"),
            esc(&not_run.join(", "))
        ));
    }
    body.push_str("</section>");

    // Case metadata
    if data.report_lang == "en" {
        body.push_str("<section><h2>Case data</h2><dl class=\"meta\">");
    } else {
        body.push_str("<section><h2>بيانات القضية</h2><dl class=\"meta\">");
    }
    for (label, value) in [
        (l(data, "رقم القضية", "Case ID"), case.id.clone()),
        (l(data, "الصورة", "Image"), case.image_name.clone()),
        (l(data, "المسار", "Path"), case.image_path.clone()),
        (
            l(data, "الحجم المقدّر", "Estimated size"),
            format!("{} ({})", case.image_size, human_size(case.image_size)),
        ),
        (l(data, "أُنشئت", "Created"), case.created_utc.clone()),
        (
            l(data, "المحلل", "Analyst"),
            if case.analyst.is_empty() {
                "—".to_string()
            } else {
                case.analyst.clone()
            },
        ),
        (
            l(data, "نظام التشغيل", "Operating system"),
            os_display(case),
        ),
        (
            l(data, "إصدار Volatility", "Volatility version"),
            case.vol_version.clone().unwrap_or_else(|| "—".into()),
        ),
    ] {
        body.push_str(&format!(
            "<div><dt>{}</dt><dd>{}</dd></div>",
            esc(label),
            esc(&value)
        ));
    }
    body.push_str("</dl></section>");

    // Evidence integrity
    if data.report_lang == "en" {
        body.push_str("<section><h2>Evidence integrity</h2><dl class=\"meta\">");
    } else {
        body.push_str("<section><h2>سلامة الدليل</h2><dl class=\"meta\">");
    }
    body.push_str(&format!(
        "<div><dt>SHA-256</dt><dd class=\"mono\">{}</dd></div>",
        esc(&case.sha256)
    ));
    if data.report_lang == "en" {
        body.push_str(&format!(
            "<div><dt>Stored size</dt><dd class=\"mono\">{} bytes</dd></div>",
            case.image_size
        ));
    } else {
        body.push_str(&format!(
            "<div><dt>الحجم المحفوظ</dt><dd class=\"mono\">{} بايت</dd></div>",
            case.image_size
        ));
    }
    if data.report_lang == "en" {
        body.push_str(&format!(
            "<div><dt>Image status now (size)</dt><dd>{}</dd></div>",
            if size_changed {
                "The current size could not be read or has changed - review the image before relying on it"
            } else {
                "The current size matches the stored size - a size comparison only, which does not prove byte integrity"
            }
        ));
    } else {
        body.push_str(&format!(
            "<div><dt>حالة الصورة الآن (الحجم)</dt><dd>{}</dd></div>",
            if size_changed {
                "تعذّر قراءة الحجم الحالي أو تغيّر — راجع الصورة قبل الاعتماد"
            } else {
                "الحجم الحالي مطابق للحجم المحفوظ — مقارنة حجم فقط، ولا تثبت سلامة البايتات"
            }
        ));
    }
    if data.report_lang == "en" {
        body.push_str(&format!(
            "<div><dt>Image hash now (SHA-256)</dt><dd>{}</dd></div>",
        match &data.image_sha256_now {
            Some(digest) if digest.eq_ignore_ascii_case(&case.sha256) => if data.report_lang == "en" {
                format!("<span class=\"mono\">{}</span> - Matches the stored hash (full verification)", esc(digest))
            } else {
                format!("<span class=\"mono\">{}</span> — مطابقة للبصمة المحفوظة (تحقق كامل)", esc(digest))
            },
            Some(digest) => if data.report_lang == "en" {
                format!("<span class=\"mono\">{}</span> - Does not match the stored hash (full verification) - stop relying and review the image", esc(digest))
            } else {
                format!("<span class=\"mono\">{}</span> — غير مطابقة للبصمة المحفوظة (تحقق كامل) — أوقف الاعتماد وراجع الصورة", esc(digest))
            },
            None => if data.report_lang == "en" { "Full verification was not requested at export; the comparison above is by size only.".to_string() } else { "لم يُطلب تحقق كامل عند التصدير؛ المقارنة أعلاه بالحجم فقط.".to_string() },
        }
        ));
    } else {
        body.push_str(&format!(
            "<div><dt>بصمة الصورة الآن (SHA-256)</dt><dd>{}</dd></div>",
        match &data.image_sha256_now {
            Some(digest) if digest.eq_ignore_ascii_case(&case.sha256) => if data.report_lang == "en" {
                format!("<span class=\"mono\">{}</span> - Matches the stored hash (full verification)", esc(digest))
            } else {
                format!("<span class=\"mono\">{}</span> — مطابقة للبصمة المحفوظة (تحقق كامل)", esc(digest))
            },
            Some(digest) => if data.report_lang == "en" {
                format!("<span class=\"mono\">{}</span> - Does not match the stored hash (full verification) - stop relying and review the image", esc(digest))
            } else {
                format!("<span class=\"mono\">{}</span> — غير مطابقة للبصمة المحفوظة (تحقق كامل) — أوقف الاعتماد وراجع الصورة", esc(digest))
            },
            None => if data.report_lang == "en" { "Full verification was not requested at export; the comparison above is by size only.".to_string() } else { "لم يُطلب تحقق كامل عند التصدير؛ المقارنة أعلاه بالحجم فقط.".to_string() },
        }
        ));
    }
    body.push_str(
        if data.report_lang == "en" { "<div><dt>Handling</dt><dd>The image was read read-only; no changes were written to it.</dd></div>" } else { "<div><dt>التعامل</dt><dd>قُرئت الصورة للقراءة فقط؛ لم تُكتب أي تغييرات عليها.</dd></div>" },
    );
    if data.report_lang == "en" {
        body.push_str(&format!(
            "<div><dt>Export time</dt><dd class=\"mono\">{}</dd></div>",
            esc(&data.exported_utc)
        ));
    } else {
        body.push_str(&format!(
            "<div><dt>وقت التصدير</dt><dd class=\"mono\">{}</dd></div>",
            esc(&data.exported_utc)
        ));
    }
    body.push_str("</dl></section>");

    if is_custody(data) || data.include_tree {
        if data.report_lang == "en" {
            body.push_str("<section><h2>Process tree</h2>");
        } else {
            body.push_str("<section><h2>سلسلة العمليات</h2>");
        }
        let depth_names: Vec<String> = data
            .procs
            .iter()
            .take(if is_custody(data) { 40 } else { 300 })
            .map(|p| format!("{} (PID {})", p.name, p.pid))
            .collect();
        body.push_str(&format!(
            "<p class=\"mono chain\">{}</p>",
            esc(&if depth_names.is_empty() {
                "—".to_string()
            } else {
                depth_names.join(" → ")
            })
        ));
        body.push_str("</section>");
    }

    if !data.runs.is_empty() {
        if data.report_lang == "en" {
            body.push_str("<section><h2>Plugin runs and provenance</h2>");
        } else {
            body.push_str("<section><h2>تشغيل الإضافات والإثباتات</h2>");
        }
        body.push_str(&html_table(
            data,
            if data.report_lang == "en" {
                &[
                    "Plugin",
                    "Start (UTC)",
                    "End (UTC)",
                    "Rows",
                    "Exit",
                    "Status",
                    "Engine",
                    "Command (argv)",
                    "Symbols / options",
                    "Raw output",
                ]
            } else {
                &[
                    "الإضافة",
                    "البدء (UTC)",
                    "الانتهاء (UTC)",
                    "الصفوف",
                    "الخروج",
                    "الحالة",
                    "المحرك",
                    "الأمر (argv)",
                    "الرموز / الخيارات",
                    "الإخراج الخام",
                ]
            },
            data.runs
                .iter()
                .map(|r| {
                    let engine = match (
                        r.engine_label.as_deref(),
                        r.engine_path.as_deref(),
                        r.engine_sha256.as_deref(),
                    ) {
                        (label, Some(path), sha) => {
                            let short: String = sha.unwrap_or("—").chars().take(16).collect();
                            format!(
                                "{} · {} · sha256 {} · v{}",
                                label.unwrap_or("engine"),
                                path,
                                short,
                                r.vol_version.as_deref().unwrap_or("—")
                            )
                        }
                        _ => "—".into(),
                    };
                    let command = if r.argv.is_empty() {
                        "—".into()
                    } else {
                        r.argv.join(" ")
                    };
                    let mut options = Vec::new();
                    options.push(if r.offline { "offline" } else { "online" }.to_string());
                    if let Some(p) = r.parallelism.as_deref() {
                        options.push(format!("parallelism={p}"));
                    }
                    if let Some(t) = r.timeout_secs {
                        options.push(format!("timeout={t}s"));
                    }
                    if r.rows_truncated {
                        let detail = match (r.kept_rows, r.rows) {
                            (Some(kept), Some(total)) => {
                                format!("rows=truncated kept={kept} total={total}")
                            }
                            _ => "rows=truncated".to_string(),
                        };
                        options.push(detail);
                    }
                    if r.raw_truncated {
                        options.push("raw=truncated".to_string());
                    }
                    let symbols = r.symbols_dir.clone().unwrap_or_else(|| "—".into());
                    let raw = if r.raw_files.is_empty() {
                        "—".into()
                    } else {
                        r.raw_files.join(", ")
                    };
                    vec![
                        r.plugin.clone(),
                        r.started_utc.clone(),
                        r.finished_utc.clone().unwrap_or_else(|| "—".into()),
                        r.rows.map(|n| n.to_string()).unwrap_or_else(|| "—".into()),
                        r.exit_code
                            .map(|c| c.to_string())
                            .unwrap_or_else(|| "—".into()),
                        if !r.ok {
                            "failed".into()
                        } else if r.analyzed {
                            "ok".into()
                        } else {
                            "raw-only (not analyzed)".into()
                        },
                        engine,
                        command,
                        format!("{} · {}", symbols, options.join(" · ")),
                        raw,
                    ]
                })
                .collect(),
        ));
        body.push_str("</section>");
    }

    if is_tech(data) || (data.include_tree && !is_custody(data)) {
        let mut rows: Vec<Vec<String>> = Vec::new();
        for finding in data.findings.iter().filter(|f| f.kind == "proc") {
            let evidence = source_suffix(finding, &finding.evidence);
            rows.push(vec![
                finding.pid.to_string(),
                finding.rule_id.clone(),
                finding.tone.clone(),
                evidence,
            ]);
        }
        if data.report_lang == "en" {
            body.push_str("<section><h2>Heuristic rule findings</h2>");
        } else {
            body.push_str("<section><h2>نتائج قواعد العمليات</h2>");
        }
        if data.report_lang == "en" {
            body.push_str(&html_table(
                data,
                &["PID", "Rule", "Score", "Evidence"],
                rows,
            ));
        } else {
            if data.report_lang == "en" {
                body.push_str(&html_table(
                    data,
                    &["PID", "Rule", "Score", "Evidence"],
                    rows,
                ));
            } else {
                body.push_str(&html_table(
                    data,
                    &["PID", "القاعدة", "الدرجة", "الدليل"],
                    rows,
                ));
            }
        }
        body.push_str("</section>");
    }

    // Imported Windows events (EVTX) — shown in every template as a compact
    // summary, so the executive report also cites the record count and the
    // process links (matched / reused PID / unmatched) instead of hiding them.
    if !data.events.is_empty() {
        let matched = data
            .events
            .iter()
            .filter(|e| e.verdict == "matched")
            .count();
        let reused = data
            .events
            .iter()
            .filter(|e| e.verdict == "before-process")
            .count();
        let unmatched = data.events.len() - matched - reused;
        if data.report_lang == "en" {
            body.push_str("<section><h2>Event log (EVTX)</h2>");
        } else {
            body.push_str("<section><h2>سجل الأحداث (EVTX)</h2>");
        }
        if data.report_lang == "en" {
            body.push_str(&format!(
                "<p class=\"muted\">{} events imported from Windows logs: {} matched to a process, {} PID reuse (event older than process creation), {} with no matching process.</p>",
                data.events.len(),
                matched,
                reused,
                unmatched
            ));
        } else {
            body.push_str(&format!(
                "<p class=\"muted\">{} حدثاً مستورداً من سجلات Windows: {} مرتبط بعملية، {} إعادة استخدام PID (الحدث أقدم من إنشاء العملية)، {} بلا عملية مطابقة.</p>",
                data.events.len(),
                matched,
                reused,
                unmatched
            ));
        }
        let rows: Vec<Vec<String>> = data
            .events
            .iter()
            .take(15)
            .map(|e| {
                vec![
                    e.utc.clone(),
                    e.provider.clone(),
                    e.event_id.clone(),
                    e.process.clone().unwrap_or_else(|| "—".into()),
                    verdict_label(&data.report_lang, &e.verdict).to_string(),
                ]
            })
            .collect();
        body.push_str(&html_table(
            data,
            if data.report_lang == "en" {
                &["Time (UTC)", "Provider", "ID", "Process", "Link"]
            } else {
                &["الوقت (UTC)", "المزوّد", "المعرّف", "العملية", "الربط"]
            },
            rows,
        ));
        if data.events.len() > 15 {
            if data.report_lang == "en" {
                body.push_str(&format!(
                    "<p class=\"muted\">… {} more events in the technical report (tech) and the unified timeline.</p>",
                    data.events.len() - 15
                ));
            } else {
                body.push_str(&format!(
                    "<p class=\"muted\">… {} حدثاً إضافياً في التقرير التقني (tech) والخط الزمني الموحّد.</p>",
                    data.events.len() - 15
                ));
            }
        }
        body.push_str("</section>");
    }

    if is_tech(data) {
        let mut rows: Vec<Vec<String>> = Vec::new();
        for region in data.findings.iter().filter(|f| f.kind == "mem") {
            let evidence = source_suffix(region, &region.evidence);
            rows.push(vec![
                region.pid.to_string(),
                region.rule_id.clone(),
                "mem".into(),
                evidence,
            ]);
        }
        if data.report_lang == "en" {
            body.push_str("<section><h2>Memory regions (malfind)</h2>");
        } else {
            body.push_str("<section><h2>مناطق الذاكرة (malfind)</h2>");
        }
        if data.report_lang == "en" {
            body.push_str(&html_table(
                data,
                &["PID", "Rule", "Type", "Evidence"],
                rows,
            ));
        } else {
            if data.report_lang == "en" {
                body.push_str(&html_table(
                    data,
                    &["PID", "Rule", "Type", "Evidence"],
                    rows,
                ));
            } else {
                body.push_str(&html_table(
                    data,
                    &["PID", "القاعدة", "النوع", "الدليل"],
                    rows,
                ));
            }
        }
        body.push_str("</section>");
    }

    if is_tech(data) {
        let mut rows: Vec<Vec<String>> = Vec::new();
        for conn in data.net.iter().take(300) {
            rows.push(vec![
                conn.owner.clone(),
                conn.proto.clone(),
                if conn.state == "LISTENING" || conn.state.is_empty() {
                    conn.local_addr.clone()
                } else {
                    conn.foreign_addr.clone()
                },
                if conn.state == "LISTENING" || conn.state.is_empty() {
                    conn.local_port.to_string()
                } else {
                    conn.foreign_port.to_string()
                },
                conn.state.clone(),
            ]);
        }
        if data.report_lang == "en" {
            body.push_str("<section><h2>Network connections</h2>");
        } else {
            body.push_str("<section><h2>اتصالات الشبكة</h2>");
        }
        body.push_str(&html_table(
            data,
            if data.report_lang == "en" {
                &["Process", "Protocol", "Endpoint", "Port", "State"]
            } else {
                &["العملية", "البروتوكول", "الطرف", "المنفذ", "الحالة"]
            },
            rows,
        ));
        body.push_str("</section>");

        let mut rows: Vec<Vec<String>> = Vec::new();
        for row in data.info.iter().take(60) {
            rows.push(vec![row.key.clone(), row.value.clone()]);
        }
        if data.report_lang == "en" {
            body.push_str("<section><h2>System info (windows.info)</h2>");
        } else {
            body.push_str("<section><h2>بيانات النظام (windows.info)</h2>");
        }
        if data.report_lang == "en" {
            body.push_str(&html_table(data, &["Variable", "Value"], rows));
        } else {
            if data.report_lang == "en" {
                body.push_str(&html_table(data, &["Variable", "Value"], rows));
            } else {
                body.push_str(&html_table(data, &["المتغير", "القيمة"], rows));
            }
        }
        body.push_str("</section>");

        if data.report_lang == "en" {
            body.push_str("<section><h2>Timeline (UTC)</h2>");
        } else {
            body.push_str("<section><h2>الخط الزمني (UTC)</h2>");
        }
        if data.timeline.is_empty() {
            if data.report_lang == "en" {
                body.push_str("<p class=\"muted\">No events to display.</p>");
            } else {
                if data.report_lang == "en" {
                    body.push_str("<p class=\"muted\">No events to display.</p>");
                } else {
                    body.push_str("<p class=\"muted\">لا أحداث لعرضها.</p>");
                }
            }
        } else {
            body.push_str("<ul class=\"mono\" style=\"font-size:11px\">");
            for event in data.timeline.iter().take(200) {
                let tone_mark = match event.tone.as_str() {
                    "warn" => " ⚠",
                    "accent" if event.source == "evtx" => " · EVT",
                    _ => "",
                };
                body.push_str(&format!(
                    "<li>{} · {} · {}{}</li>",
                    esc(&event.utc),
                    esc(&event.label),
                    esc(&event.source),
                    tone_mark
                ));
            }
            body.push_str("</ul>");
        }
        body.push_str("</section>");

        if !data.events.is_empty() {
            let rows: Vec<Vec<String>> = data
                .events
                .iter()
                .take(80)
                .map(|e| {
                    vec![
                        e.utc.clone(),
                        e.provider.clone(),
                        e.event_id.clone(),
                        e.process.clone().unwrap_or_else(|| "—".into()),
                        verdict_label(&data.report_lang, &e.verdict).to_string(),
                    ]
                })
                .collect();
            if data.report_lang == "en" {
                body.push_str("<section><h2>Event log (EVTX)</h2>");
            } else {
                body.push_str("<section><h2>سجل الأحداث (EVTX)</h2>");
            }
            if data.report_lang == "en" {
                body.push_str(&format!(
                    "<p class=\"muted\">{} events imported; each event was matched to a process from the image when found.</p>",
                    data.events.len()
                ));
            } else {
                body.push_str(&format!(
                    "<p class=\"muted\">{} حدثاً مستورداً؛ رُبط كل حدث بعملية من الصورة حين وُجدت.</p>",
                    data.events.len()
                ));
            }
            body.push_str(&html_table(
                data,
                if data.report_lang == "en" {
                    &["Time (UTC)", "Provider", "ID", "Process", "Link"]
                } else {
                    &["الوقت (UTC)", "المزوّد", "المعرّف", "العملية", "الربط"]
                },
                rows,
            ));
            body.push_str("</section>");
        }
    }

    if data.include_mitre {
        if data.report_lang == "en" {
            body.push_str("<section><h2>Candidate ATT&CK techniques (needs review)</h2>");
        } else {
            body.push_str("<section><h2>تقنيات ATT&CK المرشّحة (بحاجة لمراجعة)</h2>");
        }
        if data.attack.is_empty() {
            if data.report_lang == "en" {
                body.push_str(
                    "<p class=\"muted\">No card without evidence from one of the plugins.</p>",
                );
            } else {
                if data.report_lang == "en" {
                    body.push_str(
                        "<p class=\"muted\">No card without evidence from one of the plugins.</p>",
                    );
                } else {
                    body.push_str("<p class=\"muted\">لا بطاقة بدون دليل من إحدى الإضافات.</p>");
                }
            }
        } else {
            body.push_str("<ul class=\"attack\">");
            for card in &data.attack {
                body.push_str(&format!(
                    "<li><b class=\"mono\">{}</b> · {} · {}</li>",
                    esc(&card.id),
                    esc(&card.name),
                    esc(&card.tactic)
                ));
                for evidence in &card.evidence {
                    body.push_str(&format!("<div class=\"evidence\">{}</div>", esc(evidence)));
                }
            }
            body.push_str("</ul>");
        }
        body.push_str("</section>");
    }

    // Persistence artifacts: source file hash, process link and ATT&CK coverage.
    if data.report_lang == "en" {
        body.push_str("<section><h2>Persistence artifacts (Linux/macOS)</h2>");
    } else {
        body.push_str("<section><h2>آليات الثبات (Linux/macOS)</h2>");
    }
    if data.persistence.is_empty() {
        body.push_str(if data.report_lang == "en" {
            "<p class=\"muted\">No persistence analysis stored for this case.</p>"
        } else {
            "<p class=\"muted\">لا يوجد تحليل ثبات محفوظ لهذه القضية.</p>"
        });
    } else {
        let coverage = persistence_attack(data);
        if !coverage.is_empty() {
            let line = coverage
                .iter()
                .map(|(id, n)| format!("{} ×{}", id, n))
                .collect::<Vec<_>>()
                .join(" · ");
            body.push_str(&format!(
                "<p class=\"muted\">{} {}</p>",
                if data.report_lang == "en" {
                    "ATT&CK coverage:"
                } else {
                    "تغطية ATT&CK:"
                },
                esc(&line)
            ));
        }
        let rows = data
            .persistence
            .iter()
            .map(|p| {
                let key = format!("{}::{}", p.kind, p.path);
                let linked = data
                    .notes
                    .iter()
                    .filter(|n| {
                        n.target_kind == "persistence"
                            && n.target_id.as_deref() == Some(key.as_str())
                    })
                    .map(|n| {
                        let mut text = String::new();
                        if let Some(tag) = &n.tag {
                            text.push_str(&format!("#{tag} "));
                        }
                        text.push_str(&n.text);
                        text
                    })
                    .collect::<Vec<_>>()
                    .join(" | ");
                vec![
                    p.os.clone(),
                    p.kind.clone(),
                    p.confidence.clone(),
                    p.mitre.clone().unwrap_or_default(),
                    p.path.clone(),
                    p.sha256
                        .clone()
                        .map(|h| h.chars().take(12).collect())
                        .unwrap_or_default(),
                    p.source_pid.map(|pid| pid.to_string()).unwrap_or_default(),
                    p.source_process.clone().unwrap_or_default(),
                    p.detail.clone(),
                    linked,
                ]
            })
            .collect();
        body.push_str(&html_table(
            data,
            if data.report_lang == "en" {
                &[
                    "OS",
                    "Kind",
                    "Confidence",
                    "ATT&CK",
                    "Path",
                    "SHA-256",
                    "PID",
                    "Process",
                    "Detail",
                    "Notes",
                ]
            } else {
                &[
                    "النظام",
                    "النوع",
                    "الثقة",
                    "ATT&CK",
                    "المسار",
                    "SHA-256",
                    "PID",
                    "العملية",
                    "التفصيل",
                    "الملاحظات",
                ]
            },
            rows,
        ));
    }
    body.push_str("</section>");

    if data.include_ioc {
        if data.report_lang == "en" {
            body.push_str("<section><h2>Indicators of compromise</h2>");
        } else {
            body.push_str("<section><h2>مؤشرات الاختراق</h2>");
        }
        let targets = ioc_targets(data);
        if targets.is_empty() {
            if data.report_lang == "en" {
                body.push_str("<p class=\"muted\">No network indicators reached risk weight.</p>");
            } else {
                if data.report_lang == "en" {
                    body.push_str(
                        "<p class=\"muted\">No network indicators reached risk weight.</p>",
                    );
                } else {
                    body.push_str("<p class=\"muted\">لا مؤشرات شبكية بلغت وزن الخطر.</p>");
                }
            }
        } else {
            body.push_str("<ul class=\"ioc\">");
            for target in targets {
                body.push_str(&format!("<li class=\"mono\">{}</li>", esc(&target)));
            }
            body.push_str("</ul>");
        }
        body.push_str("</section>");
    }

    if data.include_yara {
        if data.report_lang == "en" {
            body.push_str("<section><h2>YARA matches</h2>");
        } else {
            body.push_str("<section><h2>مطابقات YARA</h2>");
        }
        if data.yara.is_empty() {
            if data.report_lang == "en" {
                body.push_str("<p class=\"muted\">No YARA matches saved for this case.</p>");
            } else {
                body.push_str("<p class=\"muted\">لا مطابقات YARA محفوظة لهذه القضية.</p>");
            }
        } else {
            if let Some(first) = data.yara.first() {
                if data.report_lang == "en" {
                    body.push_str(&format!(
                        "<p class=\"muted\">Rules: <span class=\"mono\">{}</span> · SHA-256: <span class=\"mono\">{}</span> · Scan time: <span class=\"mono\">{}</span> · Plugin: <span class=\"mono\">{}</span></p>",
                        esc(&first.rules_path),
                        esc(&first.rules_sha256),
                        esc(&first.scanned_utc),
                        esc(&first.plugin)
                    ));
                } else {
                    body.push_str(&format!(
                        "<p class=\"muted\">القواعد: <span class=\"mono\">{}</span> · SHA-256: <span class=\"mono\">{}</span> · وقت الفحص: <span class=\"mono\">{}</span> · الإضافة: <span class=\"mono\">{}</span></p>",
                        esc(&first.rules_path),
                        esc(&first.rules_sha256),
                        esc(&first.scanned_utc),
                        esc(&first.plugin)
                    ));
                }
            }
            body.push_str("<ul class=\"ioc\">");
            for count in &data.yara_counts {
                body.push_str(&format!(
                    "<li class=\"mono\">{} · {} · {}</li>",
                    esc(&count.rule),
                    esc(&count.plugin),
                    count.count
                ));
            }
            body.push_str("</ul>");
            body.push_str(&html_table(
                data,
                &["Rule", "Offset", "PID", "Process", "Component", "Value"],
                data.yara
                    .iter()
                    .take(REPORT_LIST_LIMIT as usize)
                    .map(|m| {
                        vec![
                            m.rule.clone(),
                            m.offset.clone().unwrap_or_default(),
                            m.pid.map(|p| p.to_string()).unwrap_or_default(),
                            m.target.clone().unwrap_or_default(),
                            m.component.clone().unwrap_or_default(),
                            m.value.clone().unwrap_or_default(),
                        ]
                    })
                    .collect(),
            ));
        }
        body.push_str("</section>");
    }

    if data.include_files {
        if data.report_lang == "en" {
            body.push_str("<section><h2>Extracted files and hashes</h2>");
        } else {
            body.push_str("<section><h2>الملفات المستخرجة والبصمات</h2>");
        }
        if data.files.is_empty() {
            if data.report_lang == "en" {
                body.push_str(
                    "<p class=\"muted\">No files extracted from memory for this case.</p>",
                );
            } else {
                body.push_str("<p class=\"muted\">لا ملفات مستخرجة من الذاكرة لهذه القضية.</p>");
            }
        } else {
            body.push_str(&html_table(
                data,
                &["File", "Size", "SHA-256", "Dumped (UTC)", "Path"],
                data.files
                    .iter()
                    .take(REPORT_LIST_LIMIT as usize)
                    .map(|f| {
                        vec![
                            f.name.clone(),
                            f.size.to_string(),
                            f.sha256.clone(),
                            f.dumped_utc.clone(),
                            f.path.clone(),
                        ]
                    })
                    .collect(),
            ));
            if data.report_lang == "en" {
                body.push_str("<p class=\"muted\">Hashes are computed from bytes extracted from memory and may differ from the original file's hash on disk.</p>");
            } else {
                body.push_str("<p class=\"muted\">البصمات محسوبة من البايتات المستخرجة من الذاكرة، وقد تختلف عن بصمة الملف الأصلي على القرص.</p>");
            }
        }
        body.push_str("</section>");
    }

    if !data.contradictions.is_empty() {
        if data.report_lang == "en" {
            body.push_str(
                "<section><h2>Contradiction review (review items, not evidence of concealment)</h2><ul>",
            );
        } else {
            body.push_str(
                "<section><h2>مراجعة التناقضات (عناصر مراجعة، وليست دليلاً على إخفاء)</h2><ul>",
            );
        }
        for c in &data.contradictions {
            body.push_str(&format!(
                "<li><b class=\"mono\">{}</b> · PID {} · {} <span class=\"muted\">· {}</span></li>",
                esc(&c.kind),
                c.pid,
                esc(&c.detail),
                esc(&c.source)
            ));
        }
        body.push_str("</ul></section>");
    }

    if !data.notes.is_empty() {
        if data.report_lang == "en" {
            body.push_str("<section><h2>Analyst notebook</h2><ul>");
        } else {
            body.push_str("<section><h2>دفتر المحلل</h2><ul>");
        }
        for note in &data.notes {
            body.push_str(&format!(
                "<li><b>[{}]</b> {} <span class=\"muted\">· {}</span></li>",
                esc(&note.status),
                esc(&note.text),
                esc(&note.created_utc)
            ));
        }
        body.push_str("</ul></section>");
    }

    if is_tech(data) || is_custody(data) {
        let mut rows: Vec<Vec<String>> = Vec::new();
        for entry in &data.audit {
            rows.push(vec![
                entry.utc.clone(),
                entry.action.clone(),
                entry.detail.clone(),
            ]);
        }
        if data.report_lang == "en" {
            body.push_str("<section><h2>Audit log (UTC)</h2>");
        } else {
            body.push_str("<section><h2>سجل التدقيق (UTC)</h2>");
        }
        if data.report_lang == "en" {
            body.push_str(&html_table(data, &["Time", "Action", "Detail"], rows));
        } else {
            body.push_str(&html_table(data, &["الوقت", "الإجراء", "التفصيل"], rows));
        }
        body.push_str("</section>");
    }

    // The method page is part of every template: a reader who cannot check the
    // report cannot rely on it, whatever its purpose.
    body.push_str(&how_html(data));

    let badge_color = match data.assessment.as_ref().map(|a| a.level.as_str()) {
        Some("high") => "#9C1530",
        Some("sus") => "#8A5A08",
        _ => "#0C6B58",
    };

    format!(
        r#"<!doctype html>
<html dir="{dir}" lang="{lang}"><head><meta charset="utf-8">
<title>{title} — {id}</title>
<style>
  @page {{ size: A4; margin: 16mm 14mm; }}
  * {{ box-sizing: border-box; }}
  body {{ font-family: "Segoe UI", "Tahoma", sans-serif; color: #121A33; margin: 0; font-size: 12.5px; line-height: 1.7; }}
  header {{ border-bottom: 3px solid #121A33; padding-bottom: 8px; margin-bottom: 14px; display: flex; justify-content: space-between; align-items: center; gap: 12px; }}
  h1 {{ font-size: 20px; margin: 0; }}
  .sub {{ color: #4A5578; font-size: 11.5px; }}
  .badge {{ padding: 4px 12px; border-radius: 99px; background: {badge_color}; color: #fff; font-weight: 700; white-space: nowrap; }}
  section {{ margin: 0 0 16px; break-inside: avoid-page; }}
  h2 {{ font-size: 14px; margin: 0 0 6px; padding-bottom: 3px; border-bottom: 1px solid #C5CDE3; }}
  .meta {{ display: grid; grid-template-columns: 1fr 1fr; gap: 4px 18px; margin: 0; }}
  .meta div {{ display: flex; gap: 8px; }}
  .meta dt {{ color: #4A5578; min-width: 90px; }}
  .meta dd {{ margin: 0; overflow-wrap: anywhere; }}
  .mono {{ font-family: "Consolas", "Courier New", monospace; direction: ltr; unicode-bidi: embed; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 11px; }}
  th, td {{ border: 1px solid #D5DCEB; padding: 4px 6px; text-align: start; vertical-align: top; overflow-wrap: anywhere; }}
  th {{ background: #EDF1FA; }}
  .muted, .empty {{ color: #4A5578; }}
  .chain {{ background: #F2F5FC; padding: 8px; border-radius: 6px; }}
  ul {{ margin: 0; padding-inline-start: 18px; }}
  .evidence {{ font-family: "Consolas", monospace; direction: ltr; font-size: 10.5px; color: #33405F; }}
  footer {{ margin-top: 18px; border-top: 1px solid #C5CDE3; padding-top: 6px; font-size: 11px; color: #4A5578; }}
  .cover {{ border: 1.5px solid #121A33; border-radius: 8px; padding: 10px 12px; margin: 0 0 16px; background: #F7F9FE; }}
  .cover-grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 6px 18px; }}
  .cover-grid div {{ display: flex; flex-direction: column; }}
  .cover-grid .wide {{ grid-column: 1 / -1; }}
  .cover-grid span {{ font-size: 10.5px; color: #4A5578; }}
  .cover-grid b {{ font-size: 11.5px; overflow-wrap: anywhere; }}
  .cover-chain {{ margin-top: 9px; border-top: 1px dashed #C5CDE3; padding-top: 7px; display: flex; flex-direction: column; gap: 3px; }}
  .cover-chain > span:first-child {{ font-weight: 700; }}
  .cover-chain b {{ font-size: 11px; overflow-wrap: anywhere; }}
  pre.mono {{ background: #F2F5FC; border: 1px solid #D5DCEB; border-radius: 6px; padding: 7px 9px; font-size: 10.5px; white-space: pre-wrap; }}
</style></head>
<body>
<header>
  <div>
    <h1>{title}</h1>
    <div class="sub">{id} · {image}</div>
  </div>
  <span class="badge">{score_label}</span>
</header>
{cover}
{body}
<footer>VEXORA {version} · FORENSIC INTELLIGENCE STUDIO · {audit_label} · {time_label}: {exported} · {sha_label}: {sha}</footer>
</body></html>"#,
        dir = if data.report_lang == "en" {
            "ltr"
        } else {
            "rtl"
        },
        lang = esc(&data.report_lang),
        title = esc(title),
        id = esc(&case.id),
        image = esc(&case.image_name),
        badge_color = badge_color,
        score_label = esc(&format!(
            "{} · {}",
            score.map(|s| s.to_string()).unwrap_or_else(|| "—".into()),
            level
        )),
        body = body,
        cover = cover_html(data),
        exported = esc(&data.exported_utc),
        sha = esc(&case.sha256),
        audit_label = if data.report_lang == "en" {
            "audit log UTC"
        } else {
            "سجل تدقيق UTC"
        },
        time_label = l(data, "الوقت", "Time"),
        sha_label = l(data, "SHA-256 للصورة", "Image SHA-256"),
        version = env!("CARGO_PKG_VERSION"),
    )
}

fn docx_heading(out: &mut Vec<String>, text: &str) {
    out.push(format!(
        "<w:p><w:pPr><w:bidi/><w:spacing w:before=\"240\" w:after=\"80\"/></w:pPr><w:r><w:rPr><w:b/><w:sz w:val=\"28\"/></w:rPr><w:t xml:space=\"preserve\">{}</w:t></w:r></w:p>",
        esc(text)
    ));
}

fn docx_line(out: &mut Vec<String>, text: &str) {
    out.push(format!(
        "<w:p><w:pPr><w:bidi/></w:pPr><w:r><w:t xml:space=\"preserve\">{}</w:t></w:r></w:p>",
        esc(text)
    ));
}

fn docx_mono(out: &mut Vec<String>, text: &str) {
    out.push(format!(
        "<w:p><w:pPr><w:bidi/></w:pPr><w:r><w:rPr><w:rFonts w:ascii=\"Consolas\" w:hAnsi=\"Consolas\"/><w:sz w:val=\"18\"/></w:rPr><w:t xml:space=\"preserve\">{}</w:t></w:r></w:p>",
        esc(text)
    ));
}

fn docx_document(data: &ReportData) -> String {
    let case = &data.case;
    let title = report_title(data);
    let mut paragraphs: Vec<String> = Vec::new();

    docx_heading(&mut paragraphs, &format!("{title} — {}", case.id));
    // A report is only trustworthy if it says which build produced it.
    let line_ver = if data.report_lang == "en" {
        format!(
            "VEXORA {} — FORENSIC INTELLIGENCE STUDIO · export {}",
            env!("CARGO_PKG_VERSION"),
            data.exported_utc
        )
    } else {
        format!(
            "VEXORA {} — FORENSIC INTELLIGENCE STUDIO · تصدير {}",
            env!("CARGO_PKG_VERSION"),
            data.exported_utc
        )
    };
    docx_line(&mut paragraphs, &line_ver);
    let line_img = if data.report_lang == "en" {
        format!(
            "Image: {} · Size: {} bytes",
            case.image_name, case.image_size
        )
    } else {
        format!(
            "الصورة: {} · الحجم: {} بايت",
            case.image_name, case.image_size
        )
    };
    docx_line(&mut paragraphs, &line_img);
    let analyst_str = if case.analyst.is_empty() {
        "—".to_string()
    } else {
        case.analyst.clone()
    };
    let line_analyst = if data.report_lang == "en" {
        format!("Analyst: {}", analyst_str)
    } else {
        format!("المحلل: {}", analyst_str)
    };
    docx_line(&mut paragraphs, &line_analyst);
    let os_label = os_display(case);
    let line_created = if data.report_lang == "en" {
        format!(
            "Created: {} · OS: {} · Volatility: {}",
            case.created_utc,
            os_label.clone(),
            case.vol_version.clone().unwrap_or_else(|| "—".into())
        )
    } else {
        format!(
            "أُنشئت: {} · نظام: {} · Volatility: {}",
            case.created_utc,
            os_label.clone(),
            case.vol_version.clone().unwrap_or_else(|| "—".into())
        )
    };
    docx_line(&mut paragraphs, &line_created);

    // The cover carries the chain head: it is the one value a reader can check
    // against the package without opening this report in any application.
    docx_heading(
        &mut paragraphs,
        if data.report_lang == "en" {
            "Cover"
        } else {
            "الغلاف"
        },
    );
    let line_case = if data.report_lang == "en" {
        format!("Case ID: {} · Image: {}", case.id, case.image_name)
    } else {
        format!("رقم القضية: {} · الصورة: {}", case.id, case.image_name)
    };
    docx_line(&mut paragraphs, &line_case);
    docx_mono(&mut paragraphs, &format!("image_sha256: {}", case.sha256));
    docx_mono(
        &mut paragraphs,
        &format!("exported_utc: {}", data.exported_utc),
    );
    docx_heading(
        &mut paragraphs,
        if data.report_lang == "en" {
            "Chain of custody header"
        } else {
            "رأس سلسلة التدقيق"
        },
    );
    let line_links = if data.report_lang == "en" {
        format!(
            "{} · {} links · {}",
            data.chain_head,
            data.chain_entries,
            if data.chain_ok { "intact" } else { "broken" }
        )
    } else {
        format!(
            "{} · {} رابطاً · {}",
            data.chain_head,
            data.chain_entries,
            if data.chain_ok {
                "سليمة"
            } else {
                "مكسورة"
            }
        )
    };
    docx_mono(&mut paragraphs, &line_links);
    docx_line(&mut paragraphs, &seal_line(data));
    docx_line(
        &mut paragraphs,
        if data.report_lang == "en" {
            "This header is recomputed from audit.json inside the package; see \"How it is recomputed\" at the end of the report."
        } else {
            "هذا الرأس يُعاد حسابه من audit.json داخل الحزمة؛ انظر «كيف يُعاد الحساب» في آخر التقرير."
        },
    );

    docx_heading(
        &mut paragraphs,
        if data.report_lang == "en" {
            "Evidence integrity"
        } else {
            "سلامة الدليل"
        },
    );
    docx_mono(&mut paragraphs, &format!("SHA-256: {}", case.sha256));
    docx_line(
        &mut paragraphs,
        if data
            .image_size_now
            .map(|n| n == case.image_size)
            .unwrap_or(false)
        {
            if data.report_lang == "en" {
                "Current size matches stored size (size comparison only)."
            } else {
                "الحجم الحالي مطابق للحجم المحفوظ (مقارنة حجم فقط)."
            }
        } else {
            if data.report_lang == "en" {
                "Could not verify current size or it changed - review the image before relying on it."
            } else {
                "تعذّر التحقق من الحجم الحالي أو تغيّر — راجع الصورة قبل الاعتماد."
            }
        },
    );
    docx_line(
        &mut paragraphs,
        match &data.image_sha256_now {
            Some(digest) if digest.eq_ignore_ascii_case(&case.sha256) => {
                if data.report_lang == "en" {
                    "Current SHA-256 matches the stored one (full verification)."
                } else {
                    "بصمة SHA-256 الحالية مطابقة للمحفوظة (تحقق كامل)."
                }
            }
            Some(_) => {
                if data.report_lang == "en" {
                    "Current SHA-256 does not match the stored one - stop relying and review the image."
                } else {
                    "بصمة SHA-256 الحالية غير مطابقة للمحفوظة — أوقف الاعتماد وراجع الصورة."
                }
            }
            None => {
                if data.report_lang == "en" {
                    "Full verification was not requested; comparison is by size only and does not prove byte integrity."
                } else {
                    "لم يُطلب تحقق كامل؛ المقارنة بالحجم فقط ولا تثبت سلامة البايتات."
                }
            }
        },
    );
    docx_line(
        &mut paragraphs,
        if data.report_lang == "en" {
            "The image was read read-only and no changes were written to it."
        } else {
            "الصورة قُرئت للقراءة فقط ولم تُكتب أي تغييرات عليها."
        },
    );

    docx_heading(
        &mut paragraphs,
        if data.report_lang == "en" {
            "Assessment"
        } else {
            "التقييم"
        },
    );
    match &data.assessment {
        Some(a) => {
            let line_score = if data.report_lang == "en" {
                format!(
                    "Score {}/100 — {} · rules: {} · findings: {} · weighted risk: {}",
                    a.score,
                    level_label(&data.report_lang, &a.level),
                    a.rules_count,
                    data.findings.len(),
                    a.matched
                )
            } else {
                format!(
                    "الدرجة {}/100 — {} · قواعد: {} · ملاحظات: {} · بلغ وزن الخطر: {}",
                    a.score,
                    level_ar(&a.level),
                    a.rules_count,
                    data.findings.len(),
                    a.matched
                )
            };
            docx_line(&mut paragraphs, &line_score);
            docx_line(
                &mut paragraphs,
                if data.report_lang == "en" {
                    "Rules and cards are exploratory candidates requiring analyst review."
                } else {
                    "القواعد والبطاقات استكشافية مرشّحة تحتاج مراجعة المحلل."
                },
            );
        }
        None => {
            if data.report_lang == "en" {
                docx_line(&mut paragraphs, "This evidence has not been evaluated yet.");
            } else {
                docx_line(&mut paragraphs, "لم يُقيَّم هذا الدليل بعد.");
            }
        }
    }
    if let Some(notice) = unread_regions_notice(data) {
        docx_line(&mut paragraphs, &notice);
    }

    if is_custody(data) || data.include_tree {
        docx_heading(
            &mut paragraphs,
            if data.report_lang == "en" {
                "Process tree"
            } else {
                "سلسلة العمليات"
            },
        );
        let names: Vec<String> = data
            .procs
            .iter()
            .take(if is_custody(data) { 40 } else { 200 })
            .map(|p| format!("{} ({})", p.name, p.pid))
            .collect();
        docx_mono(
            &mut paragraphs,
            &if names.is_empty() {
                "—".to_string()
            } else {
                names.join(" -> ")
            },
        );
    }

    if is_tech(data) || (data.include_tree && !is_custody(data)) {
        docx_heading(
            &mut paragraphs,
            if data.report_lang == "en" {
                "Heuristic rule findings"
            } else {
                "نتائج قواعد العمليات"
            },
        );
        for finding in data.findings.iter().filter(|f| f.kind == "proc").take(200) {
            docx_mono(
                &mut paragraphs,
                &format!(
                    "[{}] PID {} · {} · {}",
                    finding.rule_id, finding.pid, finding.tone, finding.evidence
                ),
            );
        }
    }

    if data.include_mitre {
        docx_heading(
            &mut paragraphs,
            if data.report_lang == "en" {
                "Candidate ATT&CK techniques (needs review)"
            } else {
                "تقنيات ATT&CK المرشّحة (بحاجة لمراجعة)"
            },
        );
        if data.attack.is_empty() {
            if data.report_lang == "en" {
                docx_line(
                    &mut paragraphs,
                    "No card without evidence from one of the plugins.",
                );
            } else {
                docx_line(&mut paragraphs, "لا بطاقة بدون دليل من إحدى الإضافات.");
            };
        }
        for card in &data.attack {
            docx_mono(
                &mut paragraphs,
                &format!("{} · {} · {}", card.id, card.name, card.tactic),
            );
            for evidence in &card.evidence {
                docx_mono(&mut paragraphs, &format!("  {evidence}"));
            }
        }
    }

    if data.include_ioc {
        docx_heading(
            &mut paragraphs,
            if data.report_lang == "en" {
                "Indicators of compromise"
            } else {
                "مؤشرات الاختراق"
            },
        );
        let targets = ioc_targets(data);
        if targets.is_empty() {
            if data.report_lang == "en" {
                docx_line(
                    &mut paragraphs,
                    "No network indicators reached risk weight.",
                );
            } else {
                docx_line(&mut paragraphs, "لا مؤشرات شبكية بلغت وزن الخطر.");
            };
        }
        for target in targets {
            docx_mono(&mut paragraphs, &target);
        }
    }

    if data.include_yara {
        docx_heading(
            &mut paragraphs,
            if data.report_lang == "en" {
                "YARA matches"
            } else {
                "مطابقات YARA"
            },
        );
        if data.yara.is_empty() {
            if data.report_lang == "en" {
                docx_line(&mut paragraphs, "No YARA matches saved for this case.");
            } else {
                docx_line(&mut paragraphs, "لا مطابقات YARA محفوظة لهذه القضية.");
            };
        } else {
            if let Some(first) = data.yara.first() {
                docx_mono(&mut paragraphs, &format!("rules: {}", first.rules_path));
                docx_mono(
                    &mut paragraphs,
                    &format!("rules_sha256: {}", first.rules_sha256),
                );
                docx_mono(
                    &mut paragraphs,
                    &format!(
                        "scanned_utc: {} · plugin: {}",
                        first.scanned_utc, first.plugin
                    ),
                );
            }
            for count in &data.yara_counts {
                docx_mono(
                    &mut paragraphs,
                    &format!("{} · {} · {}", count.rule, count.plugin, count.count),
                );
            }
            for m in data.yara.iter().take(REPORT_LIST_LIMIT as usize) {
                docx_mono(
                    &mut paragraphs,
                    &format!(
                        "{} · {} · PID {} · {} · {}",
                        m.rule,
                        m.offset.clone().unwrap_or_default(),
                        m.pid
                            .map(|p| p.to_string())
                            .unwrap_or_else(|| "-".to_string()),
                        m.target.clone().unwrap_or_default(),
                        m.value.clone().unwrap_or_default()
                    ),
                );
            }
        }
    }

    if !data.events.is_empty() {
        docx_heading(
            &mut paragraphs,
            if data.report_lang == "en" {
                "Event log (EVTX)"
            } else {
                "سجل الأحداث (EVTX)"
            },
        );
        let matched = data
            .events
            .iter()
            .filter(|e| e.verdict == "matched")
            .count();
        let reused = data
            .events
            .iter()
            .filter(|e| e.verdict == "before-process")
            .count();
        docx_line(
            &mut paragraphs,
            &if data.report_lang == "en" {
                format!(
                    "{} events from Windows logs: {} matched to a process, {} PID reuse, {} with no matching process.",
                    data.events.len(),
                    matched,
                    reused,
                    data.events.len() - matched - reused
                )
            } else {
                format!(
                    "{} حدثاً من سجلات Windows: {} مرتبط بعملية، {} إعادة استخدام PID، {} بلا عملية مطابقة.",
                    data.events.len(),
                    matched,
                    reused,
                    data.events.len() - matched - reused
                )
            },
        );
        for event in data.events.iter().take(REPORT_LIST_LIMIT as usize) {
            docx_mono(
                &mut paragraphs,
                &format!(
                    "{} · {} #{} · {} · {}",
                    event.utc,
                    event.provider,
                    event.event_id,
                    event.process.clone().unwrap_or_else(|| "—".into()),
                    verdict_label(&data.report_lang, &event.verdict)
                ),
            );
        }
    }

    if data.include_files {
        docx_heading(
            &mut paragraphs,
            if data.report_lang == "en" {
                "Extracted files and hashes"
            } else {
                "الملفات المستخرجة والبصمات"
            },
        );
        if data.files.is_empty() {
            docx_line(
                &mut paragraphs,
                l(
                    data,
                    "لا ملفات مستخرجة من الذاكرة لهذه القضية.",
                    "No files extracted from memory for this case.",
                ),
            );
        }
        for f in data.files.iter().take(REPORT_LIST_LIMIT as usize) {
            docx_mono(
                &mut paragraphs,
                &format!("{} · {} B · {} · {}", f.name, f.size, f.sha256, f.path),
            );
        }
    }

    if !data.contradictions.is_empty() {
        docx_heading(
            &mut paragraphs,
            if data.report_lang == "en" {
                "Contradiction review"
            } else {
                "مراجعة التناقضات"
            },
        );
        for c in &data.contradictions {
            docx_mono(
                &mut paragraphs,
                &format!("[{}] PID {} · {} · {}", c.kind, c.pid, c.detail, c.source),
            );
        }
    }

    if !data.runs.is_empty() {
        docx_heading(
            &mut paragraphs,
            if data.report_lang == "en" {
                "Run provenance"
            } else {
                "إثباتات التشغيل"
            },
        );
        let truncated_runs: Vec<&PluginRunRow> = db::latest_runs(&data.runs)
            .into_iter()
            .filter(|r| r.rows_truncated || r.raw_truncated)
            .collect();
        if !truncated_runs.is_empty() {
            let warning = if data.report_lang == "en" {
                format!(
                    "Truncated results: {} run(s) hit the row cap or raw-output quota; stored results are incomplete and must not be read as a full list: {}",
                    truncated_runs.len(),
                    truncated_runs
                        .iter()
                        .map(|r| r.plugin.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            } else {
                format!(
                    "نتائج مقصوصة: {} تشغيل بلغ حد الصفوف أو حصة الخرج الخام؛ النتائج المخزّنة ناقصة ولا تُقرأ كقائمة كاملة: {}",
                    truncated_runs.len(),
                    truncated_runs
                        .iter()
                        .map(|r| r.plugin.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            };
            docx_line(&mut paragraphs, &warning);
        }
        for r in &data.runs {
            let status = if !r.ok {
                "failed"
            } else if r.analyzed {
                "ok"
            } else {
                "raw-only (not analyzed)"
            };
            let engine = match (
                r.engine_label.as_deref(),
                r.engine_path.as_deref(),
                r.engine_sha256.as_deref(),
            ) {
                (label, Some(path), sha) => format!(
                    "{} · {} · sha256 {} · v{}",
                    label.unwrap_or("engine"),
                    path,
                    sha.unwrap_or("—"),
                    r.vol_version.as_deref().unwrap_or("—")
                ),
                _ => "—".into(),
            };
            let mut options = Vec::new();
            options.push(if r.offline { "offline" } else { "online" }.to_string());
            if let Some(p) = r.parallelism.as_deref() {
                options.push(format!("parallelism={p}"));
            }
            if let Some(t) = r.timeout_secs {
                options.push(format!("timeout={t}s"));
            }
            if r.rows_truncated {
                let detail = match (r.kept_rows, r.rows) {
                    (Some(kept), Some(total)) => {
                        format!("rows=truncated kept={kept} total={total}")
                    }
                    _ => "rows=truncated".to_string(),
                };
                options.push(detail);
            }
            if r.raw_truncated {
                options.push("raw=truncated".to_string());
            }
            docx_mono(
                &mut paragraphs,
                &format!(
                    "{} · {} · exit={} · rows={} · {} · symbols={} · {}",
                    r.plugin,
                    status,
                    r.exit_code
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "—".into()),
                    r.rows.map(|n| n.to_string()).unwrap_or_else(|| "—".into()),
                    engine,
                    r.symbols_dir.as_deref().unwrap_or("—"),
                    options.join(" · ")
                ),
            );
            if !r.argv.is_empty() {
                docx_mono(&mut paragraphs, &format!("argv: {}", r.argv.join(" ")));
            }
            if !r.raw_files.is_empty() {
                docx_mono(&mut paragraphs, &format!("raw: {}", r.raw_files.join(", ")));
            }
        }
    }

    if is_tech(data) || is_custody(data) {
        docx_heading(
            &mut paragraphs,
            if data.report_lang == "en" {
                "Audit log (UTC)"
            } else {
                "سجل التدقيق (UTC)"
            },
        );
        for entry in &data.audit {
            docx_mono(
                &mut paragraphs,
                &format!("{} · {} · {}", entry.utc, entry.action, entry.detail),
            );
        }
    }

    how_docx(&mut paragraphs, data);

    docx_heading(
        &mut paragraphs,
        if data.report_lang == "en" {
            "Export data"
        } else {
            "بيانات التصدير"
        },
    );
    docx_mono(
        &mut paragraphs,
        &format!("exported_utc: {}", data.exported_utc),
    );
    docx_mono(&mut paragraphs, &format!("template: {}", data.template));

    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>{}<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1134" w:right="1134" w:bottom="1134" w:left="1134"/></w:sectPr></w:body></w:document>"#,
        if data.report_lang == "en" {
            // The paragraph helpers write right-to-left, as Arabic needs.
            paragraphs.join("").replace("<w:bidi/>", "")
        } else {
            paragraphs.join("")
        }
    )
}

fn docx_package(data: &ReportData) -> Vec<u8> {
    let content_types = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#;
    let rels = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#;
    let document = docx_document(data);
    zip_store(&[
        (
            "[Content_Types].xml".to_string(),
            content_types.as_bytes().to_vec(),
        ),
        ("_rels/.rels".to_string(), rels.as_bytes().to_vec()),
        ("word/document.xml".to_string(), document.into_bytes()),
    ])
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

fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

/// Minimal ZIP writer (stored entries) so DOCX needs no extra crate.
/// A stored-entry ZIP. Used for the DOCX package and for the case package.
pub(crate) fn zip_store(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut central: Vec<u8> = Vec::new();
    const DOS_TIME: u16 = 0;
    const DOS_DATE: u16 = 0x0021; // 1980-01-01

    for (name, data) in entries {
        let offset = out.len() as u32;
        let crc = crc32(data);
        push_u32(&mut out, 0x0403_4b50);
        push_u16(&mut out, 20);
        push_u16(&mut out, 0x0800); // UTF-8 names
        push_u16(&mut out, 0); // stored
        push_u16(&mut out, DOS_TIME);
        push_u16(&mut out, DOS_DATE);
        push_u32(&mut out, crc);
        push_u32(&mut out, data.len() as u32);
        push_u32(&mut out, data.len() as u32);
        push_u16(&mut out, name.len() as u16);
        push_u16(&mut out, 0);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);

        push_u32(&mut central, 0x0201_4b50);
        push_u16(&mut central, 20);
        push_u16(&mut central, 20);
        push_u16(&mut central, 0x0800);
        push_u16(&mut central, 0);
        push_u16(&mut central, DOS_TIME);
        push_u16(&mut central, DOS_DATE);
        push_u32(&mut central, crc);
        push_u32(&mut central, data.len() as u32);
        push_u32(&mut central, data.len() as u32);
        push_u16(&mut central, name.len() as u16);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u32(&mut central, 0);
        push_u32(&mut central, offset);
        central.extend_from_slice(name.as_bytes());
    }

    let central_offset = out.len() as u32;
    out.extend_from_slice(&central);
    push_u32(&mut out, 0x0605_4b50);
    push_u16(&mut out, 0);
    push_u16(&mut out, 0);
    push_u16(&mut out, entries.len() as u16);
    push_u16(&mut out, entries.len() as u16);
    push_u32(&mut out, central.len() as u32);
    push_u32(&mut out, central_offset);
    push_u16(&mut out, 0);
    out
}

/// Minimal ZIP reader for stored (method 0) archives produced by `zip_store`.
/// Returns (name, bytes) pairs. Ignores directories and unknown entries.
pub(crate) fn zip_read(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    // Locate end-of-central-directory record.
    if bytes.len() < 22 {
        return Err("أرشيف ZIP تالف: حجم غير كافٍ.".to_string());
    }
    let mut eocd = None;
    let search_start = bytes.len().saturating_sub(65557);
    for i in (search_start..=bytes.len() - 22).rev() {
        if bytes[i] == 0x50 && bytes[i + 1] == 0x4b && bytes[i + 2] == 0x05 && bytes[i + 3] == 0x06
        {
            eocd = Some(i);
            break;
        }
    }
    let eocd = eocd.ok_or_else(|| "أرشيف ZIP تالف: لم يُعثر على EOCD.".to_string())?;
    let central_offset = u32::from_le_bytes([
        bytes[eocd + 16],
        bytes[eocd + 17],
        bytes[eocd + 18],
        bytes[eocd + 19],
    ]) as usize;
    let central_size = u32::from_le_bytes([
        bytes[eocd + 12],
        bytes[eocd + 13],
        bytes[eocd + 14],
        bytes[eocd + 15],
    ]) as usize;
    let num_entries = u16::from_le_bytes([bytes[eocd + 10], bytes[eocd + 11]]) as usize;

    let mut out = Vec::new();
    let mut pos = central_offset;
    let central_end = central_offset + central_size;
    for _ in 0..num_entries {
        if pos + 46 > central_end || pos + 46 > bytes.len() {
            break;
        }
        if bytes[pos] != 0x50
            || bytes[pos + 1] != 0x4b
            || bytes[pos + 2] != 0x01
            || bytes[pos + 3] != 0x02
        {
            return Err("أرشيف ZIP تالف: ترويسة مركزية غير صالحة.".to_string());
        }
        let method = u16::from_le_bytes([bytes[pos + 10], bytes[pos + 11]]);
        let crc = u32::from_le_bytes([
            bytes[pos + 16],
            bytes[pos + 17],
            bytes[pos + 18],
            bytes[pos + 19],
        ]);
        let size = u32::from_le_bytes([
            bytes[pos + 20],
            bytes[pos + 21],
            bytes[pos + 22],
            bytes[pos + 23],
        ]) as usize;
        let name_len = u16::from_le_bytes([bytes[pos + 28], bytes[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([bytes[pos + 30], bytes[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([bytes[pos + 32], bytes[pos + 33]]) as usize;
        let local_offset = u32::from_le_bytes([
            bytes[pos + 42],
            bytes[pos + 43],
            bytes[pos + 44],
            bytes[pos + 45],
        ]) as usize;
        let name = String::from_utf8_lossy(&bytes[pos + 46..pos + 46 + name_len]).to_string();
        pos += 46 + name_len + extra_len + comment_len;

        if method != 0 {
            // Only stored (uncompressed) entries are supported.
            continue;
        }
        if name.ends_with('/') {
            continue;
        }
        // Read local header to get data offset.
        if local_offset + 30 > bytes.len() {
            return Err("أرشيف ZIP تالف: إزاحة محلية غير صالحة.".to_string());
        }
        let l_name_len =
            u16::from_le_bytes([bytes[local_offset + 26], bytes[local_offset + 27]]) as usize;
        let l_extra_len =
            u16::from_le_bytes([bytes[local_offset + 28], bytes[local_offset + 29]]) as usize;
        let data_start = local_offset + 30 + l_name_len + l_extra_len;
        let data_end = data_start + size;
        if data_end > bytes.len() {
            return Err("أرشيف ZIP تالف: بيانات مقطوعة.".to_string());
        }
        let data = bytes[data_start..data_end].to_vec();
        // Verify CRC.
        if crc32(&data) != crc {
            return Err(format!("أرشيف ZIP تالف: CRC غير مطابق لـ {}.", name));
        }
        out.push((name, data));
    }
    Ok(out)
}

/// Print-to-PDF engines, most likely first. Edge ships with Windows, but some
/// builds and policies exit 0 without writing the file, so Chrome is a real
/// fallback rather than a nicety.
fn printing_engines() -> Vec<PathBuf> {
    let candidates = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    ];
    candidates
        .iter()
        .map(PathBuf::from)
        .filter(|p| p.is_file())
        .collect()
}

fn file_url(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    let encoded: String = raw
        .chars()
        .map(|c| match c {
            ' ' => "%20".to_string(),
            other => other.to_string(),
        })
        .collect();
    format!("file:///{encoded}")
}

fn stamp(utc: &str) -> String {
    utc.chars()
        .filter(|c| c.is_ascii_digit() || *c == 'T')
        .collect::<String>()
        .replace('T', "-")
}

pub fn export(
    conn: &mut rusqlite::Connection,
    req: &ExportRequest,
    mut on_progress: impl FnMut(u64, u64),
) -> Result<ExportResult, String> {
    let format = req.format.to_ascii_lowercase();
    if !matches!(format.as_str(), "json" | "docx" | "pdf" | "stix" | "misp") {
        return Err(format!("صيغة تقرير غير مدعومة: {}", req.format));
    }
    // Exporting writes a report file and audit rows, so a sealed case must be
    // reopened first. The database audit trigger is the second line of defence.
    db::ensure_open(conn, &req.case_id)?;
    let case = db::get_case(conn, &req.case_id)?
        .ok_or_else(|| format!("القضية غير موجودة: {}", req.case_id))?;
    crate::case::verify_image_matches(&case)?;
    let data = collect(conn, req, &mut on_progress)?;
    let dir = PathBuf::from(&data.case.case_dir).join("reports");
    std::fs::create_dir_all(&dir).map_err(|e| format!("تعذر إنشاء مجلد التقارير: {e}"))?;

    let stem = format!(
        "{}-{}-{}",
        data.case.id,
        data.template,
        stamp(&data.exported_utc)
    );
    let path = dir.join(format!("{stem}.{format}"));

    match format.as_str() {
        "json" => {
            let payload = serde_json::json!({
                "tool": format!(
                    "VEXORA {} — FORENSIC INTELLIGENCE STUDIO",
                    env!("CARGO_PKG_VERSION")
                ),
                "exportedUtc": data.exported_utc,
                "template": data.template,
                "case": &data.case,
                "assessment": &data.assessment,
                "memoryRegionsNotChecked": data.unread_regions,
                "timeline": &data.timeline,
                "events": &data.events,
                "findings": &data.findings,
                "runs": &data.runs,
                "persistence": {
                    "count": data.persistence.len(),
                    "findings": &data.persistence,
                    "attackCoverage": persistence_attack(&data)
                        .iter()
                        .map(|(id, n)| serde_json::json!({"id": id, "count": n}))
                        .collect::<Vec<_>>(),
                },
                "yara": {
                    "rulesPath": data.yara.first().map(|m| &m.rules_path),
                    "rulesSha256": data.yara.first().map(|m| &m.rules_sha256),
                    "scannedUtc": data.yara.first().map(|m| &m.scanned_utc),
                    "plugin": data.yara.first().map(|m| &m.plugin),
                    "counts": &data.yara_counts,
                    "matches": &data.yara,
                },
                "contradictions": &data.contradictions,
                "attack": data.attack.iter().map(|a| serde_json::json!({
                    "id": a.id, "name": a.name, "tactic": a.tactic,
                    "status": a.status, "evidence": a.evidence
                })).collect::<Vec<_>>(),
                "files": {
                    "included": data.include_files,
                    "extracted": data.files.iter().map(|f| serde_json::json!({
                        "name": f.name,
                        "size": f.size,
                        "sha256": f.sha256,
                        "dumpedUtc": f.dumped_utc,
                        "path": f.path,
                    })).collect::<Vec<_>>(),
                },
                "integrity": {
                    "imageSha256": data.case.sha256,
                    "imageSha256Now": data.image_sha256_now,
                    "imageSize": data.case.image_size,
                    "imageSizeNow": data.image_size_now,
                    "sizeUnchanged": data.image_size_now.map(|n| n == data.case.image_size).unwrap_or(false),
                    "hashVerified": data.verify_image && data.image_sha256_now.is_some(),
                    "hashUnchanged": data
                        .image_sha256_now
                        .as_ref()
                        .map(|digest| digest.eq_ignore_ascii_case(&data.case.sha256)),
                    "readOnly": true,
                },
                "includes": {
                    "tree": data.include_tree,
                    "mitre": data.include_mitre,
                    "ioc": data.include_ioc,
                    "yara": data.include_yara,
                    "files": data.include_files,
                },
                // The machine-readable twin of the method page: a consumer can
                // re-check the chain and the seal from these values alone.
                "forensic": {
                    "chainOk": data.chain_ok,
                    "chainEntries": data.chain_entries,
                    "chainHead": data.chain_head,
                    "sealedUtc": data.seal_utc,
                    "sealHash": data.seal_hash,
                    "sealSignature": data.seal_signature,
                    "sealPublicKey": data.seal_public_key,
                    "reopenReason": data.seal_reopen_reason,
                    "verifier": "vexora-verify",
                },
            });
            let text = serde_json::to_string_pretty(&payload)
                .map_err(|e| format!("تعذر توليد JSON: {e}"))?;
            std::fs::write(&path, text.as_bytes())
                .map_err(|e| format!("تعذر كتابة التقرير: {e}"))?;
        }
        "docx" => {
            let bytes = docx_package(&data);
            std::fs::write(&path, &bytes).map_err(|e| format!("تعذر كتابة DOCX: {e}"))?;
        }
        "stix" => {
            let payload = stix_bundle(&data);
            let text = serde_json::to_string_pretty(&payload)
                .map_err(|e| format!("تعذر توليد STIX: {e}"))?;
            std::fs::write(&path, text.as_bytes()).map_err(|e| format!("تعذر كتابة STIX: {e}"))?;
        }
        "misp" => {
            let payload = misp_event(&data);
            let text = serde_json::to_string_pretty(&payload)
                .map_err(|e| format!("تعذر توليد MISP: {e}"))?;
            std::fs::write(&path, text.as_bytes()).map_err(|e| format!("تعذر كتابة MISP: {e}"))?;
        }
        _ => {
            let engines = printing_engines();
            if engines.is_empty() {
                return Err(
                    "لم يُعثر على Microsoft Edge أو Google Chrome لإنتاج PDF. يمكن تصدير DOCX أو JSON."
                        .to_string(),
                );
            }
            let html_path = dir.join(format!("{stem}.html"));
            std::fs::write(&html_path, report_html(&data).as_bytes())
                .map_err(|e| format!("تعذر كتابة نسخة HTML للطباعة: {e}"))?;

            let profile_root = std::env::temp_dir().join(format!(
                "fs-report-profile-{}-{}",
                std::process::id(),
                stamp(&data.exported_utc)
            ));
            let mut failures: Vec<String> = Vec::new();
            // One profile per engine: a directory that Chromium build A has written
            // to is rejected by build B ("Settings version is not 1"), which quietly
            // kills the fallback instead of falling back.
            for (index, engine) in engines.iter().enumerate() {
                let profile = profile_root.join(index.to_string());
                let _ = std::fs::remove_dir_all(&profile);
                let _ = std::fs::create_dir_all(&profile);
                let args = vec![
                    "--headless=new".to_string(),
                    "--disable-gpu".to_string(),
                    "--no-pdf-header-footer".to_string(),
                    "--no-first-run".to_string(),
                    format!("--user-data-dir={}", profile.to_string_lossy()),
                    format!("--print-to-pdf={}", path.to_string_lossy()),
                    file_url(&html_path),
                ];
                let mut cmd = std::process::Command::new(engine);
                cmd.args(&args);
                #[cfg(windows)]
                {
                    use std::os::windows::process::CommandExt;
                    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                    cmd.creation_flags(CREATE_NO_WINDOW);
                }
                let name = engine
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| engine.to_string_lossy().to_string());
                // Pipes deadlock here: Chromium's helper processes keep the inherited
                // handles open long after the print finishes, so `output()` never
                // returns. Send the chatter to a file and wait for the process only.
                let log_path = profile_root.join(format!("{index}.log"));
                if let Ok(log) = std::fs::File::create(&log_path) {
                    let out = log
                        .try_clone()
                        .map(std::process::Stdio::from)
                        .unwrap_or_else(|_| std::process::Stdio::null());
                    cmd.stdout(out).stderr(std::process::Stdio::from(log));
                }
                cmd.stdin(std::process::Stdio::null());
                let status = cmd.status();
                if status.is_ok() && !path.is_file() {
                    // The printer may still be flushing the last bytes.
                    std::thread::sleep(std::time::Duration::from_millis(500));
                }
                match status {
                    Ok(_) if path.is_file() => break,
                    Ok(status) => {
                        let chatter = std::fs::read_to_string(&log_path).unwrap_or_default();
                        let tail: String = chatter.trim().chars().rev().take(240).collect();
                        let tail: String = tail.chars().rev().collect();
                        failures.push(if tail.is_empty() {
                            format!("{name}: خرج {status} دون إنتاج ملف [{}]", args.join(" "))
                        } else {
                            format!("{name}: خرج {status} — {tail}")
                        });
                    }
                    Err(e) => failures.push(format!("{name}: {e}")),
                }
            }
            let _ = std::fs::remove_dir_all(&profile_root);
            if !path.is_file() {
                // Kept on purpose: the printable HTML is a usable fallback for the
                // examiner when no browser will print on this machine.
                return Err(format!(
                    "لم يُنتج محرك الطباعة ملف PDF. {} — نسخة HTML جاهزة للطباعة: {}",
                    failures.join(" · "),
                    html_path.display()
                ));
            }
            let _ = std::fs::remove_file(&html_path);
        }
    }

    let bytes = std::fs::metadata(&path)
        .map_err(|e| format!("تعذر قراءة التقرير بعد الكتابة: {e}"))?
        .len();
    let sha256 = hash::sha256_file(&path, |_, _| {})?;
    let shown = path.to_string_lossy().to_string();

    // The export-time re-hash belongs in the audit trail, not only in the report.
    if data.verify_image {
        let now = data.image_sha256_now.clone().unwrap_or_default();
        let same = !now.is_empty() && now.eq_ignore_ascii_case(&data.case.sha256);
        let action = if same {
            "image.verified"
        } else {
            "image.changed"
        };
        let detail = format!(
            "state={} stored={} now={}",
            if same { "match" } else { "changed" },
            &data.case.sha256[..data.case.sha256.len().min(16)],
            if now.is_empty() {
                "-".to_string()
            } else {
                now[..now.len().min(16)].to_string()
            }
        );
        db::audit(conn, Some(&data.case.id), action, &detail)?;
        let _ = db::append_audit_file(
            Path::new(&data.case.case_dir),
            &timefmt::now_utc(),
            &data.case.id,
            action,
            &detail,
        );
    }

    let detail = format!(
        "format={format} template={} bytes={bytes} sha256={sha256}",
        data.template
    );
    db::audit(conn, Some(&data.case.id), "report.export", &detail)?;
    let _ = db::append_audit_file(
        Path::new(&data.case.case_dir),
        &timefmt::now_utc(),
        &data.case.id,
        "report.export",
        &format!("{detail} path={shown}"),
    );

    Ok(ExportResult {
        path: shown,
        bytes,
        sha256,
        format,
    })
}

// ---------------------------------------------------------------------------
// STIX 2.1 bundle + MISP event export
// ---------------------------------------------------------------------------

fn new_uuid() -> String {
    // STIX/MISP ids are UUID-based; generate a v4 from getrandom (no uuid crate dep).
    let mut b = [0u8; 16];
    let _ = getrandom::getrandom(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13],
        b[14], b[15]
    )
}

fn stix_id(kind: &str) -> String {
    format!("{kind}--{}", new_uuid())
}

fn stix_bundle(data: &ReportData) -> serde_json::Value {
    let now = data.exported_utc.clone();
    let case = &data.case;
    let mut objects: Vec<serde_json::Value> = Vec::new();

    // 1. Identity (analyst)
    let identity_id = stix_id("identity");
    objects.push(serde_json::json!({
        "type": "identity",
        "spec_version": "2.1",
        "id": identity_id,
        "created": now,
        "modified": now,
        "name": case.analyst,
        "identity_class": "individual"
    }));

    // 2. Observed processes (process SCO)
    for p in data.procs.iter().take(500) {
        let mut obj = serde_json::json!({
            "type": "process",
            "spec_version": "2.1",
            "id": stix_id("process"),
            "created": now,
            "modified": now,
            "pid": p.pid,
            "name": p.name,
            "command_line": p.cmd.clone().unwrap_or_default(),
            "created_time": p.created_utc,
        });
        if let Some(path) = &p.path {
            if !path.is_empty() {
                obj["current_working_directory"] = serde_json::json!(path);
            }
        }
        objects.push(obj);
    }

    // 3. Network connections (network-traffic SCO + ipv4-addr)
    for n in data.net.iter().take(500) {
        let src_id = stix_id("ipv4-addr");
        let dst_id = stix_id("ipv4-addr");
        objects.push(serde_json::json!({
            "type": "ipv4-addr",
            "spec_version": "2.1",
            "id": src_id,
            "value": n.local_addr
        }));
        objects.push(serde_json::json!({
            "type": "ipv4-addr",
            "spec_version": "2.1",
            "id": dst_id,
            "value": n.foreign_addr
        }));
        objects.push(serde_json::json!({
            "type": "network-traffic",
            "spec_version": "2.1",
            "id": stix_id("network-traffic"),
            "src_ref": src_id,
            "dst_ref": dst_id,
            "src_port": n.local_port,
            "dst_port": n.foreign_port,
            "protocols": [n.proto.to_lowercase()],
        }));
    }

    // 4. Extracted files (file SCO)
    for f in data.files.iter().take(500) {
        objects.push(serde_json::json!({
            "type": "file",
            "spec_version": "2.1",
            "id": stix_id("file"),
            "name": f.name,
            "size": f.size,
            "hashes": { "SHA-256": f.sha256 }
        }));
    }

    // 5. Indicators (findings)
    for finding in data.findings.iter().take(500) {
        let pattern = if finding.pid > 0 {
            format!(
                "[process:pid = {} AND process:command_line = '{}']",
                finding.pid,
                finding.evidence.replace('\\', "\\\\").replace('\'', "\\'")
            )
        } else {
            format!(
                "[process:command_line = '{}']",
                finding.evidence.replace('\\', "\\\\").replace('\'', "\\'")
            )
        };
        objects.push(serde_json::json!({
            "type": "indicator",
            "spec_version": "2.1",
            "id": stix_id("indicator"),
            "created": now,
            "modified": now,
            "name": finding.rule_id,
            "description": finding.evidence,
            "pattern": pattern,
            "pattern_type": "stix",
            "valid_from": now,
            "indicator_types": ["malicious-activity"],
            "created_by_ref": identity_id
        }));
    }

    // 6. Attack patterns (ATT&CK)
    for a in &data.attack {
        objects.push(serde_json::json!({
            "type": "attack-pattern",
            "spec_version": "2.1",
            "id": stix_id("attack-pattern"),
            "created": now,
            "modified": now,
            "name": a.name,
            "description": a.tactic,
            "external_references": [{
                "source_name": "mitre-attack",
                "external_id": a.id
            }]
        }));
    }

    // 7. Report grouping everything
    let object_refs: Vec<String> = objects
        .iter()
        .map(|o| o["id"].as_str().unwrap_or("").to_string())
        .collect();
    objects.push(serde_json::json!({
        "type": "report",
        "spec_version": "2.1",
        "id": stix_id("report"),
        "created": now,
        "modified": now,
        "name": format!("VEXORA case {}", case.id),
        "description": format!("Memory forensics report — image {} ({} bytes)", case.image_name, case.image_size),
        "published": now,
        "object_refs": object_refs,
        "created_by_ref": identity_id,
        "report_types": ["threat-report"]
    }));

    serde_json::json!({
        "type": "bundle",
        "id": format!("bundle--{}", new_uuid()),
        "objects": objects
    })
}

fn misp_event(data: &ReportData) -> serde_json::Value {
    let case = &data.case;
    let mut attributes: Vec<serde_json::Value> = Vec::new();
    // Processes
    for p in data.procs.iter().take(500) {
        attributes.push(serde_json::json!({
            "type": "process",
            "category": "Artifacts dropped",
            "value": format!("{} (PID {})", p.name, p.pid),
            "comment": p.cmd.clone().unwrap_or_default(),
            "to_ids": false
        }));
    }
    // Network
    for n in data.net.iter().take(500) {
        attributes.push(serde_json::json!({
            "type": "ip-dst",
            "category": "Network activity",
            "value": n.foreign_addr,
            "comment": format!("{}:{} -> {}:{} ({})", n.local_addr, n.local_port, n.foreign_addr, n.foreign_port, n.proto),
            "to_ids": true
        }));
    }
    // Files
    for f in data.files.iter().take(500) {
        attributes.push(serde_json::json!({
            "type": "sha256",
            "category": "Artifacts dropped",
            "value": f.sha256,
            "comment": format!("{} ({} bytes)", f.name, f.size),
            "to_ids": true
        }));
    }
    // Findings as text attributes
    for finding in data.findings.iter().take(500) {
        attributes.push(serde_json::json!({
            "type": "text",
            "category": "Internal reference",
            "value": format!("{}: {}", finding.rule_id, finding.evidence),
            "comment": format!("PID {} · {}", finding.pid, finding.tone),
            "to_ids": false
        }));
    }
    // YARA matches
    for m in data.yara.iter().take(500) {
        attributes.push(serde_json::json!({
            "type": "yara",
            "category": "Artifacts dropped",
            "value": m.rule.clone(),
            "comment": format!("{} · offset {} · PID {}", m.target.clone().unwrap_or_default(), m.offset.clone().unwrap_or_default(), m.pid.map(|p| p.to_string()).unwrap_or_default()),
            "to_ids": false
        }));
    }
    // EVTX events
    for e in data.events.iter().take(500) {
        attributes.push(serde_json::json!({
            "type": "text",
            "category": "External analysis",
            "value": format!("{} #{} · {}", e.provider, e.event_id, e.utc),
            "comment": format!("process: {} · {}", e.process.clone().unwrap_or_else(|| "—".into()), verdict_ar(&e.verdict)),
            "to_ids": false
        }));
    }

    // Galaxies (ATT&CK)
    let mut galaxies: Vec<serde_json::Value> = Vec::new();
    if !data.attack.is_empty() {
        let mut galaxy_values: Vec<serde_json::Value> = Vec::new();
        for a in &data.attack {
            galaxy_values.push(serde_json::json!({
                "value": a.id,
                "description": format!("{} — {}", a.name, a.tactic)
            }));
        }
        galaxies.push(serde_json::json!({
            "name": "mitre-attack-pattern",
            "type": "mitre-attack-pattern",
            "description": "ATT&CK techniques candidate from VEXORA findings",
            "version": 1,
            "values": galaxy_values
        }));
    }

    serde_json::json!({
        "Event": {
            "uuid": new_uuid(),
            "info": format!("VEXORA memory forensics — {}", case.id),
            "date": data.exported_utc.get(..10).unwrap_or(&data.exported_utc),
            "threat_level_id": 2,
            "analysis": 0,
            "distribution": 0,
            "published": false,
            "Org": { "name": "VEXORA" },
            "Orgc": { "name": case.analyst },
            "Attribute": attributes,
            "Galaxy": galaxies,
            "Tag": [
                { "name": "vexora:case-id" },
                { "name": format!("vexora:image-sha256:{}", case.sha256) }
            ]
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zip_store_is_a_valid_package() {
        let bytes = zip_store(&[("a.txt".to_string(), b"hello".to_vec())]);
        assert_eq!(&bytes[0..4], b"PK\x03\x04");
        assert_eq!(&bytes[bytes.len() - 22..bytes.len() - 18], b"PK\x05\x06");
        assert_eq!(crc32(b"hello"), 0x3610_A686);
    }

    #[test]
    fn html_escapes_evidence() {
        assert_eq!(esc("a<b>&\"c\""), "a&lt;b&gt;&amp;&quot;c&quot;");
    }

    #[test]
    fn private_addresses_are_not_urls() {
        assert!(file_url(Path::new(r"C:\a b\c.html")).ends_with("a%20b/c.html"));
    }
}

#[cfg(test)]
mod export_tests {
    use super::*;

    struct ZipEntry {
        name: String,
        data: Vec<u8>,
        method: u16,
    }

    fn le16(bytes: &[u8], at: usize) -> u16 {
        u16::from_le_bytes([bytes[at], bytes[at + 1]])
    }

    fn le32(bytes: &[u8], at: usize) -> u32 {
        u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
    }

    /// Reads the package back the way Word would: through the central
    /// directory, not the writer's own bookkeeping, and checks every entry's
    /// CRC against its bytes.
    fn read_stored_zip(bytes: &[u8]) -> Vec<ZipEntry> {
        assert!(bytes.len() > 22, "package is too short to be a zip");
        let eocd = bytes.len() - 22;
        assert_eq!(
            &bytes[eocd..eocd + 4],
            b"PK\x05\x06",
            "missing end of central directory"
        );
        let count = le16(bytes, eocd + 10) as usize;
        let central_size = le32(bytes, eocd + 12) as usize;
        let mut cursor = le32(bytes, eocd + 16) as usize;
        assert_eq!(
            cursor + central_size,
            eocd,
            "central directory does not end at the record"
        );
        let mut entries = Vec::new();
        for _ in 0..count {
            assert_eq!(
                &bytes[cursor..cursor + 4],
                b"PK\x01\x02",
                "bad central entry"
            );
            let method = le16(bytes, cursor + 10);
            let crc = le32(bytes, cursor + 16);
            let size = le32(bytes, cursor + 20) as usize;
            let name_len = le16(bytes, cursor + 28) as usize;
            let extra_len = le16(bytes, cursor + 30) as usize;
            let comment_len = le16(bytes, cursor + 32) as usize;
            let local = le32(bytes, cursor + 42) as usize;
            let name = String::from_utf8(bytes[cursor + 46..cursor + 46 + name_len].to_vec())
                .expect("entry names must be UTF-8");
            assert_eq!(
                &bytes[local..local + 4],
                b"PK\x03\x04",
                "bad local header for {name}"
            );
            let local_name_len = le16(bytes, local + 26) as usize;
            let local_extra_len = le16(bytes, local + 28) as usize;
            let start = local + 30 + local_name_len + local_extra_len;
            let data = bytes[start..start + size].to_vec();
            assert_eq!(crc32(&data), crc, "CRC mismatch for {name}");
            entries.push(ZipEntry { name, data, method });
            cursor += 46 + name_len + extra_len + comment_len;
        }
        entries
    }

    fn entry<'a>(entries: &'a [ZipEntry], name: &str) -> &'a [u8] {
        let found = entries
            .iter()
            .find(|e| e.name == name)
            .unwrap_or_else(|| panic!("missing package part: {name}"));
        assert_eq!(found.method, 0, "{name} must be stored, not deflated");
        &found.data
    }

    fn fixture(tag: &str) -> (rusqlite::Connection, PathBuf) {
        let dir = std::env::temp_dir().join(format!("fs-report-{tag}"));
        let _ = std::fs::remove_dir_all(&dir);
        let case_dir = dir.join("case");
        std::fs::create_dir_all(&case_dir).unwrap();
        std::fs::write(dir.join("dump.mem"), vec![0u8; 4096]).unwrap();

        let mut conn = db::open(&dir.join("test.db")).unwrap();
        let case = CaseRecord {
            id: "FS-20261202-0001".into(),
            image_path: dir.join("dump.mem").to_string_lossy().to_string(),
            image_name: "dump.mem".into(),
            image_size: 4096,
            sha256: crate::hash::sha256_hex(&[0u8; 4096]),
            created_utc: "2026-12-02T10:00:00Z".into(),
            analyst: "محلل <تجريبي>".into(),
            case_dir: case_dir.to_string_lossy().to_string(),
            status: "scanned".into(),
            vol_version: Some("2.28.2".into()),
            os_name: Some("Windows 11".into()),
            os_family: Some("windows".into()),
            acquired_utc: None,
            acquisition_tool: None,
            image_format: None,
            sealed_utc: None,
        };
        db::insert_case(&conn, &case).unwrap();
        db::insert_info_rows(
            &mut conn,
            &case.id,
            &[("NtProductType".into(), "WinNT".into())],
        )
        .unwrap();
        db::insert_run(
            &conn,
            &case.id,
            "windows.pslist.PsList",
            "2026-12-02T10:01:00Z",
            "2026-12-02T10:01:04Z",
            0,
            120,
            4100,
            true,
            None,
        )
        .unwrap();
        db::insert_run(
            &conn,
            &case.id,
            "windows.handles.Handles",
            "2026-12-02T10:02:00Z",
            "2026-12-02T10:02:01Z",
            1,
            0,
            900,
            false,
            Some("symbols missing"),
        )
        .unwrap();
        db::replace_assessment(
            &mut conn,
            &case.id,
            Some(&AssessmentRow {
                score: 62,
                level: "sus".into(),
                matched: 1,
                evaluated_utc: "2026-12-02T10:03:00Z".into(),
                rules_count: 31,
                warning: None,
            }),
            &[FindingRow {
                kind: "proc".into(),
                pid: 812,
                rule_id: "proc.unbacked".into(),
                tone: "danger".into(),
                state: "confirmed".into(),
                weight: 25,
                evidence: "a<b & \"c\"".into(),
                target: None,
                source_plugin: Some("windows.pslist.PsList".into()),
                source_line: Some(4),
                attack_id: Some("T1055".into()),
                attack_name: Some("Process Injection".into()),
                attack_tactic: Some("Defense Evasion".into()),
            }],
        )
        .unwrap();
        db::replace_evtx_events(
            &mut conn,
            &case.id,
            "C:\\logs\\Security.evtx",
            &[
                db::EvtxRow {
                    utc: "2026-12-02T09:58:00Z".into(),
                    provider: "Microsoft-Windows-Security-Auditing".into(),
                    event_id: "4688".into(),
                    channel: "Security".into(),
                    computer: "WS01".into(),
                    pid: Some(812),
                    process: Some("cmd.exe".into()),
                    verdict: "matched".into(),
                    source: "C:\\logs\\Security.evtx".into(),
                },
                db::EvtxRow {
                    utc: "2026-12-02T09:00:00Z".into(),
                    provider: "Service Control Manager".into(),
                    event_id: "7036".into(),
                    channel: "System".into(),
                    computer: "WS01".into(),
                    pid: Some(812),
                    process: None,
                    verdict: "before-process".into(),
                    source: "C:\\logs\\Security.evtx".into(),
                },
            ],
        )
        .unwrap();
        db::merge_evtx_timeline(&conn, &case.id).unwrap();

        db::insert_note(
            &conn,
            &case.id,
            "case",
            None,
            "ملاحظة المحلل",
            None,
            "review",
        )
        .unwrap();
        (conn, dir)
    }

    fn request(format: &str, template: &str) -> ExportRequest {
        ExportRequest {
            case_id: "FS-20261202-0001".into(),
            format: format.into(),
            template: template.into(),
            include_tree: true,
            include_mitre: true,
            include_ioc: true,
            include_yara: false,
            include_files: false,
            verify_image: false,
            report_lang: "ar".into(),
        }
    }

    #[test]
    fn docx_export_is_a_valid_wordprocessing_package() {
        let (mut conn, dir) = fixture("docx");
        let result = export(&mut conn, &request("docx", "tech"), |_, _| {}).expect("docx export");

        assert!(result.path.ends_with(".docx"));
        assert!(Path::new(&result.path).starts_with(dir.join("case").join("reports")));
        let bytes = std::fs::read(&result.path).unwrap();
        assert_eq!(bytes.len() as u64, result.bytes);
        assert_eq!(
            hash::sha256_file(Path::new(&result.path), |_, _| {}).unwrap(),
            result.sha256
        );

        let entries = read_stored_zip(&bytes);
        let mut names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        names.sort();
        assert_eq!(
            names,
            ["[Content_Types].xml", "_rels/.rels", "word/document.xml"]
        );
        let types = String::from_utf8(entry(&entries, "[Content_Types].xml").to_vec()).unwrap();
        assert!(types.contains("wordprocessingml.document.main+xml"));
        let rels = String::from_utf8(entry(&entries, "_rels/.rels").to_vec()).unwrap();
        assert!(rels.contains("Target=\"word/document.xml\""));

        let document = String::from_utf8(entry(&entries, "word/document.xml").to_vec()).unwrap();
        assert!(document.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\""));
        assert!(document.contains("<w:body>") && document.ends_with("</w:document>"));
        assert!(
            document.contains("<w:bidi/>"),
            "Arabic paragraphs need RTL direction"
        );
        assert!(document.contains("FS-20261202-0001"));
        assert!(document.contains("التقرير الجنائي التقني"));
        assert!(
            document.contains("سجل التدقيق"),
            "the technical template carries the audit trail"
        );
        assert!(
            document.contains("سجل الأحداث (EVTX)"),
            "imported events must reach the report, not only the screen"
        );
        assert!(document.contains("Microsoft-Windows-Security-Auditing"));
        assert!(
            document.contains("قبل إنشاء العملية"),
            "a reused PID must be labelled, not shown as a match"
        );
        assert!(
            document.contains("محلل &lt;تجريبي&gt;"),
            "user text must be escaped exactly once"
        );
        assert!(document.contains(&crate::hash::sha256_hex(&[0u8; 4096])));
        assert!(
            !document.contains("<تجريبي>"),
            "raw markup leaked into the document"
        );

        // The export is recorded, with the digest of the file that was written.
        let audit = db::audit_rows(&conn, "FS-20261202-0001").unwrap();
        let row = audit
            .iter()
            .find(|a| a.action == "report.export")
            .expect("audit row");
        assert!(row.detail.contains("format=docx"));
        assert!(row.detail.contains(&result.sha256));
        let log = std::fs::read_to_string(dir.join("case").join("audit.log")).unwrap();
        assert!(log.contains("report.export"));
    }

    #[test]
    fn exec_template_omits_the_technical_audit_trail() {
        let (mut conn, _dir) = fixture("docx-exec");
        let result = export(&mut conn, &request("docx", "exec"), |_, _| {}).unwrap();
        let bytes = std::fs::read(&result.path).unwrap();
        let entries = read_stored_zip(&bytes);
        let document = String::from_utf8(entry(&entries, "word/document.xml").to_vec()).unwrap();
        assert!(document.contains("تقرير تنفيذي"));
        assert!(!document.contains("سجل التدقيق"));
    }

    #[test]
    fn json_export_describes_the_written_file() {
        let (mut conn, _dir) = fixture("json");
        db::replace_persistence_findings(
            &mut conn,
            "FS-20261202-0001",
            &[crate::persistence::PersistenceFinding {
                os: "macos".into(),
                kind: "launchd".into(),
                path: "Library/LaunchDaemons/com.evil.plist".into(),
                detail: "Label=com.evil".into(),
                mitre: Some("T1543.001".into()),
                confidence: "confirmed".into(),
                sha256: Some("c".repeat(64)),
                source_pid: Some(7),
                source_process: Some("launchd".into()),
            }],
            "2026-12-04T00:00:00Z",
        )
        .unwrap();
        let result = export(&mut conn, &request("json", "tech"), |_, _| {}).unwrap();
        let text = std::fs::read_to_string(&result.path).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&text).expect("valid JSON");
        assert!(parsed["tool"].as_str().unwrap().starts_with("VEXORA "));
        assert_eq!(parsed["case"]["id"], "FS-20261202-0001");
        assert_eq!(parsed["assessment"]["score"], 62);
        assert_eq!(parsed["findings"].as_array().unwrap().len(), 1);
        assert_eq!(parsed["integrity"]["readOnly"], true);
        assert_eq!(parsed["integrity"]["hashVerified"], false);
        assert_eq!(parsed["integrity"]["imageSizeNow"], 4096);
        assert_eq!(parsed["includes"]["yara"], false);
        assert_eq!(parsed["assessment"]["level"], "sus");
        // Imported events reach the report and the timeline, not only the UI.
        assert_eq!(parsed["events"].as_array().unwrap().len(), 2);
        assert_eq!(parsed["events"][1]["verdict"], "before-process");
        assert_eq!(parsed["persistence"]["count"], 1);
        assert_eq!(parsed["persistence"]["findings"][0]["kind"], "launchd");
        assert_eq!(
            parsed["persistence"]["attackCoverage"][0]["id"],
            "T1543.001"
        );
        assert_eq!(parsed["persistence"]["findings"][0]["sourcePid"], 7);
        assert_eq!(parsed["timeline"].as_array().unwrap().len(), 2);
        assert_eq!(parsed["timeline"][0]["kind"], "event");
        assert_eq!(
            parsed["forensic"]["chainHead"].as_str().unwrap().len(),
            64,
            "the JSON report must carry the chain head it was exported on"
        );
        assert!(parsed["forensic"]["chainEntries"].is_number());
        assert_eq!(result.sha256.len(), 64);
        assert_eq!(result.bytes, text.len() as u64);
    }

    #[test]
    fn a_report_says_when_memory_regions_were_not_checked() {
        let (mut conn, _dir) = fixture("unread-memory");
        let region = |start: &str, header_read: bool| db::MemRow {
            pid: 812,
            process: "cmd.exe".into(),
            protection: "PAGE_EXECUTE_READWRITE".into(),
            start_vpn: start.into(),
            end_vpn: "9".into(),
            starts_mz: false,
            header_read,
            source_plugin: Some("windows.malware.malfind.Malfind".into()),
            source_line: Some(1),
        };
        let notices = [
            ("ar", "لم تُفحص 2 من مناطق الذاكرة بحثًا عن ملف تنفيذي"),
            ("en", "2 memory regions were not checked for an executable"),
        ];
        // The second round is the control: once read, nothing is said.
        for (read, unread) in [(false, 2), (true, 0)] {
            let rows = [region("1", true), region("2", read), region("3", read)];
            db::replace_mem(&mut conn, "FS-20261202-0001", &rows).unwrap();
            for template in ["exec", "tech", "custody"] {
                for (lang, notice) in notices {
                    let mut req = request("json", template);
                    req.report_lang = lang.into();
                    let data = collect(&conn, &req, &mut |_, _| {}).unwrap();
                    let case = format!("{template} {lang} unread={unread}");
                    assert_eq!(report_html(&data).contains(notice), !read, "html {case}");
                    assert_eq!(docx_document(&data).contains(notice), !read, "docx {case}");
                }
            }
            let result = export(&mut conn, &request("json", "exec"), |_, _| {}).unwrap();
            let text = std::fs::read_to_string(&result.path).unwrap();
            let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_eq!(parsed["memoryRegionsNotChecked"], unread);
        }
    }

    /// The words around the first Arabic letter, to name what was missed.
    fn arabic_in(text: &str) -> Option<String> {
        let chars: Vec<char> = text.chars().collect();
        let at = chars
            .iter()
            .position(|c| ('\u{0600}'..='\u{06FF}').contains(c))?;
        let end = chars.len().min(at + 60);
        Some(chars[at.saturating_sub(40)..end].iter().collect())
    }

    #[test]
    fn an_english_report_has_no_arabic_of_its_own() {
        let (mut conn, _dir) = fixture("english");
        // What people typed stays as typed; keep it out of the way here.
        conn.execute_batch(
            "UPDATE cases SET analyst = 'Tester';
             UPDATE notes SET text = 'Looked at this';
             INSERT INTO plugin_runs (case_id, plugin, started_utc, exit_code, ok, analyzed, timeout_secs, error)
               VALUES ('FS-20261202-0001', 'windows.netscan.NetScan', 't', -3, 0, 0, 90,
                       'انتهت مهلة الإضافة بعد 90 ثانية وأُوقفت؛ يمكن رفع المهلة من الإعدادات.');",
        )
        .unwrap();
        db::replace_mem(&mut conn, "FS-20261202-0001", &[]).unwrap();

        for template in ["exec", "tech", "custody"] {
            let mut req = request("docx", template);
            req.report_lang = "en".into();
            req.include_yara = true;
            req.include_files = true;
            let load = || collect(&conn, &req, &mut |_, _| {}).unwrap();

            let plain = load();
            let mut sealed = load();
            sealed.seal_utc = Some("2026-12-03T00:00:00Z".into());
            sealed.seal_hash = Some("a".repeat(64));
            sealed.seal_reopen_reason = Some("new evidence".into());
            sealed.unread_regions = 2;
            let mut signed = load();
            signed.seal_hash = Some("a".repeat(64));
            signed.seal_public_key = Some("b".repeat(64));
            signed.image_sha256_now = Some(signed.case.sha256.clone());
            let mut broken = load();
            broken.chain_ok = false;
            broken.image_size_now = None;
            broken.image_sha256_now = Some("c".repeat(64));
            broken.assessment = None;
            broken.runs[0].rows_truncated = true;
            broken.runs[0].raw_truncated = true;
            let mut empty = load();
            empty.events.clear();
            empty.timeline.clear();
            empty.attack.clear();
            empty.runs.clear();

            for (name, data) in [
                ("plain", &plain),
                ("sealed", &sealed),
                ("signed", &signed),
                ("broken", &broken),
                ("empty", &empty),
            ] {
                let html = report_html(data);
                let docx = docx_document(data);
                assert_eq!(arabic_in(&html), None, "html {template} {name}");
                assert_eq!(arabic_in(&docx), None, "docx {template} {name}");
                // Right-to-left paragraphs would misplace English punctuation.
                assert!(!docx.contains("<w:bidi/>"), "docx {template} {name}");
            }
            assert!(report_html(&plain).contains("timed out after 90 seconds"));
        }
    }

    #[test]
    fn an_english_report_keeps_an_error_it_cannot_translate() {
        let (conn, _dir) = fixture("english-error");
        conn.execute(
            "UPDATE plugin_runs SET error = 'تعذر التشغيل: disk full' WHERE ok = 0",
            [],
        )
        .unwrap();
        let mut req = request("docx", "exec");
        req.report_lang = "en".into();
        let html = report_html(&collect(&conn, &req, &mut |_, _| {}).unwrap());
        assert!(
            html.contains("could not finish (exit 1); recorded message: تعذر التشغيل: disk full")
        );
    }

    #[test]
    fn the_arabic_report_keeps_its_wording() {
        let (conn, _dir) = fixture("arabic");
        let data = collect(&conn, &request("docx", "tech"), &mut |_, _| {}).unwrap();
        let html = report_html(&data);
        for text in [
            "لم تُشغّل:",
            "لم تُختم القضية",
            "الحجم الحالي مطابق",
            "SHA-256 للصورة",
        ] {
            assert!(html.contains(text), "{text}");
        }
        let docx = docx_document(&data);
        for text in [
            "التقرير الجنائي التقني",
            "كيف يُعاد الحساب",
            "إعادة استخدام PID",
            "<w:bidi/>",
        ] {
            assert!(docx.contains(text), "{text}");
        }
    }

    #[test]
    fn every_report_carries_the_chain_head_and_the_method_page() {
        let (conn, _dir) = fixture("chain");
        let data = collect(&conn, &request("docx", "tech"), &mut |_, _| {}).unwrap();
        assert_eq!(data.chain_head.len(), 64, "a chain head is a SHA-256");
        assert!(data.chain_ok, "a fresh case has an intact chain");

        let document = docx_document(&data);
        assert!(
            document.contains("رأس سلسلة التدقيق"),
            "the cover must name the chain head"
        );
        assert!(
            document.contains(&data.chain_head),
            "the cover must print the head itself, not only a label"
        );
        assert!(document.contains("كيف يُعاد الحساب"));
        assert!(document.contains("vexora-verify"));
        assert!(
            document.contains("SHA-256(prev"),
            "the method page must print the chain formula"
        );
        assert!(document.contains("الحزمة الموقّعة لا تُعدَّل دون المفتاح الخاص"));
        // The printed recipe must be the one the seal is really made with.
        for text in [&document, &report_html(&data)] {
            for part in [
                crate::seal::SEAL_HASH_DOMAIN,
                "reportsJson",
                "image.sha256",
                "runsSha256",
            ] {
                assert!(text.contains(part), "the seal formula lacks {part}");
            }
        }
        assert!(!document.contains("لا يوقّع") && !report_html(&data).contains("لا يوجد مفتاح"));

        let html = report_html(&data);
        assert!(html.contains("class=\"cover\""));
        assert!(html.contains(&data.chain_head));
        assert!(html.contains("كيف يُعاد الحساب"));
        assert!(html.contains("SHA-256(\"VEXORA-SEAL-HASH-V3\""));

        // The executive template gets the method page as well: it is the page a
        // reader outside the lab needs, more than the technical one does.
        let mut exec = request("docx", "exec");
        exec.include_tree = false;
        let exec_data = collect(&conn, &exec, &mut |_, _| {}).unwrap();
        let exec_doc = docx_document(&exec_data);
        assert!(exec_doc.contains("كيف يُعاد الحساب"));
        assert!(exec_doc.contains(&exec_data.chain_head));
    }

    #[test]
    fn reports_show_run_provenance_in_json_html_and_docx() {
        let (mut conn, _dir) = fixture("provenance");
        let case_id = "FS-20261202-0001";
        let prov = crate::vol::RunProvenance {
            argv: vec![
                "-r".into(),
                "jsonl".into(),
                "-f".into(),
                "mem.raw".into(),
                "windows.pslist.PsList".into(),
            ],
            engine_path: Some("C:\\tools\\vol.exe".into()),
            engine_sha256: Some("a".repeat(64)),
            engine_label: Some("external".into()),
            vol_version: Some("2.28.2".into()),
            symbols_dir: Some("C:\\symbols".into()),
            offline: true,
            parallelism: Some("threads=2".into()),
            timeout_secs: Some(900),
            raw_files: vec!["raw/pslist.txt".into()],
            rows_truncated: true,
            kept_rows: Some(2),
            raw_truncated: true,
        };
        db::insert_run_provenance(
            &conn,
            case_id,
            "windows.pslist.PsList",
            "2026-12-02T00:00:00Z",
            "2026-12-02T00:00:01Z",
            0,
            12,
            15,
            true,
            true,
            None,
            &prov,
        )
        .unwrap();

        let result = export(&mut conn, &request("json", "tech"), |_, _| {}).unwrap();
        let text = std::fs::read_to_string(&result.path).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
        let run = parsed["runs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["enginePath"] == "C:\\tools\\vol.exe")
            .expect("provenance run");
        assert_eq!(run["plugin"], "windows.pslist.PsList");
        assert_eq!(run["enginePath"], "C:\\tools\\vol.exe");
        assert_eq!(run["engineSha256"], "a".repeat(64));
        assert_eq!(run["volVersion"], "2.28.2");
        assert_eq!(run["offline"], true);
        assert_eq!(run["timeoutSecs"], 900);
        assert_eq!(run["rawFiles"][0], "raw/pslist.txt");
        assert_eq!(run["argv"][4], "windows.pslist.PsList");
        assert_eq!(run["rowsTruncated"], true);
        assert_eq!(run["rawTruncated"], true);
        assert_eq!(run["keptRows"], 2);

        let data = collect(&conn, &request("docx", "tech"), &mut |_, _| {}).unwrap();
        let html = report_html(&data);
        assert!(html.contains("تشغيل الإضافات والإثباتات"));
        assert!(html.contains("windows.pslist.PsList"));
        assert!(html.contains("C:\\tools\\vol.exe"));
        assert!(html.contains("raw/pslist.txt"));
        assert!(html.contains("نتائج مقصوصة"));
        assert!(html.contains("rows=truncated kept=2 total=12"));
        assert!(html.contains("raw=truncated"));
        let document = docx_document(&data);
        assert!(document.contains("إثباتات التشغيل"));
        assert!(document.contains("windows.pslist.PsList"));
        assert!(document.contains("C:\\tools\\vol.exe"));
        assert!(document.contains("threads=2"));
        assert!(document.contains("نتائج مقصوصة"));
        assert!(document.contains("rows=truncated kept=2 total=12"));
        assert!(document.contains("raw=truncated"));
    }

    #[test]
    fn coverage_counts_only_the_latest_run_of_each_plugin() {
        let (conn, _dir) = fixture("latest-coverage");
        let case_id = "FS-20261202-0001";
        conn.execute("DELETE FROM plugin_runs", []).unwrap();
        let run = |plugin: &str, ok: bool, analyzed: bool, truncated: bool| {
            let prov = crate::vol::RunProvenance {
                argv: Vec::new(),
                engine_path: None,
                engine_sha256: None,
                engine_label: None,
                vol_version: None,
                symbols_dir: None,
                offline: true,
                parallelism: None,
                timeout_secs: None,
                raw_files: Vec::new(),
                rows_truncated: truncated,
                kept_rows: None,
                raw_truncated: false,
            };
            let error = (!ok).then_some("boom");
            db::insert_run_provenance(
                &conn, case_id, plugin, "t0", "t1", 0, 1, 1, ok, analyzed, error, &prov,
            )
            .unwrap();
        };
        run("windows.pstree.PsTree", false, false, false);
        run("windows.cmdline.CmdLine", true, false, false);
        run("windows.netscan.NetScan", true, true, true);
        run("windows.pslist.PsList", true, true, false);
        run("windows.pstree.PsTree", true, true, false);
        run("windows.cmdline.CmdLine", true, true, false);
        run("windows.netscan.NetScan", true, true, false);
        run("windows.pslist.PsList", false, false, false);

        let data = collect(&conn, &request("docx", "tech"), &mut |_, _| {}).unwrap();
        let html = report_html(&data);
        let start = html.find("<h2>حالة التغطية</h2>").unwrap();
        let end = start + html[start..].find("</section>").unwrap();
        let coverage = &html[start..end];
        assert!(
            coverage.contains("شُغّلت <b>4</b> إضافة، فشلت <b>1</b>، خام فقط بلا تحليل <b>0</b>"),
            "{coverage}"
        );
        assert!(coverage.contains("windows.pslist.PsList · boom"));
        assert!(!coverage.contains("windows.pstree.PsTree · boom"));
        assert!(!coverage.contains("خام فقط (غير محلل)"));
        assert!(!coverage.contains("نتائج مقصوصة"));
        assert!(!docx_document(&data).contains("نتائج مقصوصة"));

        // The provenance table still lists every run, the failed ones included.
        assert_eq!(html[end..].matches("<td>failed</td>").count(), 2);
    }

    #[test]
    fn pdf_export_is_a_pdf_when_a_printer_is_installed() {
        // Printing needs Edge or Chrome; without one the exporter is documented
        // to fail with a printable HTML fallback instead of writing a bad PDF.
        if printing_engines().is_empty() {
            eprintln!("no Edge/Chrome on this machine: PDF printing cannot be exercised");
            return;
        }
        let (mut conn, _dir) = fixture("pdf");
        let result = export(&mut conn, &request("pdf", "tech"), |_, _| {}).expect("pdf export");
        let bytes = std::fs::read(&result.path).unwrap();
        assert_eq!(bytes.len() as u64, result.bytes);
        assert!(
            bytes.starts_with(b"%PDF-1."),
            "not a PDF: {:?}",
            &bytes[..5]
        );
        let tail = String::from_utf8_lossy(&bytes[bytes.len().saturating_sub(2048)..]);
        assert!(tail.contains("%%EOF"), "PDF is not terminated");
        let pages = bytes.windows(5).filter(|w| w == b"/Page").count();
        // At minimum the object table itself has to exist; a one-page report
        // is fine, an empty file is not.
        assert!(
            bytes.len() > 2000,
            "PDF is suspiciously small: {} bytes",
            bytes.len()
        );
        assert!(pages >= 1, "PDF has no page objects");
        assert!(result.path.ends_with(".pdf"));
    }
}
