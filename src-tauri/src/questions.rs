//! Investigation questions and the injection lab.
//!
//! Both read only what the case already holds, and both say when a question
//! cannot be answered because the plugin that would answer it never ran: an
//! unanswered question is not a clean answer.

use crate::case::{lock, AppState};
use crate::{db, listing};
use rusqlite::Connection;
use serde::Serialize;
use std::collections::BTreeMap;
use tauri::State;

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Question {
    pub id: String,
    pub prompt: String,
    /// flagged | usual | clear | unknown
    pub status: String,
    pub answer: String,
    pub evidence: Vec<String>,
    pub pids: Vec<i64>,
    /// Plugin whose run makes this question answerable.
    pub needs: String,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct InjectionRegion {
    pub start: String,
    pub end: String,
    pub protection: String,
    pub size_bytes: Option<u64>,
    pub exec_write: bool,
}

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct InjectionProcess {
    pub pid: i64,
    pub process: String,
    pub score: i64,
    pub verdict: String,
    pub reasons: Vec<String>,
    pub regions: Vec<InjectionRegion>,
    pub peers: Vec<String>,
}

/// True for addresses that are not routable on the public internet.
fn is_public_ip(addr: &str) -> bool {
    let addr = addr.trim();
    if addr.is_empty() || addr == "0.0.0.0" || addr == "::" || addr == "::1" {
        return false;
    }
    if let Ok(ip) = addr.parse::<std::net::Ipv4Addr>() {
        let octets = ip.octets();
        return !(ip.is_private()
            || ip.is_loopback()
            || ip.is_link_local()
            || ip.is_broadcast()
            || ip.is_multicast()
            || ip.is_unspecified()
            || (octets[0] == 100 && (64..128).contains(&octets[1]))
            || octets[0] >= 240);
    }
    if addr.contains(':') {
        let lower = addr.to_lowercase();
        return !(lower.starts_with("fe80")
            || lower.starts_with("fc")
            || lower.starts_with("fd")
            || lower.starts_with("::"));
    }
    false
}

fn is_exec_write(protection: &str) -> bool {
    let upper = protection.to_uppercase();
    (upper.contains("EXECUTE") || upper.contains("EXEC")) && upper.contains("WRITE")
}

fn hex(value: &str) -> Option<u64> {
    let clean = value.trim().trim_start_matches("0x").replace('_', "");
    u64::from_str_radix(&clean, 16).ok()
}

/// True when a plugin's latest run succeeded and its output was parsed into typed
/// rows. A raw-only run does not make a question clear.
fn ran(runs: &[&db::PluginRunRow], needle: &str) -> bool {
    runs.iter()
        .any(|r| r.ok && r.analyzed && r.plugin.to_lowercase().contains(needle))
}

/// True when a plugin's latest run succeeded, whether or not its output was parsed.
fn was_run(runs: &[&db::PluginRunRow], needle: &str) -> bool {
    runs.iter()
        .any(|r| r.ok && r.plugin.to_lowercase().contains(needle))
}

/// Why a question has no answer: the plugin never ran, or its latest run failed.
fn no_result(runs: &[&db::PluginRunRow], needles: &[&str]) -> String {
    let names = needles.join(" أو ");
    let failed = runs.iter().any(|r| {
        let plugin = r.plugin.to_lowercase();
        !r.ok && needles.iter().any(|n| plugin.contains(n))
    });
    if failed {
        format!("فشل آخر تشغيل لإضافة {names} في هذه القضية")
    } else {
        format!("لم تُشغَّل {names} في هذه القضية")
    }
}

fn unique_pids(items: impl Iterator<Item = i64>) -> Vec<i64> {
    let mut out: Vec<i64> = Vec::new();
    for pid in items {
        if !out.contains(&pid) {
            out.push(pid);
        }
    }
    out.sort_unstable();
    out
}

fn writable_path(path: &str) -> bool {
    let lower = path.to_lowercase();
    [
        "\\temp\\",
        "\\tmp\\",
        "\\appdata\\",
        "\\programdata\\",
        "\\users\\public\\",
        "\\downloads\\",
        "\\$recycle.bin\\",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

/// PsXView skips process names holding anything but letters, dots and spaces.
const PSXVIEW_BLIND_SPOT: &str =
    "لا تفحص PsXView العمليات التي في أسمائها أرقام أو رموز؛ قارن PsScan مع PsList لتغطيتها.";

/// Everything a listing comparison found, strongest first: the case findings,
/// then the rows kept only as context.
fn listing_hits<'a>(
    findings: &'a [db::FindingRow],
    stored: &'a [db::FindingRow],
    needle: &str,
) -> Vec<&'a db::FindingRow> {
    let context = stored
        .iter()
        .filter(|f| f.tone == listing::CONTEXT && f.rule_id != listing::UNREAD);
    let mut hits: Vec<&db::FindingRow> = findings
        .iter()
        .chain(context)
        .filter(|f| {
            f.source_plugin
                .as_deref()
                .is_some_and(|p| p.to_lowercase().contains(needle))
        })
        .collect();
    hits.sort_by_key(|f| match f.tone.as_str() {
        "danger" => 0,
        "warn" => 1,
        "review" => 2,
        _ => 3,
    });
    hits
}

fn listing_evidence(hits: &[&db::FindingRow]) -> Vec<String> {
    hits.iter()
        .take(6)
        .map(|f| format!("PID {} · {} · {}", f.pid, f.rule_id, f.evidence))
        .collect()
}

/// Why a listing comparison answers nothing, or `None` when it does.
fn not_comparable(runs: &[&db::PluginRunRow], needle: &str, no_hits: bool) -> Option<String> {
    if !was_run(runs, needle) {
        return Some(no_result(runs, &[needle]));
    }
    if !ran(runs, needle) {
        return Some(format!(
            "شُغِّل {needle} لكن ناتجه لم يُحلَّل: إما أنه من إصدار أقدم فأعد تشغيله، أو أن القوائم لم تُقرأ من الصورة"
        ));
    }
    let cut = runs
        .iter()
        .any(|r| r.rows_truncated && r.plugin.to_lowercase().contains(needle));
    (cut && no_hits).then(|| format!("نتائج {needle} مقصوصة ولم تُفحص كاملة"))
}

pub fn build_questions(conn: &Connection, case_id: &str) -> Result<Vec<Question>, String> {
    let case =
        db::get_case(conn, case_id)?.ok_or_else(|| format!("القضية غير موجودة: {case_id}"))?;
    let os_family = case
        .os_family
        .clone()
        .unwrap_or_else(|| "windows".to_string());
    let procs = db::procs(conn, case_id)?;
    let net = db::net(conn, case_id)?;
    let mem = db::mem(conn, case_id)?;
    let findings = db::findings(conn, case_id)?;
    let listing_rows = db::listing_findings(conn, case_id)?;
    let history = db::runs(conn, case_id)?;
    let runs = db::latest_runs(&history);
    let evtx = db::evtx_count(conn, case_id)?;

    let mut out: Vec<Question> = Vec::new();

    // 1 — executable memory regions (injection).
    let rwx: Vec<&db::MemRow> = mem
        .iter()
        .filter(|m| is_exec_write(&m.protection))
        .collect();
    let (status, answer) = if !ran(&runs, "malfind") {
        (
            "unknown",
            format!(
                "{}، فلا يمكن نفي وجود شيفرة محقونة.",
                no_result(&runs, &["malfind"])
            ),
        )
    } else if rwx.is_empty() {
        (
            "clear",
            "لا منطقة قابلة للتنفيذ والكتابة في العمليات المفحوصة.".to_string(),
        )
    } else {
        (
            "flagged",
            format!(
                "{} منطقة قابلة للتنفيذ والكتابة داخل {} عملية.",
                rwx.len(),
                unique_pids(rwx.iter().map(|m| m.pid)).len()
            ),
        )
    };
    out.push(Question {
        id: "injected-code".into(),
        prompt: "هل تحمل أي عملية شيفرة قابلة للتنفيذ والكتابة في ذاكرتها؟".into(),
        status: status.into(),
        answer,
        evidence: rwx
            .iter()
            .take(6)
            .map(|m| {
                format!(
                    "PID {} · {} · {} · {}",
                    m.pid, m.process, m.protection, m.start_vpn
                )
            })
            .collect(),
        pids: unique_pids(rwx.iter().map(|m| m.pid)),
        needs: "windows.malware.malfind.Malfind".into(),
    });

    // 2 — hidden processes.
    let hidden = listing_hits(&findings, &listing_rows, "psxview");
    let (status, answer) = if let Some(why) = not_comparable(&runs, "psxview", hidden.is_empty()) {
        (
            "unknown",
            format!("{why}؛ لا يمكن الجزم بعدم وجود عملية مخفية."),
        )
    } else if hidden.is_empty() {
        (
            "clear",
            format!("طرق سرد العمليات تتفق على العمليات العاملة. {PSXVIEW_BLIND_SPOT}"),
        )
    } else {
        let absent = hidden.iter().filter(|f| f.tone != "review").count();
        let mut parts: Vec<String> = Vec::new();
        if absent > 0 {
            parts.push(format!(
                "{absent} عملية عاملة غائبة عن قائمة العمليات النشطة"
            ));
        }
        if hidden.len() > absent {
            parts.push(format!("{} اختلاف آخر للمراجعة", hidden.len() - absent));
        }
        (
            "flagged",
            format!(
                "{}. هذا مؤشر لا إثبات إخفاء. {PSXVIEW_BLIND_SPOT}",
                parts.join("، و")
            ),
        )
    };
    out.push(Question {
        id: "hidden-processes".into(),
        prompt: "هل توجد عملية تظهر في طريقة سرد وتغيب عن أخرى؟".into(),
        status: status.into(),
        answer,
        evidence: listing_evidence(&hidden),
        pids: unique_pids(hidden.iter().map(|f| f.pid)),
        needs: listing::PSXVIEW.into(),
    });

    // 3 — modules missing from the load lists.
    let unlinked = listing_hits(&findings, &listing_rows, "ldrmodules");
    let unread = listing_rows
        .iter()
        .filter(|f| f.rule_id == listing::UNREAD)
        .count();
    let unread_note = if unread == 0 {
        String::new()
    } else {
        format!(" تعذّرت قراءة قوائم {unread} عملية فلم تُفحص (وهذا معتاد لعملية System وأمثالها).")
    };
    let (status, answer) = if let Some(why) =
        not_comparable(&runs, "ldrmodules", unlinked.is_empty())
    {
        (
            "unknown",
            format!("{why}؛ لا يمكن الجزم بعدم وجود وحدات غير مرتبطة."),
        )
    } else if unlinked.is_empty() {
        (
            "clear",
            format!("كل وحدة في العمليات المفحوصة ظهرت في قوائم التحميل.{unread_note}"),
        )
    } else {
        let strong: Vec<i64> = unlinked
            .iter()
            .filter(|f| f.tone != listing::CONTEXT)
            .map(|f| f.pid)
            .collect();
        // Context alone asks for nothing, but it is not proof of a clean list.
        let status = if strong.is_empty() {
            "usual"
        } else {
            "flagged"
        };
        let answer = if strong.is_empty() {
            "الملفات الغائبة عن قوائم التحميل كلها من نوع معتاد (ملفات Windows مفتوحة كبيانات أو غائبة عن قائمة التهيئة وحدها)؛ راجع أسماءها.".to_string()
        } else {
            format!(
                "{} عملية فيها وحدات تستحق المراجعة لغيابها عن قوائم التحميل. هذا مؤشر لا إثبات حقن.",
                unique_pids(strong.into_iter()).len()
            )
        };
        (status, format!("{answer}{unread_note}"))
    };
    out.push(Question {
        id: "unlinked-modules".into(),
        prompt: "هل تحمل عملية وحدة غير مدرجة في قوائم التحميل؟".into(),
        status: status.into(),
        answer,
        evidence: listing_evidence(&unlinked),
        pids: unique_pids(unlinked.iter().map(|f| f.pid)),
        needs: listing::LDRMODULES.into(),
    });

    // 4 — connections leaving the machine.
    let external: Vec<&db::NetRow> = net
        .iter()
        .filter(|n| is_public_ip(&n.foreign_addr) && n.state.to_uppercase().contains("ESTABLISHED"))
        .collect();
    out.push(Question {
        id: "external-connections".into(),
        prompt: "هل تتصل أي عملية بوجهة خارجية قائمة؟".into(),
        status: if !ran(&runs, "netscan") && !ran(&runs, "netstat") {
            "unknown".into()
        } else if external.is_empty() {
            "clear".into()
        } else {
            "flagged".into()
        },
        answer: if !ran(&runs, "netscan") && !ran(&runs, "netstat") {
            format!("{}.", no_result(&runs, &["netscan", "netstat"]))
        } else if external.is_empty() {
            "لا اتصال قائم بوجهة عامة خارجية.".into()
        } else {
            format!(
                "{} اتصالاً قائماً بوجهات عامة من {} عملية.",
                external.len(),
                unique_pids(external.iter().map(|n| n.pid)).len()
            )
        },
        evidence: external
            .iter()
            .take(6)
            .map(|n| {
                format!(
                    "{} (PID {}) → {}:{}",
                    n.owner, n.pid, n.foreign_addr, n.foreign_port
                )
            })
            .collect(),
        pids: unique_pids(external.iter().map(|n| n.pid)),
        needs: "windows.netscan.NetScan".into(),
    });

    // 5 — processes with no path or command line. When no process at all has
    // either, they were never collected, which says nothing about any process.
    let is_bare = |p: &db::ProcRow| {
        let path = p.path.as_deref().unwrap_or("").trim();
        let cmd = p.cmd.as_deref().unwrap_or("").trim();
        path.is_empty() && cmd.is_empty()
    };
    let collected = !procs.iter().all(is_bare);
    let bare: Vec<&db::ProcRow> = procs
        .iter()
        .filter(|p| collected && p.pid > 4 && is_bare(p))
        .filter(|p| {
            !matches!(
                p.name.as_str(),
                "System" | "Registry" | "MemCompression" | "Idle"
            )
        })
        .collect();
    out.push(Question {
        id: "bare-processes".into(),
        prompt: "هل توجد عملية بلا مسار صورة ولا سطر أوامر؟".into(),
        status: if !collected {
            "unknown".into()
        } else if bare.is_empty() {
            "clear".into()
        } else {
            "flagged".into()
        },
        answer: if procs.is_empty() {
            "لا عمليات مخزّنة لهذه القضية.".into()
        } else if !collected {
            "لا توجد مسارات ولا أسطر أوامر مخزّنة لأي عملية، فلا يمكن الإجابة.".into()
        } else if bare.is_empty() {
            "كل عملية مخزّنة تحمل مساراً أو سطر أوامر.".into()
        } else {
            format!("{} عملية بلا مسار ولا سطر أوامر.", bare.len())
        },
        evidence: bare
            .iter()
            .take(6)
            .map(|p| format!("PID {} · {}", p.pid, p.name))
            .collect(),
        pids: unique_pids(bare.iter().map(|p| p.pid)),
        needs: "windows.cmdline.CmdLine".into(),
    });

    // 6 — execution from user-writable folders.
    let writable: Vec<&db::ProcRow> = procs
        .iter()
        .filter(|p| p.path.as_deref().map(writable_path).unwrap_or(false))
        .collect();
    out.push(Question {
        id: "writable-paths".into(),
        prompt: "هل تُنفَّذ عمليات من مجلدات يكتب فيها المستخدم؟".into(),
        status: if procs.is_empty() {
            "unknown".into()
        } else if writable.is_empty() {
            "clear".into()
        } else {
            "flagged".into()
        },
        answer: if writable.is_empty() {
            "لا مسار تنفيذ داخل Temp أو AppData أو ProgramData أو Downloads.".into()
        } else {
            format!("{} عملية تُنفَّذ من مجلد قابل للكتابة.", writable.len())
        },
        evidence: writable
            .iter()
            .take(6)
            .map(|p| {
                format!(
                    "PID {} · {} · {}",
                    p.pid,
                    p.name,
                    p.path.clone().unwrap_or_default()
                )
            })
            .collect(),
        pids: unique_pids(writable.iter().map(|p| p.pid)),
        needs: "windows.pslist.PsList".into(),
    });

    // 7 — event log records tied to image processes.
    let linked: Vec<db::EvtxRow> = db::evtx_events(conn, case_id, 20_000)?
        .into_iter()
        .filter(|e| e.verdict == "matched" || e.verdict == "before-process")
        .collect();
    out.push(Question {
        id: "evtx-links".into(),
        prompt: "هل يوجد سجل أحداث مرتبط بعملية موجودة في الصورة؟".into(),
        status: if evtx == 0 {
            "unknown".into()
        } else if linked.is_empty() {
            "clear".into()
        } else {
            "flagged".into()
        },
        answer: if evtx == 0 {
            "لم يُستورد سجل EVTX لهذه القضية بعد.".into()
        } else {
            format!(
                "{} من {} حدثاً مرتبطاً بعملية في الذاكرة.",
                linked.len(),
                evtx
            )
        },
        evidence: linked
            .iter()
            .take(6)
            .map(|e| {
                format!(
                    "{} · {} · {} · PID {}",
                    e.utc,
                    e.provider,
                    e.event_id,
                    e.pid.unwrap_or_default()
                )
            })
            .collect(),
        pids: unique_pids(linked.iter().filter_map(|e| e.pid)),
        needs: "EVTX".into(),
    });

    // OS-aware: drop Windows-only questions for non-Windows cases and add a
    // generic process-count question that works for every OS.
    if os_family != "windows" {
        let windows_only = [
            "injected-code",
            "hidden-processes",
            "unlinked-modules",
            "external-connections",
            "writable-paths",
        ];
        out.retain(|q| !windows_only.contains(&q.id.as_str()));
        let proc_count = procs.len();
        out.insert(
            0,
            Question {
                id: "process-count".into(),
                prompt: "كم عدد العمليات المكتشفة في الصورة؟".into(),
                status: if proc_count == 0 {
                    "unknown".into()
                } else {
                    "clear".into()
                },
                answer: if proc_count == 0 {
                    "لم تُشغَّل أي إضافة لسرد العمليات (pslist) بعد.".to_string()
                } else {
                    format!("{} عملية مكتشفة في الصورة ({}).", proc_count, os_family)
                },
                evidence: procs
                    .iter()
                    .take(6)
                    .map(|p| format!("PID {} · {}", p.pid, p.name))
                    .collect(),
                pids: procs.iter().map(|p| p.pid).collect(),
                needs: if os_family == "linux" {
                    "linux.pslist.PsList".into()
                } else {
                    "mac.pslist.PsList".into()
                },
            },
        );
    }

    Ok(out)
}

fn build_lab(conn: &Connection, case_id: &str) -> Result<Vec<InjectionProcess>, String> {
    db::get_case(conn, case_id)?.ok_or_else(|| format!("القضية غير موجودة: {case_id}"))?;
    let mem = db::mem(conn, case_id)?;
    let findings = db::findings(conn, case_id)?;
    let net = db::net(conn, case_id)?;

    let mut by_pid: BTreeMap<i64, Vec<&db::MemRow>> = BTreeMap::new();
    for region in &mem {
        by_pid.entry(region.pid).or_default().push(region);
    }

    let mut out: Vec<InjectionProcess> = Vec::new();
    for (pid, regions) in by_pid {
        let name = regions
            .first()
            .map(|r| r.process.clone())
            .unwrap_or_else(|| "—".into());
        let mut score = 0i64;
        let mut reasons: Vec<String> = Vec::new();

        let rwx_count = regions
            .iter()
            .filter(|r| is_exec_write(&r.protection))
            .count();
        if rwx_count > 0 {
            score += 40 + ((rwx_count - 1).min(3) as i64) * 10;
            reasons.push(format!("{rwx_count} منطقة قابلة للتنفيذ والكتابة (RWX)"));
        }
        let danger = findings
            .iter()
            .filter(|f| f.pid == pid && f.tone == "danger")
            .count();
        if danger > 0 {
            score += 20;
            reasons.push(format!("{danger} نتيجة خطر على هذه العملية"));
        }
        let hidden = findings.iter().any(|f| {
            f.pid == pid
                && (f.tone == "danger" || f.tone == "warn")
                && f.source_plugin
                    .as_deref()
                    .map(|p| p.to_lowercase().contains("psxview"))
                    .unwrap_or(false)
        });
        if hidden {
            score += 25;
            reasons.push("تغيب عن إحدى طرق سرد العمليات".into());
        }
        let unlinked = findings.iter().any(|f| {
            f.pid == pid
                && (f.tone == "danger" || f.tone == "warn")
                && f.source_plugin
                    .as_deref()
                    .map(|p| p.to_lowercase().contains("ldrmodules"))
                    .unwrap_or(false)
        });
        if unlinked {
            score += 15;
            reasons.push("وحدة مفقودة من قوائم التحميل".into());
        }

        let peers: Vec<String> = net
            .iter()
            .filter(|n| n.pid == pid && is_public_ip(&n.foreign_addr))
            .map(|n| format!("{}:{}", n.foreign_addr, n.foreign_port))
            .collect();
        if !peers.is_empty() {
            score += 10;
            reasons.push(format!("{} وجهة خارجية مرتبطة بالعملية", peers.len()));
        }

        // A process with no injection signal at all is not lab material.
        if rwx_count == 0 && !hidden && !unlinked {
            continue;
        }

        let verdict = if score >= 60 {
            "مرشّح قوي للحقن"
        } else if score >= 30 {
            "يستحق المراجعة"
        } else {
            "إشارة ضعيفة"
        };

        out.push(InjectionProcess {
            pid,
            process: name,
            score,
            verdict: verdict.to_string(),
            reasons,
            regions: regions
                .iter()
                .map(|r| {
                    let start = hex(&r.start_vpn);
                    let end = hex(&r.end_vpn);
                    InjectionRegion {
                        start: r.start_vpn.clone(),
                        end: r.end_vpn.clone(),
                        protection: r.protection.clone(),
                        size_bytes: match (start, end) {
                            (Some(a), Some(b)) if b > a => Some(b - a),
                            _ => None,
                        },
                        exec_write: is_exec_write(&r.protection),
                    }
                })
                .collect(),
            peers,
        });
    }

    out.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.pid.cmp(&b.pid)));
    Ok(out)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LabReport {
    pub processes: Vec<InjectionProcess>,
    pub regions: i64,
    pub note: String,
}

#[tauri::command(async)]
pub fn investigation_questions(
    state: State<'_, AppState>,
    case_id: String,
) -> Result<Vec<Question>, String> {
    let conn = lock(&state)?;
    build_questions(&conn, &case_id)
}

#[tauri::command(async)]
pub fn injection_lab(state: State<'_, AppState>, case_id: String) -> Result<LabReport, String> {
    let conn = lock(&state)?;
    let processes = build_lab(&conn, &case_id)?;
    let regions: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM mem WHERE case_id = ?1",
            rusqlite::params![case_id],
            |row| row.get(0),
        )
        .map_err(|e| format!("تعذر عد مناطق الذاكرة: {e}"))?;
    Ok(LabReport {
        processes,
        regions,
        note: "الدرجة تجميع إشارات مخزّنة (RWX، إخفاء، وحدات، شبكة) وليست حكماً؛ راجع كل سبب قبل الاعتماد.".into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(tag: &str) -> (Connection, String) {
        let dir = std::env::temp_dir().join(format!("fs-questions-{tag}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut conn = db::open(&dir.join("test.db")).unwrap();
        let case = db::CaseRecord {
            id: "FS-LAB".into(),
            image_path: "C:\\lab.mem".into(),
            image_name: "lab.mem".into(),
            image_size: 1024,
            sha256: "e".repeat(64),
            created_utc: "2026-12-03T00:00:00Z".into(),
            analyst: "analyst".into(),
            case_dir: dir.to_string_lossy().to_string(),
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
        let procs = [
            db::ProcRow {
                pid: 812,
                ppid: 4,
                name: "update.exe".into(),
                path: Some("C:\\Users\\a\\AppData\\Local\\Temp\\update.exe".into()),
                cmd: Some("update.exe".into()),
                created_utc: Some("2026-12-03 09:00:00.000000".into()),
                exited_utc: None,
                depth: 1,
                source_plugin: Some("windows.pslist.PsList".into()),
                source_line: Some(2),
            },
            db::ProcRow {
                pid: 900,
                ppid: 4,
                name: "clean.exe".into(),
                path: Some("C:\\Windows\\clean.exe".into()),
                cmd: Some("clean.exe /quiet".into()),
                created_utc: None,
                exited_utc: None,
                depth: 1,
                source_plugin: Some("windows.pslist.PsList".into()),
                source_line: Some(3),
            },
        ];
        db::replace_procs(&mut conn, &case.id, &procs).unwrap();
        let mem = [
            db::MemRow {
                pid: 812,
                process: "update.exe".into(),
                protection: "PAGE_EXECUTE_READWRITE".into(),
                start_vpn: "0x1000".into(),
                end_vpn: "0x2000".into(),
                starts_mz: false,
                header_read: true,
                source_plugin: Some("windows.malware.malfind.Malfind".into()),
                source_line: Some(10),
            },
            db::MemRow {
                pid: 900,
                process: "clean.exe".into(),
                protection: "PAGE_READONLY".into(),
                start_vpn: "0x3000".into(),
                end_vpn: "0x4000".into(),
                starts_mz: false,
                header_read: true,
                source_plugin: Some("windows.malware.malfind.Malfind".into()),
                source_line: Some(11),
            },
        ];
        db::replace_mem(&mut conn, &case.id, &mem).unwrap();
        let net = [db::NetRow {
            owner: "update.exe".into(),
            pid: 812,
            proto: "TCPv4".into(),
            local_addr: "10.0.0.5".into(),
            local_port: 49712,
            foreign_addr: "203.0.113.9".into(),
            foreign_port: 443,
            state: "ESTABLISHED".into(),
            created_utc: None,
            source_plugin: Some("windows.netscan.NetScan".into()),
            source_line: Some(4),
        }];
        db::replace_net(&mut conn, &case.id, "windows.netscan.NetScan", &net).unwrap();
        (conn, case.id)
    }

    fn add_findings(conn: &mut Connection, case_id: &str) {
        db::replace_assessment(
            conn,
            case_id,
            Some(&db::AssessmentRow {
                score: 70,
                level: "high".into(),
                matched: 1,
                evaluated_utc: "2026-12-03T01:00:00Z".into(),
                rules_count: 30,
                warning: None,
            }),
            &[db::FindingRow {
                kind: "proc".into(),
                pid: 812,
                rule_id: "PS-001".into(),
                tone: "danger".into(),
                state: "confirmed".into(),
                weight: 25,
                evidence: "unbacked image".into(),
                target: None,
                source_plugin: Some("windows.malware.psxview.PsXView".into()),
                source_line: Some(2),
                attack_id: None,
                attack_name: None,
                attack_tactic: None,
            }],
        )
        .unwrap();
    }

    fn question<'a>(list: &'a [Question], id: &str) -> &'a Question {
        list.iter().find(|q| q.id == id).expect("question")
    }

    #[test]
    fn unanswered_questions_are_not_clean_answers() {
        let (conn, case_id) = fixture("unknown");
        // Nothing has run yet, so nothing may be reported as clear.
        let list = build_questions(&conn, &case_id).unwrap();
        assert_eq!(question(&list, "injected-code").status, "unknown");
        assert_eq!(question(&list, "hidden-processes").status, "unknown");
        assert_eq!(question(&list, "external-connections").status, "unknown");
        assert_eq!(question(&list, "evtx-links").status, "unknown");
    }

    #[test]
    fn raw_only_psxview_and_ldrmodules_are_not_clear() {
        let (conn, case_id) = fixture("raw-only");
        for plugin in [
            "windows.malware.psxview.PsXView",
            "windows.malware.ldrmodules.LdrModules",
        ] {
            db::insert_unparsed_run(&conn, &case_id, plugin, "t0", "t1", 0, 7, 900, true, None)
                .unwrap();
        }

        let list = build_questions(&conn, &case_id).unwrap();
        let hidden = question(&list, "hidden-processes");
        assert_eq!(hidden.status, "unknown");
        assert!(hidden.answer.contains("لم يُحلَّل"));
        let unlinked = question(&list, "unlinked-modules");
        assert_eq!(unlinked.status, "unknown");
        assert!(unlinked.answer.contains("لم يُحلَّل"));
    }

    #[test]
    fn a_cut_listing_is_not_clear() {
        let (conn, case_id) = fixture("cut-listing");
        for plugin in [listing::PSXVIEW, listing::LDRMODULES] {
            db::insert_run(&conn, &case_id, plugin, "t0", "t1", 0, 0, 900, true, None).unwrap();
        }
        conn.execute("UPDATE plugin_runs SET rows_truncated = 1", [])
            .unwrap();
        let list = build_questions(&conn, &case_id).unwrap();
        for id in ["hidden-processes", "unlinked-modules"] {
            let q = question(&list, id);
            assert_eq!(q.status, "unknown", "{id}");
            assert!(q.answer.contains("مقصوصة"), "{}", q.answer);
        }
    }

    #[test]
    fn analyzed_clean_runs_make_psxview_and_ldrmodules_clear() {
        let (conn, case_id) = fixture("analyzed-clean");
        for plugin in [
            "windows.malware.psxview.PsXView",
            "windows.malware.ldrmodules.LdrModules",
        ] {
            db::insert_run(&conn, &case_id, plugin, "t0", "t1", 0, 0, 900, true, None).unwrap();
        }

        let list = build_questions(&conn, &case_id).unwrap();
        assert_eq!(question(&list, "hidden-processes").status, "clear");
        assert_eq!(question(&list, "unlinked-modules").status, "clear");
    }

    #[test]
    fn processes_without_any_stored_path_or_command_line_are_not_accused() {
        let (mut conn, case_id) = fixture("bare-unknown");
        let mut procs = db::procs(&conn, &case_id).unwrap();
        procs[0].path = None;
        procs[0].cmd = None;
        db::replace_procs(&mut conn, &case_id, &procs).unwrap();
        let list = build_questions(&conn, &case_id).unwrap();
        assert_eq!(question(&list, "bare-processes").status, "flagged");

        // No process has either: they were not collected, not hidden.
        for p in &mut procs {
            p.path = None;
            p.cmd = None;
        }
        db::replace_procs(&mut conn, &case_id, &procs).unwrap();
        let list = build_questions(&conn, &case_id).unwrap();
        let q = question(&list, "bare-processes");
        assert_eq!(q.status, "unknown");
        assert!(q.evidence.is_empty() && q.pids.is_empty());
    }

    #[test]
    fn a_failed_rerun_is_not_a_clear_answer() {
        let (mut conn, case_id) = fixture("failed-rerun");
        let questions = [
            ("injected-code", "windows.malware.malfind.Malfind"),
            ("hidden-processes", "windows.malware.psxview.PsXView"),
            ("unlinked-modules", "windows.malware.ldrmodules.LdrModules"),
            ("external-connections", "windows.netscan.NetScan"),
        ];
        for (_, plugin) in questions {
            db::insert_run(&conn, &case_id, plugin, "t0", "t1", 0, 2, 900, true, None).unwrap();
        }
        // The failed re-run drops what the earlier run had stored.
        for (_, plugin) in questions {
            let error = Some("crashed");
            db::insert_run(&conn, &case_id, plugin, "t2", "t3", 1, 0, 900, false, error).unwrap();
        }
        db::replace_mem(&mut conn, &case_id, &[]).unwrap();
        db::replace_net(&mut conn, &case_id, "windows.netscan.NetScan", &[]).unwrap();

        let list = build_questions(&conn, &case_id).unwrap();
        for (id, _) in questions {
            let q = question(&list, id);
            assert_eq!(q.status, "unknown", "{id}");
            assert!(q.answer.contains("فشل آخر تشغيل"), "{id}: {}", q.answer);
        }

        // Succeeding again answers the question again.
        for (_, plugin) in questions {
            db::insert_run(&conn, &case_id, plugin, "t4", "t5", 0, 0, 900, true, None).unwrap();
        }
        let list = build_questions(&conn, &case_id).unwrap();
        for (id, _) in questions {
            assert_eq!(question(&list, id).status, "clear", "{id}");
        }
    }

    #[test]
    fn answers_carry_the_evidence_and_the_pids() {
        let (mut conn, case_id) = fixture("answered");
        add_findings(&mut conn, &case_id);
        for plugin in [
            "windows.malware.malfind.Malfind",
            "windows.malware.psxview.PsXView",
            "windows.netscan.NetScan",
        ] {
            db::insert_run(&conn, &case_id, plugin, "t0", "t1", 0, 2, 900, true, None).unwrap();
        }

        let list = build_questions(&conn, &case_id).unwrap();
        let injected = question(&list, "injected-code");
        assert_eq!(injected.status, "flagged");
        assert_eq!(injected.pids, vec![812]);
        assert!(injected.evidence[0].contains("PAGE_EXECUTE_READWRITE"));

        let hidden = question(&list, "hidden-processes");
        assert_eq!(hidden.status, "flagged");
        assert_eq!(hidden.pids, vec![812]);

        let external = question(&list, "external-connections");
        assert_eq!(external.status, "flagged");
        assert!(external.evidence[0].contains("203.0.113.9:443"));

        let writable = question(&list, "writable-paths");
        assert_eq!(writable.status, "flagged");
        assert_eq!(writable.pids, vec![812]);

        // ldrmodules never ran, so its answer stays unknown even with findings.
        assert_eq!(question(&list, "unlinked-modules").status, "unknown");
    }

    #[test]
    fn lab_scores_only_processes_with_a_signal() {
        let (mut conn, case_id) = fixture("lab");
        add_findings(&mut conn, &case_id);
        let lab = build_lab(&conn, &case_id).unwrap();
        assert_eq!(lab.len(), 1, "clean.exe has no injection signal");
        let p = &lab[0];
        assert_eq!(p.pid, 812);
        assert_eq!(p.verdict, "مرشّح قوي للحقن");
        assert_eq!(p.score, 40 + 20 + 25 + 10);
        assert!(p.reasons.iter().any(|r| r.contains("RWX")));
        assert_eq!(p.regions[0].size_bytes, Some(0x1000));
        assert!(p.regions[0].exec_write);
        assert_eq!(p.peers, vec!["203.0.113.9:443".to_string()]);
    }

    #[test]
    fn public_addresses_are_the_ones_that_leave_the_host() {
        assert!(is_public_ip("203.0.113.9"));
        assert!(is_public_ip("2001:4860:4860::8888"));
        for private in [
            "10.0.0.5",
            "172.16.3.4",
            "192.168.1.1",
            "127.0.0.1",
            "0.0.0.0",
            "169.254.10.10",
            "fe80::1",
            "fd00::2",
        ] {
            assert!(
                !is_public_ip(private),
                "{private} must not count as external"
            );
        }
    }
}
