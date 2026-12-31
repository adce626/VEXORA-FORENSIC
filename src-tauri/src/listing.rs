//! Findings from the two plugins that compare listings with each other:
//! PsXView (processes) and LdrModules (modules).
//!
//! They are indicators to review, never proof of hiding, so they carry no
//! weight and leave the case score alone. A run whose lists cannot be compared
//! returns `None`: it must stay "not analyzed", neither clean nor suspicious.

use crate::db::FindingRow;
use crate::parse;
use serde_json::Value;
use std::collections::BTreeMap;

pub const PSXVIEW: &str = "windows.malware.psxview.PsXView";
pub const LDRMODULES: &str = "windows.malware.ldrmodules.LdrModules";

/// Tone of rows that only inform the question's answer; they are not copied
/// into the case findings, where they would mark ordinary processes.
pub const CONTEXT: &str = "info";
/// The load lists of this process could not be read, so it was not judged.
pub const UNREAD: &str = "LM-UNREAD";

const NAMED_PER_FINDING: usize = 5;

/// `None` when `plugin` is not a listing comparison or its rows cannot be
/// compared.
pub fn findings(plugin: &str, rows: &[Value], raw: &str) -> Option<Vec<FindingRow>> {
    let lines = row_lines(raw);
    let mut found = match plugin {
        PSXVIEW => hidden_processes(rows, &lines),
        LDRMODULES => unlisted_modules(rows, &lines),
        _ => None,
    }?;
    for f in &mut found {
        f.source_plugin = Some(plugin.to_string());
    }
    Some(found)
}

/// Raw line of every JSON row, in row order.
fn row_lines(raw: &str) -> Vec<i64> {
    raw.lines()
        .zip(1i64..)
        .filter(|(line, _)| serde_json::from_str::<Value>(line.trim()).is_ok())
        .map(|(_, number)| number)
        .collect()
}

fn finding(pid: i64, rule: &str, tone: &str, evidence: String, line: Option<i64>) -> FindingRow {
    FindingRow {
        kind: "proc".into(),
        pid,
        rule_id: rule.into(),
        tone: tone.into(),
        state: "review".into(),
        weight: 0,
        evidence,
        target: None,
        source_plugin: None,
        source_line: line,
        attack_id: None,
        attack_name: None,
        attack_tactic: None,
    }
}

fn hidden_processes(rows: &[Value], lines: &[i64]) -> Option<Vec<FindingRow>> {
    let entries: Vec<(usize, parse::PsxEntry)> = rows
        .iter()
        .enumerate()
        .flat_map(|(i, row)| {
            parse::parse_psxview(std::slice::from_ref(row))
                .into_iter()
                .map(move |e| (i, e))
        })
        .collect();
    // A method that saw no process at all failed; its absences mean nothing.
    if !entries.iter().any(|(_, e)| e.pslist) || !entries.iter().any(|(_, e)| e.psscan) {
        return None;
    }
    let threads_seen = entries.iter().any(|(_, e)| e.thrdscan);

    // The scans can report one process at two addresses, so its rows are judged
    // together: a method missed the process only when it is false in all of them.
    // Exited processes leave the active list normally and are not judged.
    let mut live: Vec<(usize, parse::PsxEntry)> = Vec::new();
    for (i, e) in entries.iter().filter(|(_, e)| !e.exited) {
        match live
            .iter_mut()
            .find(|(_, o)| o.pid == e.pid && o.name == e.name)
        {
            Some((_, o)) => {
                o.pslist |= e.pslist;
                o.psscan |= e.psscan;
                o.thrdscan |= e.thrdscan;
            }
            None => live.push((*i, e.clone())),
        }
    }

    let mut out = Vec::new();
    for (i, e) in &live {
        // Absence from csrss is normal for the processes started before it, and
        // the pool scan does not find System on a healthy machine.
        let system = e.pid == 4 && e.name == "System";
        let mut missing: Vec<&str> = Vec::new();
        if !e.pslist {
            missing.push("pslist");
        }
        if !e.psscan && !system {
            missing.push("psscan");
        }
        if threads_seen && !e.thrdscan {
            missing.push("thrdscan");
        }
        if missing.is_empty() {
            continue;
        }
        // Still listed under an exited entry: a leftover, not a hidden process.
        let leftover = !e.pslist
            && entries
                .iter()
                .any(|(_, o)| o.pslist && o.pid == e.pid && o.name == e.name);
        let (rule, tone) = if !e.pslist && !leftover {
            ("XV-001", "warn")
        } else {
            ("XV-002", "review")
        };
        let note = if leftover {
            "; second copy of a listed process"
        } else {
            ""
        };
        out.push(finding(
            e.pid,
            rule,
            tone,
            format!(
                "{} (PID {}) is missing from {} and has no exit time{note}",
                e.name,
                e.pid,
                missing.join(", ")
            ),
            lines.get(*i).copied(),
        ));
    }
    Some(out)
}

struct Module {
    base: i64,
    load: bool,
    init: bool,
    mem: bool,
    path: Option<String>,
    line: Option<i64>,
}

/// Files Windows maps as plain data (icons, resources) appear in no load list,
/// so a file in the Windows folder is weak evidence. Its Temp folder is not.
fn in_windows_folder(path: &str) -> bool {
    let lower = path.to_lowercase();
    lower.starts_with("\\windows\\") && !lower.starts_with("\\windows\\temp\\")
}

/// Rule, tone and wording for a module missing from a load list.
fn classify(m: &Module) -> Option<(&'static str, &'static str, &'static str)> {
    let path = m.path.as_deref();
    match (m.load, m.init, m.mem) {
        (true, true, true) => None,
        (false, false, false) => Some(match path {
            None => (
                "LM-001",
                "warn",
                "executable image with no known file, in no load list",
            ),
            Some(p) if in_windows_folder(p) => (
                "LM-004",
                CONTEXT,
                "Windows folder file in no load list (usually opened as data)",
            ),
            Some(_) => ("LM-002", "warn", "file in no load list"),
        }),
        // The program itself is never in the init list.
        (true, false, true) if path.is_some_and(|p| p.to_lowercase().ends_with(".exe")) => None,
        (true, false, true) => Some(("LM-005", CONTEXT, "missing from the init list only")),
        _ => Some((
            "LM-003",
            "warn",
            "in one load list but not another (possibly unlinked)",
        )),
    }
}

fn unlisted_modules(rows: &[Value], lines: &[i64]) -> Option<Vec<FindingRow>> {
    let mut processes: BTreeMap<(i64, String), Vec<Module>> = BTreeMap::new();
    for (i, row) in rows.iter().enumerate() {
        let Some(obj) = row.as_object() else { continue };
        let Some(pid) = obj.get("Pid").and_then(Value::as_i64) else {
            continue;
        };
        let text = |key: &str| {
            obj.get(key)
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string)
        };
        let flag = |key: &str| obj.get(key).and_then(Value::as_bool).unwrap_or(false);
        processes
            .entry((pid, text("Process").unwrap_or_default()))
            .or_default()
            .push(Module {
                base: obj.get("Base").and_then(Value::as_i64).unwrap_or(0),
                load: flag("InLoad"),
                init: flag("InInit"),
                mem: flag("InMem"),
                path: text("MappedPath"),
                line: lines.get(i).copied(),
            });
    }

    let mut out = Vec::new();
    let mut readable = false;
    for ((pid, name), modules) in &processes {
        // Every running program is in its own lists. None listed means the
        // lists were not in memory, or the process has none, like System.
        if !modules.iter().any(|m| m.load || m.init || m.mem) {
            out.push(finding(
                *pid,
                UNREAD,
                CONTEXT,
                format!("{name} (PID {pid})"),
                modules[0].line,
            ));
            continue;
        }
        readable = true;
        // One finding per process and kind: a process can map hundreds of files.
        let mut kinds: BTreeMap<&str, (&str, &str, Vec<&Module>)> = BTreeMap::new();
        for m in modules {
            if let Some((rule, tone, what)) = classify(m) {
                kinds
                    .entry(rule)
                    .or_insert_with(|| (tone, what, Vec::new()))
                    .2
                    .push(m);
            }
        }
        for (rule, (tone, what, hits)) in kinds {
            let mut named: Vec<String> = hits
                .iter()
                .take(NAMED_PER_FINDING)
                .map(|m| match &m.path {
                    Some(path) => format!("{path} @ {:#x}", m.base),
                    None => format!("{:#x}", m.base),
                })
                .collect();
            if hits.len() > NAMED_PER_FINDING {
                named.push(format!("+{} more", hits.len() - NAMED_PER_FINDING));
            }
            out.push(finding(
                *pid,
                rule,
                tone,
                format!(
                    "{name} (PID {pid}) · {what} · count {}: {}",
                    hits.len(),
                    named.join(", ")
                ),
                hits[0].line,
            ));
        }
    }
    readable.then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn view(pid: i64, pslist: bool, psscan: bool, thrdscan: bool) -> Value {
        json!({"PID": pid, "Name": "a.exe", "pslist": pslist, "psscan": psscan,
               "thrdscan": thrdscan, "csrss": false, "Exit Time": ""})
    }

    fn rules(plugin: &str, rows: &[Value]) -> Vec<(String, String)> {
        findings(plugin, rows, "")
            .unwrap()
            .into_iter()
            .map(|f| (f.rule_id, f.tone))
            .collect()
    }

    fn pair(rule: &str, tone: &str) -> (String, String) {
        (rule.into(), tone.into())
    }

    #[test]
    fn the_rows_of_one_process_are_judged_together() {
        // On 32-bit images PsXView writes the pool-scan hit as a row of its own.
        let split = [view(66, true, false, true), view(66, false, true, false)];
        assert!(rules(PSXVIEW, &split).is_empty());
        let third = [
            view(66, true, false, true),
            view(66, false, true, false),
            view(66, false, true, false),
        ];
        assert!(rules(PSXVIEW, &third).is_empty());
        // Missing from every row is still missing, and is reported once.
        let rows = [
            view(8, true, true, true),
            view(66, false, true, false),
            view(66, false, true, false),
        ];
        assert_eq!(rules(PSXVIEW, &rows), [pair("XV-001", "warn")]);
    }

    #[test]
    fn a_different_name_on_a_listed_pid_is_not_merged_away() {
        let mut other = view(66, false, true, false);
        other["Name"] = json!("b.exe");
        let rows = [view(66, true, true, true), other];
        assert_eq!(rules(PSXVIEW, &rows), [pair("XV-001", "warn")]);
    }

    #[test]
    fn a_leftover_of_an_exited_process_stays_for_review() {
        let mut exited = view(66, true, true, false);
        exited["Exit Time"] = json!("2026-12-30 10:00:00");
        let rows = [
            view(8, true, true, true),
            exited,
            view(66, false, true, false),
        ];
        assert_eq!(rules(PSXVIEW, &rows), [pair("XV-002", "review")]);
    }

    #[test]
    fn system_is_excused_only_for_the_pool_scan() {
        let system = |pslist, name: &str| {
            let mut row = view(4, pslist, false, true);
            row["Name"] = json!(name);
            [view(66, true, true, true), row]
        };
        assert!(rules(PSXVIEW, &system(true, "System")).is_empty());
        assert_eq!(
            rules(PSXVIEW, &system(false, "System")),
            [pair("XV-001", "warn")]
        );
        assert_eq!(
            rules(PSXVIEW, &system(true, "a.exe")),
            [pair("XV-002", "review")]
        );
    }

    #[test]
    fn a_failed_thread_scan_does_not_mark_every_process() {
        let rows = [view(4, true, true, false), view(66, true, true, false)];
        assert!(rules(PSXVIEW, &rows).is_empty());
        let rows = [view(4, true, true, true), view(66, true, false, true)];
        assert_eq!(rules(PSXVIEW, &rows), [pair("XV-002", "review")]);
    }

    #[test]
    fn modules_are_graded_by_what_backs_them() {
        let grade = |listed: [bool; 3], path: Option<&str>| {
            let row = |l: [bool; 3], p: Option<&str>| {
                json!({"Pid": 66, "Process": "a.exe", "Base": 4096, "InLoad": l[0],
                       "InInit": l[1], "InMem": l[2], "MappedPath": p})
            };
            let rows = [row([true; 3], Some("\\x.dll")), row(listed, path)];
            rules(LDRMODULES, &rows).pop()
        };
        let none = [false; 3];
        assert_eq!(grade(none, None), Some(pair("LM-001", "warn")));
        assert_eq!(
            grade(none, Some("\\Users\\e.dll")),
            Some(pair("LM-002", "warn"))
        );
        assert_eq!(
            grade(none, Some("\\Windows\\Temp\\e.dll")),
            Some(pair("LM-002", "warn"))
        );
        assert_eq!(
            grade(none, Some("\\Windows\\System32\\e.dll")),
            Some(pair("LM-004", CONTEXT))
        );
        assert_eq!(
            grade([true, true, false], Some("\\e.dll")),
            Some(pair("LM-003", "warn"))
        );
        assert_eq!(
            grade([true, false, true], Some("\\e.dll")),
            Some(pair("LM-005", CONTEXT))
        );
        assert_eq!(grade([true, false, true], Some("\\E.EXE")), None);
    }

    #[test]
    fn a_process_with_many_hits_stays_one_finding_that_counts_them() {
        let mut rows = vec![
            json!({"Pid": 66, "Process": "a.exe", "Base": 1, "InLoad": true,
            "InInit": true, "InMem": true, "MappedPath": "\\x.dll"}),
        ];
        for i in 0..8 {
            rows.push(
                json!({"Pid": 66, "Process": "a.exe", "Base": 4096 * i, "InLoad": false,
                "InInit": false, "InMem": false, "MappedPath": null}),
            );
        }
        let found = findings(LDRMODULES, &rows, "").unwrap();
        assert_eq!(found.len(), 1);
        assert!(
            found[0].evidence.contains("count 8"),
            "{}",
            found[0].evidence
        );
        assert!(
            found[0].evidence.contains("+3 more"),
            "{}",
            found[0].evidence
        );
    }
}
