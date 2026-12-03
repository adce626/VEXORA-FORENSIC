//! EVTX import: an archived Windows log is converted with `wevtutil` (part of
//! Windows, so nothing new ships), parsed for the fields an investigation needs,
//! and every record is linked to the process the image held at that moment.
//! A record whose PID exists but whose process started later is flagged as PID
//! reuse instead of being presented as a match.

use crate::case::{lock, AppState};
use crate::db::{self, EvtxRow};
use crate::timefmt;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::process::Command;
use tauri::{AppHandle, Manager, State};

/// Kept in line with the other stored-list caps; the raw file stays the source.
const EVTX_IMPORT_LIMIT: usize = 20_000;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvtxImportInput {
    pub case_id: String,
    pub path: String,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EvtxImport {
    pub imported: usize,
    pub linked: usize,
    pub before_process: usize,
    pub source: String,
    pub duration_ms: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EvtxLedger {
    pub rows: Vec<EvtxRow>,
    pub total: i64,
}

/// Fields taken from one `<Event>` element before it is linked to the image.
#[derive(Debug, Clone, PartialEq)]
pub struct RawEvent {
    pub utc: String,
    pub provider: String,
    pub event_id: String,
    pub channel: String,
    pub computer: String,
    pub pid: Option<i64>,
}

/// Reads `attr="value"` from the start tag `<tag ...>` inside `block`.
/// `wevtutil` prints single-quoted attributes, while files exported from the
/// Event Viewer use double quotes, so both are accepted.
fn tag_attr(block: &str, tag: &str, attr: &str) -> Option<String> {
    let open = block.find(&format!("<{tag}"))?;
    let rest = &block[open..];
    let end = rest.find('>')?;
    let head = &rest[..end];
    let (start, quote) = [('"', '\"'), ('\'', '\'')]
        .iter()
        .filter_map(|(needle, quote)| {
            let key = format!("{attr}={needle}");
            head.find(&key).map(|at| (at + key.len(), *quote))
        })
        .min_by_key(|(at, _)| *at)?;
    let value = &head[start..];
    let stop = value.find(quote)?;
    Some(value[..stop].trim().to_string())
}

/// Reads the text content of `<tag>…</tag>` inside `block`.
fn tag_text(block: &str, tag: &str) -> Option<String> {
    let open = block.find(&format!("<{tag}"))?;
    let rest = &block[open..];
    let body = rest.find('>')? + 1;
    let close = rest[body..].find(&format!("</{tag}>"))?;
    Some(rest[body..body + close].trim().to_string())
}

/// Parses the XML that `wevtutil qe … /f:xml` prints: one `<Event>` per record.
pub fn parse_events(xml: &str) -> Vec<RawEvent> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while let Some(offset) = xml[cursor..].find("<Event") {
        let start = cursor + offset;
        // `<Events>`, `<EventData>` and friends must not start a record.
        if !matches!(
            xml[start + "<Event".len()..].chars().next(),
            Some(' ') | Some('>')
        ) {
            cursor = start + "<Event".len();
            continue;
        }
        let end = match xml[start..].find("</Event>") {
            Some(end) => start + end + "</Event>".len(),
            None => break,
        };
        let block = &xml[start..end];
        // Only the System section carries the identifying fields; EventData is
        // free text and must not be able to spoof a provider or a PID.
        let system = match (block.find("<System>"), block.find("</System>")) {
            (Some(a), Some(b)) => &block[a..b],
            _ => block,
        };
        let event_id =
            tag_text(system, "EventID").or_else(|| tag_attr(system, "EventID", "Qualifiers"));
        let utc = tag_attr(system, "TimeCreated", "SystemTime");
        if let (Some(event_id), Some(utc)) = (event_id, utc) {
            out.push(RawEvent {
                utc,
                provider: tag_attr(system, "Provider", "Name").unwrap_or_else(|| "—".into()),
                event_id,
                channel: tag_text(system, "Channel").unwrap_or_else(|| "—".into()),
                computer: tag_text(system, "Computer").unwrap_or_else(|| "—".into()),
                pid: tag_attr(system, "Execution", "ProcessID")
                    .and_then(|p| p.parse::<i64>().ok())
                    .filter(|p| *p > 0),
            });
        }
        cursor = end;
    }
    out
}

/// Normalises a timestamp to `YYYY-MM-DDTHH:MM:SS` so the image's own format
/// and the event log's can be compared without guessing time zones.
pub fn stamp_seconds(value: &str) -> Option<String> {
    let digits: String = value
        .chars()
        .filter(|c| c.is_ascii_digit() || *c == '-' || *c == 'T' || *c == ' ' || *c == ':')
        .collect();
    let date = digits.get(0..10)?;
    if !date.contains('-') || date.len() != 10 {
        return None;
    }
    let time_start = digits.find(|c| c == 'T' || c == ' ')? + 1;
    let time = digits.get(time_start..time_start + 8)?;
    if !time.contains(':') {
        return None;
    }
    Some(format!("{date}T{time}"))
}

/// Links parsed events to the processes of the image.
pub fn link_events(events: &[RawEvent], procs: &[db::ProcRow], source: &str) -> Vec<EvtxRow> {
    events
        .iter()
        .map(|event| {
            let matched = event
                .pid
                .and_then(|pid| procs.iter().find(|p| p.pid == pid));
            let verdict = match (matched, event.pid) {
                (Some(proc), _) => {
                    let event_stamp = stamp_seconds(&event.utc);
                    let proc_stamp = proc.created_utc.as_deref().and_then(stamp_seconds);
                    match (event_stamp, proc_stamp) {
                        // The record predates the process that now owns the PID.
                        (Some(e), Some(p)) if e < p => "before-process",
                        _ => "matched",
                    }
                }
                (None, Some(_)) => "no-process",
                (None, None) => "no-process",
            };
            EvtxRow {
                utc: event.utc.clone(),
                provider: event.provider.clone(),
                event_id: event.event_id.clone(),
                channel: event.channel.clone(),
                computer: event.computer.clone(),
                pid: event.pid,
                process: matched.map(|p| p.name.clone()),
                verdict: verdict.to_string(),
                source: source.to_string(),
            }
        })
        .collect()
}

fn run_wevtutil(path: &str, limit: usize) -> Result<String, String> {
    let mut cmd = Command::new("wevtutil");
    cmd.args(["qe", path, "/lf:true", "/f:xml", &format!("/c:{limit}")]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let output = cmd
        .output()
        .map_err(|e| format!("تعذر تشغيل wevtutil (جزء من Windows): {e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let tail: String = stderr.trim().chars().take(400).collect();
        return Err(format!(
            "رفض wevtutil قراءة الملف ({}) — تأكد أنه ملف .evtx مقروء وليس سجلاً حياً محمياً. {}",
            output.status,
            if tail.is_empty() {
                tail
            } else {
                format!("— {tail}")
            }
        ));
    }
    Ok(stdout)
}

fn import_blocking(app: AppHandle, input: EvtxImportInput) -> Result<EvtxImport, String> {
    let started = std::time::Instant::now();
    if !Path::new(&input.path).is_file() {
        return Err(format!("ملف EVTX غير موجود: {}", input.path));
    }
    let state = app.state::<AppState>();
    let case = {
        let conn = lock(&state)?;
        db::get_case(&conn, &input.case_id)?
            .ok_or_else(|| format!("القضية غير موجودة: {}", input.case_id))?
    };

    let limit = input.limit.unwrap_or(5_000).clamp(1, EVTX_IMPORT_LIMIT);
    let xml = run_wevtutil(&input.path, limit)?;
    let events = parse_events(&xml);
    if events.is_empty() {
        return Err(
            "لم يُقرأ أي حدث من الملف. تأكد أنه سجل أحداث Windows (‎.evtx) غير مشفّر.".to_string(),
        );
    }

    let mut conn = lock(&state)?;
    db::ensure_open(&conn, &case.id)?;
    let procs = db::procs(&conn, &case.id)?;
    let rows = link_events(&events, &procs, &input.path);
    db::replace_evtx_events(&mut conn, &case.id, &input.path, &rows)?;
    // The same events belong on the case timeline, not only in their own table.
    let timeline_rows = db::merge_evtx_timeline(&conn, &case.id).unwrap_or(0);
    let _ = db::rebuild_search(&conn, &case.id);

    let duration_ms = started.elapsed().as_millis() as u64;
    let linked = rows.iter().filter(|r| r.verdict == "matched").count();
    let before_process = rows
        .iter()
        .filter(|r| r.verdict == "before-process")
        .count();
    let detail = format!(
        "source={} events={} linked={linked} before_process={before_process} timeline={timeline_rows} ms={duration_ms}",
        input.path,
        rows.len()
    );
    db::audit(&conn, Some(&case.id), "evtx.import", &detail)?;
    let _ = db::append_audit_file(
        Path::new(&case.case_dir),
        &timefmt::now_utc(),
        &case.id,
        "evtx.import",
        &detail,
    );

    Ok(EvtxImport {
        imported: rows.len(),
        linked,
        before_process,
        source: input.path,
        duration_ms,
    })
}

/// Imports an archived EVTX file into a case and links its records to the image.
#[tauri::command]
pub async fn import_evtx(app: AppHandle, input: EvtxImportInput) -> Result<EvtxImport, String> {
    tauri::async_runtime::spawn_blocking(move || import_blocking(app, input))
        .await
        .map_err(|e| format!("فشل استيراد EVTX: {e}"))?
}

#[tauri::command]
pub fn evtx_events(
    state: State<'_, AppState>,
    case_id: String,
    limit: Option<i64>,
) -> Result<EvtxLedger, String> {
    let conn = lock(&state)?;
    db::get_case(&conn, &case_id)?.ok_or_else(|| format!("القضية غير موجودة: {case_id}"))?;
    Ok(EvtxLedger {
        rows: db::evtx_events(&conn, &case_id, limit.unwrap_or(2_000).clamp(1, 20_000))?,
        total: db::evtx_count(&conn, &case_id)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<Events><Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing" Guid="{x}"/><EventID>4624</EventID><Version>2</Version><Level>0</Level><Task>12544</Task><Channel>Security</Channel><Computer>WORKSTATION</Computer><TimeCreated SystemTime="2026-12-01T10:22:31.1234567Z"/><EventRecordID>41</EventRecordID><Execution ProcessID="812" ThreadID="1000"/></System><EventData><Data Name="TargetUserName">alice</Data></EventData></Event>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Service Control Manager"/><EventID Qualifiers="16384">7045</EventID><Channel>System</Channel><Computer>WORKSTATION</Computer><TimeCreated SystemTime="2026-12-01T09:00:00.0000000Z"/><Execution ProcessID="0" ThreadID="0"/></System><EventData><Data Name="ServiceName">evil</Data></EventData></Event></Events>"#;

    fn proc(pid: i64, name: &str, created: Option<&str>) -> db::ProcRow {
        db::ProcRow {
            pid,
            ppid: 4,
            name: name.into(),
            path: None,
            cmd: None,
            created_utc: created.map(|c| c.to_string()),
            exited_utc: None,
            depth: 1,
            source_plugin: Some("windows.pslist.PsList".into()),
            source_line: Some(1),
        }
    }

    #[test]
    fn parses_system_fields_only() {
        let events = parse_events(SAMPLE);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].event_id, "4624");
        assert_eq!(events[0].channel, "Security");
        assert_eq!(events[0].pid, Some(812));
        assert_eq!(events[0].provider, "Microsoft-Windows-Security-Auditing");
        assert_eq!(events[0].utc, "2026-12-01T10:22:31.1234567Z");
        // PID 0 is not a process, so it is not offered as a link.
        assert_eq!(events[1].event_id, "7045");
        assert_eq!(events[1].pid, None);
    }

    #[test]
    fn event_data_cannot_spoof_fields() {
        let tricky = r#"<Event><System><Provider Name="Real"/><EventID>1</EventID><Channel>System</Channel><TimeCreated SystemTime="2026-12-01T00:00:00Z"/></System><EventData><Data><Provider Name="Fake"/><EventID>999</EventID></Data></EventData></Event>"#;
        let events = parse_events(tricky);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_id, "1");
        assert_eq!(events[0].provider, "Real");
    }

    #[test]
    fn links_and_detects_pid_reuse() {
        let events = parse_events(SAMPLE);
        let procs = vec![
            proc(812, "explorer.exe", Some("2026-12-01 08:00:00.000000")),
            proc(900, "later.exe", Some("2026-12-01 11:00:00.000000")),
        ];
        let rows = link_events(&events, &procs, "C:\\logs\\security.evtx");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].verdict, "matched");
        assert_eq!(rows[0].process.as_deref(), Some("explorer.exe"));
        assert_eq!(rows[1].verdict, "no-process");

        let reused = vec![proc(812, "later.exe", Some("2026-12-01 11:00:00.000000"))];
        let rows = link_events(&events, &reused, "x.evtx");
        assert_eq!(
            rows[0].verdict, "before-process",
            "an event older than the process is PID reuse, not a match"
        );
    }

    /// Opt-in: set `VEXORA_EVTX_SAMPLE` to a real `.evtx` file (export one with
    /// `wevtutil epl <log> <file>`) to exercise the whole conversion path.
    #[test]
    fn reads_a_real_exported_log_when_one_is_available() {
        let Ok(path) = std::env::var("VEXORA_EVTX_SAMPLE") else {
            eprintln!("skipped: VEXORA_EVTX_SAMPLE is not set");
            return;
        };
        let xml = run_wevtutil(&path, 200).expect("wevtutil must read the sample");
        let events = parse_events(&xml);
        assert!(!events.is_empty(), "no events parsed from {path}");
        assert!(
            events
                .iter()
                .all(|e| !e.utc.is_empty() && !e.event_id.is_empty()),
            "every record needs a time and an id"
        );
        assert!(
            events.iter().any(|e| e.provider != "—"),
            "providers must come from the System section"
        );
        let rows = link_events(&events, &[], &path);
        assert_eq!(rows.len(), events.len());
        assert!(rows.iter().all(|r| r.verdict == "no-process"));
    }

    #[test]
    fn stamp_seconds_normalises_both_formats() {
        assert_eq!(
            stamp_seconds("2026-12-01T10:22:31.1234567Z").as_deref(),
            Some("2026-12-01T10:22:31")
        );
        assert_eq!(
            stamp_seconds("2026-12-01 08:00:00.000000 UTC").as_deref(),
            Some("2026-12-01T08:00:00")
        );
        assert_eq!(stamp_seconds("nonsense"), None);
    }
}
