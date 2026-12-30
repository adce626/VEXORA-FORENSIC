//! Row parsers for the plugins this phase runs.
//!
//! Shapes are the real Volatility 3 2.28.2 JSON rows:
//! * pstree:  `PID, PPID, ImageFileName, CreateTime, ExitTime, Path, Cmd, __children[]`
//! * cmdline: `PID, Process, Args`
//! * netscan: `Owner, PID, Proto, LocalAddr, LocalPort, ForeignAddr, ForeignPort, State, Created`

use crate::db;
use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Clone, PartialEq)]
pub struct ProcNode {
    pub pid: i64,
    pub ppid: i64,
    pub name: String,
    pub path: Option<String>,
    pub cmd: Option<String>,
    pub created: Option<String>,
    pub exited: Option<String>,
    pub depth: i64,
    pub source: Option<String>,
    pub line: Option<usize>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct NetConn {
    pub owner: String,
    pub pid: i64,
    pub proto: String,
    pub local_addr: String,
    pub local_port: i64,
    pub foreign_addr: String,
    pub foreign_port: i64,
    pub state: String,
    pub created: Option<String>,
    pub source: Option<String>,
    pub line: Option<usize>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TimelineEvent {
    pub utc: String,
    pub kind: String,
    pub label: String,
    pub source: String,
    pub tone: String,
}

/// One region from `windows.malfind.Malfind`. Keys differ slightly between
/// Volatility builds, so the reader accepts both spaced and compact names.
#[derive(Debug, Clone, PartialEq)]
pub struct MemRegion {
    pub pid: i64,
    pub process: String,
    pub protection: String,
    pub start_vpn: String,
    pub end_vpn: String,
    pub starts_mz: bool,
    pub source: Option<String>,
    pub line: Option<usize>,
}

fn pick(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> String {
    for key in keys {
        if let Some(value) = obj.get(*key) {
            if let Some(text) = text(Some(value)) {
                return text;
            }
        }
    }
    String::new()
}

/// Whether a malfind hexdump ("4d 5a 90 00 ...") begins with `MZ`.
fn starts_with_mz(hexdump: Option<&Value>) -> bool {
    let mut bytes = hexdump
        .and_then(Value::as_str)
        .unwrap_or_default()
        .split_whitespace();
    let mut next_is = |hex: &str| bytes.next().is_some_and(|b| b.eq_ignore_ascii_case(hex));
    next_is("4d") && next_is("5a")
}

pub fn parse_malfind(rows: &[Value]) -> Vec<MemRegion> {
    rows.iter()
        .filter_map(|row| {
            let obj = row.as_object()?;
            let pid = num(obj.get("PID"))?;
            let process = pick(obj, &["Process", "ImageFileName"]);
            let protection = pick(obj, &["Protection", "Tag"]);
            let start_vpn = pick(obj, &["Start VPN", "StartVPN", "Start"]);
            let end_vpn = pick(obj, &["End VPN", "EndVPN", "End"]);
            Some(MemRegion {
                pid,
                process: if process.is_empty() {
                    format!("PID {pid}")
                } else {
                    process
                },
                protection,
                start_vpn,
                end_vpn,
                starts_mz: starts_with_mz(obj.get("Hexdump")),
                source: None,
                line: None,
            })
        })
        .take(500)
        .collect()
}

fn num(v: Option<&Value>) -> Option<i64> {
    match v? {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn text(v: Option<&Value>) -> Option<String> {
    match v? {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn walk(value: &Value, depth: i64, out: &mut Vec<ProcNode>) {
    let Some(obj) = value.as_object() else { return };
    let pid = num(obj.get("PID")).unwrap_or(0);
    let ppid = num(obj.get("PPID")).unwrap_or(0);
    let name = text(obj.get("ImageFileName"))
        .or_else(|| text(obj.get("Process")))
        .unwrap_or_else(|| format!("PID {pid}"));

    out.push(ProcNode {
        pid,
        ppid,
        name,
        path: text(obj.get("Path")),
        cmd: text(obj.get("Cmd")),
        created: text(obj.get("CreateTime")),
        exited: text(obj.get("ExitTime")),
        depth,
        source: None,
        line: None,
    });

    if let Some(children) = obj.get("__children").and_then(|c| c.as_array()) {
        for child in children {
            walk(child, depth + 1, out);
        }
    }
}

pub fn parse_pstree(rows: &[Value]) -> Vec<ProcNode> {
    let mut out = Vec::new();
    for row in rows {
        walk(row, 0, &mut out);
    }
    out
}

/// Flat listings (pslist) have no nesting; used when pstree is not part of the scan.
pub fn parse_pslist(rows: &[Value]) -> Vec<ProcNode> {
    rows.iter()
        .filter_map(|row| {
            let obj = row.as_object()?;
            let pid = num(obj.get("PID"))?;
            Some(ProcNode {
                pid,
                ppid: num(obj.get("PPID")).unwrap_or(0),
                name: text(obj.get("ImageFileName")).unwrap_or_else(|| format!("PID {pid}")),
                path: text(obj.get("Path")),
                cmd: text(obj.get("Cmd")),
                created: text(obj.get("CreateTime")),
                exited: text(obj.get("ExitTime")),
                depth: 0,
                source: None,
                line: None,
            })
        })
        .collect()
}

/// Fill missing command lines from `windows.cmdline.CmdLine`.
pub fn merge_cmdlines(procs: &mut [ProcNode], rows: &[Value]) -> usize {
    let mut filled = 0usize;
    for row in rows {
        let Some(obj) = row.as_object() else { continue };
        let (Some(pid), Some(args)) = (num(obj.get("PID")), text(obj.get("Args"))) else {
            continue;
        };
        for proc in procs.iter_mut().filter(|p| p.pid == pid) {
            if proc.cmd.is_none() {
                proc.cmd = Some(args.clone());
                filled += 1;
            }
        }
    }
    filled
}

pub fn parse_netscan(rows: &[Value]) -> Vec<NetConn> {
    rows.iter()
        .filter_map(|row| {
            let obj = row.as_object()?;
            Some(NetConn {
                owner: text(obj.get("Owner")).unwrap_or_else(|| "—".to_string()),
                pid: num(obj.get("PID")).unwrap_or(0),
                proto: text(obj.get("Proto")).unwrap_or_default(),
                local_addr: text(obj.get("LocalAddr")).unwrap_or_default(),
                local_port: num(obj.get("LocalPort")).unwrap_or(0),
                foreign_addr: text(obj.get("ForeignAddr")).unwrap_or_default(),
                foreign_port: num(obj.get("ForeignPort")).unwrap_or(0),
                state: text(obj.get("State")).unwrap_or_default(),
                created: text(obj.get("Created")),
                source: None,
                line: None,
            })
        })
        .collect()
}

/// Parse `linux.sockstat.Sockstat` rows. Volatility's column headers become
/// the JSON keys: "Process Name", "PID", "Proto", "Source Addr",
/// "Source Port", "Destination Addr", "Destination Port", "State".
pub fn parse_linux_sockstat(rows: &[Value]) -> Vec<NetConn> {
    rows.iter()
        .filter_map(|row| {
            let obj = row.as_object()?;
            Some(NetConn {
                owner: text(obj.get("Process Name"))
                    .or_else(|| text(obj.get("Process")))
                    .unwrap_or_else(|| "—".to_string()),
                pid: num(obj.get("PID")).unwrap_or(0),
                proto: text(obj.get("Proto")).unwrap_or_default(),
                local_addr: text(obj.get("Source Addr"))
                    .or_else(|| text(obj.get("LocalAddr")))
                    .unwrap_or_default(),
                local_port: num(obj.get("Source Port"))
                    .or_else(|| num(obj.get("LocalPort")))
                    .unwrap_or(0),
                foreign_addr: text(obj.get("Destination Addr"))
                    .or_else(|| text(obj.get("ForeignAddr")))
                    .unwrap_or_default(),
                foreign_port: num(obj.get("Destination Port"))
                    .or_else(|| num(obj.get("ForeignPort")))
                    .unwrap_or(0),
                state: text(obj.get("State")).unwrap_or_default(),
                created: None,
                source: None,
                line: None,
            })
        })
        .collect()
}

/// Parse `mac.netstat.Netstat` rows. Columns: "Offset", "Proto", "Local IP",
/// "Local Port", "Remote IP", "Remote Port", "State", "Process"
/// (Process is "name/pid").
pub fn parse_mac_netstat(rows: &[Value]) -> Vec<NetConn> {
    rows.iter()
        .filter_map(|row| {
            let obj = row.as_object()?;
            let process = text(obj.get("Process")).unwrap_or_default();
            let (name, pid) = if let Some((n, p)) = process.split_once('/') {
                (n.to_string(), p.trim().parse::<i64>().ok().unwrap_or(0))
            } else {
                (process.clone(), num(obj.get("PID")).unwrap_or(0))
            };
            Some(NetConn {
                owner: if name.is_empty() {
                    "—".to_string()
                } else {
                    name
                },
                pid,
                proto: text(obj.get("Proto")).unwrap_or_default(),
                local_addr: text(obj.get("Local IP"))
                    .or_else(|| text(obj.get("LocalAddr")))
                    .unwrap_or_default(),
                local_port: num(obj.get("Local Port"))
                    .or_else(|| num(obj.get("LocalPort")))
                    .unwrap_or(0),
                foreign_addr: text(obj.get("Remote IP"))
                    .or_else(|| text(obj.get("ForeignAddr")))
                    .unwrap_or_default(),
                foreign_port: num(obj.get("Remote Port"))
                    .or_else(|| num(obj.get("ForeignPort")))
                    .unwrap_or(0),
                state: text(obj.get("State")).unwrap_or_default(),
                created: None,
                source: None,
                line: None,
            })
        })
        .collect()
}

/// Timeline built only from timestamps Volatility actually returned.
pub fn build_timeline(procs: &[ProcNode]) -> Vec<TimelineEvent> {
    let mut events: Vec<TimelineEvent> = Vec::new();
    for proc in procs {
        if let Some(created) = &proc.created {
            events.push(TimelineEvent {
                utc: created.clone(),
                kind: "start".into(),
                label: format!("{} · PID {}", proc.name, proc.pid),
                source: "windows.pstree.PsTree".into(),
                tone: "accent".into(),
            });
        }
        if let Some(exited) = &proc.exited {
            events.push(TimelineEvent {
                utc: exited.clone(),
                kind: "exit".into(),
                label: format!("{} · PID {}", proc.name, proc.pid),
                source: "windows.pstree.PsTree".into(),
                tone: "warn".into(),
            });
        }
    }
    events.sort_by(|a, b| a.utc.cmp(&b.utc));
    events.truncate(400);
    events
}

/// Parse `windows.psscan.PsScan` rows into process nodes.
pub fn parse_psscan(rows: &[Value]) -> Vec<ProcNode> {
    rows.iter()
        .filter_map(|row| {
            let obj = row.as_object()?;
            let pid = num(obj.get("PID"))?;
            let name = text(obj.get("ImageFileName")).unwrap_or_else(|| format!("PID {pid}"));
            Some(ProcNode {
                pid,
                ppid: num(obj.get("PPID")).unwrap_or(0),
                name,
                path: None,
                cmd: None,
                created: text(obj.get("CreateTime")),
                exited: text(obj.get("ExitTime")),
                depth: 0,
                source: None,
                line: None,
            })
        })
        .collect()
}

/// One row from `windows.malware.psxview.PsXView`.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct PsxEntry {
    pub pid: i64,
    pub name: String,
    pub pslist: bool,
    pub psscan: bool,
    pub thrdscan: bool,
    pub csrss: bool,
    /// The process has an exit time, so leaving the active list is normal.
    pub exited: bool,
}

fn bool_field(obj: &serde_json::Map<String, Value>, key: &str) -> bool {
    match obj.get(key) {
        Some(Value::Bool(v)) => *v,
        Some(Value::String(s)) => s.eq_ignore_ascii_case("true"),
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0) != 0,
        _ => false,
    }
}

pub fn parse_psxview(rows: &[Value]) -> Vec<PsxEntry> {
    rows.iter()
        .filter_map(|row| {
            let obj = row.as_object()?;
            let pid = num(obj.get("PID"))?;
            let name = pick(obj, &["Name", "ImageFileName", "Process"]);
            Some(PsxEntry {
                pid,
                name: if name.is_empty() {
                    format!("PID {pid}")
                } else {
                    name
                },
                pslist: bool_field(obj, "pslist"),
                psscan: bool_field(obj, "psscan"),
                thrdscan: bool_field(obj, "thrdscan"),
                csrss: bool_field(obj, "csrss"),
                exited: text(obj.get("Exit Time")).is_some_and(|t| !t.trim().is_empty()),
            })
        })
        .collect()
}

/// Annotate process nodes with their raw JSON line number and source plugin.
pub fn annotate_proc_lines(raw: &str, procs: &mut [ProcNode]) {
    let mut cursor = 0usize;
    for proc in procs.iter_mut() {
        let needle = format!("\"PID\": {}", proc.pid);
        if let Some(line) = find_line(raw, &needle, &mut cursor) {
            proc.line = Some(line);
        }
    }
}

pub fn annotate_net_lines(raw: &str, conns: &mut [NetConn]) {
    let mut cursor = 0usize;
    for conn in conns.iter_mut() {
        let needle = format!("\"PID\": {}", conn.pid);
        if let Some(line) = find_line(raw, &needle, &mut cursor) {
            conn.line = Some(line);
        }
    }
}

pub fn annotate_mem_lines(raw: &str, regions: &mut [MemRegion]) {
    let mut cursor = 0usize;
    for region in regions.iter_mut() {
        let needle = format!("\"PID\": {}", region.pid);
        if let Some(line) = find_line(raw, &needle, &mut cursor) {
            region.line = Some(line);
        }
    }
}

fn find_line(raw: &str, needle: &str, cursor: &mut usize) -> Option<usize> {
    let search_from = *cursor;
    let idx = raw[search_from..]
        .find(needle)
        .or_else(|| raw.find(needle))?;
    let abs = if idx + search_from < raw.len() && raw[search_from..].find(needle).is_some() {
        search_from + idx
    } else {
        raw.find(needle)?
    };
    *cursor = abs + needle.len();
    Some(raw[..abs].bytes().filter(|b| *b == b'\n').count() + 1)
}

/// One file object from `windows.filescan.FileScan`.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct FileEntry {
    pub name: String,
    pub line: Option<usize>,
}

pub fn parse_filescan(rows: &[Value]) -> Vec<FileEntry> {
    rows.iter()
        .filter_map(|row| {
            let obj = row.as_object()?;
            let name = pick(obj, &["Name"]);
            if name.is_empty() {
                None
            } else {
                Some(FileEntry { name, line: None })
            }
        })
        .collect()
}

pub fn annotate_file_lines(raw: &str, entries: &mut [FileEntry]) {
    let mut cursor = 0usize;
    for entry in entries.iter_mut() {
        let escaped =
            serde_json::to_string(&entry.name).unwrap_or_else(|_| format!("\"{}\"", entry.name));
        let needle = format!("\"Name\": {}", escaped);
        if let Some(line) = find_line(raw, &needle, &mut cursor) {
            entry.line = Some(line);
        }
    }
}

/// One kernel module / extension from `linux.lsmod.Lsmod` or `mac.lsmod.Lsmod`.
#[derive(Debug, Clone, PartialEq)]
pub struct ModuleEntry {
    pub name: String,
    pub size: Option<i64>,
    pub line: Option<usize>,
}

/// Parse `linux.lsmod.Lsmod` rows. Columns: "Offset", "Module Name",
/// "Code Size", "Taints", "Load Arguments", "File Output".
pub fn parse_linux_lsmod(rows: &[Value]) -> Vec<ModuleEntry> {
    rows.iter()
        .filter_map(|row| {
            let obj = row.as_object()?;
            let name = pick(obj, &["Module Name", "Name", "Module"]);
            if name.is_empty() {
                return None;
            }
            Some(ModuleEntry {
                name,
                size: num(obj.get("Code Size").or_else(|| obj.get("Size"))),
                line: None,
            })
        })
        .collect()
}

/// Parse `mac.lsmod.Lsmod` rows. Columns: "Offset", "Name", "Size".
pub fn parse_mac_lsmod(rows: &[Value]) -> Vec<ModuleEntry> {
    rows.iter()
        .filter_map(|row| {
            let obj = row.as_object()?;
            let name = pick(obj, &["Name", "Module Name", "Module"]);
            if name.is_empty() {
                return None;
            }
            Some(ModuleEntry {
                name,
                size: num(obj.get("Size").or_else(|| obj.get("Code Size"))),
                line: None,
            })
        })
        .collect()
}

/// Parse `linux.lsof.Lsof` rows into file entries. Volatility's column is
/// "Path" (with "Process Name"/"PID" alongside); we keep the path as the name.
pub fn parse_linux_lsof(rows: &[Value]) -> Vec<FileEntry> {
    rows.iter()
        .filter_map(|row| {
            let obj = row.as_object()?;
            let name = pick(obj, &["Path", "File Path", "Name"]);
            if name.is_empty() {
                None
            } else {
                Some(FileEntry { name, line: None })
            }
        })
        .collect()
}

/// Parse `mac.list_files.List_Files` rows into file entries. Volatility's column
/// is "File Path" (with an "Address" alongside).
pub fn parse_mac_list_files(rows: &[Value]) -> Vec<FileEntry> {
    rows.iter()
        .filter_map(|row| {
            let obj = row.as_object()?;
            let name = pick(obj, &["File Path", "Path", "Name"]);
            if name.is_empty() {
                None
            } else {
                Some(FileEntry { name, line: None })
            }
        })
        .collect()
}

/// One scheduled task from `windows.registry.scheduled_tasks.ScheduledTasks`.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct TaskEntry {
    pub name: String,
    pub action: Option<String>,
    pub args: Option<String>,
    pub principal: Option<String>,
    pub last_run: Option<String>,
    pub line: Option<usize>,
}

pub fn parse_scheduled_tasks(rows: &[Value]) -> Vec<TaskEntry> {
    rows.iter()
        .filter_map(|row| {
            let obj = row.as_object()?;
            let name = pick(obj, &["Task Name", "Name"]);
            if name.is_empty() {
                return None;
            }
            Some(TaskEntry {
                name,
                action: text(obj.get("Action")),
                args: text(obj.get("Action Arguments")),
                principal: text(obj.get("Principal ID"))
                    .or_else(|| text(obj.get("Action Context"))),
                last_run: text(obj.get("Last Run Time")),
                line: None,
            })
        })
        .collect()
}

pub fn annotate_task_lines(raw: &str, entries: &mut [TaskEntry]) {
    let mut cursor = 0usize;
    for entry in entries.iter_mut() {
        let escaped =
            serde_json::to_string(&entry.name).unwrap_or_else(|_| format!("\"{}\"", entry.name));
        let needle = format!("\"Task Name\": {}", escaped);
        if let Some(line) = find_line(raw, &needle, &mut cursor) {
            entry.line = Some(line);
        }
    }
}

/// Compare process listings. Differences are review items, never proof of hiding.
pub fn detect_contradictions(
    pslist_raw: Option<&str>,
    psscan_raw: Option<&str>,
    psxview_raw: Option<&str>,
) -> Vec<db::ContradictionRow> {
    use std::collections::BTreeMap;
    let mut out: Vec<db::ContradictionRow> = Vec::new();

    let pslist_rows = pslist_raw
        .and_then(|r| vol_parse_rows(r).ok())
        .unwrap_or_default();
    let psscan_rows = psscan_raw
        .and_then(|r| vol_parse_rows(r).ok())
        .unwrap_or_default();
    let psxview_rows = psxview_raw
        .and_then(|r| vol_parse_rows(r).ok())
        .unwrap_or_default();

    let pslist: BTreeMap<i64, String> = parse_pslist(&pslist_rows)
        .into_iter()
        .map(|p| (p.pid, p.name))
        .collect();
    let psscan: BTreeMap<i64, (String, Option<String>)> = parse_psscan(&psscan_rows)
        .into_iter()
        .map(|p| (p.pid, (p.name, p.exited)))
        .collect();

    if !pslist.is_empty() && !psscan.is_empty() {
        for (pid, name) in &pslist {
            if !psscan.contains_key(pid) {
                out.push(db::ContradictionRow {
                    kind: "pslist_only".into(),
                    pid: *pid,
                    name: name.clone(),
                    detail: "Present in pslist, absent from psscan.".into(),
                    source: "windows.pslist.PsList vs windows.psscan.PsScan".into(),
                });
            }
        }
        for (pid, (name, exited)) in &psscan {
            if !pslist.contains_key(pid) {
                let terminated = exited
                    .as_ref()
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(false);
                let detail = if terminated {
                    "Present in psscan with an exit time, absent from pslist (terminated process)."
                        .into()
                } else {
                    "Present in psscan, absent from pslist (possible unlinked or hidden process)."
                        .into()
                };
                out.push(db::ContradictionRow {
                    kind: if terminated {
                        "psscan_terminated".into()
                    } else {
                        "psscan_only".into()
                    },
                    pid: *pid,
                    name: name.clone(),
                    detail,
                    source: "windows.psscan.PsScan vs windows.pslist.PsList".into(),
                });
            } else if let Some(pslist_name) = pslist.get(pid) {
                if pslist_name != name {
                    out.push(db::ContradictionRow {
                        kind: "name_mismatch".into(),
                        pid: *pid,
                        name: name.clone(),
                        detail: format!(
                            "Name differs: pslist=\"{pslist_name}\", psscan=\"{name}\"."
                        ),
                        source: "windows.pslist.PsList vs windows.psscan.PsScan".into(),
                    });
                }
            }
        }
    }

    for entry in parse_psxview(&psxview_rows) {
        let mut missing: Vec<&str> = Vec::new();
        if !entry.pslist {
            missing.push("pslist");
        }
        if !entry.psscan {
            missing.push("psscan");
        }
        if !entry.thrdscan {
            missing.push("thrdscan");
        }
        if !missing.is_empty() {
            out.push(db::ContradictionRow {
                kind: "psxview_method_mismatch".into(),
                pid: entry.pid,
                name: entry.name.clone(),
                detail: format!("Not visible in: {}.", missing.join(", ")),
                source: "windows.malware.psxview.PsXView".into(),
            });
        }
    }

    out.sort_by(|a, b| (a.pid, a.kind.as_str()).cmp(&(b.pid, b.kind.as_str())));
    out
}

/// Read raw plugin output for a case and detect contradictions.
pub fn read_case_contradictions(case_dir: &str) -> Vec<db::ContradictionRow> {
    let base = std::path::Path::new(case_dir).join("raw");
    let read = |name: &str| std::fs::read_to_string(base.join(name)).ok();
    detect_contradictions(
        read("windows.pslist.PsList.txt").as_deref(),
        read("windows.psscan.PsScan.txt").as_deref(),
        read("windows.malware.psxview.PsXView.txt").as_deref(),
    )
}

/// Small helper to avoid importing vol.rs into parse.rs.
fn vol_parse_rows(raw: &str) -> Result<Vec<Value>, String> {
    // Reuse the same fallback strategy as vol::parse_rows by trying JSON first.
    let text = raw.trim_start_matches('\u{feff}').trim();
    if text.is_empty() {
        return Ok(Vec::new());
    }
    if let Ok(v) = serde_json::from_str::<Value>(text) {
        return Ok(match v {
            Value::Array(items) => items,
            other => vec![other],
        });
    }
    for (idx, ch) in text.char_indices() {
        if ch == '[' || ch == '{' {
            let mut stream = serde_json::Deserializer::from_str(&text[idx..]).into_iter::<Value>();
            if let Some(Ok(v)) = stream.next() {
                return Ok(match v {
                    Value::Array(items) => items,
                    other => vec![other],
                });
            }
        }
    }
    Err("invalid json".to_string())
}

/// Linux pslist (linux.pslist.PsList): columns PID, TID, PPID, COMM, ..., CREATION TIME.
pub fn parse_linux_pslist(rows: &[Value]) -> Vec<ProcNode> {
    rows.iter()
        .filter_map(|row| {
            let obj = row.as_object()?;
            let pid = num(obj.get("PID"))?;
            Some(ProcNode {
                pid,
                ppid: num(obj.get("PPID")).unwrap_or(0),
                name: text(obj.get("COMM")).unwrap_or_else(|| format!("PID {pid}")),
                path: None,
                cmd: None,
                created: text(obj.get("CREATION TIME")),
                exited: None,
                depth: 0,
                source: None,
                line: None,
            })
        })
        .collect()
}

/// macOS pslist (mac.pslist.PsList): columns OFFSET, NAME, PID, UID, GID, Start Time, PPID.
pub fn parse_mac_pslist(rows: &[Value]) -> Vec<ProcNode> {
    rows.iter()
        .filter_map(|row| {
            let obj = row.as_object()?;
            let pid = num(obj.get("PID"))?;
            Some(ProcNode {
                pid,
                ppid: num(obj.get("PPID")).unwrap_or(0),
                name: text(obj.get("NAME")).unwrap_or_else(|| format!("PID {pid}")),
                path: None,
                cmd: None,
                created: text(obj.get("Start Time")),
                exited: None,
                depth: 0,
                source: None,
                line: None,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_tree() -> Vec<Value> {
        serde_json::from_str(
            r#"[
              {"PID":4,"PPID":0,"ImageFileName":"System","CreateTime":"2022-07-18T23:09:54+00:00","ExitTime":null,
               "Path":null,"Cmd":null,"__children":[
                 {"PID":376,"PPID":4,"ImageFileName":"smss.exe","CreateTime":"2022-07-18T23:09:54+00:00",
                  "Path":"\\SystemRoot\\System32\\smss.exe","Cmd":"\\SystemRoot\\System32\\smss.exe","__children":[]},
                 {"PID":124,"PPID":4,"ImageFileName":"Registry","CreateTime":"2022-07-18T23:09:53+00:00",
                  "Path":null,"Cmd":null,"__children":[]}
               ]}
            ]"#,
        )
        .unwrap()
    }

    #[test]
    fn pstree_walks_children_with_depth() {
        let procs = parse_pstree(&sample_tree());
        assert_eq!(procs.len(), 3);
        assert_eq!(procs[0].name, "System");
        assert_eq!(procs[0].depth, 0);
        assert_eq!(procs[1].name, "smss.exe");
        assert_eq!(procs[1].depth, 1);
        assert_eq!(procs[2].ppid, 4);
    }

    #[test]
    fn cmdline_fills_missing_args_only() {
        let mut procs = parse_pstree(&sample_tree());
        let rows = vec![
            json!({"PID": 376, "Process": "smss.exe", "Args": "smss.exe new"}),
            json!({"PID": 124, "Process": "Registry", "Args": null}),
        ];
        let filled = merge_cmdlines(&mut procs, &rows);
        assert_eq!(filled, 0, "existing Cmd must not be overwritten");
        assert_eq!(procs[2].cmd, None);
    }

    #[test]
    fn netscan_maps_ports() {
        let rows = vec![json!({
            "Owner": "svchost.exe", "PID": 5104, "Proto": "UDPv4",
            "LocalAddr": "10.0.2.15", "LocalPort": 1900,
            "ForeignAddr": "*", "ForeignPort": 0, "State": "", "Created": "2022-07-18T23:11:14+00:00"
        })];
        let conns = parse_netscan(&rows);
        assert_eq!(conns.len(), 1);
        assert_eq!(conns[0].local_port, 1900);
        assert_eq!(conns[0].owner, "svchost.exe");
    }

    #[test]
    fn timeline_is_sorted_and_real() {
        let procs = parse_pstree(&sample_tree());
        let events = build_timeline(&procs);
        assert_eq!(events.len(), 3);
        assert!(events[0].utc <= events[2].utc);
        assert!(events.iter().all(|e| e.utc.contains('T')));
    }

    #[test]
    fn linux_pslist_maps_comm_and_ppid() {
        let rows = vec![
            json!({"PID": 1, "TID": 1, "PPID": 0, "COMM": "systemd", "CREATION TIME": "2024-01-01T00:00:00+00:00"}),
        ];
        let procs = parse_linux_pslist(&rows);
        assert_eq!(procs.len(), 1);
        assert_eq!(procs[0].name, "systemd");
        assert_eq!(procs[0].ppid, 0);
    }

    #[test]
    fn mac_pslist_maps_name_and_ppid() {
        let rows = vec![
            json!({"OFFSET": 0, "NAME": "launchd", "PID": 1, "UID": 0, "GID": 0, "Start Time": "2024-01-01T00:00:00+00:00", "PPID": 0}),
        ];
        let procs = parse_mac_pslist(&rows);
        assert_eq!(procs.len(), 1);
        assert_eq!(procs[0].name, "launchd");
    }

    #[test]
    fn linux_sockstat_maps_source_destination() {
        let rows = vec![json!({
            "Process Name": "nginx", "PID": 1234, "Proto": "TCP",
            "Source Addr": "10.0.0.1", "Source Port": "80",
            "Destination Addr": "10.0.0.2", "Destination Port": "54321",
            "State": "ESTABLISHED"
        })];
        let conns = parse_linux_sockstat(&rows);
        assert_eq!(conns.len(), 1);
        assert_eq!(conns[0].owner, "nginx");
        assert_eq!(conns[0].pid, 1234);
        assert_eq!(conns[0].local_port, 80);
        assert_eq!(conns[0].foreign_port, 54321);
        assert_eq!(conns[0].state, "ESTABLISHED");
    }

    #[test]
    fn mac_netstat_splits_process_field() {
        let rows = vec![json!({
            "Proto": "TCP", "Local IP": "192.168.1.5", "Local Port": 443,
            "Remote IP": "10.0.0.9", "Remote Port": 51000,
            "State": "ESTABLISHED", "Process": "safari/456"
        })];
        let conns = parse_mac_netstat(&rows);
        assert_eq!(conns.len(), 1);
        assert_eq!(conns[0].owner, "safari");
        assert_eq!(conns[0].pid, 456);
        assert_eq!(conns[0].local_port, 443);
        assert_eq!(conns[0].foreign_port, 51000);
    }

    #[test]
    fn malfind_accepts_spaced_keys() {
        let rows = vec![json!({
            "PID": 7236, "Process": "powershell.exe",
            "Start VPN": "0x1a0000", "End VPN": "0x1a0fff",
            "Tag": "VadS", "Protection": "PAGE_EXECUTE_READWRITE",
            "CommitCharge": 1, "PrivateMemory": 1, "Hexdump": []
        })];
        let regions = parse_malfind(&rows);
        assert_eq!(regions.len(), 1);
        assert_eq!(regions[0].protection, "PAGE_EXECUTE_READWRITE");
        assert_eq!(regions[0].start_vpn, "0x1a0000");
    }

    #[test]
    fn linux_lsof_maps_path() {
        let rows = vec![json!({
            "PID": 1234, "TID": 1234, "Process Name": "nginx",
            "FD": 3, "Path": "/var/log/nginx/access.log",
            "Device": "8:1", "Inode": 100, "Type": "REG", "Mode": "r",
            "Changed": null, "Modified": null, "Accessed": null, "Size": 0
        })];
        let entries = parse_linux_lsof(&rows);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "/var/log/nginx/access.log");
    }

    #[test]
    fn mac_list_files_maps_file_path() {
        let rows = vec![json!({
            "Address": "0xabc", "File Path": "/System/Library/foo.dylib"
        })];
        let entries = parse_mac_list_files(&rows);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "/System/Library/foo.dylib");
    }

    #[test]
    fn linux_lsmod_maps_module_name() {
        let rows = vec![json!({
            "Offset": "0xabc", "Module Name": "ext4", "Code Size": 0x1000, "Taints": ""
        })];
        let entries = parse_linux_lsmod(&rows);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "ext4");
        assert_eq!(entries[0].size, Some(0x1000));
    }

    #[test]
    fn mac_lsmod_maps_name() {
        let rows = vec![json!({
            "Offset": "0xabc", "Name": "com.apple.kext.foo", "Size": 4096
        })];
        let entries = parse_mac_lsmod(&rows);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "com.apple.kext.foo");
        assert_eq!(entries[0].size, Some(4096));
    }
}
