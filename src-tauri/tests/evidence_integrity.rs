//! Drives `run_scan` with a scripted engine and asserts that what the case
//! stores is what the plugins of that scan actually reported.

use forensic_studio_lib::case::{run_scan_blocking, AppState, ScanInput};
use forensic_studio_lib::db::{self, CaseRecord};
use std::path::PathBuf;
use std::sync::Mutex;
use tauri::Manager;

const CASE: &str = "FS-EVIDENCE-1";
const PSLIST: &str = "windows.pslist.PsList";
const PSTREE: &str = "windows.pstree.PsTree";
const CMDLINE: &str = "windows.cmdline.CmdLine";
const NETSCAN: &str = "windows.netscan.NetScan";
const NETSTAT: &str = "windows.netstat.NetStat";

struct Lab {
    app: tauri::App<tauri::test::MockRuntime>,
    dir: tempfile::TempDir,
}

impl Lab {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("mem.raw");
        std::fs::write(&image, b"dummy").unwrap();
        let conn = db::open(&dir.path().join("case.db")).unwrap();
        db::insert_case(
            &conn,
            &CaseRecord {
                id: CASE.into(),
                image_path: image.to_string_lossy().to_string(),
                image_name: "mem.raw".into(),
                image_size: 5,
                sha256: forensic_studio_lib::hash::sha256_hex(b"dummy"),
                created_utc: "2026-12-14T00:00:00Z".into(),
                analyst: "test".into(),
                case_dir: dir.path().join("case").to_string_lossy().to_string(),
                status: "created".into(),
                vol_version: None,
                os_name: None,
                os_family: None,
                acquired_utc: None,
                acquisition_tool: None,
                image_format: None,
                sealed_utc: None,
            },
        )
        .unwrap();
        let app = tauri::test::mock_app();
        app.manage(AppState {
            conn: Mutex::new(conn),
            scan: forensic_studio_lib::vol::ScanControl::default(),
        });
        Lab { app, dir }
    }

    fn script(&self, plugin: &str, ext: &str, body: &str) {
        let path = self.dir.path().join(format!("mem.raw.{plugin}.{ext}"));
        std::fs::write(path, body).unwrap();
    }

    fn scan_with(&self, plugins: &[&str], vol_path: &str) -> Result<(), String> {
        run_scan_blocking(
            self.app.handle().clone(),
            ScanInput {
                case_id: CASE.into(),
                plugins: plugins.iter().map(|p| p.to_string()).collect(),
                vol_path: vol_path.into(),
                symbols_path: String::new(),
                offline: true,
                parallelism: "off".into(),
                timeout_secs: Some(30),
                resume: false,
            },
        )
        .map(|_| ())
    }

    fn scan(&self, plugins: &[&str]) {
        let engine = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join("bin");
        self.scan_with(plugins, &engine.to_string_lossy()).unwrap();
    }

    fn read<T>(&self, f: impl FnOnce(&rusqlite::Connection) -> Result<T, String>) -> T {
        let state = self.app.state::<AppState>();
        let conn = state.conn.lock().unwrap();
        f(&conn).unwrap()
    }
}

fn socket(foreign: &str, state: &str) -> String {
    format!(
        "{{\"Offset\":1,\"Proto\":\"TCPv4\",\"LocalAddr\":\"10.0.0.5\",\"LocalPort\":5000,\"ForeignAddr\":\"{foreign}\",\"ForeignPort\":443,\"State\":\"{state}\",\"PID\":66,\"Owner\":\"a.exe\",\"Created\":\"2026-12-14T00:00:00+00:00\"}}\n"
    )
}

fn process(name: &str) -> String {
    format!("{{\"PID\":66,\"PPID\":4,\"ImageFileName\":\"{name}\",\"CreateTime\":null,\"ExitTime\":null,\"__children\":[]}}\n")
}

#[test]
fn netstat_keeps_the_closed_connections_netscan_found() {
    let lab = Lab::new();
    lab.script(NETSCAN, "jsonl", &socket("203.0.113.1", "CLOSED"));
    lab.script(NETSTAT, "jsonl", &socket("203.0.113.2", "ESTABLISHED"));

    lab.scan(&[NETSCAN, NETSTAT]);

    let found: Vec<_> = lab
        .read(|c| db::net(c, CASE))
        .into_iter()
        .map(|n| (n.foreign_addr, n.source_plugin.unwrap()))
        .collect();
    assert_eq!(
        found,
        vec![
            ("203.0.113.1".to_string(), NETSCAN.to_string()),
            ("203.0.113.2".to_string(), NETSTAT.to_string()),
        ]
    );
}

#[test]
fn a_socket_seen_by_both_network_plugins_is_listed_once() {
    let lab = Lab::new();
    let same = socket("203.0.113.1", "ESTABLISHED");
    lab.script(NETSCAN, "jsonl", &same);
    lab.script(NETSTAT, "jsonl", &same);

    lab.scan(&[NETSCAN, NETSTAT]);
    assert_eq!(lab.read(|c| db::net(c, CASE)).len(), 1);

    // Losing one source must not lose the socket the other one still reports.
    lab.script(NETSCAN, "fail", "");
    lab.scan(&[NETSCAN]);
    let left = lab.read(|c| db::net(c, CASE));
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].source_plugin.as_deref(), Some(NETSTAT));
}

#[test]
fn a_failed_pstree_does_not_bring_back_the_previous_processes() {
    let lab = Lab::new();
    lab.script(PSTREE, "jsonl", &process("old.exe"));
    lab.script(
        CMDLINE,
        "jsonl",
        "{\"PID\":66,\"Process\":\"old.exe\",\"Args\":\"old.exe -x\"}\n",
    );
    lab.scan(&[PSTREE, CMDLINE]);
    assert_eq!(lab.read(|c| db::procs(c, CASE)).len(), 1);

    lab.script(PSTREE, "fail", "");
    lab.scan(&[PSTREE, CMDLINE]);

    let procs = lab.read(|c| db::procs(c, CASE));
    assert!(procs.is_empty(), "stale: {}", procs[0].name);
}

#[test]
fn a_failed_pstree_leaves_the_pslist_of_the_same_scan() {
    let lab = Lab::new();
    lab.script(PSLIST, "jsonl", &process("fresh.exe"));
    lab.script(PSTREE, "jsonl", &process("old.exe"));
    lab.scan(&[PSLIST, PSTREE]);

    lab.script(PSTREE, "fail", "");
    lab.scan(&[PSLIST, PSTREE]);

    let names: Vec<_> = lab
        .read(|c| db::procs(c, CASE))
        .into_iter()
        .map(|p| p.name)
        .collect();
    assert_eq!(names, vec!["fresh.exe".to_string()]);
}

#[test]
fn a_failed_pstree_keeps_the_command_lines_cmdline_reported() {
    let lab = Lab::new();
    let rows = "{\"PID\":66,\"Process\":\"a.exe\",\"Args\":\"a.exe -x\"}\n";
    lab.script(PSLIST, "jsonl", &process("a.exe"));
    lab.script(PSTREE, "jsonl", &process("a.exe"));
    lab.script(CMDLINE, "jsonl", rows);
    lab.scan(&[PSTREE, CMDLINE]);

    lab.script(PSTREE, "fail", "");
    lab.scan(&[PSLIST, PSTREE]);

    // CmdLine still counts as analyzed, so its lines must still be there.
    let procs = lab.read(|c| db::procs(c, CASE));
    assert_eq!(procs.len(), 1);
    assert_eq!(procs[0].source_plugin.as_deref(), Some(PSLIST));
    assert_eq!(procs[0].cmd.as_deref(), Some("a.exe -x"));
}

#[test]
fn a_new_tree_keeps_command_lines_but_not_those_of_a_reused_pid() {
    let lab = Lab::new();
    let started = |time: &str| {
        process("a.exe").replace("\"CreateTime\":null", &format!("\"CreateTime\":\"{time}\""))
    };
    let rows = "{\"PID\":66,\"Process\":\"a.exe\",\"Args\":\"a.exe -x\"}\n";
    lab.script(PSTREE, "jsonl", &started("2026-12-14T00:00:00+00:00"));
    lab.script(CMDLINE, "jsonl", rows);
    lab.scan(&[PSTREE, CMDLINE]);

    lab.scan(&[PSTREE]);
    let cmd = lab.read(|c| db::procs(c, CASE)).remove(0).cmd;
    assert_eq!(cmd.as_deref(), Some("a.exe -x"));

    lab.script(PSTREE, "jsonl", &started("2026-12-14T09:00:00+00:00"));
    lab.scan(&[PSTREE]);
    assert_eq!(lab.read(|c| db::procs(c, CASE)).remove(0).cmd, None);
}

#[test]
fn an_unusable_engine_path_leaves_the_case_status_alone() {
    let lab = Lab::new();
    let missing = lab.dir.path().join("no-engine");

    let result = lab.scan_with(&[PSTREE], &missing.to_string_lossy());

    assert!(result.is_err());
    let case = lab.read(|c| db::get_case(c, CASE)).unwrap();
    assert_eq!(case.status, "created");
}

#[test]
fn cmdline_without_a_process_list_is_not_reported_as_analyzed() {
    let lab = Lab::new();
    let rows = "{\"PID\":66,\"Process\":\"a.exe\",\"Args\":\"a.exe -x\"}\n";
    lab.script(CMDLINE, "jsonl", rows);
    lab.scan(&[CMDLINE]);
    let run = lab.read(|c| db::runs(c, CASE)).pop().unwrap();
    assert!(run.ok && !run.analyzed);

    lab.script(PSTREE, "jsonl", &process("a.exe"));
    lab.scan(&[PSTREE, CMDLINE]);
    let run = lab.read(|c| db::runs(c, CASE)).pop().unwrap();
    assert_eq!(run.plugin, CMDLINE);
    assert!(run.analyzed);
}

#[test]
fn a_rescan_keeps_the_imported_events_on_the_timeline() {
    let lab = Lab::new();
    lab.script(
        PSTREE,
        "jsonl",
        "{\"PID\":66,\"PPID\":4,\"ImageFileName\":\"a.exe\",\"CreateTime\":\"2026-12-14T00:00:00+00:00\",\"ExitTime\":null,\"__children\":[]}\n",
    );
    lab.scan(&[PSTREE]);
    {
        let state = lab.app.state::<AppState>();
        let mut conn = state.conn.lock().unwrap();
        let event = db::EvtxRow {
            utc: "2026-12-14T00:01:00Z".into(),
            provider: "Security".into(),
            event_id: "4688".into(),
            channel: "Security".into(),
            computer: "PC".into(),
            pid: Some(66),
            process: Some("a.exe".into()),
            verdict: "matched".into(),
            source: "Security.evtx".into(),
        };
        db::replace_evtx_events(&mut conn, CASE, "Security.evtx", &[event]).unwrap();
        db::merge_evtx_timeline(&conn, CASE).unwrap();
    }
    let labels = || -> Vec<(String, String)> {
        lab.read(|c| db::timeline(c, CASE))
            .into_iter()
            .map(|e| (e.kind, e.label))
            .collect()
    };
    let before = labels();
    assert_eq!(before.iter().filter(|(kind, _)| kind == "event").count(), 1);
    assert!(before.len() > 1, "the process itself is on the timeline");

    lab.scan(&[PSTREE]);

    assert_eq!(labels(), before);
}
