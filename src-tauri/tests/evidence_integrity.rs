//! Drives `run_scan` with a scripted engine and asserts that what the case
//! stores is what the plugins of that scan actually reported.

use forensic_studio_lib::case::{regrade_stored_cases, run_scan_blocking, AppState, ScanInput};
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

const PSXVIEW: &str = "windows.malware.psxview.PsXView";
const LDRMODULES: &str = "windows.malware.ldrmodules.LdrModules";

/// One PsXView row in the shape Volatility 2.28 writes it.
fn view(pid: i64, name: &str, seen: [bool; 4], exit: &str) -> String {
    let [pslist, psscan, thrdscan, csrss] = seen;
    format!("{{\"Exit Time\":\"{exit}\",\"Name\":\"{name}\",\"Offset(Virtual)\":1,\"PID\":{pid},\"__children\":[],\"csrss\":{csrss},\"pslist\":{pslist},\"psscan\":{psscan},\"thrdscan\":{thrdscan}}}\n")
}

/// One LdrModules row; `path` is null when no file backs the region.
fn module(pid: i64, base: i64, listed: [bool; 3], path: Option<&str>) -> String {
    let [load, init, mem] = listed;
    let path = serde_json::to_string(&path).unwrap();
    format!("{{\"Base\":{base},\"InInit\":{init},\"InLoad\":{load},\"InMem\":{mem},\"MappedPath\":{path},\"Pid\":{pid},\"Process\":\"app.exe\",\"__children\":[]}}\n")
}

fn answer(lab: &Lab, id: &str) -> forensic_studio_lib::questions::Question {
    lab.read(|c| forensic_studio_lib::questions::build_questions(c, CASE))
        .into_iter()
        .find(|q| q.id == id)
        .unwrap()
}

const SEEN: [bool; 4] = [true; 4];
const LISTED: [bool; 3] = [true; 3];

#[test]
fn psxview_names_the_live_process_missing_from_the_active_list() {
    let lab = Lab::new();
    let rows = [
        view(4, "System", [true, true, true, false], ""),
        view(66, "rootkit.exe", [false, true, true, true], ""),
        view(
            70,
            "gone.exe",
            [false, true, false, false],
            "2026-12-14 00:00:00+00:00",
        ),
    ];
    lab.script(PSXVIEW, "jsonl", &rows.concat());
    lab.scan(&[PSXVIEW]);

    let q = answer(&lab, "hidden-processes");
    assert_eq!(q.status, "flagged", "{}", q.answer);
    assert_eq!(q.pids, vec![66], "an exited process is not hidden");
    assert!(q.evidence[0].contains("rootkit.exe"), "{:?}", q.evidence);

    let found = lab.read(|c| db::findings(c, CASE));
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].source_plugin.as_deref(), Some(PSXVIEW));
    assert_eq!(found[0].source_line, Some(2));
    // An indicator to review must not raise the case score by itself.
    let scored = lab.read(|c| db::assessment(c, CASE));
    assert_eq!(scored.map_or(0, |a| a.score), 0);
}

#[test]
fn an_agreeing_psxview_is_clear_and_says_what_it_cannot_see() {
    let lab = Lab::new();
    lab.script(PSXVIEW, "jsonl", &view(66, "a.exe", SEEN, ""));
    lab.scan(&[PSXVIEW]);
    let q = answer(&lab, "hidden-processes");
    assert_eq!(q.status, "clear");
    // The engine drops names holding digits or symbols before it compares.
    assert!(q.answer.contains("أرقام"), "{}", q.answer);
}

#[test]
fn a_listing_that_found_nothing_cannot_clear_or_accuse() {
    let lab = Lab::new();
    for rows in [
        String::new(),
        view(66, "a.exe", [false, true, true, true], ""),
        view(66, "a.exe", [true, false, true, true], ""),
    ] {
        lab.script(PSXVIEW, "jsonl", &rows);
        lab.scan(&[PSXVIEW]);
        assert_eq!(answer(&lab, "hidden-processes").status, "unknown", "{rows}");
        assert!(lab.read(|c| db::findings(c, CASE)).is_empty());
    }
    lab.script(
        LDRMODULES,
        "jsonl",
        &module(4, 1, [false; 3], Some("\\Windows\\System32\\ntdll.dll")),
    );
    lab.scan(&[LDRMODULES]);
    assert_eq!(answer(&lab, "unlinked-modules").status, "unknown");
}

#[test]
fn ldrmodules_reports_unlisted_modules_once_per_process() {
    let lab = Lab::new();
    let rows = [
        // The program itself is never in the init list.
        module(66, 1, [true, false, true], Some("\\Users\\a\\app.exe")),
        module(66, 2, LISTED, Some("\\Windows\\System32\\ntdll.dll")),
        module(66, 3, [false; 3], Some("\\Users\\a\\evil.dll")),
        module(66, 4, [false; 3], Some("\\Users\\a\\evil2.dll")),
        module(66, 5, [false; 3], None),
        module(
            66,
            6,
            [false, true, true],
            Some("\\Windows\\System32\\half.dll"),
        ),
    ];
    lab.script(LDRMODULES, "jsonl", &rows.concat());
    lab.scan(&[LDRMODULES]);

    let q = answer(&lab, "unlinked-modules");
    assert_eq!(q.status, "flagged");
    assert_eq!(q.pids, vec![66]);
    let found = lab.read(|c| db::findings(c, CASE));
    let text = found
        .iter()
        .map(|f| f.evidence.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(found.len(), 3, "{text}");
    for name in ["evil.dll", "evil2.dll", "half.dll"] {
        assert!(text.contains(name), "{text}");
    }
    assert!(
        !text.contains("app.exe ·") && !text.contains("ntdll.dll"),
        "{text}"
    );
}

#[test]
fn windows_files_opened_as_data_are_counted_but_accuse_no_process() {
    let lab = Lab::new();
    let rows = [
        module(66, 1, LISTED, Some("\\Windows\\System32\\ntdll.dll")),
        module(66, 2, [false; 3], Some("\\Windows\\System32\\imageres.dll")),
    ];
    lab.script(LDRMODULES, "jsonl", &rows.concat());
    lab.scan(&[LDRMODULES]);
    assert!(lab.read(|c| db::findings(c, CASE)).is_empty());
    // Nothing to act on, yet not "clear": a planted DLL can sit there too, so
    // the names stay on view.
    let q = answer(&lab, "unlinked-modules");
    assert_eq!(q.status, "usual");
    assert!(q.evidence[0].contains("imageres.dll"), "{:?}", q.evidence);
}

#[test]
fn fully_listed_modules_are_clear_and_unread_processes_are_disclosed() {
    let lab = Lab::new();
    let listed = module(66, 1, LISTED, Some("\\Windows\\System32\\ntdll.dll"));
    lab.script(LDRMODULES, "jsonl", &listed);
    lab.scan(&[LDRMODULES]);
    let q = answer(&lab, "unlinked-modules");
    assert_eq!(q.status, "clear", "{}", q.answer);

    let system = module(4, 1, [false; 3], Some("\\Windows\\System32\\ntdll.dll"));
    lab.script(LDRMODULES, "jsonl", &(listed + &system));
    lab.scan(&[LDRMODULES]);
    let q = answer(&lab, "unlinked-modules");
    assert_eq!(q.status, "clear", "{}", q.answer);
    assert!(q.answer.contains("تعذّرت قراءة"), "{}", q.answer);
}

#[test]
fn a_failed_rerun_drops_the_listing_findings() {
    let lab = Lab::new();
    let rows = view(4, "System", SEEN, "") + &view(66, "x.exe", [false, true, true, true], "");
    lab.script(PSXVIEW, "jsonl", &rows);
    lab.scan(&[PSXVIEW]);
    assert_eq!(lab.read(|c| db::findings(c, CASE)).len(), 1);

    // Another plugin's scan keeps them; a failed rerun does not.
    lab.script(PSLIST, "jsonl", &process("a.exe"));
    lab.scan(&[PSLIST]);
    assert_eq!(lab.read(|c| db::findings(c, CASE)).len(), 1);
    lab.script(PSXVIEW, "fail", "");
    lab.scan(&[PSXVIEW]);
    assert!(lab.read(|c| db::findings(c, CASE)).is_empty());
    assert_eq!(answer(&lab, "hidden-processes").status, "unknown");
}

const MALFIND: &str = "windows.malware.malfind.Malfind";

/// One malfind row in the shape Volatility 2.28 writes it.
fn region(pid: i64, start: i64, protection: &str, bytes: &str) -> String {
    format!("{{\"End VPN\":{},\"Hexdump\":\"{bytes}\",\"Notes\":null,\"PID\": {pid},\"PrivateMemory\":1,\"Process\":\"app.exe\",\"Protection\":\"{protection}\",\"Start VPN\":{start},\"Tag\":\"VadS\",\"__children\":[]}}\n", start + 4095)
}

const RWX: &str = "PAGE_EXECUTE_READWRITE";

#[test]
fn an_injected_executable_raises_the_score_and_cites_its_own_region() {
    let lab = Lab::new();
    let rows = [
        region(66, 4096, RWX, "b8 35 00 00 00 e9"),
        region(66, 8192, RWX, "4d 5a 90 00 03 00"),
    ];
    lab.script(MALFIND, "jsonl", &rows.concat());
    lab.scan(&[MALFIND]);

    let scored = lab.read(|c| db::assessment(c, CASE)).unwrap();
    assert_eq!((scored.level.as_str(), scored.matched), ("sus", 1));
    let found = lab.read(|c| db::findings(c, CASE));
    let lines: Vec<_> = found
        .iter()
        .map(|f| (f.rule_id.as_str(), f.tone.as_str(), f.source_line))
        .collect();
    // One finding per region: the same bytes are not counted twice.
    assert_eq!(
        lines,
        [("MS-001", "review", Some(1)), ("MS-002", "danger", Some(2))]
    );
}

#[test]
fn writable_code_without_an_executable_header_leaves_the_score_alone() {
    let lab = Lab::new();
    let rows = [
        region(66, 4096, RWX, "55 8b ec 4d 5a 90"),
        region(66, 8192, "PAGE_EXECUTE_READ", "4d 5a 90 00"),
    ];
    lab.script(MALFIND, "jsonl", &rows.concat());
    lab.scan(&[MALFIND]);
    let scored = lab.read(|c| db::assessment(c, CASE)).unwrap();
    assert_eq!((scored.score, scored.level.as_str()), (0, "clean"));
}

#[test]
fn a_scan_that_read_nothing_has_no_score() {
    let lab = Lab::new();
    for plugin in [PSLIST, NETSCAN, MALFIND] {
        lab.script(plugin, "fail", "");
    }
    lab.scan(&[PSLIST, NETSCAN, MALFIND]);
    assert!(lab.read(|c| db::assessment(c, CASE)).is_none());

    // The archive reads the score through its own query.
    let listed = lab.read(db::list_cases);
    assert_eq!((listed[0].score, listed[0].level.as_deref()), (None, None));
}

#[test]
fn a_score_does_not_outlive_the_evidence_it_was_counted_from() {
    let lab = Lab::new();
    lab.script(PSLIST, "jsonl", &process("a.exe"));
    lab.scan(&[PSLIST]);
    assert_eq!(lab.read(|c| db::assessment(c, CASE)).unwrap().score, 0);

    lab.script(PSLIST, "fail", "");
    lab.scan(&[PSLIST]);
    assert!(lab.read(|c| db::assessment(c, CASE)).is_none());
}

#[test]
fn one_plugin_that_read_the_image_is_enough_for_a_score() {
    let lab = Lab::new();
    lab.script(PSLIST, "jsonl", &process("a.exe"));
    lab.script(NETSCAN, "fail", "");
    lab.scan(&[PSLIST, NETSCAN]);
    assert_eq!(lab.read(|c| db::assessment(c, CASE)).unwrap().score, 0);
}

const HEADER_REREAD: &str = "mem.headers_reread";

/// A case scanned before the header check existed: the regions are stored, the
/// header is not, and the score was counted without it. The image is gone, so
/// only the saved raw output can answer.
fn case_from_before_the_header_check() -> Lab {
    let lab = Lab::new();
    let rows = [
        region(66, 4096, RWX, "b8 35 00 00 00 e9"),
        region(66, 8192, RWX, "4d 5a 90 00 03 00"),
    ];
    lab.script(MALFIND, "jsonl", &rows.concat());
    lab.scan(&[MALFIND]);
    lab.read(|c| {
        c.execute_batch(
            "UPDATE mem SET starts_mz = 0, header_read = 0;
             UPDATE assessments SET score = 0, level = 'clean', matched = 0;
             DELETE FROM findings;",
        )
        .map_err(|e| e.to_string())
    });
    std::fs::remove_file(lab.dir.path().join("mem.raw")).unwrap();
    lab
}

fn regrade(lab: &Lab) -> usize {
    let state = lab.app.state::<AppState>();
    let mut conn = state.conn.lock().unwrap();
    regrade_stored_cases(lab.app.handle(), &mut conn).unwrap()
}

fn score(lab: &Lab) -> i64 {
    lab.read(|c| db::assessment(c, CASE)).unwrap().score
}

fn rereads(lab: &Lab) -> Vec<String> {
    lab.read(|c| db::audit_rows(c, CASE))
        .into_iter()
        .filter(|a| a.action == HEADER_REREAD)
        .map(|a| a.detail)
        .collect()
}

fn saved_malfind(lab: &Lab) -> PathBuf {
    let raw = lab.dir.path().join("case").join("raw");
    raw.join(format!("{MALFIND}.txt"))
}

#[test]
fn an_old_case_is_regraded_from_its_saved_output_without_a_scan() {
    let lab = case_from_before_the_header_check();
    let raw = std::fs::read(saved_malfind(&lab)).unwrap();
    assert_eq!(score(&lab), 0);

    assert_eq!(regrade(&lab), 1);

    assert_eq!(score(&lab), 45);
    let found = lab.read(|c| db::findings(c, CASE));
    assert!(found
        .iter()
        .any(|f| f.rule_id == "MS-002" && f.source_line == Some(2)));
    assert_eq!(lab.read(|c| db::runs(c, CASE)).len(), 1);
    // The audit trail names the exact file the new score was read from.
    let logged = rereads(&lab);
    assert_eq!(logged.len(), 1);
    assert!(logged[0].contains(&forensic_studio_lib::hash::sha256_hex(&raw)));

    assert_eq!(regrade(&lab), 0);
    assert_eq!(rereads(&lab).len(), 1);
}

#[test]
fn saved_output_that_does_not_match_the_stored_regions_changes_nothing() {
    let other = [
        region(66, 4096, RWX, "4d 5a 90 00"),
        region(77, 8192, RWX, "4d 5a 90 00"),
    ];
    let longer = [
        region(66, 4096, RWX, "4d 5a 90 00"),
        region(66, 8192, RWX, "4d 5a 90 00"),
        region(66, 12288, RWX, "4d 5a 90 00"),
    ];
    for replaced in [Some(other.concat()), Some(longer.concat()), None] {
        let lab = case_from_before_the_header_check();
        match replaced {
            Some(text) => std::fs::write(saved_malfind(&lab), text).unwrap(),
            None => std::fs::remove_file(saved_malfind(&lab)).unwrap(),
        }
        assert_eq!(regrade(&lab), 0);
        assert_eq!(score(&lab), 0);
        assert!(rereads(&lab).is_empty());
        // Still marked as unread, so the screen can say so.
        assert!(lab
            .read(|c| db::mem(c, CASE))
            .iter()
            .all(|m| !m.header_read));
    }
}

#[test]
fn a_sealed_case_is_regraded_only_after_it_is_reopened() {
    let lab = case_from_before_the_header_check();
    let seal = |value: &str| {
        lab.read(|c| {
            c.execute_batch(&format!("UPDATE cases SET sealed_utc = {value}"))
                .map_err(|e| e.to_string())
        })
    };
    seal("'2026-12-20T00:00:00Z'");
    assert_eq!(regrade(&lab), 0);
    assert_eq!(score(&lab), 0);

    seal("NULL");
    assert_eq!(regrade(&lab), 1);
    assert_eq!(score(&lab), 45);
}

#[test]
fn a_new_scan_needs_no_regrade() {
    let lab = Lab::new();
    lab.script(MALFIND, "jsonl", &region(66, 4096, RWX, "4d 5a 90 00"));
    lab.scan(&[MALFIND]);
    assert!(lab.read(|c| db::mem(c, CASE))[0].header_read);
    assert_eq!(regrade(&lab), 0);
    assert!(rereads(&lab).is_empty());
}
