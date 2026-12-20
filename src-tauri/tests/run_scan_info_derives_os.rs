//! Goes through `run_scan` itself (not just the DB helpers) using a fake
//! Volatility engine, and asserts that the `windows.info.Info` arm now stores
//! info rows and derives `os_name`/`os_family`.

use forensic_studio_lib::case::{run_scan_blocking, AppState, ScanInput};
use forensic_studio_lib::db::{self, CaseRecord};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tauri::Manager;

fn temp_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("fs-runscan-{tag}"));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn fake_engine_dir() -> PathBuf {
    // Compiled by the build step into tests/fixtures/bin.
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("bin")
}

fn make_case(dir: &Path) -> (rusqlite::Connection, CaseRecord) {
    let conn = db::open(&dir.join("case.db")).unwrap();
    let image = dir.join("mem.raw");
    std::fs::write(&image, b"dummy").unwrap();
    let record = CaseRecord {
        id: "FS-RUNSCAN-1".into(),
        image_path: image.to_string_lossy().to_string(),
        image_name: "mem.raw".into(),
        image_size: 5,
        sha256: forensic_studio_lib::hash::sha256_hex(b"dummy"),
        created_utc: "2026-12-14T00:00:00Z".to_string(),
        analyst: "test".into(),
        case_dir: dir.to_string_lossy().to_string(),
        status: "created".into(),
        vol_version: Some("2.28.2".to_string()),
        os_name: None,
        os_family: None,
        acquired_utc: None,
        acquisition_tool: None,
        image_format: None,
        sealed_utc: None,
    };
    db::insert_case(&conn, &record).unwrap();
    (conn, record)
}

#[test]
fn run_scan_stores_info_and_derives_os() {
    let dir = temp_dir("info");
    let (conn, record) = make_case(&dir);
    drop(conn);

    let app = tauri::test::mock_app();
    let state = AppState {
        conn: Mutex::new(db::open(&dir.join("case.db")).unwrap()),
        scan: forensic_studio_lib::vol::ScanControl::default(),
    };
    app.manage(state);

    let handle = app.handle().clone();
    let input = ScanInput {
        case_id: record.id.clone(),
        plugins: vec!["windows.info.Info".to_string()],
        vol_path: fake_engine_dir().to_string_lossy().to_string(),
        symbols_path: String::new(),
        offline: true,
        parallelism: "1".into(),
        timeout_secs: Some(30),
        resume: false,
    };

    let result = run_scan_blocking(handle, input);
    assert!(result.is_ok(), "run_scan failed: {:?}", result.err());

    let conn = db::open(&dir.join("case.db")).unwrap();
    let rows = db::info_rows(&conn, &record.id).unwrap();
    assert!(!rows.is_empty(), "info_rows must be populated by run_scan");
    let got = db::get_case(&conn, &record.id).unwrap().unwrap();
    assert_eq!(
        got.os_name.as_deref(),
        Some("22621.1.amd64fre.ni_release.220506-1250")
    );
    assert_eq!(got.os_family.as_deref(), Some("windows"));
}
