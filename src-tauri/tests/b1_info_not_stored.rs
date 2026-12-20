//! Reproduces B1: `run_scan` records a `plugin_run` for `windows.info.Info`
//! but has no match arm for it, so it never calls `insert_info_rows` or
//! `set_case_os_name`. The case therefore ends up with zero info rows and a
//! NULL `os_name`/`os_family`, even though the plumbing (the DB helpers)
//! exists and works when invoked directly.

use forensic_studio_lib::db::{self, CaseRecord};
use std::path::PathBuf;

fn temp_case(tag: &str) -> (rusqlite::Connection, CaseRecord, PathBuf) {
    let dir = std::env::temp_dir().join(format!("fs-b1-{tag}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let conn = db::open(&dir.join("case.db")).unwrap();
    let record = CaseRecord {
        id: format!("FS-B1-{tag}"),
        image_path: dir.join("mem.raw").to_string_lossy().to_string(),
        image_name: "mem.raw".into(),
        image_size: 1024,
        sha256: "b".repeat(64),
        created_utc: "2026-12-14T00:00:00Z".to_string(),
        analyst: "test".into(),
        case_dir: dir.to_string_lossy().to_string(),
        status: "scanning".into(),
        vol_version: Some("2.28.2".to_string()),
        os_name: None,
        os_family: None,
        acquired_utc: None,
        acquisition_tool: None,
        image_format: None,
        sealed_utc: None,
    };
    db::insert_case(&conn, &record).unwrap();
    (conn, record, dir)
}

#[test]
fn run_scan_leaves_info_rows_empty_and_os_name_null() {
    let (conn, record, _dir) = temp_case("empty");

    // Simulate what run_scan actually does: record the plugin run, but never
    // store the rows or derive os_name/os_family (the missing arm).
    db::insert_run(
        &conn,
        &record.id,
        "windows.info.Info",
        "2026-12-14T00:00:00Z",
        "2026-12-14T00:00:01Z",
        0,
        20,
        100,
        true,
        None,
    )
    .unwrap();

    // Observable consequence of B1: nothing was stored, os_name stays NULL.
    assert!(db::info_rows(&conn, &record.id).unwrap().is_empty());
    let got = db::get_case(&conn, &record.id).unwrap().unwrap();
    assert!(got.os_name.is_none());
    assert!(got.os_family.is_none());
}

#[test]
fn the_plumbing_works_when_invoked_directly() {
    let (mut conn, record, _dir) = temp_case("plumbing");

    // The helpers exist and work; run_scan simply does not call them.
    db::insert_info_rows(
        &mut conn,
        &record.id,
        &[(
            "NtBuildLab".into(),
            "22621.1.amd64fre.ni_release.220506-1250".into(),
        )],
    )
    .unwrap();
    db::set_case_os_name(&conn, &record.id, "Windows 11").unwrap();
    db::set_case_os_family(&conn, &record.id, "windows").unwrap();

    assert_eq!(db::info_rows(&conn, &record.id).unwrap().len(), 1);
    let got = db::get_case(&conn, &record.id).unwrap().unwrap();
    assert_eq!(got.os_name.as_deref(), Some("Windows 11"));
    assert_eq!(got.os_family.as_deref(), Some("windows"));
}
