//! Phase 3 end-to-end checks against the real engine.
//!
//! `cargo test --test phase3` always runs the offline units.
//! Set `FS_TEST_IMAGE` to a memory image to also run `windows.info.Info`
//! through the same code path the app uses.

use forensic_studio_lib::{db, hash, timefmt, vol};
use std::path::PathBuf;

#[test]
fn hash_and_case_roundtrip() {
    let dir = std::env::temp_dir().join("fs-phase3-roundtrip");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let image = dir.join("tiny.mem");
    std::fs::write(&image, b"abc").unwrap();

    let digest = hash::sha256_file(&image, |_, _| {}).unwrap();
    assert_eq!(
        digest,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    let conn = db::open(&dir.join("fs.db")).unwrap();
    let record = db::CaseRecord {
        id: timefmt::new_case_id(),
        image_path: image.to_string_lossy().to_string(),
        image_name: "tiny.mem".into(),
        image_size: 3,
        sha256: digest,
        created_utc: timefmt::now_utc(),
        analyst: "test".into(),
        case_dir: dir.join("case").to_string_lossy().to_string(),
        status: "created".into(),
        vol_version: None,
        os_name: None,
        os_family: None,
        acquired_utc: None,
        acquisition_tool: None,
        image_format: None,
        sealed_utc: None,
    };
    db::insert_case(&conn, &record).unwrap();
    assert_eq!(db::list_cases(&conn).unwrap().len(), 1);
    assert_eq!(
        db::get_case(&conn, &record.id).unwrap().unwrap().image_size,
        3
    );
}

#[test]
fn engine_probe_reports_a_version() {
    // Prefer the engine shipped with the repo: in CI there is no `vol.exe` on the
    // PATH, so resolving without this would fail for the wrong reason.
    let repo_engine = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("engine");
    vol::set_bundled(vol::find_bundled(&[repo_engine]));

    // The bundled engine may be absent; skip gracefully in CI/test-only runs.
    let probe = match vol::probe("") {
        Ok(p) => p,
        Err(e) => {
            if std::env::var_os("CI").is_some() {
                panic!("engine not found in CI: {e}");
            }
            eprintln!("skipped: engine not found ({e})");
            return;
        }
    };
    println!("engine: {} {}", probe.path, probe.version);
    assert!(
        probe.version.starts_with('2') || probe.version.starts_with('3'),
        "{}",
        probe.version
    );
}

#[test]
fn windows_info_end_to_end() {
    let Ok(image) = std::env::var("FS_TEST_IMAGE") else {
        println!("skipped: set FS_TEST_IMAGE to run the real windows.info.Info test");
        return;
    };
    let image = PathBuf::from(image);
    assert!(image.is_file(), "image not found: {}", image.display());

    let engine = vol::find_bundled(&[PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("engine")])
    .or_else(|| vol::resolve_engine("").ok())
    .expect("bundled engine or vol.exe on PATH");
    let opts = vol::RunOpts {
        offline: true,
        symbols: None,
        parallelism: Some("off".into()),
        ..Default::default()
    };
    let out = vol::run_plugin(&engine, "windows.info.Info", &image, &opts, None).unwrap();
    assert_eq!(out.code, 0, "stderr: {}", out.stderr);

    let rows = out.rows_json;
    assert!(rows.len() >= 10, "only {} rows", rows.len());

    let keys: Vec<String> = rows
        .iter()
        .filter_map(|r| {
            r.get("Variable")
                .and_then(|v| v.as_str())
                .map(str::to_string)
        })
        .collect();
    assert!(keys.iter().any(|k| k == "Kernel Base"), "keys: {keys:?}");
    assert!(keys.iter().any(|k| k == "DTB"), "keys: {keys:?}");
    println!(
        "windows.info.Info: {} rows in {} ms",
        rows.len(),
        out.duration_ms
    );
}
