//! End-to-end: a package built by the application, then checked by the
//! independent verifier that ships beside it.
//!
//! The verifier is a separate crate (`verify/`). Build it once with
//! `cargo build --release --manifest-path verify/Cargo.toml`, or point
//! `VEXORA_VERIFY_BIN` at the binary. Without it the test skips instead of
//! pretending to pass.

use forensic_studio_lib::db::{self, CaseRecord};
use forensic_studio_lib::{seal, timefmt};
use std::path::{Path, PathBuf};
use std::process::Command;

fn verifier() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("VEXORA_VERIFY_BIN") {
        let path = PathBuf::from(path);
        return path.is_file().then_some(path);
    }
    let name = if cfg!(windows) {
        "vexora-verify.exe"
    } else {
        "vexora-verify"
    };
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("verify")
        .join("target")
        .join("release")
        .join(name);
    path.is_file().then_some(path)
}

fn run(bin: &Path, package: &Path) -> (Option<i32>, String) {
    let out = Command::new(bin)
        .arg(package)
        .output()
        .expect("verifier runs");
    (
        out.status.code(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

#[test]
fn the_independent_verifier_accepts_a_real_package_and_catches_edits() {
    let Some(bin) = verifier() else {
        eprintln!("skipped: build verify/ first (cargo build --release --manifest-path verify/Cargo.toml)");
        return;
    };

    let dir = std::env::temp_dir().join("fs-package-verify");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("case").join("reports")).unwrap();
    let conn = db::open(&dir.join("case.db")).unwrap();
    let case_dir = dir.join("case");
    let record = CaseRecord {
        id: timefmt::new_case_id(),
        image_path: dir.join("dump.mem").to_string_lossy().to_string(),
        image_name: "dump.mem".into(),
        image_size: 4096,
        sha256: "d".repeat(64),
        created_utc: timefmt::now_utc(),
        analyst: "verifier test".into(),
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
    db::insert_case(&conn, &record).unwrap();
    std::fs::write(
        case_dir
            .join("reports")
            .join(format!("{}-tech-1.pdf", record.id)),
        b"%PDF-1.4 independent verifier test",
    )
    .unwrap();

    // A chain the verifier can walk: a creation, a run and the export.
    db::audit(&conn, Some(&record.id), "case.created", "sha256=dd").unwrap();
    db::audit(&conn, Some(&record.id), "plugin.run", "windows.info.Info").unwrap();
    seal::seal(&conn, &record.id, Some(&dir)).unwrap();
    let package = seal::package(&conn, &record.id).unwrap();
    assert!(package.sealed);

    let (code, text) = run(&bin, Path::new(&package.path));
    assert_eq!(code, Some(0), "verifier rejected a real package:\n{text}");
    assert!(text.contains("سليمة"), "unexpected output:\n{text}");
    assert!(
        text.contains("التوقيع: سليم"),
        "signature not verified:\n{text}"
    );

    // Editing the report inside the package must be refused: the CRC first,
    // then the manifest hash.
    let mut bytes = std::fs::read(&package.path).unwrap();
    let needle = b"%PDF-1.4";
    let at = bytes
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("report content is stored verbatim");
    bytes[at + 5] = b'9';
    std::fs::write(&package.path, &bytes).unwrap();

    let (code, text) = run(&bin, Path::new(&package.path));
    assert_eq!(code, Some(1), "tampered package passed:\n{text}");
    assert!(
        text.contains("CRC") || text.contains("بصمته"),
        "the failure must name what broke:\n{text}"
    );
}
