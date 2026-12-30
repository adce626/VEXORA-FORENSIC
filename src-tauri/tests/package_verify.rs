//! End-to-end: a package built by the application, then checked by the
//! independent verifier that ships beside it.
//!
//! The verifier is a separate crate (`verify/`). Build it once with
//! `cargo build --release --manifest-path verify/Cargo.toml`, or point
//! `VEXORA_VERIFY_BIN` at the binary. Without it the test skips instead of
//! pretending to pass.

use forensic_studio_lib::db::{self, CaseRecord};
use forensic_studio_lib::{hash, seal, timefmt};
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

struct Fixture {
    package: PathBuf,
    case_id: String,
}

/// Builds a sealed case with one exported report and packages it.
fn build_package(tag: &str) -> Fixture {
    build_package_with(tag, true)
}

fn build_package_with(tag: &str, signed: bool) -> Fixture {
    let dir = std::env::temp_dir().join(format!("fs-package-{tag}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("case").join("reports")).unwrap();
    std::fs::write(dir.join("dump.mem"), vec![0u8; 4096]).unwrap();
    let conn = db::open(&dir.join("case.db")).unwrap();
    let case_dir = dir.join("case");
    let record = CaseRecord {
        id: timefmt::new_case_id(),
        image_path: dir.join("dump.mem").to_string_lossy().to_string(),
        image_name: "dump.mem".into(),
        image_size: 4096,
        sha256: hash::sha256_hex(&[0u8; 4096]),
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
    if signed {
        seal::seal(&conn, &record.id, Some(&dir)).unwrap();
    } else {
        seal::seal_unsigned(&conn, &record.id).unwrap();
    }
    let package = seal::package(&conn, &record.id, &dir).unwrap();
    assert!(package.sealed);

    Fixture {
        package: PathBuf::from(package.path),
        case_id: record.id,
    }
}

#[test]
fn the_independent_verifier_accepts_a_real_package_and_catches_edits() {
    let Some(bin) = verifier() else {
        eprintln!("skipped: build verify/ first (cargo build --release --manifest-path verify/Cargo.toml)");
        return;
    };

    let fixture = build_package("verify");

    let (code, text) = run(&bin, &fixture.package);
    assert_eq!(code, Some(0), "verifier rejected a real package:\n{text}");
    assert!(text.contains("سليمة"), "unexpected output:\n{text}");
    assert!(
        text.contains("التوقيع: سليم"),
        "signature not verified:\n{text}"
    );

    // Editing the report inside the package must be refused: the CRC first,
    // then the manifest hash.
    let mut bytes = std::fs::read(&fixture.package).unwrap();
    let needle = b"%PDF-1.4";
    let at = bytes
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("report content is stored verbatim");
    bytes[at + 5] = b'9';
    std::fs::write(&fixture.package, &bytes).unwrap();

    let (code, text) = run(&bin, &fixture.package);
    assert_eq!(code, Some(1), "tampered package passed:\n{text}");
    assert!(
        text.contains("CRC") || text.contains("بصمته"),
        "the failure must name what broke:\n{text}"
    );
}

#[test]
fn the_independent_verifier_says_when_a_package_is_unsigned() {
    let Some(bin) = verifier() else {
        eprintln!("skipped: build verify/ first (cargo build --release --manifest-path verify/Cargo.toml)");
        return;
    };
    let fixture = build_package_with("unsigned", false);
    let (code, text) = run(&bin, &fixture.package);
    assert_eq!(
        code,
        Some(0),
        "verifier rejected an unsigned package:\n{text}"
    );
    assert!(text.contains("غير موقّعة"), "it must say so:\n{text}");
    assert!(
        !text.contains("سليم بمفتاح"),
        "no signature to praise:\n{text}"
    );
}

/// A package is the handover format, so restoring it has to reproduce the
/// case as it was sealed: same id, same report hashes, same seal and signature.
#[test]
fn a_package_restores_into_a_fresh_workspace_with_its_seal() {
    let fixture = build_package("restore");
    let fresh = std::env::temp_dir().join("fs-restore-fresh");
    let _ = std::fs::remove_dir_all(&fresh);
    std::fs::create_dir_all(&fresh).unwrap();
    let conn = db::open(&fresh.join("case.db")).unwrap();

    let restored = seal::restore_package(&conn, fixture.package.to_str().unwrap(), &fresh).unwrap();
    assert!(restored.verified);
    assert_eq!(restored.case_id, fixture.case_id, "no id collision: kept");

    let state = seal::state(&conn, &restored.case_id).unwrap();
    assert!(state.sealed, "a restored sealed case must read as sealed");
    assert_eq!(state.reports_match, Some(true), "reports came back intact");
    assert_eq!(state.seal_hash_matches, Some(true), "seal still recomputes");
    assert!(
        state.signature.is_some() && state.public_key.is_some(),
        "the signature travels with the package"
    );
    assert!(
        db::ensure_open(&conn, &restored.case_id).is_err(),
        "the restored case is still frozen until reopened"
    );
}
