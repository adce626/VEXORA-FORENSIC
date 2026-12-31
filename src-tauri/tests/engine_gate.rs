//! The short engine helpers must pass the same signed-manifest gate as a scan:
//! the app starts them by itself as soon as it opens. This file sets the
//! process-wide bundled engine, so it stays separate from the other tests.

use forensic_studio_lib::vol;
use std::path::PathBuf;

#[test]
fn helpers_refuse_a_bundled_engine_that_fails_the_gate() {
    let dir = tempfile::tempdir().unwrap();
    let fake = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("bin")
        .join("vol.exe");
    std::fs::create_dir(dir.path().join("python")).unwrap();
    std::fs::copy(fake, dir.path().join("python").join("python.exe")).unwrap();
    std::fs::write(dir.path().join("vol.py"), "").unwrap();
    std::fs::write(dir.path().join("manifest.json"), "{\"files\":[]}").unwrap();
    let engine = vol::find_bundled(&[dir.path().to_path_buf()]).unwrap();
    vol::set_bundled(Some(engine));

    for (name, error) in [
        ("probe", vol::probe("").err()),
        ("verbose_help", vol::verbose_help("").err()),
    ] {
        let error = error.unwrap_or_else(|| panic!("{name} ran an unverified engine"));
        assert!(error.contains("تم إيقاف الفحص"), "{name}: {error}");
    }
}
