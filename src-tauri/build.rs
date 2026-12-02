use tauri_build::{Attributes, WindowsAttributes};

fn main() {
    // Ensure the (git-ignored) engine folder exists so tauri-build's resource
    // validation does not fail on a fresh checkout where it has not been built
    // yet. Release builds are then stopped below with an actionable message.
    let manifest_dir = std::path::PathBuf::from(
        std::env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR is set by cargo"),
    );
    let engine_dir = manifest_dir.join("..").join("engine");
    let _ = std::fs::create_dir_all(&engine_dir);

    // Release builds must ship the bundled engine; fail early with an actionable
    // message instead of producing an installer without engine/.
    let ci = std::env::var_os("CI").is_some();
    let release = std::env::var_os("PROFILE").as_deref() == Some(std::ffi::OsStr::new("release"));
    if release || ci {
        let python_exe = engine_dir.join("python").join("python.exe");
        let vol_script = engine_dir.join("vol.py");
        if !python_exe.is_file() || !vol_script.is_file() {
            panic!(
                "The bundled Volatility engine is required for release/CI builds but is missing at {}. \
                 Run `powershell -NoProfile -ExecutionPolicy Bypass -File scripts/fetch-engine.ps1` \
                 to build it from scratch, then retry.",
                engine_dir.display()
            );
        }
    }

    // tauri-build embeds the app manifest only into the application binary.
    // Test harness binaries are linked separately, so they activate comctl32 v5,
    // which has no `TaskDialogIndirect`; Windows then aborts them at startup with
    // STATUS_ENTRYPOINT_NOT_FOUND (0xC0000139) and `cargo test` never gets to
    // print anything. Embed the same manifest (see `app.manifest`) into every
    // target ourselves so tests and the app load the same v6 side-by-side
    // assembly. tauri-build still compiles the icon and version resource.
    let attributes = Attributes::new()
        .windows_attributes(WindowsAttributes::new_without_app_manifest());
    tauri_build::try_build(attributes).expect("failed to run tauri-build");

    #[cfg(windows)]
    embed_manifest_for_every_target();
}

#[cfg(windows)]
fn embed_manifest_for_every_target() {
    use std::fs;
    use std::path::PathBuf;

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR is set by cargo"));
    let manifest_path = out_dir.join("app.manifest");
    fs::write(&manifest_path, include_str!("app.manifest")).expect("failed to write manifest");

    // RT_MANIFEST (24) with resource id 1 is what the loader reads.
    // windres treats backslashes in a quoted path as escapes, so spell the
    // path with forward slashes.
    let manifest_for_rc = manifest_path.to_string_lossy().replace('\\', "/");
    let rc_path = out_dir.join("app-manifest.rc");
    fs::write(&rc_path, format!("1 24 \"{manifest_for_rc}\"\n"))
        .expect("failed to write resource script");

    embed_resource::compile_for_everything(&rc_path, embed_resource::NONE)
        .manifest_required()
        .expect("failed to compile the application manifest");
}
