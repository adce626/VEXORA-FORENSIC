pub mod db;
pub mod dpapi;
pub mod enrichment;
pub mod evtx;
pub mod hash;
pub mod parse;
pub mod persistence;
pub mod questions;
pub mod report;
pub mod rules;
pub mod seal;
pub mod secrets;
pub mod sign;
pub mod timefmt;
pub mod vol;

pub mod case;
mod csv;
mod dump;
mod flags;
mod fs_scope;
mod ioc;
mod symbols;
mod updates;
mod yara;

use std::path::PathBuf;
use std::sync::Mutex;
use tauri::Manager;

/// Folders that may hold the engine shipped with the app: the bundle's
/// resources first, then the repo's `engine/` folder (dev and `tauri build`).
fn engine_candidates(app: &tauri::AppHandle) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(res) = app.path().resource_dir() {
        out.push(res.join("engine"));
    }
    if let Some(root) = option_env!("CARGO_MANIFEST_DIR") {
        out.push(PathBuf::from(root).join("..").join("engine"));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            out.push(dir.join("engine"));
        }
    }
    out
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(|app| {
            let dir = app.path().app_local_data_dir()?;
            let conn = db::open(&dir.join("forensic-studio.db"))
                .map_err(|e| std::io::Error::other(format!("تعذر تهيئة قاعدة البيانات: {e}")))?;
            vol::set_bundled(vol::find_bundled(&engine_candidates(app.handle())));
            if let Err(e) = vol::migrate_legacy_symbols() {
                eprintln!("تعذر ترحيل مجلد الرموز القديم: {e}");
            }
            // Verify the shipped engine off-thread (hashing ~87 MB would stall
            // launch); the first scan waits for it via `vol::integrity_gate`.
            vol::verify_bundled_in_background();
            app.manage(case::AppState {
                conn: Mutex::new(conn),
                scan: vol::ScanControl::default(),
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            case::image_meta,
            case::hash_image,
            case::probe_vol,
            case::engine_integrity,
            case::verify_image_hash,
            symbols::prepare_symbols,
            symbols::symbols_cache,
            case::create_case,
            case::list_cases,
            case::get_case,
            case::run_info,
            case::detect_os,
            case::run_scan,
            case::stop_scan,
            case::audit_note,
            case::add_note,
            case::list_notes,
            case::detect_contradictions,
            case::global_search,
            case::read_raw_output,
            case::graph_data,
            case::compare_cases,
            flags::flag_scan,
            flags::stop_flag_scan,
            flags::flag_hits,
            flags::flag_export_csv,
            ioc::ioc_search,
            ioc::ioc_export_csv,
            ioc::read_text_file,
            yara::yara_status,
            yara::yara_scan,
            yara::yara_scan_files,
            yara::yara_matches,
            enrichment::enrichment_lookup,
            secrets::enrichment_keys_status,
            secrets::set_enrichment_key,
            yara::yara_merged,
            yara::yara_export_csv,
            dump::dump_files,
            case::analyze_persistence,
            case::set_note_status,
            case::delete_note,
            case::rules_info,
            case::export_report,
            case::scan_estimate,
            vol::vol_plugins,
            questions::investigation_questions,
            questions::injection_lab,
            evtx::import_evtx,
            evtx::evtx_events,
            case::case_storage,
            case::clear_dumps,
            case::delete_case,
            case::audit_chain,
            case::export_audit_checkpoint_cmd,
            case::seal_state,
            case::seal_case,
            case::reopen_case,
            case::export_package,
            case::verify_package_cmd,
            case::restore_package_cmd,
            updates::check_update,
            updates::install_update,
        ])
        .run(tauri::generate_context!())
        .expect("error while running VEXORA");
}
