pub mod db;
pub mod dpapi;
pub mod enrichment;
pub mod evtx;
pub mod hash;
pub mod listing;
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
            // Off-thread so reading saved outputs cannot stall launch. It takes
            // the database first, so the archive lists the corrected scores.
            let handle = app.handle().clone();
            std::thread::spawn(move || {
                let state = handle.state::<case::AppState>();
                let graded = case::lock(&state)
                    .and_then(|mut conn| case::regrade_stored_cases(&handle, &mut conn));
                if let Err(e) = graded {
                    eprintln!("تعذرت إعادة تقييم القضايا القديمة: {e}");
                }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    /// A command declared as a plain `fn` runs on the window's thread. A report
    /// export holds the database for as long as it hashes the image, so a
    /// command that waits for it there freezes the whole window.
    #[test]
    fn a_command_waiting_for_the_database_does_not_block_the_window_thread() {
        let dir = tempfile::tempdir().unwrap();
        let app = tauri::test::mock_builder()
            .manage(case::AppState {
                conn: Mutex::new(db::open(&dir.path().join("case.db")).unwrap()),
                scan: vol::ScanControl::default(),
            })
            .invoke_handler(tauri::generate_handler![case::list_cases])
            .build(tauri::test::mock_context(tauri::test::noop_assets()))
            .unwrap();
        let webview = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
            .build()
            .unwrap();
        let state = app.state::<case::AppState>();
        let export = state.conn.lock().unwrap();

        let (returned, window_free) = mpsc::channel();
        let (reply, replied) = mpsc::channel();
        std::thread::spawn(move || {
            webview.on_message(
                tauri::webview::InvokeRequest {
                    cmd: "list_cases".into(),
                    callback: tauri::ipc::CallbackFn(0),
                    error: tauri::ipc::CallbackFn(1),
                    url: "http://tauri.localhost".parse().unwrap(),
                    body: tauri::ipc::InvokeBody::default(),
                    headers: Default::default(),
                    invoke_key: tauri::test::INVOKE_KEY.to_string(),
                },
                Box::new(move |_, _, response, _, _| {
                    let _ = reply.send(matches!(response, tauri::ipc::InvokeResponse::Ok(_)));
                }),
            );
            let _ = returned.send(());
        });

        let free = window_free.recv_timeout(Duration::from_secs(5));
        drop(export);
        assert!(free.is_ok(), "the window thread waited for the database");
        assert!(replied.recv_timeout(Duration::from_secs(5)).unwrap());
    }

    /// Every waiting command used to hold a runtime worker, so as many of them as
    /// the machine has cores stopped commands that need no database at all.
    #[test]
    fn commands_waiting_for_the_database_do_not_stop_the_others() {
        let dir = tempfile::tempdir().unwrap();
        let app = tauri::test::mock_builder()
            .manage(case::AppState {
                conn: Mutex::new(db::open(&dir.path().join("case.db")).unwrap()),
                scan: vol::ScanControl::default(),
            })
            .invoke_handler(tauri::generate_handler![case::list_cases, case::image_meta])
            .build(tauri::test::mock_context(tauri::test::noop_assets()))
            .unwrap();
        let webview = tauri::WebviewWindowBuilder::new(&app, "main", Default::default())
            .build()
            .unwrap();
        let (reply, replied) = mpsc::channel();
        let invoke = |cmd: &'static str, body: serde_json::Value| {
            let reply = reply.clone();
            webview.clone().on_message(
                tauri::webview::InvokeRequest {
                    cmd: cmd.into(),
                    callback: tauri::ipc::CallbackFn(0),
                    error: tauri::ipc::CallbackFn(1),
                    url: "http://tauri.localhost".parse().unwrap(),
                    body: tauri::ipc::InvokeBody::Json(body),
                    headers: Default::default(),
                    invoke_key: tauri::test::INVOKE_KEY.to_string(),
                },
                Box::new(move |_, _, _, _, _| {
                    let _ = reply.send(cmd);
                }),
            );
        };
        let state = app.state::<case::AppState>();
        let export = state.conn.lock().unwrap();
        let waiting = 2 * std::thread::available_parallelism().unwrap().get();

        for _ in 0..waiting {
            invoke("list_cases", serde_json::json!({}));
        }
        invoke("image_meta", serde_json::json!({ "path": "missing.raw" }));

        let first = replied.recv_timeout(Duration::from_secs(5));
        drop(export);
        assert_eq!(first, Ok("image_meta"));
        for _ in 0..waiting {
            assert_eq!(
                replied.recv_timeout(Duration::from_secs(5)),
                Ok("list_cases")
            );
        }
    }

    /// Commands that may stay on the window thread: they touch no database, no
    /// engine and no evidence. The stop commands must also answer at once.
    const INSTANT: &[&str] = &[
        "engine_integrity",
        "enrichment_keys_status",
        "rules_info",
        "set_enrichment_key",
        "stop_flag_scan",
        "stop_scan",
    ];

    #[test]
    fn only_instant_commands_run_on_the_window_thread() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut blocking = Vec::new();
        for entry in std::fs::read_dir(src).unwrap() {
            let text = std::fs::read_to_string(entry.unwrap().path()).unwrap();
            let lines: Vec<&str> = text.lines().collect();
            for pair in lines.windows(2) {
                if pair[0] != "#[tauri::command]" {
                    continue;
                }
                if let Some(rest) = pair[1].strip_prefix("pub fn ") {
                    blocking.push(rest.split('(').next().unwrap().to_string());
                }
            }
        }
        blocking.sort();
        assert_eq!(blocking, INSTANT);
    }
}
