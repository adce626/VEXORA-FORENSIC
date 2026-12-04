//! Volatility 3 integration.
//!
//! Rules enforced here, not in the UI:
//! * only the allow-listed plugin ids below may be executed;
//! * arguments are always passed as an array (never through a shell);
//! * the image is only ever read (`-f`); output is NDJSON (`-r jsonl`), streamed
//!   to `raw/` while it is parsed, so a huge plugin never has to fit in memory.

use serde::Serialize;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Instant;

/// Returned when the user stopped the scan mid-plugin.
pub const CANCELLED: &str = "cancelled-by-user";

/// Raw stream kept in memory for line citations; the rest goes to `raw_out`.
const RAW_HEAD_LIMIT: usize = 8 * 1024 * 1024;

/// Rows parsed per plugin. Past this the run is marked truncated, while the raw
/// NDJSON on disk keeps every row.
const MAX_ROWS: usize = 100_000;

/// Cooperative control for a running scan: a stop flag plus the live child pid.
#[derive(Default)]
pub struct ScanControl {
    stop: AtomicBool,
    pid: Mutex<Option<u32>>,
}

impl ScanControl {
    pub fn reset(&self) {
        self.stop.store(false, Ordering::SeqCst);
        *self.pid.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    pub fn should_stop(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    fn set_pid(&self, pid: u32) {
        *self.pid.lock().unwrap_or_else(|e| e.into_inner()) = Some(pid);
    }

    fn clear_pid(&self) {
        *self.pid.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// Stops the scan and terminates the running plugin's whole process tree.
    pub fn cancel(&self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(pid) = *self.pid.lock().unwrap_or_else(|e| e.into_inner()) {
            kill_tree(pid);
        }
    }
}

/// The plugin paths verified against Volatility 3 2.28.2 on this machine.
/// `yarascan`/`vadyarascan` are allow-listed but only load when the Python
/// `yara-x` or `yara-python` module is installed in the engine's environment.
pub const ALLOWED_PLUGINS: [&str; 34] = [
    "banners.Banners",
    "windows.info.Info",
    "linux.pslist.PsList",
    "linux.pstree.PsTree",
    "linux.bash.Bash",
    "linux.sockstat.Sockstat",
    "linux.malware.malfind.Malfind",
    "linux.lsof.Lsof",
    "linux.lsmod.Lsmod",
    "mac.pslist.PsList",
    "mac.pstree.PsTree",
    "mac.bash.Bash",
    "mac.netstat.Netstat",
    "mac.malfind.Malfind",
    "mac.list_files.ListFiles",
    "mac.lsmod.Lsmod",
    "windows.svcscan.SvcScan",
    "windows.pslist.PsList",
    "windows.psscan.PsScan",
    "windows.pstree.PsTree",
    "windows.cmdline.CmdLine",
    "windows.handles.Handles",
    "windows.malware.malfind.Malfind",
    "windows.malware.psxview.PsXView",
    "windows.malware.ldrmodules.LdrModules",
    "windows.netscan.NetScan",
    "windows.netstat.NetStat",
    "windows.registry.userassist.UserAssist",
    "windows.registry.scheduled_tasks.ScheduledTasks",
    "windows.filescan.FileScan",
    "timeliner.Timeliner",
    "windows.dumpfiles.DumpFiles",
    "yarascan.YaraScan",
    "windows.vadyarascan.VadYaraScan",
];

pub fn plugin_allowed(id: &str) -> bool {
    ALLOWED_PLUGINS.contains(&id)
}

/// Versions the plugin allow-list and the row parsers were verified against.
/// Any other version still runs, but the analyst gets an explicit warning.
pub const SUPPORTED_VERSIONS: [&str; 1] = ["2.28.2"];

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VolProbe {
    pub path: String,
    pub version: String,
    /// SHA-256 of the file actually executed (`vol.py` when bundled, the
    /// external executable otherwise), so a case can record which build ran.
    pub sha256: String,
    pub supported: bool,
    pub warning: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct RunOpts {
    pub offline: bool,
    pub symbols: Option<String>,
    pub parallelism: Option<String>,
    /// Kills the plugin and its workers after this many seconds; `None` or `0`
    /// leaves it unbounded.
    pub timeout_secs: Option<u64>,
    /// File that receives the raw NDJSON stream while it is being parsed.
    pub raw_out: Option<PathBuf>,
}

pub struct RunOutput {
    /// Rows kept for parsing; equal to `rows_json.len()`.
    pub rows: usize,
    pub rows_json: Vec<serde_json::Value>,
    /// Rows the plugin produced, which can exceed `rows` when the cap is hit.
    pub total_rows: usize,
    pub truncated: bool,
    pub timed_out: bool,
    pub code: i32,
    pub stderr: String,
    /// Head of the raw stream (bounded), used for line citations and messages.
    pub stdout: String,
    pub duration_ms: u64,
}

/// The `-s` folder for a run: the configured one when set, else the user's own
/// app data — never the shipped engine, which must stay byte-identical.
pub fn symbols_dir(configured: Option<&str>) -> Option<PathBuf> {
    if let Some(explicit) = configured.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(explicit));
    }
    // Deliberately the pre-rename path: it already holds downloaded symbols, and
    // moving it would break offline scans until every symbol is fetched again.
    std::env::var_os("LOCALAPPDATA")
        .or_else(|| std::env::var_os("APPDATA"))
        .map(PathBuf::from)
        .map(|base| base.join("Forensic Studio").join("symbols"))
}

/// The engine arguments for one plugin run. The runner and the audit log both
/// call this, so a recorded command is the command that actually ran.
pub fn command_args(plugin: &str, image: &Path, opts: &RunOpts, extra: &[String]) -> Vec<String> {
    // Deliberately no `-q`: the quiet flag swaps Volatility's `Progress: 64.75`
    // meter for its silent handler, which is the only per-plugin progress the
    // engine reports. Those lines are dropped from the stored stderr, and the
    // audit log calls this same function, so what it records is what ran.
    let mut args: Vec<String> = vec![
        "-r".into(),
        "jsonl".into(),
        "-f".into(),
        image.to_string_lossy().to_string(),
    ];
    if opts.offline {
        args.push("--offline".into());
    }
    // Always name a writable symbol folder: left to itself Volatility downloads
    // into `<engine>/python/Lib/site-packages/volatility3/symbols`, which would
    // add a file to the shipped engine and fail its integrity check.
    if let Some(dir) = symbols_dir(opts.symbols.as_deref()) {
        args.push("-s".into());
        args.push(dir.to_string_lossy().into_owned());
    }
    if let Some(par) = opts.parallelism.as_deref() {
        if par == "threads" || par == "processes" {
            args.push("--parallelism".into());
            args.push(par.to_string());
        }
    }
    args.push(plugin.to_string());
    args.extend(extra.iter().cloned());
    args
}

/// Drops Volatility's `Progress: 64.75` meter from the captured stderr.
///
/// The meter rewrites a single line with `\r` between updates, so the live sink
/// sees every percentage; the stored copy is the error tail shown for a failed
/// plugin and has to stay readable.
fn strip_progress(stderr: &str) -> String {
    let kept: Vec<&str> = stderr
        .split(|c| c == '\r' || c == '\n')
        .map(str::trim)
        .filter(|part| !part.is_empty() && !part.contains("Progress:"))
        .collect();

    kept.join("\n")
}

/// How the engine is invoked: a program plus fixed leading arguments.
///
/// The bundled engine is `python\python.exe` + `vol.py`, so every plugin
/// argument comes after the launcher script; a user-provided `vol.exe` has an
/// empty prefix.
#[derive(Clone, Debug)]
pub struct Engine {
    pub program: PathBuf,
    pub prefix: Vec<String>,
    /// Path shown in the UI: the engine folder when bundled, else the executable.
    pub label: String,
}

static BUNDLED: std::sync::OnceLock<Option<Engine>> = std::sync::OnceLock::new();

/// Records the bundled engine found at startup, so every resolver sees it
/// without threading an app handle through the engine layer.
pub fn set_bundled(engine: Option<Engine>) {
    let _ = BUNDLED.set(engine);
}

pub fn bundled() -> Option<&'static Engine> {
    BUNDLED.get().and_then(|e| e.as_ref())
}

/// Recognises a bundled engine folder: `<dir>\python\python.exe` + `<dir>\vol.py`.
pub fn engine_in(dir: &Path) -> Option<Engine> {
    let program = dir.join("python").join("python.exe");
    let script = dir.join("vol.py");
    if !program.is_file() || !script.is_file() {
        return None;
    }
    Some(Engine {
        program,
        prefix: vec![script.to_string_lossy().to_string()],
        label: dir.to_string_lossy().to_string(),
    })
}

/// The first candidate folder that holds a complete bundled engine.
pub fn find_bundled(candidates: &[PathBuf]) -> Option<Engine> {
    candidates.iter().find_map(|dir| engine_in(dir))
}

fn exe_engine(exe: PathBuf) -> Engine {
    Engine {
        label: exe.to_string_lossy().to_string(),
        program: exe,
        prefix: Vec::new(),
    }
}

/// Resolve the engine: explicit setting first, then the copy bundled inside the
/// app, then `vol.exe` on the PATH.
pub fn resolve_engine(configured: &str) -> Result<Engine, String> {
    let cfg = configured.trim().trim_matches('"');
    if !cfg.is_empty() {
        let p = PathBuf::from(cfg);
        if p.is_file() {
            return Ok(exe_engine(p));
        }
        if p.is_dir() {
            let candidate = p.join("vol.exe");
            if candidate.is_file() {
                return Ok(exe_engine(candidate));
            }
            if let Some(engine) = engine_in(&p) {
                return Ok(engine);
            }
            return Err(format!("لا يوجد vol.exe داخل المجلد: {}", p.display()));
        }
        return Err(format!("المسار المحدد غير موجود: {cfg}"));
    }

    if let Some(engine) = bundled() {
        return Ok(engine.clone());
    }

    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            let candidate = dir.join("vol.exe");
            if candidate.is_file() {
                return Ok(exe_engine(candidate));
            }
        }
    }
    Err(
        "لم يتم العثور على محرك Volatility. أعد تثبيت التطبيق أو حدّد مسار vol.exe في الإعدادات."
            .to_string(),
    )
}

fn hide(cmd: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(not(windows))]
    {
        let _ = cmd;
    }
}

/// Kills a process and its children (`--parallelism processes` spawns workers).
fn kill_tree(pid: u32) {
    let mut cmd = Command::new("taskkill");
    cmd.args(["/PID", &pid.to_string(), "/T", "/F"]);
    hide(&mut cmd);
    let _ = cmd.output();
}

fn hidden_command(engine: &Engine) -> Command {
    let mut cmd = Command::new(&engine.program);
    cmd.args(&engine.prefix)
        .env("PYTHONUTF8", "1")
        .env("PYTHONIOENCODING", "utf-8")
        .stdin(Stdio::null());
    hide(&mut cmd);
    cmd
}

/// SHA-256 of the file the engine actually runs.
fn engine_sha256(engine: &Engine) -> Result<String, String> {
    let target = engine
        .prefix
        .first()
        .map(PathBuf::from)
        .filter(|p| p.is_file())
        .unwrap_or_else(|| engine.program.clone());
    crate::hash::sha256_file(&target, |_, _| {})
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IntegrityReport {
    pub ok: bool,
    pub checked: usize,
    pub modified: Vec<String>,
    pub missing: Vec<String>,
    pub added: Vec<String>,
    pub detail: String,
}

fn rel_of(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

fn shipped_file(rel: &str) -> bool {
    rel != "manifest.json"
        && !rel.split('/').any(|part| part == "__pycache__")
        && !rel.ends_with(".pyc")
}

fn collect_shipped(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries =
        std::fs::read_dir(dir).map_err(|e| format!("تعذر قراءة {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("تعذر قراءة {}: {e}", dir.display()))?;
        let path = entry.path();
        if path.is_dir() {
            if entry.file_name() != "__pycache__" {
                collect_shipped(root, &path, out)?;
            }
        } else if shipped_file(&rel_of(root, &path)) {
            out.push(path);
        }
    }
    Ok(())
}

/// Compares the engine folder against its `manifest.json`, which is written by
/// `scripts/fetch-engine.ps1` and never by the app: a modified plugin, a removed
/// file or an extra file all fail.
pub fn verify_engine(dir: &Path) -> Result<IntegrityReport, String> {
    let manifest_path = dir.join("manifest.json");
    let text = std::fs::read_to_string(&manifest_path)
        .map_err(|e| format!("لا يوجد بيان للمحرك ({}): {e}", manifest_path.display()))?;
    let json: serde_json::Value = serde_json::from_str(text.trim_start_matches('\u{feff}'))
        .map_err(|e| format!("بيان المحرك غير صالح: {e}"))?;
    let listed = json
        .get("files")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            "بيان المحرك لا يذكر قائمة ملفات؛ أعد بناءه: scripts/fetch-engine.ps1 -RebuildManifest"
                .to_string()
        })?;

    let mut expected: std::collections::BTreeMap<String, String> = Default::default();
    for item in listed {
        let path = item.get("path").and_then(|v| v.as_str());
        let hash = item.get("sha256").and_then(|v| v.as_str());
        if let (Some(path), Some(hash)) = (path, hash) {
            expected.insert(path.to_string(), hash.to_ascii_lowercase());
        }
    }
    if expected.is_empty() {
        return Err("بيان المحرك لا يذكر أي ملف.".to_string());
    }

    let mut files = Vec::new();
    collect_shipped(dir, dir, &mut files)?;

    let mut report = IntegrityReport {
        checked: expected.len(),
        ..Default::default()
    };
    for path in files {
        let rel = rel_of(dir, &path);
        match expected.get(&rel) {
            None => report.added.push(rel),
            Some(want) => {
                let got = crate::hash::sha256_file(&path, |_, _| {})
                    .map_err(|e| format!("تعذر حساب بصمة {rel}: {e}"))?;
                if &got != want {
                    report.modified.push(rel);
                }
            }
        }
    }
    for rel in expected.keys() {
        if !dir.join(rel).is_file() {
            report.missing.push(rel.clone());
        }
    }

    report.ok = report.modified.is_empty() && report.missing.is_empty() && report.added.is_empty();
    report.detail = if report.ok {
        format!("{} ملفاً تطابق البيان", report.checked)
    } else {
        format!(
            "معدّل {} · مفقود {} · إضافي {}",
            report.modified.len(),
            report.missing.len(),
            report.added.len()
        )
    };
    Ok(report)
}

/// Written once by the startup thread; empty until it finishes.
static INTEGRITY: std::sync::OnceLock<IntegrityReport> = std::sync::OnceLock::new();

fn integrity() -> Option<&'static IntegrityReport> {
    INTEGRITY.get()
}

/// What the UI shows about the shipped engine. `pending` is the normal state
/// for the first moments after launch, while verification runs off-thread.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineIntegrity {
    pub state: String,
    pub checked: usize,
    pub modified: Vec<String>,
    pub missing: Vec<String>,
    pub added: Vec<String>,
    pub detail: String,
}

pub fn integrity_status() -> EngineIntegrity {
    if bundled().is_none() {
        return EngineIntegrity {
            state: "missing".to_string(),
            detail: "لا يوجد محرك مضمّن؛ التحقق لا ينطبق على محرك خارجي".to_string(),
            ..Default::default()
        };
    }
    match integrity() {
        None => EngineIntegrity {
            state: "pending".to_string(),
            detail: "جارٍ التحقق من ملفات المحرك".to_string(),
            ..Default::default()
        },
        Some(report) => EngineIntegrity {
            state: if report.ok { "verified" } else { "failed" }.to_string(),
            checked: report.checked,
            modified: report.modified.clone(),
            missing: report.missing.clone(),
            added: report.added.clone(),
            detail: report.detail.clone(),
        },
    }
}

static VERIFY_STARTED: std::sync::Once = std::sync::Once::new();

/// Verification hashes ~87 MB, which is too slow to hold up window creation, so
/// it runs once on its own thread. `integrity_gate` waits for that result.
fn start_verification() {
    VERIFY_STARTED.call_once(|| {
        let Some(engine) = bundled().cloned() else {
            return;
        };
        std::thread::spawn(move || {
            let _ = INTEGRITY.set(check_integrity(&engine));
        });
    });
}

pub fn verify_bundled_in_background() {
    if bundled().is_some() {
        start_verification();
    }
}

fn check_integrity(engine: &Engine) -> IntegrityReport {
    match verify_engine(Path::new(&engine.label)) {
        Ok(report) => report,
        Err(e) => IntegrityReport {
            ok: false,
            detail: e,
            ..Default::default()
        },
    }
}

fn is_bundled(engine: &Engine) -> bool {
    bundled().is_some_and(|bundled| bundled.label == engine.label)
}

/// How long a scan waits for the startup verification before it is refused.
const INTEGRITY_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// Anchored on the first scan, so a stuck verification costs one wait, not one
/// wait per plugin.
static GATE_DEADLINE: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();

fn wait_for_integrity() -> Option<&'static IntegrityReport> {
    let deadline = *GATE_DEADLINE.get_or_init(|| Instant::now() + INTEGRITY_WAIT);
    while integrity().is_none() && Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    integrity()
}

/// The gate's verdict for a verification result. No result is a refusal, not a
/// pass: waiting out the timeout must never let an unverified engine scan.
fn integrity_verdict(report: Option<&IntegrityReport>) -> Result<(), String> {
    let Some(report) = report else {
        return Err(
            "تم إيقاف الفحص: لم يكتمل التحقق من ملفات المحرك المضمّن. أعد المحاولة بعد قليل."
                .to_string(),
        );
    };
    if report.ok {
        return Ok(());
    }
    Err(format!(
        "تم إيقاف الفحص: ملفات المحرك المضمّن لا تطابق البيان ({}). أعد بناء المحرك عبر scripts/fetch-engine.ps1.",
        report.detail
    ))
}

/// A tampered bundled engine must not run: its plugins decide what the report
/// says about an image, so a changed file is treated as a broken install.
fn integrity_gate(engine: &Engine) -> Result<(), String> {
    if !is_bundled(engine) {
        return Ok(());
    }
    start_verification();
    integrity_verdict(wait_for_integrity())
}

/// Stable identity of an engine for the audit trail: the label plus the digest
/// of the executed file, so a stored result can be tied to the exact build that
/// produced it.
pub fn engine_id(engine: &Engine) -> String {
    match engine_sha256(engine) {
        Ok(hash) => format!("{} sha256={}", engine.label, hash),
        Err(_) => engine.label.clone(),
    }
}

/// `vol -vv -h` merges stdout/stderr so plugin import failures (for example a
/// missing YARA module) can be shown to the analyst.
pub fn verbose_help(configured: &str) -> Result<String, String> {
    let engine = resolve_engine(configured)?;
    let out = hidden_command(&engine)
        .args(["-vv", "-h"])
        .output()
        .map_err(|e| format!("تعذر تشغيل المحرك: {e}"))?;
    let mut text = String::from_utf8_lossy(&out.stdout).to_string();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    Ok(text)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginDiscovery {
    /// Allow-listed plugins this engine can actually load.
    pub installed: Vec<String>,
    /// Allow-listed plugins the engine does not expose.
    pub missing: Vec<String>,
    /// Plugins present in the engine but not on the allow-list (never auto-run).
    pub unlisted: Vec<String>,
}

/// The plugin names in `vol -h`: four-space-indented lines whose first token is
/// a dotted id. The list is grouped only by blank lines, so the indentation is
/// the reliable marker; `unlisted` is informational and is not added to the run
/// allow-list.
pub fn discover_plugins(configured: &str) -> Result<PluginDiscovery, String> {
    let help = verbose_help(configured)?;

    let mut present: Vec<String> = Vec::new();

    for line in help.lines() {
        let Some(rest) = line.strip_prefix("    ") else {
            continue;
        };

        if rest.starts_with(' ') {
            continue;
        }

        let Some(token) = rest.split_whitespace().next() else {
            continue;
        };

        if !token.contains('.')
            || !token
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_')
        {
            continue;
        }

        present.push(token.to_string());
    }

    present.sort();
    present.dedup();

    let installed: Vec<String> = ALLOWED_PLUGINS
        .iter()
        .filter(|id| present.iter().any(|p| p == *id))
        .map(|id| id.to_string())
        .collect();

    let missing: Vec<String> = ALLOWED_PLUGINS
        .iter()
        .filter(|id| !installed.iter().any(|p| p == *id))
        .map(|id| id.to_string())
        .collect();

    let unlisted: Vec<String> = present
        .into_iter()
        .filter(|p| !plugin_allowed(p))
        .collect();

    Ok(PluginDiscovery {
        installed,
        missing,
        unlisted,
    })
}

#[tauri::command]
pub fn vol_plugins(vol_path: String) -> Result<PluginDiscovery, String> {
    discover_plugins(&vol_path)
}

/// `vol -q -h` prints `Volatility 3 Framework <version>` on its first line.
/// (`--version` is not a supported flag in 2.28.2.)
pub fn probe(configured: &str) -> Result<VolProbe, String> {
    let engine = resolve_engine(configured)?;
    let out = hidden_command(&engine)
        .args(["-q", "-h"])
        .output()
        .map_err(|e| format!("تعذر تشغيل المحرك: {e}"))?;

    let text = String::from_utf8_lossy(&out.stdout);
    let first = text.lines().next().unwrap_or("").trim().to_string();
    let version = first
        .strip_prefix("Volatility 3 Framework ")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            let tail: String = text.chars().take(180).collect();
            format!("مخرجات غير متوقعة من المحرك: {tail}")
        })?;

    let sha256 = engine_sha256(&engine)?;
    let supported = SUPPORTED_VERSIONS.contains(&version.as_str());
    let warning = (!supported).then(|| {
        format!(
            "نسخة المحرك {version} لم تُختبر مع هذا التطبيق (المختبرة: {}). قد تختلف أسماء الأعمدة أو تتغير المخرجات.",
            SUPPORTED_VERSIONS.join(", ")
        )
    });

    Ok(VolProbe {
        path: engine.label,
        version,
        sha256,
        supported,
        warning,
    })
}

/// Split the JSON stream into rows. Volatility prints one array; older builds
/// may prefix warnings, so fall back to the first decodable value.
pub fn parse_rows(raw: &str) -> Result<Vec<serde_json::Value>, String> {
    let text = raw.trim_start_matches('\u{feff}').trim();
    if text.is_empty() {
        return Ok(Vec::new());
    }
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(text) {
        return Ok(as_rows(v));
    }
    // NDJSON: one JSON object per line, as written with `-r jsonl`.
    let mut lines = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
            lines.extend(as_rows(v));
        }
    }
    if !lines.is_empty() {
        return Ok(lines);
    }
    for (idx, ch) in text.char_indices() {
        if ch == '[' || ch == '{' {
            let mut stream =
                serde_json::Deserializer::from_str(&text[idx..]).into_iter::<serde_json::Value>();
            if let Some(Ok(v)) = stream.next() {
                return Ok(as_rows(v));
            }
        }
    }
    Err("لم يكن مخرج الإضافة JSON صالحاً.".to_string())
}

fn as_rows(v: serde_json::Value) -> Vec<serde_json::Value> {
    match v {
        serde_json::Value::Array(items) => items,
        other => vec![other],
    }
}

pub fn run_plugin(
    engine: &Engine,
    plugin: &str,
    image: &Path,
    opts: &RunOpts,
    control: Option<&ScanControl>,
) -> Result<RunOutput, String> {
    run_plugin_with_args(engine, plugin, image, opts, &[], control)
}

/// Same as [`run_plugin`], with extra CLI arguments appended after the plugin id
/// (used by YARA to pass `--yara-file`).
pub fn run_plugin_with_args(
    engine: &Engine,
    plugin: &str,
    image: &Path,
    opts: &RunOpts,
    extra: &[String],
    control: Option<&ScanControl>,
) -> Result<RunOutput, String> {
    run_plugin_full(engine, plugin, image, opts, extra, None, None, control)
}

/// Same as [`run_plugin_with_args`], executed with `cwd` as the working directory.
/// `windows.dumpfiles.DumpFiles` has no output-directory flag and always writes
/// the dumped files into the process working directory.
pub fn run_plugin_in_dir(
    engine: &Engine,
    plugin: &str,
    image: &Path,
    opts: &RunOpts,
    extra: &[String],
    cwd: Option<&Path>,
    control: Option<&ScanControl>,
) -> Result<RunOutput, String> {
    run_plugin_full(engine, plugin, image, opts, extra, cwd, None, control)
}

/// Same as [`run_plugin_with_args`], calling `sink` with each stderr line while
/// the plugin runs. Volatility reports progress there ("Progress:  64.75"), and
/// a long plugin such as a YARA scan would otherwise be silent until it ends.
pub fn run_plugin_with_progress(
    engine: &Engine,
    plugin: &str,
    image: &Path,
    opts: &RunOpts,
    extra: &[String],
    control: Option<&ScanControl>,
    sink: Option<Box<dyn Fn(&str) + Send>>,
) -> Result<RunOutput, String> {
    run_plugin_full(engine, plugin, image, opts, extra, None, sink, control)
}

#[allow(clippy::too_many_arguments)]
fn run_plugin_full(
    engine: &Engine,
    plugin: &str,
    image: &Path,
    opts: &RunOpts,
    extra: &[String],
    cwd: Option<&Path>,
    sink: Option<Box<dyn Fn(&str) + Send>>,
    control: Option<&ScanControl>,
) -> Result<RunOutput, String> {
    if !plugin_allowed(plugin) {
        return Err(format!("الإضافة غير مسموحة: {plugin}"));
    }
    if !image.is_file() {
        return Err("صورة الذاكرة غير موجودة.".to_string());
    }
    integrity_gate(engine)?;

    let args = command_args(plugin, image, opts, extra);

    let started = Instant::now();
    let raw_file = match opts.raw_out.as_deref() {
        Some(path) => {
            if let Some(dir) = path.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            Some(
                std::fs::File::create(path)
                    .map_err(|e| format!("تعذر إنشاء ملف الخرج الخام {}: {e}", path.display()))?,
            )
        }
        None => None,
    };

    let mut cmd = hidden_command(engine);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    cmd.args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("تعذر تشغيل الإضافة {plugin}: {e}"))?;

    if let Some(control) = control {
        control.set_pid(child.id());
    }

    // Drain both pipes on their own threads so a large stream cannot block.
    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "تعذر قراءة مخرج الإضافة.".to_string())?;
    let mut stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| "تعذر قراءة أخطاء الإضافة.".to_string())?;

    // Parse and persist the stream line by line as it arrives: the full NDJSON
    // goes to disk, while memory holds a bounded head plus capped rows.
    let out_thread = std::thread::spawn(move || {
        use std::io::{BufRead, BufReader, Write};
        let mut reader = BufReader::new(stdout_pipe);
        let mut writer = raw_file.map(std::io::BufWriter::new);
        let mut head = String::new();
        let mut rows: Vec<serde_json::Value> = Vec::new();
        let mut total = 0usize;
        let mut truncated = false;
        let mut line: Vec<u8> = Vec::new();
        loop {
            line.clear();
            match reader.read_until(b'\n', &mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
            if let Some(writer) = writer.as_mut() {
                let _ = writer.write_all(&line);
            }
            if head.len() < RAW_HEAD_LIMIT {
                head.push_str(&String::from_utf8_lossy(&line));
            }
            let text = String::from_utf8_lossy(&line);
            let text = text.trim();
            if text.is_empty() {
                continue;
            }
            let Ok(row) = serde_json::from_str::<serde_json::Value>(text) else {
                continue;
            };
            total += 1;
            if rows.len() < MAX_ROWS {
                rows.push(row);
            } else {
                truncated = true;
            }
        }
        if let Some(mut writer) = writer {
            let _ = writer.flush();
        }
        (head, rows, total, truncated)
    });
    let err_thread = std::thread::spawn(move || {
        use std::io::Read;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        let mut carry = String::new();
        loop {
            match stderr_pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(sink) = sink.as_ref() {
                        carry.push_str(&String::from_utf8_lossy(&chunk[..n]));
                        while let Some(pos) = carry.find(['\r', '\n']) {
                            let line: String = carry.drain(..=pos).collect();
                            let trimmed = line.trim();
                            if !trimmed.is_empty() {
                                sink(trimmed);
                            }
                        }
                    }
                }
                Err(_) => break,
            }
        }
        if let Some(sink) = sink.as_ref() {
            let rest = carry.trim();
            if !rest.is_empty() {
                sink(rest);
            }
        }
        buf
    });

    // Poll instead of `wait()` so the plugin can be stopped at its deadline.
    let mut kill_at = opts
        .timeout_secs
        .filter(|secs| *secs > 0)
        .map(|secs| Instant::now() + std::time::Duration::from_secs(secs));
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if let Some(at) = kill_at {
                    if Instant::now() >= at {
                        timed_out = true;
                        kill_at = None;
                        kill_tree(child.id());
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(e) => return Err(format!("فشل انتظار الإضافة {plugin}: {e}")),
        }
    };
    let duration_ms = started.elapsed().as_millis() as u64;
    let (stdout, rows_json, total_rows, truncated) = out_thread.join().unwrap_or_default();
    let stderr_bytes = err_thread.join().unwrap_or_default();

    if let Some(control) = control {
        control.clear_pid();
        if control.should_stop() {
            return Err(CANCELLED.to_string());
        }
    }

    let stderr = strip_progress(&String::from_utf8_lossy(&stderr_bytes));

    Ok(RunOutput {
        rows: rows_json.len(),
        rows_json,
        total_rows,
        truncated,
        timed_out,
        code: status.code().unwrap_or(-1),
        stderr,
        stdout,
        duration_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configured_symbols_dir_wins_over_the_default() {
        assert_eq!(
            symbols_dir(Some("  D:/sym  ")),
            Some(PathBuf::from("D:/sym"))
        );
        // A blank setting falls back to the per-user folder, never the engine.
        assert_eq!(symbols_dir(Some("   ")), symbols_dir(None));
        if let Some(dir) = symbols_dir(None) {
            assert_eq!(dir.file_name().and_then(|n| n.to_str()), Some("symbols"));
            assert!(!dir.starts_with(repo_engine()));
        }
    }

    #[test]
    fn allowlist_is_enforced() {
        assert!(plugin_allowed("windows.info.Info"));
        assert!(!plugin_allowed("windows.malware.malfind.Malfind --dump"));
        assert!(!plugin_allowed("; rm -rf /"));
    }

    #[test]
    fn the_audited_command_reports_progress() {
        let args = command_args(
            "windows.pslist.PsList",
            &PathBuf::from("D:/case/mem.raw"),
            &RunOpts::default(),
            &[],
        );
        // The shape the audit entry records: output format, image, plugin id.
        assert_eq!(args[0], "-r");
        assert_eq!(args[1], "jsonl");
        assert!(args.contains(&"D:/case/mem.raw".to_string()));
        assert_eq!(args.last().unwrap(), "windows.pslist.PsList");
        // `-q` mutes the meter, so a run that expects progress must not carry it.
        assert!(!args.iter().any(|a| a == "-q"));
    }

    #[test]
    fn progress_meter_is_kept_out_of_the_stored_stderr() {
        let raw = "WARNING  volatility3.framework: no symbol table\rProgress:  64.75\t\tScanning\rProgress: 100.00\t\tScanning\r";
        assert_eq!(
            strip_progress(raw),
            "WARNING  volatility3.framework: no symbol table"
        );
        // A clean run stays silent, exactly as it did under `-q`.
        assert_eq!(strip_progress("\rProgress: 12.00\t\tScanning"), "");
        assert_eq!(strip_progress(" "), "");
    }

    #[test]
    fn parses_array_and_prefixed_output() {
        let rows = parse_rows(r#"[{"Variable":"A","Value":"1"}]"#).unwrap();
        assert_eq!(rows.len(), 1);

        let rows = parse_rows("WARNING: something\n[{\"A\":1},{\"A\":2}]").unwrap();
        assert_eq!(rows.len(), 2);

        let rows = parse_rows(r#"{"A":1}"#).unwrap();
        assert_eq!(rows.len(), 1);

        assert!(parse_rows("").unwrap().is_empty());
    }

    fn repo_engine() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("engine")
    }

    #[test]
    fn bundled_engine_folder_is_recognised() {
        let dir = repo_engine();
        // The bundled engine is git-ignored and built by scripts/fetch-engine.ps1.
        // Skip gracefully in local dev; fail in CI so a missing engine is caught.
        if !dir.join("python").join("python.exe").is_file() {
            if std::env::var_os("CI").is_some() {
                panic!(
                    "bundled engine missing in CI: {} — run scripts/fetch-engine.ps1",
                    dir.display()
                );
            }
            eprintln!(
                "skipped: bundled engine folder not present ({}) — run scripts/fetch-engine.ps1",
                dir.display()
            );
            return;
        }
        let engine = engine_in(&dir).unwrap_or_else(|| {
            panic!(
                "engine folder missing: {} — run scripts/fetch-engine.ps1",
                dir.display()
            )
        });
        assert!(engine.program.ends_with("python.exe"));
        assert_eq!(engine.prefix.len(), 1);
        assert_eq!(engine.label, dir.to_string_lossy());
    }

    #[test]
    fn bundled_engine_reports_version() {
        let engine = match engine_in(&repo_engine()) {
            Some(engine) => engine,
            None => return,
        };
        set_bundled(Some(engine));
        let probe = probe("").expect("المحرك المضمّن لم يستجب لـ vol -q -h");
        assert!(!probe.version.is_empty(), "{}", probe.path);
        // The bundled copy must win over any `vol.exe` on the PATH.
        assert_eq!(probe.path, repo_engine().to_string_lossy());
    }

    fn write_fixture_manifest(dir: &Path) {
        let mut entries = Vec::new();
        for rel in ["a.txt", "sub/b.txt"] {
            let hash = crate::hash::sha256_file(&dir.join(rel), |_, _| {}).unwrap();
            entries.push(format!(
                "{{\"path\":\"{rel}\",\"sha256\":\"{hash}\",\"size\":1}}"
            ));
        }
        let body = format!(
            "{{\"manifest_version\":2,\"files\":[{}]}}",
            entries.join(",")
        );
        std::fs::write(dir.join("manifest.json"), body).unwrap();
    }

    fn fixture(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("a.txt"), "alpha").unwrap();
        std::fs::write(dir.join("sub").join("b.txt"), "beta").unwrap();
        write_fixture_manifest(&dir);
        dir
    }

    #[test]
    fn integrity_detects_modified_missing_and_added_files() {
        let dir = fixture("fs-integrity-fixture");

        let clean = verify_engine(&dir).unwrap();
        assert!(clean.ok, "{}", clean.detail);
        assert_eq!(clean.checked, 2);

        std::fs::write(dir.join("a.txt"), "tampered").unwrap();
        let report = verify_engine(&dir).unwrap();
        assert!(!report.ok);
        assert_eq!(report.modified, vec!["a.txt".to_string()]);
        assert!(report.missing.is_empty() && report.added.is_empty());

        std::fs::write(dir.join("a.txt"), "alpha").unwrap();
        std::fs::remove_file(dir.join("sub").join("b.txt")).unwrap();
        let report = verify_engine(&dir).unwrap();
        assert!(!report.ok);
        assert_eq!(report.missing, vec!["sub/b.txt".to_string()]);

        std::fs::write(dir.join("sub").join("b.txt"), "beta").unwrap();
        std::fs::write(dir.join("c.txt"), "extra").unwrap();
        let report = verify_engine(&dir).unwrap();
        assert!(!report.ok);
        assert_eq!(report.added, vec!["c.txt".to_string()]);
    }

    #[test]
    fn integrity_ignores_bytecode_caches() {
        let dir = fixture("fs-integrity-cache");
        std::fs::create_dir_all(dir.join("__pycache__")).unwrap();
        std::fs::write(
            dir.join("__pycache__").join("a.cpython-312.pyc"),
            "bytecode",
        )
        .unwrap();
        let report = verify_engine(&dir).unwrap();
        assert!(report.ok, "{}", report.detail);
    }

    #[test]
    fn startup_verification_publishes_a_verified_status() {
        let Some(engine) = engine_in(&repo_engine()) else {
            return;
        };
        set_bundled(Some(engine));

        verify_bundled_in_background();
        let deadline = Instant::now() + std::time::Duration::from_secs(60);
        let mut status = integrity_status();
        while status.state == "pending" && Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(50));
            status = integrity_status();
        }

        assert_ne!(
            status.state, "pending",
            "startup verification published nothing"
        );
        assert_eq!(status.state, "verified", "{}", status.detail);
        assert!(
            status.checked > 100,
            "only {} files checked",
            status.checked
        );
    }

    #[test]
    fn gate_fails_closed_without_a_verdict() {
        // A timeout leaves no report; that must refuse, never pass.
        assert!(integrity_verdict(None).is_err());

        let failed = IntegrityReport {
            ok: false,
            detail: "معدّل 1 · مفقود 0 · إضافي 0".to_string(),
            ..Default::default()
        };
        assert!(integrity_verdict(Some(&failed)).is_err());

        let clean = IntegrityReport {
            ok: true,
            checked: 2,
            ..Default::default()
        };
        assert!(integrity_verdict(Some(&clean)).is_ok());
    }

    /// A throwaway engine whose "plugin" is a small Python script, so the
    /// streaming and watchdog paths can be exercised without a memory image.
    fn script_engine(name: &str, body: &str) -> Option<(Engine, PathBuf)> {
        let python = repo_engine().join("python").join("python.exe");
        if !python.is_file() {
            return None;
        }
        let dir =
            std::env::temp_dir().join(format!("fs-script-engine-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("fake.py");
        std::fs::write(&script, body).unwrap();
        std::fs::write(dir.join("image.raw"), b"x").unwrap();
        let engine = Engine {
            program: python,
            prefix: vec![script.to_string_lossy().to_string()],
            label: dir.to_string_lossy().to_string(),
        };
        Some((engine, dir))
    }

    #[test]
    fn plugin_output_streams_every_line_to_disk() {
        let body = "for pid in (1, 2, 3):\n    print('{\"PID\": %d}' % pid)\n";
        let Some((engine, dir)) = script_engine("stream", body) else {
            return;
        };
        let raw = dir.join("raw").join("rows.ndjson");
        let opts = RunOpts {
            raw_out: Some(raw.clone()),
            ..Default::default()
        };

        let out = run_plugin(
            &engine,
            "windows.info.Info",
            &dir.join("image.raw"),
            &opts,
            None,
        )
        .unwrap();
        assert!(!out.timed_out && !out.truncated);
        assert_eq!(out.code, 0);
        assert_eq!(out.total_rows, 3);
        assert_eq!(out.rows_json.len(), 3);
        assert_eq!(out.rows_json[0]["PID"], 1);
        assert_eq!(std::fs::read_to_string(&raw).unwrap().lines().count(), 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn discovery_separates_installed_missing_and_unlisted() {
        let found = discover_plugins("").unwrap();
        assert!(found
            .installed
            .iter()
            .any(|p| p == "windows.pslist.PsList"));
        assert!(found.missing.iter().all(|p| !found.installed.contains(p)));
        assert!(found.unlisted.iter().all(|p| !plugin_allowed(p)));
    }

    #[test]
    fn ndjson_and_pretty_json_both_parse() {
        let rows = parse_rows("{\"PID\": 1}\n{\"PID\": 2}\n").unwrap();
        assert_eq!(rows.len(), 2);
        let pretty = parse_rows("[\n  {\n    \"PID\": 1\n  }\n]").unwrap();
        assert_eq!(pretty.len(), 1);
    }

    #[cfg(windows)]
    #[test]
    fn plugin_is_killed_at_its_deadline() {
        let Some((engine, dir)) = script_engine("timeout", "import time\ntime.sleep(60)\n") else {
            return;
        };
        let opts = RunOpts {
            timeout_secs: Some(1),
            ..Default::default()
        };

        let started = Instant::now();
        let out = run_plugin(
            &engine,
            "windows.info.Info",
            &dir.join("image.raw"),
            &opts,
            None,
        )
        .unwrap();
        assert!(out.timed_out, "the watchdog never fired");
        assert_ne!(out.code, 0);
        assert!(
            started.elapsed().as_secs() < 20,
            "the watchdog took too long"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bundled_engine_matches_its_manifest() {
        let dir = repo_engine();
        if !dir.join("manifest.json").is_file() {
            if std::env::var_os("CI").is_some() {
                panic!("engine manifest missing in CI: {}", dir.display());
            }
            eprintln!("skipped: no engine manifest ({})", dir.display());
            return;
        }
        let report = verify_engine(&dir).unwrap();
        assert!(report.ok, "{}", report.detail);
        assert!(report.checked > 100, "only {} files listed", report.checked);
    }
}
