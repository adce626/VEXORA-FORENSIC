//! Volatility 3 integration.
//!
//! Rules enforced here, not in the UI:
//! * only the allow-listed plugin ids below may be executed;
//! * arguments are always passed as an array (never through a shell);
//! * the image is only ever read (`-f`); output is NDJSON (`-r jsonl`), streamed
//!   to `raw/` while it is parsed, so a huge plugin never has to fit in memory.

use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Returned when the user stopped the scan mid-plugin.
pub const CANCELLED: &str = "cancelled-by-user";

/// Raw stream kept in memory for line citations; the rest goes to `raw_out`.
const RAW_HEAD_LIMIT: usize = 8 * 1024 * 1024;

/// Rows parsed per plugin. Past this the run is marked truncated.
const MAX_ROWS: usize = 100_000;

/// Default quota for the raw NDJSON stream written to disk. The stream is cut
/// cleanly at a line boundary once it would exceed this, while parsing keeps
/// going in memory (up to `MAX_ROWS`).
const MAX_RAW_BYTES: u64 = 256 * 1024 * 1024;

/// Upper bound for stderr kept in memory for diagnostics. Progress callbacks
/// still see every line, but a noisy or hostile plugin cannot exhaust memory.
const MAX_STDERR_BYTES: usize = 64 * 1024;

/// Upper bound for stdout captured from short helper invocations (`-h` probes).
const MAX_CAPTURED_STDOUT_BYTES: usize = 1024 * 1024;

/// Timeout for engine help/probe helpers so a hung launcher cannot block scans.
const HELPER_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Default)]
struct ScanSlot {
    stop: AtomicBool,
    pid: Mutex<Option<u32>>,
}

impl ScanSlot {
    fn should_stop(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    fn set_pid(&self, pid: u32) {
        *self.pid.lock().unwrap_or_else(|e| e.into_inner()) = Some(pid);
    }

    fn clear_pid(&self) {
        *self.pid.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    fn cancel(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let pid = *self.pid.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pid) = pid {
            kill_tree(pid);
        }
    }
}

/// A lease for one running operation (scan, dump, YARA). Each lease owns its
/// own stop flag and child pid, so scans of different cases never interfere.
pub struct ScanLease<'a> {
    registry: &'a ScanControl,
    key: String,
    slot: Arc<ScanSlot>,
}

impl ScanLease<'_> {
    pub fn should_stop(&self) -> bool {
        self.slot.should_stop()
    }

    pub fn cancel(&self) {
        self.slot.cancel();
    }

    fn set_pid(&self, pid: u32) {
        self.slot.set_pid(pid);
    }

    fn clear_pid(&self) {
        self.slot.clear_pid();
    }
}

impl Drop for ScanLease<'_> {
    fn drop(&mut self) {
        let mut active = self
            .registry
            .active
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if active
            .get(&self.key)
            .is_some_and(|slot| Arc::ptr_eq(slot, &self.slot))
        {
            active.remove(&self.key);
        }
    }
}

/// Registry of active operations keyed by operation kind and case id.
/// Starting a second scan for the same case is refused instead of silently
/// resetting the first scan's cancel flag and pid.
#[derive(Default)]
pub struct ScanControl {
    active: Mutex<HashMap<String, Arc<ScanSlot>>>,
}

impl ScanControl {
    pub fn begin(&self, case_id: &str) -> Result<ScanLease<'_>, String> {
        self.begin_kind("scan", case_id)
    }

    pub fn begin_aux(&self, kind: &str, case_id: &str) -> Result<ScanLease<'_>, String> {
        self.begin_kind(kind, case_id)
    }

    fn begin_kind(&self, kind: &str, case_id: &str) -> Result<ScanLease<'_>, String> {
        let key = format!("{kind}:{case_id}");
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        if active.contains_key(&key) {
            return Err(if kind == "scan" {
                "هذه القضية قيد الفحص بالفعل. أوقف الفحص الحالي قبل بدء فحص جديد.".to_string()
            } else {
                format!("العملية ({kind}) قيد التشغيل بالفعل لهذه القضية.")
            });
        }
        let slot = Arc::new(ScanSlot::default());
        active.insert(key.clone(), Arc::clone(&slot));
        Ok(ScanLease {
            registry: self,
            key,
            slot,
        })
    }

    /// Cancels only the operations belonging to one case.
    pub fn cancel_case(&self, case_id: &str) -> usize {
        self.cancel_where(|key| key.ends_with(&format!(":{case_id}")))
    }

    /// Cancels every active operation (used when no case id is supplied).
    pub fn cancel_all(&self) -> usize {
        self.cancel_where(|_| true)
    }

    fn cancel_where(&self, wanted: impl Fn(&str) -> bool) -> usize {
        let slots: Vec<Arc<ScanSlot>> = {
            let active = self.active.lock().unwrap_or_else(|e| e.into_inner());
            active
                .iter()
                .filter(|(key, _)| wanted(key))
                .map(|(_, slot)| Arc::clone(slot))
                .collect()
        };
        for slot in &slots {
            slot.cancel();
        }
        slots.len()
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
    "mac.list_files.List_Files",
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
    /// Byte quota for `raw_out`; defaults to `MAX_RAW_BYTES`.
    pub raw_quota_bytes: Option<u64>,
}

pub struct RunOutput {
    /// Rows kept for parsing; equal to `rows_json.len()`.
    pub rows: usize,
    pub rows_json: Vec<serde_json::Value>,
    /// Rows the plugin produced, which can exceed `rows` when the cap is hit.
    pub total_rows: usize,
    pub truncated: bool,
    /// True when the on-disk raw stream hit the byte quota.
    pub raw_truncated: bool,
    pub timed_out: bool,
    pub code: i32,
    pub stderr: String,
    /// Head of the raw stream (bounded), used for line citations and messages.
    pub stdout: String,
    pub duration_ms: u64,
}

/// Exact execution context recorded with every plugin run (info, scan, dump,
/// YARA) so a report can be reproduced later.
#[derive(Serialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub struct RunProvenance {
    pub argv: Vec<String>,
    pub engine_path: Option<String>,
    pub engine_sha256: Option<String>,
    pub engine_label: Option<String>,
    pub vol_version: Option<String>,
    pub symbols_dir: Option<String>,
    pub offline: bool,
    pub parallelism: Option<String>,
    pub timeout_secs: Option<i64>,
    pub raw_files: Vec<String>,
    pub rows_truncated: bool,
    /// Rows kept for typed parsing when the row cap was hit.
    pub kept_rows: Option<i64>,
    /// True when the raw NDJSON stream hit its disk quota.
    pub raw_truncated: bool,
}

/// Builds the provenance record for one run. `out` is absent when the plugin
/// never produced output (spawn error, timeout before exit, cancellation).
pub fn run_provenance(
    engine: &Engine,
    plugin: &str,
    image: &Path,
    opts: &RunOpts,
    extra: &[String],
    vol_version: Option<&str>,
    out: Option<&RunOutput>,
) -> RunProvenance {
    let target = engine
        .prefix
        .first()
        .map(PathBuf::from)
        .filter(|p| p.is_file())
        .unwrap_or_else(|| engine.program.clone());
    let raw_files = opts
        .raw_out
        .as_ref()
        .filter(|p| p.exists())
        .map(|p| vec![p.to_string_lossy().into_owned()])
        .unwrap_or_default();
    RunProvenance {
        argv: command_args(plugin, image, opts, extra),
        engine_path: Some(target.to_string_lossy().into_owned()),
        engine_sha256: engine_sha256(engine).ok(),
        engine_label: Some(engine.label.clone()),
        vol_version: vol_version.map(str::to_string),
        symbols_dir: symbols_dir(opts.symbols.as_deref()).map(|p| p.to_string_lossy().into_owned()),
        offline: opts.offline,
        parallelism: opts.parallelism.clone(),
        timeout_secs: opts.timeout_secs.map(|t| t as i64),
        raw_files,
        rows_truncated: out.map(|o| o.truncated).unwrap_or(false),
        kept_rows: out.map(|o| o.rows as i64),
        raw_truncated: out.map(|o| o.raw_truncated).unwrap_or(false),
    }
}

/// The `-s` folder for a run: the configured one when set, else the user's own
/// VEXORA app data - never the shipped engine, which must stay byte-identical.
pub fn symbols_dir(configured: Option<&str>) -> Option<PathBuf> {
    if let Some(explicit) = configured.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(explicit));
    }
    symbol_base().map(|base| base.join("VEXORA").join("symbols"))
}

fn symbol_base() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA")
        .or_else(|| std::env::var_os("APPDATA"))
        .map(PathBuf::from)
}

/// The pre-rename location that may still hold downloaded symbol files.
fn legacy_symbols_dir() -> Option<PathBuf> {
    symbol_base().map(|base| base.join("Forensic Studio").join("symbols"))
}

/// Copies symbol files from the legacy folder into the current one without
/// overwriting anything already there. Returns the number of files copied.
pub fn migrate_legacy_symbols_from(legacy: &Path, current: &Path) -> Result<usize, String> {
    if legacy == current || !legacy.is_dir() {
        return Ok(0);
    }
    copy_missing_tree(legacy, current)
}

fn copy_missing_tree(from_dir: &Path, to_dir: &Path) -> Result<usize, String> {
    std::fs::create_dir_all(to_dir)
        .map_err(|e| format!("تعذر إنشاء مجلد الرموز {}: {e}", to_dir.display()))?;
    let mut copied = 0usize;
    let entries = std::fs::read_dir(from_dir)
        .map_err(|e| format!("تعذر قراءة مجلد الرموز القديم {}: {e}", from_dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("تعذر قراءة مجلد الرموز القديم: {e}"))?;
        let kind = entry
            .file_type()
            .map_err(|e| format!("تعذر قراءة نوع ملف الرموز: {e}"))?;
        let from = entry.path();
        let to = to_dir.join(entry.file_name());
        if kind.is_dir() {
            copied += copy_missing_tree(&from, &to)?;
        } else if kind.is_file() && !to.exists() {
            std::fs::copy(&from, &to).map_err(|e| {
                format!(
                    "تعذر ترحيل ملف الرموز {} إلى {}: {e}",
                    from.display(),
                    to.display()
                )
            })?;
            copied += 1;
        }
    }
    Ok(copied)
}

/// One-time startup migration of symbols saved under the old app name.
pub fn migrate_legacy_symbols() -> Result<usize, String> {
    let Some(legacy) = legacy_symbols_dir() else {
        return Ok(0);
    };
    let Some(current) = symbols_dir(None) else {
        return Ok(0);
    };
    migrate_legacy_symbols_from(&legacy, &current)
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
        .split(['\r', '\n'])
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

fn wait_for_exit(child: &mut Child, timeout: Duration) -> Option<ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) if Instant::now() >= deadline => return None,
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(_) => return None,
        }
    }
}

/// Terminates a child and verifies it actually exited. Retries with taskkill
/// (whole process tree) and `Child::kill` (TerminateProcess / SIGKILL), but
/// never blocks forever if the OS refuses to end the process.
fn terminate_child(child: &mut Child) -> Result<ExitStatus, String> {
    let pid = child.id();
    for attempt in 0..3 {
        match attempt {
            0 | 2 => kill_tree(pid),
            _ => {
                let _ = child.kill();
            }
        }
        if let Some(status) = wait_for_exit(child, Duration::from_millis(700)) {
            return Ok(status);
        }
    }
    let _ = child.kill();
    if let Some(status) = wait_for_exit(child, Duration::from_millis(700)) {
        return Ok(status);
    }
    Err(format!(
        "تعذر إيقاف عملية الإضافة (PID {pid}) بعد انتهاء المهلة أو طلب الإلغاء؛ قد تكون ما زالت تعمل."
    ))
}

/// Runs a command while capturing bounded stdout/stderr, enforcing a deadline
/// and observing the scan's stop flag. Terminates the process tree on timeout
/// or cancellation so a hung helper can never block the caller.
pub(crate) struct CapturedRun {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
}

pub(crate) fn run_captured(
    cmd: &mut Command,
    timeout: Duration,
    control: Option<&ScanLease<'_>>,
) -> Result<CapturedRun, String> {
    if control.map(|c| c.should_stop()).unwrap_or(false) {
        return Err(CANCELLED.to_string());
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("تعذر تشغيل العملية: {e}"))?;
    let pid = child.id();
    if let Some(lease) = control {
        lease.set_pid(pid);
    }
    let result = (|| -> Result<CapturedRun, String> {
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "تعذر قراءة مخرجات العملية.".to_string())?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| "تعذر قراءة أخطاء العملية.".to_string())?;
        let read_bounded = |mut reader: Box<dyn std::io::Read + Send>, limit: usize| {
            std::thread::spawn(move || {
                use std::io::Read;
                let mut out: Vec<u8> = Vec::new();
                let mut chunk = [0u8; 8192];
                loop {
                    match reader.read(&mut chunk) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if out.len() < limit {
                                let take = (limit - out.len()).min(n);
                                out.extend_from_slice(&chunk[..take]);
                            }
                        }
                    }
                }
                out
            })
        };
        let out_reader = read_bounded(Box::new(stdout), MAX_CAPTURED_STDOUT_BYTES);
        let err_reader = read_bounded(Box::new(stderr), MAX_STDERR_BYTES);
        let deadline = Instant::now() + timeout;
        let mut timed_out = false;
        let mut stopped = false;
        let status = loop {
            if control.map(|c| c.should_stop()).unwrap_or(false) {
                stopped = true;
                break terminate_child(&mut child)?;
            }
            if Instant::now() >= deadline {
                timed_out = true;
                break terminate_child(&mut child)?;
            }
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => std::thread::sleep(Duration::from_millis(50)),
                Err(e) => {
                    let _ = terminate_child(&mut child);
                    return Err(format!("تعذر متابعة العملية: {e}"));
                }
            }
        };
        let stdout = out_reader.join().unwrap_or_default();
        let stderr = err_reader.join().unwrap_or_default();
        if stopped {
            return Err(CANCELLED.to_string());
        }
        Ok(CapturedRun {
            status,
            stdout,
            stderr,
            timed_out,
        })
    })();
    if let Some(lease) = control {
        lease.clear_pid();
    }
    result
}

fn hidden_command(engine: &Engine) -> Command {
    let mut cmd = Command::new(&engine.program);
    if !engine.prefix.is_empty() {
        // A Python engine: never leave bytecode the signed manifest cannot cover.
        cmd.arg("-B");
    }
    cmd.args(&engine.prefix)
        .env("PYTHONUTF8", "1")
        .env("PYTHONIOENCODING", "utf-8")
        .stdin(Stdio::null());
    hide(&mut cmd);
    cmd
}

/// Public key (hex) pinned in the binary for the bundled engine manifest. The
/// matching private key is a release secret supplied to scripts/fetch-engine.ps1
/// via `-SigningKey` or `VEXORA_ENGINE_SIGNING_KEY`; it is never committed.
pub const ENGINE_MANIFEST_PUBKEY_HEX: &str =
    "b7796567e49376e13008b51561c2693a987c5c807bba6ba5903c6596ef24f98d";
const ENGINE_MANIFEST_DOMAIN: &str = "VEXORA-ENGINE-MANIFEST-V1";

fn engine_manifest_message(aggregate: &str) -> String {
    format!("{ENGINE_MANIFEST_DOMAIN}\n{aggregate}")
}

/// Checks the manifest signature against the pinned key and recomputes the
/// aggregate root from the listed file hashes, so a locally rewritten manifest
/// cannot make tampered files look authentic.
fn read_signed_manifest(
    dir: &Path,
    pubkey_hex: &str,
) -> Result<(String, String, std::collections::BTreeMap<String, String>), String> {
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
            if path.is_empty()
                || path.starts_with('/')
                || path.split('/').any(|part| part == ".." || part.is_empty())
                || path.contains(':')
            {
                return Err(format!("بيان المحرك يذكر مساراً غير آمن: {path}"));
            }
            expected.insert(path.to_string(), hash.to_ascii_lowercase());
        }
    }
    if expected.is_empty() {
        return Err("بيان المحرك لا يذكر أي ملف.".to_string());
    }
    let signature_version = json
        .get("signature_version")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    if signature_version != 1 {
        return Err(
            "بيان المحرك غير موقّع أو إصدار توقيعه غير مدعوم؛ أعد بناء المحرك عبر scripts/fetch-engine.ps1 بمفتاح التوقيع."
                .to_string(),
        );
    }
    let signature = json
        .get("signature")
        .and_then(|v| v.as_str())
        .and_then(|s| hex::decode(s.trim()).ok())
        .filter(|b| b.len() == 64)
        .ok_or_else(|| "توقيع بيان المحرك مفقود أو تالف.".to_string())?;
    let aggregate = json
        .get("engine_sha256")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s.len() == 64)
        .ok_or_else(|| "بيان المحرك لا يذكر بصمة مجمعة صالحة.".to_string())?;
    let lines: Vec<String> = expected
        .iter()
        .map(|(path, hash)| format!("{path}:{hash}"))
        .collect();
    let recomputed = crate::hash::sha256_hex(lines.join("\n").as_bytes());
    if recomputed != aggregate {
        return Err("بصمة بيان المحرك لا تطابق قائمة ملفاته؛ البيان معدّل أو تالف.".to_string());
    }
    let pubkey = hex::decode(pubkey_hex.trim())
        .map_err(|_| "المفتاح المثبت لبيان المحرك غير صالح.".to_string())?;
    let message = engine_manifest_message(&aggregate);
    if !crate::sign::verify(message.as_bytes(), &signature, &pubkey) {
        return Err("توقيع بيان المحرك غير صالح أو لا يطابق المفتاح المثبت في التطبيق.".to_string());
    }
    Ok((recomputed, crate::hash::sha256_hex(&signature), expected))
}

/// SHA-256 used to identify the engine in provenance and the audit trail.
/// For the bundled engine it is the signed manifest's aggregate root over every
/// shipped file (so a changed plugin, Python runtime or library changes it);
/// for an external engine it is the digest of the executable that runs, since
/// such an engine has no signed manifest.
fn engine_sha256(engine: &Engine) -> Result<String, String> {
    if is_bundled(engine) {
        return read_signed_manifest(Path::new(&engine.label), ENGINE_MANIFEST_PUBKEY_HEX)
            .map(|(aggregate, _, _)| aggregate);
    }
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

/// Everything but the manifest itself. Bytecode counts too: Python runs a
/// `.pyc` without comparing it to the source file the manifest vouches for.
fn shipped_file(rel: &str) -> bool {
    rel != "manifest.json"
}

/// Deletes every `__pycache__` under the engine. The caches are derived from
/// the verified sources, are never signed, and are left by older versions of
/// the app; Python simply recompiles without them.
fn remove_bytecode_caches(dir: &Path) -> Result<(), String> {
    // The startup check and a scan may both get here at once.
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    remove_caches_under(dir)
}

fn remove_caches_under(dir: &Path) -> Result<(), String> {
    let failed = |path: &Path, e: std::io::Error| {
        format!(
            "تعذر حذف ملفات Python المؤقتة من مجلد المحرك {}: {e}. \
             شغّل VEXORA مرة واحدة كمسؤول ليحذفها، أو احذف مجلدات __pycache__ من مجلد المحرك يدوياً.",
            path.display()
        )
    };
    for entry in std::fs::read_dir(dir).map_err(|e| failed(dir, e))? {
        let entry = entry.map_err(|e| failed(dir, e))?;
        // `file_type` does not follow links, so nothing outside the engine
        // folder is ever touched.
        if !entry.file_type().map_err(|e| failed(dir, e))?.is_dir() {
            continue;
        }
        let path = entry.path();
        if entry.file_name() == "__pycache__" {
            std::fs::remove_dir_all(&path).map_err(|e| failed(&path, e))?;
        } else {
            remove_caches_under(&path)?;
        }
    }
    Ok(())
}

fn collect_shipped(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries =
        std::fs::read_dir(dir).map_err(|e| format!("تعذر قراءة {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("تعذر قراءة {}: {e}", dir.display()))?;
        let path = entry.path();
        if path.is_dir() {
            collect_shipped(root, &path, out)?;
        } else if shipped_file(&rel_of(root, &path)) {
            out.push(path);
        }
    }
    Ok(())
}

/// Compares the engine folder against its signed `manifest.json`, which is
/// written by `scripts/fetch-engine.ps1` and never by the app: an unsigned or
/// badly signed manifest, a modified plugin, a removed file or an extra file
/// all fail. The pinned key is compiled into the binary (`ENGINE_MANIFEST_PUBKEY_HEX`).
pub fn verify_engine(dir: &Path) -> Result<IntegrityReport, String> {
    verify_engine_with_key(dir, ENGINE_MANIFEST_PUBKEY_HEX)
}

fn verify_engine_with_key(dir: &Path, pubkey_hex: &str) -> Result<IntegrityReport, String> {
    let (_, _, expected) = read_signed_manifest(dir, pubkey_hex)?;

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

/// Latest verification result, updated by the startup thread and by every
/// on-demand gate check.
static INTEGRITY: std::sync::Mutex<Option<IntegrityReport>> = std::sync::Mutex::new(None);

fn integrity() -> Option<IntegrityReport> {
    INTEGRITY.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn publish_integrity(report: IntegrityReport) {
    *INTEGRITY.lock().unwrap_or_else(|e| e.into_inner()) = Some(report);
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
            modified: report.modified,
            missing: report.missing,
            added: report.added,
            detail: report.detail,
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
            publish_integrity(check_integrity(&engine));
        });
    });
}

pub fn verify_bundled_in_background() {
    if bundled().is_some() {
        start_verification();
    }
}

fn check_integrity(engine: &Engine) -> IntegrityReport {
    let dir = Path::new(&engine.label);
    match remove_bytecode_caches(dir).and_then(|()| verify_engine(dir)) {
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

/// The gate's verdict for a verification result. No result is a refusal, not a
/// pass: waiting out the timeout must never let an unverified engine scan.
#[cfg(test)]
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

type StatSnapshot = Vec<(String, u64, u64, u64)>;

struct CachedGate {
    dir: PathBuf,
    signature: String,
    aggregate: String,
    snapshot: StatSnapshot,
    verified_at: Instant,
    report_ok: bool,
}

/// Verified gate result reused only while the directory's file metadata and
/// the manifest signature are unchanged. A full hash pass is forced after
/// `GATE_RECHECK_INTERVAL` so a same-size, same-mtime edit is still caught.
static GATE_CACHE: std::sync::Mutex<Option<CachedGate>> = std::sync::Mutex::new(None);
const GATE_RECHECK_INTERVAL: Duration = Duration::from_secs(60);

fn stat_snapshot(dir: &Path) -> Result<StatSnapshot, String> {
    let mut files = Vec::new();
    collect_shipped(dir, dir, &mut files)?;
    let mut out = Vec::with_capacity(files.len());
    for path in files {
        let rel = rel_of(dir, &path);
        let meta = std::fs::metadata(&path).map_err(|e| format!("تعذر قراءة بيانات {rel}: {e}"))?;
        let modified = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| (d.as_secs(), d.subsec_nanos() as u64))
            .unwrap_or((0, 0));
        out.push((rel, meta.len(), modified.0, modified.1));
    }
    out.sort();
    Ok(out)
}

/// Verifies the bundled engine synchronously before a run. Cheap on repeated
/// calls: the pinned-key signature and file metadata are checked every time,
/// while full file hashing runs when anything changed or every 60 seconds.
fn check_bundled_engine(engine: &Engine) -> Result<(), String> {
    check_engine_dir(Path::new(&engine.label), ENGINE_MANIFEST_PUBKEY_HEX)
}

fn check_engine_dir(dir: &Path, pubkey_hex: &str) -> Result<(), String> {
    let publish = |report: IntegrityReport| {
        if bundled().is_some_and(|b| Path::new(&b.label) == dir) {
            publish_integrity(report);
        }
    };
    let (aggregate, signature, _) =
        read_signed_manifest(dir, pubkey_hex).map_err(|e| format!("تم إيقاف الفحص: {e}"))?;
    remove_bytecode_caches(dir).map_err(|e| format!("تم إيقاف الفحص: {e}"))?;
    let snapshot = stat_snapshot(dir).map_err(|e| format!("تم إيقاف الفحص: {e}"))?;
    let mut guard = GATE_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(cache) = guard.as_ref() {
        if cache.dir == dir
            && cache.signature == signature
            && cache.aggregate == aggregate
            && cache.snapshot == snapshot
            && cache.report_ok
            && cache.verified_at.elapsed() < GATE_RECHECK_INTERVAL
        {
            return Ok(());
        }
    }
    let report = match verify_engine_with_key(dir, pubkey_hex) {
        Ok(report) => report,
        Err(e) => {
            publish(IntegrityReport {
                ok: false,
                detail: e.clone(),
                ..Default::default()
            });
            return Err(format!("تم إيقاف الفحص: {e}"));
        }
    };
    let after = stat_snapshot(dir).map_err(|e| format!("تم إيقاف الفحص: {e}"))?;
    if after != snapshot {
        let msg = "تغيّر مجلد المحرك أثناء التحقق منه.".to_string();
        publish(IntegrityReport {
            ok: false,
            detail: msg.clone(),
            ..Default::default()
        });
        return Err(format!("تم إيقاف الفحص: {msg}"));
    }
    let ok = report.ok;
    let detail = report.detail.clone();
    *guard = Some(CachedGate {
        dir: dir.to_path_buf(),
        signature,
        aggregate,
        snapshot,
        verified_at: Instant::now(),
        report_ok: ok,
    });
    publish(report);
    if !ok {
        return Err(format!(
            "تم إيقاف الفحص: ملفات المحرك المضمّن لا تطابق البيان ({detail}). أعد بناء المحرك عبر scripts/fetch-engine.ps1."
        ));
    }
    Ok(())
}

/// A tampered bundled engine must not run: its plugins decide what the report
/// says about an image, so a changed file is treated as a broken install.
/// The check runs before every plugin run, not only once at startup.
fn integrity_gate(engine: &Engine) -> Result<(), String> {
    if !is_bundled(engine) {
        return Ok(());
    }
    check_bundled_engine(engine)
}

/// Runs the same signed-manifest gate for helper processes that execute on
/// the bundled engine (for example file-system YARA scanning).
pub(crate) fn check_engine_integrity(engine: &Engine) -> Result<(), String> {
    integrity_gate(engine)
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

/// Runs a short engine helper, behind the same gate as a scan, with bounded output and a hard timeout, killing
/// its process tree if it hangs.
fn capture_helper(
    engine: &Engine,
    args: &[&str],
    timeout: Duration,
) -> Result<CapturedRun, String> {
    integrity_gate(engine)?;
    let mut cmd = hidden_command(engine);
    cmd.args(args);
    let out = run_captured(&mut cmd, timeout, None)?;
    if out.timed_out {
        return Err(format!(
            "انتهت مهلة تشغيل المحرك بعد {} ثانية وأُوقفت العملية.",
            timeout.as_secs()
        ));
    }
    Ok(out)
}

/// `vol -vv -h` merges stdout/stderr so plugin import failures (for example a
/// missing YARA module) can be shown to the analyst.
pub fn verbose_help(configured: &str) -> Result<String, String> {
    let engine = resolve_engine(configured)?;
    verbose_help_engine(&engine, HELPER_TIMEOUT)
}

fn verbose_help_engine(engine: &Engine, timeout: Duration) -> Result<String, String> {
    let out = capture_helper(engine, &["-vv", "-h"], timeout)?;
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

    let unlisted: Vec<String> = present.into_iter().filter(|p| !plugin_allowed(p)).collect();

    Ok(PluginDiscovery {
        installed,
        missing,
        unlisted,
    })
}

#[tauri::command]
pub async fn vol_plugins(vol_path: String) -> Result<PluginDiscovery, String> {
    tauri::async_runtime::spawn_blocking(move || vol_plugins_blocking(vol_path))
        .await
        .map_err(|e| format!("فشل قراءة إضافات المحرك: {e}"))?
}

fn vol_plugins_blocking(vol_path: String) -> Result<PluginDiscovery, String> {
    discover_plugins(&vol_path)
}

/// `vol -q -h` prints `Volatility 3 Framework <version>` on its first line.
/// (`--version` is not a supported flag in 2.28.2.)
pub fn probe(configured: &str) -> Result<VolProbe, String> {
    let engine = resolve_engine(configured)?;
    probe_engine(&engine, HELPER_TIMEOUT)
}

fn probe_engine(engine: &Engine, timeout: Duration) -> Result<VolProbe, String> {
    let out = capture_helper(engine, &["-q", "-h"], timeout)?;

    let text = String::from_utf8_lossy(&out.stdout);
    let first = text.lines().next().unwrap_or("").trim().to_string();
    let version = first
        .strip_prefix("Volatility 3 Framework ")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let detail = if text.trim().is_empty() {
                stderr.trim()
            } else {
                text.trim()
            };
            let tail: String = detail.chars().take(180).collect();
            format!("مخرجات غير متوقعة من المحرك: {tail}")
        })?;

    let sha256 = engine_sha256(engine)?;
    let supported = SUPPORTED_VERSIONS.contains(&version.as_str());
    let mut warnings = Vec::new();
    if !supported {
        warnings.push(format!(
            "نسخة المحرك {version} لم تُختبر مع هذا التطبيق (المختبرة: {}). قد تختلف أسماء الأعمدة أو تتغير المخرجات.",
            SUPPORTED_VERSIONS.join(", ")
        ));
    }
    if !is_bundled(engine) {
        warnings.push(
            "تحذير: هذا محرك خارجي غير موثّق؛ لا يتحقق التطبيق من ملفاته مقابل بيان موقّع، وبصمة التشغيل تغطي الملف التنفيذي فقط. لا تستخدمه إلا إذا كنت تثق بمصدره."
                .to_string(),
        );
    }
    let warning = (!warnings.is_empty()).then(|| warnings.join(" "));

    Ok(VolProbe {
        path: engine.label.clone(),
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
    control: Option<&ScanLease<'_>>,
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
    control: Option<&ScanLease<'_>>,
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
    control: Option<&ScanLease<'_>>,
) -> Result<RunOutput, String> {
    run_plugin_full(engine, plugin, image, opts, extra, cwd, None, control)
}

/// Same as [`run_plugin_with_args`], calling `sink` with each stderr line while
/// the plugin runs. Volatility reports progress there ("Progress:  64.75"), and
/// a long plugin such as a YARA scan would otherwise be silent until it ends.
/// Streaming callback used by the progress reporters.
type LineSink = Option<Box<dyn Fn(&str) + Send>>;

pub fn run_plugin_with_progress(
    engine: &Engine,
    plugin: &str,
    image: &Path,
    opts: &RunOpts,
    extra: &[String],
    control: Option<&ScanLease<'_>>,
    sink: LineSink,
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
    sink: LineSink,
    control: Option<&ScanLease<'_>>,
) -> Result<RunOutput, String> {
    if !plugin_allowed(plugin) {
        return Err(format!("الإضافة غير مسموحة: {plugin}"));
    }
    if !image.is_file() {
        return Err("صورة الذاكرة غير موجودة.".to_string());
    }
    integrity_gate(engine)?;

    // A stop requested before spawn must not start a process that then runs to
    // completion (or race with the spawn below).
    if let Some(control) = control {
        if control.should_stop() {
            return Err(CANCELLED.to_string());
        }
    }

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

    let result = (|| -> Result<RunOutput, String> {
        // Close the race where Stop arrived between the pre-spawn check and
        // registering the child pid: kill the freshly spawned process now.
        if let Some(control) = control {
            if control.should_stop() {
                return match terminate_child(&mut child) {
                    Ok(_) => Err(CANCELLED.to_string()),
                    Err(message) => Err(message),
                };
            }
        }

        // Drain both pipes on their own threads so a large stream cannot block.
        let Some(stdout_pipe) = child.stdout.take() else {
            let _ = terminate_child(&mut child);
            return Err("تعذر قراءة مخرج الإضافة.".to_string());
        };
        let Some(mut stderr_pipe) = child.stderr.take() else {
            let _ = terminate_child(&mut child);
            return Err("تعذر قراءة أخطاء الإضافة.".to_string());
        };

        // Parse and persist the stream line by line as it arrives: the NDJSON
        // goes to disk up to the byte quota, while memory holds a bounded head
        // plus capped rows. Hitting the quota never stops parsing.
        let raw_quota = opts.raw_quota_bytes.unwrap_or(MAX_RAW_BYTES);
        let out_thread = std::thread::spawn(move || {
            use std::io::{BufRead, BufReader, Write};
            let mut reader = BufReader::new(stdout_pipe);
            let mut writer = raw_file.map(std::io::BufWriter::new);
            let mut raw_written: u64 = 0;
            let mut raw_truncated = false;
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
                    if !raw_truncated {
                        let next = raw_written.saturating_add(line.len() as u64);
                        if next <= raw_quota {
                            let _ = writer.write_all(&line);
                            raw_written = next;
                        } else {
                            let _ = writer.flush();
                            raw_truncated = true;
                        }
                    }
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
            (head, rows, total, truncated, raw_truncated)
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
                        if buf.len() < MAX_STDERR_BYTES {
                            let take = (MAX_STDERR_BYTES - buf.len()).min(n);
                            buf.extend_from_slice(&chunk[..take]);
                        }
                        if let Some(sink) = sink.as_ref() {
                            carry.push_str(&String::from_utf8_lossy(&chunk[..n]));
                            while let Some(pos) = carry.find(['\r', '\n']) {
                                let line: String = carry.drain(..=pos).collect();
                                let trimmed = line.trim();
                                if !trimmed.is_empty() {
                                    sink(trimmed);
                                }
                            }
                            if carry.len() > MAX_STDERR_BYTES {
                                carry.clear();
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

        // Poll instead of `wait()` so stop and timeout are noticed inside a
        // plugin, not only between plugins.
        let kill_at = opts
            .timeout_secs
            .filter(|secs| *secs > 0)
            .map(|secs| Instant::now() + Duration::from_secs(secs));
        let mut timed_out = false;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    let stop_requested = control.map(|c| c.should_stop()).unwrap_or(false);
                    let deadline_hit = kill_at.map(|at| Instant::now() >= at).unwrap_or(false);
                    if stop_requested || deadline_hit {
                        if !stop_requested {
                            timed_out = true;
                        }
                        break terminate_child(&mut child)?;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(e) => {
                    let _ = terminate_child(&mut child);
                    return Err(format!("فشل انتظار الإضافة {plugin}: {e}"));
                }
            }
        };
        let duration_ms = started.elapsed().as_millis() as u64;
        let (stdout, rows_json, total_rows, truncated, raw_truncated) =
            out_thread.join().unwrap_or_default();
        let stderr_bytes = err_thread.join().unwrap_or_default();

        if control.map(|c| c.should_stop()).unwrap_or(false) {
            return Err(CANCELLED.to_string());
        }

        let stderr = strip_progress(&String::from_utf8_lossy(&stderr_bytes));

        Ok(RunOutput {
            rows: rows_json.len(),
            rows_json,
            total_rows,
            truncated,
            raw_truncated,
            timed_out,
            code: status.code().unwrap_or(-1),
            stderr,
            stdout,
            duration_ms,
        })
    })();

    if let Some(control) = control {
        control.clear_pid();
    }
    result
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
            assert!(dir.components().any(|c| c.as_os_str() == "VEXORA"));
            assert!(!dir.starts_with(repo_engine()));
        }
    }

    #[test]
    fn legacy_symbols_are_copied_without_overwriting_new_ones() {
        let root = tempfile::tempdir().unwrap();
        let legacy = root.path().join("Forensic Studio").join("symbols");
        let current = root.path().join("VEXORA").join("symbols");
        let nested = legacy.join("windows").join("ntkrnlmp.pdb");
        std::fs::create_dir_all(&nested).unwrap();
        let old_file = nested.join("abc-1.json.xz");
        std::fs::write(&old_file, b"symbols").unwrap();
        let extra = legacy.join("windows").join("extra.json.xz");
        std::fs::write(&extra, b"extra").unwrap();

        assert_eq!(migrate_legacy_symbols_from(&legacy, &current).unwrap(), 2);
        assert_eq!(
            std::fs::read(
                current
                    .join("windows")
                    .join("ntkrnlmp.pdb")
                    .join("abc-1.json.xz")
            )
            .unwrap(),
            b"symbols"
        );
        assert_eq!(
            std::fs::read(current.join("windows").join("extra.json.xz")).unwrap(),
            b"extra"
        );
        assert_eq!(migrate_legacy_symbols_from(&legacy, &current).unwrap(), 0);

        // A newer cached file under VEXORA wins over the legacy copy.
        std::fs::write(&old_file, b"legacy-changed").unwrap();
        assert_eq!(migrate_legacy_symbols_from(&legacy, &current).unwrap(), 0);
        assert_eq!(
            std::fs::read(
                current
                    .join("windows")
                    .join("ntkrnlmp.pdb")
                    .join("abc-1.json.xz")
            )
            .unwrap(),
            b"symbols"
        );

        let later = legacy.join("windows").join("later.json.xz");
        std::fs::write(&later, b"later").unwrap();
        assert_eq!(migrate_legacy_symbols_from(&legacy, &current).unwrap(), 1);
        assert_eq!(
            std::fs::read(current.join("windows").join("later.json.xz")).unwrap(),
            b"later"
        );
    }

    #[test]
    fn missing_legacy_symbols_do_not_create_a_folder() {
        let root = tempfile::tempdir().unwrap();
        let legacy = root.path().join("missing");
        let current = root.path().join("VEXORA").join("symbols");
        assert_eq!(migrate_legacy_symbols_from(&legacy, &current).unwrap(), 0);
        assert!(!current.exists());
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

    fn test_key() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[7u8; 32])
    }

    fn test_pubkey_hex() -> String {
        use ed25519_dalek::SigningKey;
        let key: SigningKey = test_key();
        hex::encode(key.verifying_key().to_bytes())
    }

    fn verify_fixture(dir: &Path) -> Result<IntegrityReport, String> {
        verify_engine_with_key(dir, &test_pubkey_hex())
    }

    fn write_fixture_manifest(dir: &Path) {
        use ed25519_dalek::Signer;
        let mut entries = Vec::new();
        let mut lines = Vec::new();
        for rel in ["a.txt", "sub/b.txt"] {
            let hash = crate::hash::sha256_file(&dir.join(rel), |_, _| {}).unwrap();
            lines.push(format!("{rel}:{hash}"));
            entries.push(format!(
                "{{\"path\":\"{rel}\",\"sha256\":\"{hash}\",\"size\":1}}"
            ));
        }
        let aggregate = crate::hash::sha256_hex(lines.join("\n").as_bytes());
        let message = engine_manifest_message(&aggregate);
        let signature = test_key().sign(message.as_bytes());
        let body = format!(
            "{{\"manifest_version\":2,\"engine_sha256\":\"{aggregate}\",\"signature_version\":1,\"signature\":\"{}\",\"files\":[{}]}}",
            hex::encode(signature.to_bytes()),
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

        let clean = verify_fixture(&dir).unwrap();
        assert!(clean.ok, "{}", clean.detail);
        assert_eq!(clean.checked, 2);

        std::fs::write(dir.join("a.txt"), "tampered").unwrap();
        let report = verify_fixture(&dir).unwrap();
        assert!(!report.ok);
        assert_eq!(report.modified, vec!["a.txt".to_string()]);
        assert!(report.missing.is_empty() && report.added.is_empty());

        std::fs::write(dir.join("a.txt"), "alpha").unwrap();
        std::fs::remove_file(dir.join("sub").join("b.txt")).unwrap();
        let report = verify_fixture(&dir).unwrap();
        assert!(!report.ok);
        assert_eq!(report.missing, vec!["sub/b.txt".to_string()]);

        std::fs::write(dir.join("sub").join("b.txt"), "beta").unwrap();
        std::fs::write(dir.join("c.txt"), "extra").unwrap();
        let report = verify_fixture(&dir).unwrap();
        assert!(!report.ok);
        assert_eq!(report.added, vec!["c.txt".to_string()]);
    }

    /// Python runs a cached `.pyc` in place of the source the manifest covers,
    /// so bytecode is never "just a cache" to the verifier.
    #[test]
    fn integrity_reports_bytecode_as_added() {
        let dir = fixture("fs-integrity-cache");
        std::fs::create_dir_all(dir.join("__pycache__")).unwrap();
        std::fs::write(dir.join("__pycache__").join("a.cpython-312.pyc"), "x").unwrap();
        std::fs::write(dir.join("sub").join("mod.pyc"), "x").unwrap();
        let mut report = verify_fixture(&dir).unwrap();
        assert!(!report.ok);
        report.added.sort();
        assert_eq!(
            report.added,
            vec![
                "__pycache__/a.cpython-312.pyc".to_string(),
                "sub/mod.pyc".to_string()
            ]
        );
    }

    /// A standard user cannot delete what an elevated older version left in a
    /// read-only install, so the refusal has to say what does clear it.
    #[cfg(windows)]
    #[test]
    fn a_cache_that_cannot_be_deleted_is_refused_with_the_way_out() {
        let dir = fixture("fs-integrity-locked-cache");
        let cache = dir.join("sub").join("__pycache__");
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::write(cache.join("b.cpython-312.pyc"), "left behind").unwrap();
        let icacls = |path: &Path, args: &[&str]| {
            let out = Command::new("icacls").arg(path).args(args).output();
            assert!(out.unwrap().status.success());
        };
        // Everyone (S-1-1-0) loses delete and delete-child, as under Program Files.
        icacls(&dir.join("sub"), &["/deny", "*S-1-1-0:(OI)(CI)(DE,DC)"]);

        let refused = check_engine_dir(&dir, &test_pubkey_hex());

        icacls(&dir.join("sub"), &["/remove:d", "*S-1-1-0"]);
        let message = refused.unwrap_err();
        assert!(message.contains("__pycache__"), "{message}");
        assert!(message.contains("كمسؤول"), "{message}");
        check_engine_dir(&dir, &test_pubkey_hex()).unwrap();
        assert!(!cache.exists());
    }

    #[test]
    fn gate_removes_planted_bytecode_caches_before_every_run() {
        let dir = fixture("fs-integrity-gate-cache");
        let key = test_pubkey_hex();
        check_engine_dir(&dir, &key).unwrap();
        let cache = dir.join("sub").join("__pycache__");
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::write(cache.join("b.cpython-312.pyc"), "planted").unwrap();

        check_engine_dir(&dir, &key).unwrap();

        assert!(!cache.exists());
    }

    #[test]
    fn gate_refuses_sourceless_bytecode() {
        let dir = fixture("fs-integrity-gate-pyc");
        let key = test_pubkey_hex();
        check_engine_dir(&dir, &key).unwrap();
        std::fs::write(dir.join("sub").join("mod.pyc"), "planted").unwrap();
        assert!(check_engine_dir(&dir, &key).is_err());
    }

    #[test]
    fn engine_runs_write_no_bytecode() {
        let Some((engine, dir)) = script_engine("no-bytecode", "") else {
            return;
        };
        // A developer machine may set this globally and hide a regression.
        std::env::remove_var("PYTHONDONTWRITEBYTECODE");
        std::fs::write(dir.join("helper.py"), "print('{\"A\": 1}')\n").unwrap();
        // The embeddable Python ignores the script folder, so name it.
        std::fs::write(
            dir.join("fake.py"),
            format!(
                "import sys\nsys.path.insert(0, r'{}')\nimport helper\n",
                dir.display()
            ),
        )
        .unwrap();
        let out = run_plugin(
            &engine,
            "windows.pslist.PsList",
            &dir.join("image.raw"),
            &RunOpts::default(),
            None,
        )
        .unwrap();
        assert_eq!(out.rows, 1, "{}", out.stderr);
        assert!(!dir.join("__pycache__").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unsigned_or_rewritten_manifests_are_rejected() {
        let dir = fixture("fs-integrity-unsigned");
        let clean = verify_fixture(&dir).unwrap();
        assert!(clean.ok);

        // Remove the signature field entirely: an unsigned manifest must fail.
        let text = std::fs::read_to_string(dir.join("manifest.json")).unwrap();
        let json: serde_json::Value = serde_json::from_str(&text).unwrap();
        let mut unsigned = json.clone();
        unsigned.as_object_mut().unwrap().remove("signature");
        std::fs::write(dir.join("manifest.json"), unsigned.to_string()).unwrap();
        let err = verify_fixture(&dir).unwrap_err();
        assert!(err.contains("غير موقّع") || err.contains("مفقود"), "{err}");

        // Rewrite a file hash and the aggregate without the private key: the
        // recomputed aggregate no longer matches the signed one.
        std::fs::write(dir.join("a.txt"), "evil").unwrap();
        let mut rewritten = json;
        let new_hash = crate::hash::sha256_file(&dir.join("a.txt"), |_, _| {}).unwrap();
        rewritten["files"][0]["sha256"] = serde_json::Value::String(new_hash);
        std::fs::write(dir.join("manifest.json"), rewritten.to_string()).unwrap();
        let err = verify_fixture(&dir).unwrap_err();
        assert!(err.contains("لا تطابق") || err.contains("توقيع"), "{err}");
    }

    #[test]
    fn gate_rechecks_after_a_verified_run_and_detects_tampering() {
        let dir = fixture("fs-integrity-gate-recheck");
        let key = test_pubkey_hex();
        check_engine_dir(&dir, &key).unwrap();
        // Unchanged directory is served from the metadata cache.
        check_engine_dir(&dir, &key).unwrap();
        // Tampering after the first check must fail before the next run.
        std::fs::write(dir.join("a.txt"), "tampered").unwrap();
        let err = check_engine_dir(&dir, &key).unwrap_err();
        assert!(err.contains("لا تطابق"), "{err}");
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
        assert!(!out.timed_out && !out.truncated && !out.raw_truncated);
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
        assert!(found.installed.iter().any(|p| p == "windows.pslist.PsList"));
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

    #[test]
    fn scan_registry_isolates_cases_and_refuses_duplicate_scans() {
        let control = ScanControl::default();
        let a = control.begin("case-a").unwrap();
        assert!(control.begin("case-a").is_err());
        let b = control.begin("case-b").unwrap();
        let aux = control.begin_aux("dump", "case-a").unwrap();

        assert_eq!(control.cancel_case("case-a"), 2);
        assert!(a.should_stop() && aux.should_stop());
        assert!(!b.should_stop());

        drop(a);
        let a2 = control.begin("case-a").unwrap();
        assert!(!a2.should_stop());
        assert_eq!(control.cancel_all(), 3);
        assert!(a2.should_stop() && b.should_stop() && aux.should_stop());
    }

    #[test]
    fn stop_before_spawn_returns_cancelled_without_waiting() {
        let Some((engine, dir)) = script_engine("stop-before", "import time\ntime.sleep(5)\n")
        else {
            return;
        };
        let control = ScanControl::default();
        let lease = control.begin("case-before").unwrap();
        lease.cancel();
        let started = Instant::now();
        let result = run_plugin(
            &engine,
            "windows.info.Info",
            &dir.join("image.raw"),
            &RunOpts::default(),
            Some(&lease),
        );
        assert_eq!(result.err(), Some(CANCELLED.to_string()));
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "a stopped scan still spawned and waited for the plugin"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stop_while_running_kills_plugin_and_returns_cancelled() {
        let marker = std::env::temp_dir()
            .join(format!(
                "fs-script-engine-{}-stop-running",
                std::process::id()
            ))
            .join("started");
        let marker_str = marker.to_string_lossy().replace('\\', "/");
        let body = format!(
            "import pathlib, time\npathlib.Path({marker_str:?}).write_text('1')\ntime.sleep(60)\n"
        );
        let Some((engine, dir)) = script_engine("stop-running", &body) else {
            return;
        };
        let control = ScanControl::default();
        let lease = control.begin("case-running").unwrap();
        let started = Instant::now();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let deadline = Instant::now() + Duration::from_secs(5);
                while !marker.exists() && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(20));
                }
                control.cancel_case("case-running");
            });
            let result = run_plugin(
                &engine,
                "windows.info.Info",
                &dir.join("image.raw"),
                &RunOpts::default(),
                Some(&lease),
            );
            assert!(marker.exists(), "the plugin never started");
            assert_eq!(result.err(), Some(CANCELLED.to_string()));
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "stopping a running plugin took too long"
            );
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stderr_is_capped_in_memory() {
        let body = format!(
            "import sys\nsys.stderr.write('x' * {})\nsys.stderr.flush()\n",
            MAX_STDERR_BYTES * 3
        );
        let Some((engine, dir)) = script_engine("stderr-cap", &body) else {
            return;
        };
        let out = run_plugin(
            &engine,
            "windows.info.Info",
            &dir.join("image.raw"),
            &RunOpts::default(),
            None,
        )
        .unwrap();
        assert_eq!(out.code, 0);
        assert!(
            out.stderr.len() <= MAX_STDERR_BYTES,
            "stderr kept {} bytes",
            out.stderr.len()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn captured_run_times_out_and_terminates_helper() {
        let Some((engine, dir)) = script_engine("capture-timeout", "import time\ntime.sleep(10)\n")
        else {
            return;
        };
        let started = Instant::now();
        let mut cmd = hidden_command(&engine);
        let out = run_captured(&mut cmd, Duration::from_secs(1), None).unwrap();
        assert!(out.timed_out);
        assert!(started.elapsed() < Duration::from_secs(5));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn raw_stream_stops_at_quota_but_parsing_continues() {
        let body = "for pid in range(10):\n    print('{\"PID\": %d, \"Pad\": \"%s\"}' % (pid, 'x' * 30))\n";
        let Some((engine, dir)) = script_engine("raw-quota", body) else {
            return;
        };
        let raw = dir.join("raw").join("rows.ndjson");
        let opts = RunOpts {
            raw_out: Some(raw.clone()),
            raw_quota_bytes: Some(120),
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
        assert!(out.raw_truncated, "raw quota was not reported");
        assert!(!out.truncated, "row parsing should not be truncated");
        assert_eq!(out.total_rows, 10);
        assert_eq!(out.rows_json.len(), 10);
        let written = std::fs::read_to_string(&raw).unwrap();
        assert!(
            written.len() <= 120,
            "raw file kept {} bytes",
            written.len()
        );
        assert!(written.lines().count() < 10);
        assert!(written
            .lines()
            .all(|line| serde_json::from_str::<serde_json::Value>(line).is_ok()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn captured_stdout_is_bounded() {
        let body = format!(
            "import sys\nsys.stdout.write('x' * {})\nsys.stdout.flush()\n",
            MAX_CAPTURED_STDOUT_BYTES * 2
        );
        let Some((engine, dir)) = script_engine("stdout-cap", &body) else {
            return;
        };
        let mut cmd = hidden_command(&engine);
        let out = run_captured(&mut cmd, Duration::from_secs(10), None).unwrap();
        assert!(!out.timed_out);
        assert!(out.stdout.len() <= MAX_CAPTURED_STDOUT_BYTES);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn probe_and_help_helpers_time_out_with_a_clear_reason() {
        let Some((engine, dir)) = script_engine("helper-timeout", "import time\ntime.sleep(30)\n")
        else {
            return;
        };
        let started = Instant::now();
        let probe_err = probe_engine(&engine, Duration::from_secs(1)).err().unwrap();
        assert!(probe_err.contains("مهلة"), "{probe_err}");
        let help_err = verbose_help_engine(&engine, Duration::from_secs(1))
            .err()
            .unwrap();
        assert!(help_err.contains("مهلة"), "{help_err}");
        assert!(
            started.elapsed() < Duration::from_secs(8),
            "helper timeout did not kill the process"
        );
        let _ = std::fs::remove_dir_all(&dir);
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
        // As the gate does; an engine built or run elsewhere may carry caches.
        remove_bytecode_caches(&dir).unwrap();
        let report = verify_engine(&dir).unwrap();
        assert!(report.ok, "{}", report.detail);
        assert!(report.checked > 100, "only {} files listed", report.checked);
    }
}
