//! SQLite storage: one local database, one row per case, plugin run and audit entry.

use crate::persistence::PersistenceFinding;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// One `evtx_events` row as read for the timeline: utc, provider, event id, pid,
/// process and verdict.
type EvtxEventRow = (String, String, String, Option<i64>, Option<String>, String);

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct CaseRecord {
    pub id: String,
    pub image_path: String,
    pub image_name: String,
    pub image_size: u64,
    pub sha256: String,
    pub created_utc: String,
    pub analyst: String,
    pub case_dir: String,
    pub status: String,
    pub vol_version: Option<String>,
    pub os_name: Option<String>,
    pub os_family: Option<String>,
    /// Acquisition metadata (chain of custody for the image).
    pub acquired_utc: Option<String>,
    pub acquisition_tool: Option<String>,
    pub image_format: Option<String>,
    /// Set when the case is sealed; every mutating command refuses to run
    /// while it is present.
    pub sealed_utc: Option<String>,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct CaseListItem {
    pub id: String,
    pub image_name: String,
    pub image_size: u64,
    pub sha256: String,
    pub created_utc: String,
    pub status: String,
    pub os_name: Option<String>,
    pub os_family: Option<String>,
    pub score: Option<i64>,
    pub level: Option<String>,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct InfoRow {
    pub key: String,
    pub value: String,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct PluginRunRow {
    pub id: i64,
    pub plugin: String,
    pub started_utc: String,
    pub finished_utc: Option<String>,
    pub exit_code: Option<i64>,
    pub rows: Option<i64>,
    pub duration_ms: Option<i64>,
    pub ok: bool,
    /// True only when a typed parser produced rows for this plugin. Raw-only
    /// runs stay false so questions never read silence as a clean result.
    pub analyzed: bool,
    pub error: Option<String>,
    /// Exact engine command line, including engine prefix arguments.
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
    /// Rows kept for typed parsing; rows holds the total produced.
    pub kept_rows: Option<i64>,
    /// True when the raw NDJSON stream hit its disk quota.
    pub raw_truncated: bool,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ProcRow {
    pub pid: i64,
    pub ppid: i64,
    pub name: String,
    pub path: Option<String>,
    pub cmd: Option<String>,
    pub created_utc: Option<String>,
    pub exited_utc: Option<String>,
    pub depth: i64,
    pub source_plugin: Option<String>,
    pub source_line: Option<i64>,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct NetRow {
    pub owner: String,
    pub pid: i64,
    pub proto: String,
    pub local_addr: String,
    pub local_port: i64,
    pub foreign_addr: String,
    pub foreign_port: i64,
    pub state: String,
    pub created_utc: Option<String>,
    pub source_plugin: Option<String>,
    pub source_line: Option<i64>,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct TimelineRow {
    pub utc: String,
    pub kind: String,
    pub label: String,
    pub source: String,
    pub tone: String,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct MemRow {
    pub pid: i64,
    pub process: String,
    pub protection: String,
    pub start_vpn: String,
    pub end_vpn: String,
    /// The region begins with `MZ`, the header of a Windows executable.
    pub starts_mz: bool,
    /// The first bytes were looked at. False on rows stored before that check
    /// existed, where `starts_mz` says nothing yet.
    pub header_read: bool,
    pub source_plugin: Option<String>,
    pub source_line: Option<i64>,
}

/// One persisted YARA hit: rule, where it hit, and which rules file produced it.
/// Persisted so a scan stays citable in the report after the panel is closed.
#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct YaraMatchRow {
    pub rule: String,
    pub component: Option<String>,
    pub target: Option<String>,
    pub pid: Option<i64>,
    pub offset: Option<String>,
    pub value: Option<String>,
    pub plugin: String,
    pub rules_path: String,
    pub rules_sha256: String,
    pub scanned_utc: String,
}

/// One file extracted from memory, with the SHA-256 computed from the extracted bytes.
#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct FileHashRow {
    pub name: String,
    pub path: String,
    pub size: i64,
    pub sha256: String,
    pub dumped_utc: String,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct PersistenceRow {
    pub os: String,
    pub kind: String,
    pub path: String,
    pub detail: String,
    pub mitre: Option<String>,
    pub confidence: String,
    pub sha256: Option<String>,
    pub source_pid: Option<i64>,
    pub source_process: Option<String>,
    pub analyzed_utc: String,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct CachedEnrichment {
    pub provider: String,
    pub hash: String,
    pub status: String,
    pub verdict: String,
    pub detail: String,
    pub fetched_utc: String,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct YaraRuleCount {
    pub rule: String,
    pub plugin: String,
    pub count: i64,
}

/// One rule match, always tied to a plugin row that produced it.
#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct FindingRow {
    pub kind: String,
    pub pid: i64,
    pub rule_id: String,
    pub tone: String,
    pub state: String,
    pub weight: i64,
    pub evidence: String,
    /// Network target (`addr:port`) when the finding belongs to a connection.
    pub target: Option<String>,
    pub source_plugin: Option<String>,
    pub source_line: Option<i64>,
    pub attack_id: Option<String>,
    pub attack_name: Option<String>,
    pub attack_tactic: Option<String>,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct AssessmentRow {
    pub score: i64,
    pub level: String,
    pub matched: i64,
    pub evaluated_utc: String,
    pub rules_count: i64,
    pub warning: Option<String>,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct AuditRow {
    pub id: i64,
    pub utc: String,
    pub action: String,
    pub detail: String,
}

/// Result of walking the audit hash chain from its first link to its head.
#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct AuditChain {
    pub ok: bool,
    pub entries: i64,
    pub head: String,
    /// The id of the first entry that does not match its own link.
    pub broken_at: Option<i64>,
    pub checked_utc: String,
}

/// One seal: a promise that the case was exported at this point in the chain.
#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct SealRow {
    pub id: i64,
    pub case_id: String,
    pub sealed_utc: String,
    pub chain_head: String,
    /// JSON array of `{name, size, sha256}` for the exported reports.
    pub reports: String,
    pub seal_hash: String,
    pub runs_sha256: String,
    pub signature: Option<String>,
    pub public_key: Option<String>,
    pub reopened_utc: Option<String>,
    pub reopen_reason: Option<String>,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct NoteRow {
    pub id: i64,
    pub case_id: String,
    pub target_kind: String,
    pub target_id: Option<String>,
    pub text: String,
    pub tag: Option<String>,
    pub status: String,
    pub created_utc: String,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ContradictionRow {
    pub kind: String,
    pub pid: i64,
    pub name: String,
    pub detail: String,
    pub source: String,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct CaseDetail {
    pub record: CaseRecord,
    pub info: Vec<InfoRow>,
    pub runs: Vec<PluginRunRow>,
    pub procs: Vec<ProcRow>,
    pub net: Vec<NetRow>,
    pub timeline: Vec<TimelineRow>,
    pub mem: Vec<MemRow>,
    pub findings: Vec<FindingRow>,
    pub assessment: Option<AssessmentRow>,
    pub contradictions: Vec<ContradictionRow>,
}

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS cases (
  id            TEXT PRIMARY KEY,
  image_path    TEXT NOT NULL,
  image_name    TEXT NOT NULL,
  image_size    INTEGER NOT NULL,
  sha256        TEXT NOT NULL,
  created_utc   TEXT NOT NULL,
  analyst       TEXT NOT NULL DEFAULT '',
  case_dir      TEXT NOT NULL,
  status        TEXT NOT NULL,
  vol_version   TEXT,
  os_name       TEXT
);
CREATE TABLE IF NOT EXISTS plugin_runs (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id       TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  plugin        TEXT NOT NULL,
  started_utc   TEXT NOT NULL,
  finished_utc  TEXT,
  exit_code     INTEGER,
  rows          INTEGER,
  duration_ms   INTEGER,
  ok            INTEGER NOT NULL,
  error         TEXT
);
CREATE TABLE IF NOT EXISTS info_rows (
  case_id       TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  key           TEXT NOT NULL,
  value         TEXT NOT NULL,
  PRIMARY KEY (case_id, key)
);
CREATE TABLE IF NOT EXISTS audit (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id       TEXT,
  utc           TEXT NOT NULL,
  action        TEXT NOT NULL,
  detail        TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS procs (
  case_id       TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  seq           INTEGER NOT NULL,
  pid           INTEGER NOT NULL,
  ppid          INTEGER NOT NULL,
  name          TEXT NOT NULL,
  path          TEXT,
  cmd           TEXT,
  created_utc   TEXT,
  exited_utc    TEXT,
  depth         INTEGER NOT NULL DEFAULT 0,
  source_plugin TEXT,
  source_line   INTEGER,
  PRIMARY KEY (case_id, seq)
);
CREATE TABLE IF NOT EXISTS net (
  case_id       TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  seq           INTEGER NOT NULL,
  owner         TEXT NOT NULL,
  pid           INTEGER NOT NULL,
  proto         TEXT NOT NULL,
  local_addr    TEXT NOT NULL,
  local_port    INTEGER NOT NULL,
  foreign_addr  TEXT NOT NULL,
  foreign_port  INTEGER NOT NULL,
  state         TEXT NOT NULL,
  created_utc   TEXT,
  source_plugin TEXT,
  source_line   INTEGER,
  PRIMARY KEY (case_id, seq)
);
CREATE TABLE IF NOT EXISTS timeline (
  case_id       TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  seq           INTEGER NOT NULL,
  utc           TEXT NOT NULL,
  kind          TEXT NOT NULL,
  label         TEXT NOT NULL,
  source        TEXT NOT NULL,
  tone          TEXT NOT NULL,
  PRIMARY KEY (case_id, seq)
);
CREATE TABLE IF NOT EXISTS mem (
  case_id       TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  seq           INTEGER NOT NULL,
  pid           INTEGER NOT NULL,
  process       TEXT NOT NULL,
  protection    TEXT NOT NULL,
  start_vpn     TEXT NOT NULL,
  end_vpn       TEXT NOT NULL,
  source_plugin TEXT,
  source_line   INTEGER,
  PRIMARY KEY (case_id, seq)
);
CREATE TABLE IF NOT EXISTS assessments (
  case_id       TEXT PRIMARY KEY REFERENCES cases(id) ON DELETE CASCADE,
  score         INTEGER NOT NULL,
  level         TEXT NOT NULL,
  matched       INTEGER NOT NULL,
  evaluated_utc TEXT NOT NULL,
  rules_count   INTEGER NOT NULL,
  warning       TEXT
);
CREATE TABLE IF NOT EXISTS findings (
  case_id       TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  seq           INTEGER NOT NULL,
  kind          TEXT NOT NULL,
  pid           INTEGER NOT NULL,
  rule_id       TEXT NOT NULL,
  tone          TEXT NOT NULL,
  state         TEXT NOT NULL,
  weight        INTEGER NOT NULL,
  evidence      TEXT NOT NULL,
  target        TEXT,
  source_plugin TEXT,
  source_line   INTEGER,
  attack_id     TEXT,
  attack_name   TEXT,
  attack_tactic TEXT,
  PRIMARY KEY (case_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_runs_case ON plugin_runs(case_id);
CREATE INDEX IF NOT EXISTS idx_cases_created ON cases(created_utc DESC);
CREATE TABLE IF NOT EXISTS notes (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  case_id       TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  target_kind   TEXT NOT NULL DEFAULT 'case',
  target_id     TEXT,
  text          TEXT NOT NULL,
  tag           TEXT,
  status        TEXT NOT NULL DEFAULT 'review',
  created_utc   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_notes_case ON notes(case_id);
CREATE INDEX IF NOT EXISTS idx_procs_case ON procs(case_id);
CREATE INDEX IF NOT EXISTS idx_net_case ON net(case_id);
CREATE INDEX IF NOT EXISTS idx_mem_case ON mem(case_id);
CREATE INDEX IF NOT EXISTS idx_timeline_case ON timeline(case_id);
CREATE INDEX IF NOT EXISTS idx_findings_case ON findings(case_id);
CREATE INDEX IF NOT EXISTS idx_audit_case ON audit(case_id);
CREATE TABLE IF NOT EXISTS yara_matches (
  case_id       TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  seq           INTEGER NOT NULL,
  rule          TEXT NOT NULL,
  component     TEXT,
  target        TEXT,
  pid           INTEGER,
  offset        TEXT,
  value         TEXT,
  plugin        TEXT NOT NULL,
  rules_path    TEXT NOT NULL,
  rules_sha256  TEXT NOT NULL,
  scanned_utc   TEXT NOT NULL,
  PRIMARY KEY (case_id, seq, plugin)
);
CREATE INDEX IF NOT EXISTS idx_yara_case ON yara_matches(case_id);
CREATE INDEX IF NOT EXISTS idx_yara_rule ON yara_matches(case_id, rule);
CREATE TABLE IF NOT EXISTS file_hashes (
  case_id     TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  seq         INTEGER NOT NULL,
  file_name   TEXT NOT NULL,
  path        TEXT NOT NULL,
  size        INTEGER NOT NULL,
  sha256      TEXT NOT NULL,
  dumped_utc  TEXT NOT NULL,
  PRIMARY KEY (case_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_filehash_case ON file_hashes(case_id);
CREATE INDEX IF NOT EXISTS idx_filehash_sha ON file_hashes(case_id, sha256);
CREATE TABLE IF NOT EXISTS persistence_findings (
  case_id        TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  seq            INTEGER NOT NULL,
  os             TEXT NOT NULL,
  kind           TEXT NOT NULL,
  path           TEXT NOT NULL,
  detail         TEXT NOT NULL,
  mitre          TEXT,
  confidence     TEXT NOT NULL,
  sha256         TEXT,
  source_pid     INTEGER,
  source_process TEXT,
  analyzed_utc   TEXT NOT NULL,
  PRIMARY KEY (case_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_persistence_case ON persistence_findings(case_id);
CREATE TABLE IF NOT EXISTS enrichment_cache (
  provider    TEXT NOT NULL,
  hash        TEXT NOT NULL,
  status      TEXT NOT NULL,
  verdict     TEXT NOT NULL,
  detail      TEXT NOT NULL,
  fetched_utc TEXT NOT NULL,
  PRIMARY KEY (provider, hash)
);
CREATE TABLE IF NOT EXISTS flag_hits (
  case_id     TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  seq         INTEGER NOT NULL,
  source      TEXT NOT NULL,
  path        TEXT NOT NULL,
  offset      INTEGER NOT NULL,
  encoding    TEXT NOT NULL,
  value       TEXT NOT NULL,
  context     TEXT NOT NULL,
  scanned_utc TEXT NOT NULL,
  PRIMARY KEY (case_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_flag_hits_case ON flag_hits(case_id);
"#;

/// Schema version stored in `PRAGMA user_version`. Add a step to [`migrate`]
/// and raise this together, never on its own.
pub const SCHEMA_VERSION: i64 = 17;

/// The chain starts from a fixed, all-zero link so the first row is verifiable
/// without a special case in the walker.
pub const CHAIN_SEED: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// One link: the previous hash plus the row's canonical fields. Any change to
/// `utc`, `action` or `detail` breaks the link, and the break is localised.
pub fn audit_hash(
    prev: &str,
    id: i64,
    utc: &str,
    case_id: &str,
    action: &str,
    detail: &str,
) -> String {
    crate::hash::sha256_hex(
        format!("{prev}\n{id}\n{utc}\n{case_id}\n{action}\n{detail}").as_bytes(),
    )
}

/// Columns added after the first shipped schema. SQLite has no
/// `ADD COLUMN IF NOT EXISTS`, so each one is checked before it is added; the
/// check is idempotent, which lets migration 1 run on both a fresh database
/// (the base schema already has them) and one written by an older build.
const ADDED_COLUMNS: [(&str, &str, &str); 8] = [
    ("procs", "source_plugin", "TEXT"),
    ("procs", "source_line", "INTEGER"),
    ("net", "source_plugin", "TEXT"),
    ("net", "source_line", "INTEGER"),
    ("mem", "source_plugin", "TEXT"),
    ("mem", "source_line", "INTEGER"),
    ("findings", "source_plugin", "TEXT"),
    ("findings", "source_line", "INTEGER"),
];

/// Analyzed plugins whose rows the scoring rules never read. A case where only
/// these succeeded has not been checked by any rule.
pub const UNSCORED_PLUGINS: [&str; 4] = [
    "windows.info.Info",
    "windows.cmdline.CmdLine",
    "windows.malware.psxview.PsXView",
    "windows.malware.ldrmodules.LdrModules",
];

/// Brings a database up to [`SCHEMA_VERSION`] in place.
///
/// Every step runs in one transaction together with its `user_version` bump,
/// so an interrupted upgrade leaves the previous version intact instead of a
/// half-applied schema. A database created by a newer build is left untouched:
/// its schema already knows more than this binary does.
fn migrate(conn: &mut Connection) -> Result<(), String> {
    let mut version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(|e| format!("تعذر قراءة إصدار المخطط: {e}"))?;
    if version >= SCHEMA_VERSION {
        return Ok(());
    }

    // Later migrations may rewrite rows of sealed cases (for example the
    // analyzed backfill). Seal guards are reinstalled by `open` right after
    // migration, so drop them for the duration of the schema upgrade.
    {
        let names: Vec<String> = {
            let mut stmt = conn
                .prepare(
                    "SELECT name FROM sqlite_master
                     WHERE type = 'trigger' AND name LIKE 'seal_guard_%'",
                )
                .map_err(|e| format!("تعذر فحص حمايات الختم: {e}"))?;
            let iter = stmt
                .query_map([], |row| row.get(0))
                .map_err(|e| e.to_string())?;
            iter.collect::<Result<Vec<String>, _>>()
                .map_err(|e| e.to_string())?
        };
        for name in names {
            conn.execute_batch(&format!("DROP TRIGGER IF EXISTS \"{name}\";"))
                .map_err(|e| format!("تعذر تحديث حمايات الختم: {e}"))?;
        }
    }

    while version < SCHEMA_VERSION {
        let step = version + 1;
        let tx = conn
            .transaction()
            .map_err(|e| format!("تعذر بدء ترحيل قاعدة البيانات: {e}"))?;
        match step {
            1 => {
                // Idempotent by construction: every statement is IF NOT EXISTS,
                // so this also completes a database created by an older build.
                tx.execute_batch(SCHEMA)
                    .map_err(|e| format!("تعذر إنشاء الجداول: {e}"))?;
                add_columns(&tx)?;
            }
            2 => {
                // Full-text search over what analysts actually look for. The
                // index is derived, so it can always be rebuilt from the tables.
                tx.execute_batch(
                    "CREATE VIRTUAL TABLE IF NOT EXISTS search_index USING fts5(
                       case_id UNINDEXED, kind UNINDEXED, title, detail, pid UNINDEXED,
                       tokenize = 'unicode61 remove_diacritics 2');",
                )
                .map_err(|e| format!("تعذر إنشاء فهرس البحث: {e}"))?;
            }
            3 => {
                // Event log records imported from an EVTX file and linked to the
                // processes of the same image.
                tx.execute_batch(
                    "CREATE TABLE IF NOT EXISTS evtx_events (
                       case_id     TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
                       seq         INTEGER NOT NULL,
                       utc         TEXT NOT NULL,
                       provider    TEXT NOT NULL,
                       event_id    TEXT NOT NULL,
                       channel     TEXT NOT NULL,
                       computer    TEXT NOT NULL,
                       pid         INTEGER,
                       process     TEXT,
                       verdict     TEXT NOT NULL,
                       source      TEXT NOT NULL,
                       PRIMARY KEY (case_id, seq)
                     );
                     CREATE INDEX IF NOT EXISTS idx_evtx_case ON evtx_events(case_id);",
                )
                .map_err(|e| format!("تعذر إنشاء جدول أحداث EVTX: {e}"))?;
            }
            4 => {
                // The audit trail becomes a hash chain, and a sealed case
                // records the reports it was exported with.
                tx.execute_batch(
                    "ALTER TABLE audit ADD COLUMN prev_hash TEXT NOT NULL DEFAULT '';
                     ALTER TABLE audit ADD COLUMN hash TEXT NOT NULL DEFAULT '';
                     ALTER TABLE cases ADD COLUMN sealed_utc TEXT;
                     CREATE TABLE IF NOT EXISTS case_seals (
                       id            INTEGER PRIMARY KEY AUTOINCREMENT,
                       case_id       TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
                       sealed_utc    TEXT NOT NULL,
                       chain_head    TEXT NOT NULL,
                       reports       TEXT NOT NULL,
                       seal_hash     TEXT NOT NULL,
                       reopened_utc  TEXT,
                       reopen_reason TEXT
                     );
                     CREATE INDEX IF NOT EXISTS idx_seal_case ON case_seals(case_id);",
                )
                .map_err(|e| format!("تعذر إضافة سلسلة التدقيق: {e}"))?;
                chain_existing_audit(&tx)?;
            }
            5 => {
                // Analyst signature columns on the seal: the seal gains an
                // Ed25519 signature so a package can be verified against the
                // analyst's key, not only recomputed.
                let sig_exists: bool = tx
                    .query_row(
                        "SELECT COUNT(*) FROM pragma_table_info('case_seals') WHERE name = 'signature'",
                        [],
                        |row| row.get::<_, i64>(0).map(|n| n > 0),
                    )
                    .unwrap_or(false);
                if !sig_exists {
                    tx.execute_batch("ALTER TABLE case_seals ADD COLUMN signature TEXT;")
                        .map_err(|e| format!("تعذر إضافة عمود signature: {e}"))?;
                }
                let pk_exists: bool = tx
                    .query_row(
                        "SELECT COUNT(*) FROM pragma_table_info('case_seals') WHERE name = 'public_key'",
                        [],
                        |row| row.get::<_, i64>(0).map(|n| n > 0),
                    )
                    .unwrap_or(false);
                if !pk_exists {
                    tx.execute_batch("ALTER TABLE case_seals ADD COLUMN public_key TEXT;")
                        .map_err(|e| format!("تعذر إضافة عمود public_key: {e}"))?;
                }
            }
            6 => {
                let exists: bool = tx
                    .query_row(
                        "SELECT COUNT(*) FROM pragma_table_info('cases') WHERE name = 'os_family'",
                        [],
                        |row| row.get::<_, i64>(0).map(|n| n > 0),
                    )
                    .unwrap_or(false);
                if !exists {
                    tx.execute_batch("ALTER TABLE cases ADD COLUMN os_family TEXT;")
                        .map_err(|e| format!("تعذر إضافة عمود os_family: {e}"))?;
                }
            }
            7 => {
                for col in ["acquired_utc", "acquisition_tool", "image_format"] {
                    let exists: bool = tx
                        .query_row(
                            &format!("SELECT COUNT(*) FROM pragma_table_info('cases') WHERE name = '{col}'"),
                            [],
                            |row| row.get::<_, i64>(0).map(|n| n > 0),
                        )
                        .unwrap_or(false);
                    if !exists {
                        tx.execute_batch(&format!("ALTER TABLE cases ADD COLUMN {col} TEXT;"))
                            .map_err(|e| format!("تعذر إضافة عمود {col}: {e}"))?;
                    }
                }
            }
            8 => {
                // Persisted persistence findings so reports, notes and filters
                // keep working after the analysis panel is closed.
                tx.execute_batch(
                    "CREATE TABLE IF NOT EXISTS persistence_findings (
                       case_id        TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
                       seq            INTEGER NOT NULL,
                       os             TEXT NOT NULL,
                       kind           TEXT NOT NULL,
                       path           TEXT NOT NULL,
                       detail         TEXT NOT NULL,
                       mitre          TEXT,
                       confidence     TEXT NOT NULL,
                       sha256         TEXT,
                       source_pid     INTEGER,
                       source_process TEXT,
                       analyzed_utc   TEXT NOT NULL,
                       PRIMARY KEY (case_id, seq)
                     );
                     CREATE INDEX IF NOT EXISTS idx_persistence_case ON persistence_findings(case_id);",
                )
                .map_err(|e| format!("تعذر إنشاء جدول تحليل الثبات: {e}"))?;
            }
            9 => {
                tx.execute_batch(
                    "CREATE TABLE IF NOT EXISTS enrichment_cache (
                       provider    TEXT NOT NULL,
                       hash        TEXT NOT NULL,
                       status      TEXT NOT NULL,
                       verdict     TEXT NOT NULL,
                       detail      TEXT NOT NULL,
                       fetched_utc TEXT NOT NULL,
                       PRIMARY KEY (provider, hash)
                     );",
                )
                .map_err(|e| format!("تعذر إنشاء جدول إثراء البصمات: {e}"))?;
            }
            10 => {
                // The plugin list a scan was started with, so an interrupted run
                // can be resumed without asking the analyst to rebuild it.
                tx.execute_batch(
                    "CREATE TABLE IF NOT EXISTS scan_plans (
                       case_id      TEXT PRIMARY KEY REFERENCES cases(id) ON DELETE CASCADE,
                       plugins      TEXT NOT NULL,
                       updated_utc  TEXT NOT NULL
                     );",
                )
                .map_err(|e| format!("تعذر إنشاء جدول خطة الفحص: {e}"))?;
            }
            11 => {
                // Flag/keyword results are stored with the case, so reopening it
                // shows the last scan without reading the image again.
                tx.execute_batch(
                    "CREATE TABLE IF NOT EXISTS flag_hits (
                       case_id     TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
                       seq         INTEGER NOT NULL,
                       source      TEXT NOT NULL,
                       path        TEXT NOT NULL,
                       offset      INTEGER NOT NULL,
                       encoding    TEXT NOT NULL,
                       value       TEXT NOT NULL,
                       context     TEXT NOT NULL,
                       scanned_utc TEXT NOT NULL,
                       PRIMARY KEY (case_id, seq)
                     );
                     CREATE INDEX IF NOT EXISTS idx_flag_hits_case ON flag_hits(case_id);",
                )
                .map_err(|e| format!("تعذر إنشاء جدول نتائج الأعلام: {e}"))?;
            }
            12 => {
                tx.execute_batch(
                    "ALTER TABLE plugin_runs ADD COLUMN analyzed INTEGER NOT NULL DEFAULT 0;
                     UPDATE plugin_runs SET analyzed = 1
                     WHERE ok = 1 AND (
                         plugin IN (
                             'windows.pstree.PsTree', 'windows.pslist.PsList',
                             'linux.pslist.PsList', 'mac.pslist.PsList',
                             'windows.cmdline.CmdLine', 'windows.netscan.NetScan',
                             'windows.netstat.NetStat', 'linux.sockstat.Sockstat',
                             'mac.netstat.Netstat', 'windows.info.Info'
                         ) OR lower(plugin) LIKE '%malfind%'
                     );",
                )
                .map_err(|e| format!("تعذر تمييز نتائج المحللات: {e}"))?;
            }
            13 => {
                add_columns_to(&tx, &PROVENANCE_COLUMNS)?;
            }
            14 => {
                add_columns_to(&tx, &TRUNCATION_COLUMNS)?;
            }
            15 => {
                // What PsXView and LdrModules reported. The case findings are
                // rebuilt on every scan, so their source has to be stored.
                tx.execute_batch(
                    "CREATE TABLE IF NOT EXISTS listing_findings (
                       case_id     TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
                       plugin      TEXT NOT NULL,
                       seq         INTEGER NOT NULL,
                       pid         INTEGER NOT NULL,
                       rule_id     TEXT NOT NULL,
                       tone        TEXT NOT NULL,
                       evidence    TEXT NOT NULL,
                       source_line INTEGER,
                       PRIMARY KEY (case_id, plugin, seq)
                     );",
                )
                .map_err(|e| format!("تعذر إنشاء جدول مقارنة القوائم: {e}"))?;
            }
            16 => {
                // Whether a memory region begins with an executable header.
                add_columns_to(&tx, &[("mem", "starts_mz", "INTEGER NOT NULL DEFAULT 0")])?;
                // Earlier versions scored a case zero even when nothing had
                // been read. A sealed case keeps what it was sealed with.
                tx.execute(
                    "DELETE FROM assessments WHERE score = 0
                       AND case_id IN (SELECT id FROM cases WHERE sealed_utc IS NULL)
                       AND case_id NOT IN (SELECT case_id FROM procs)
                       AND case_id NOT IN (SELECT case_id FROM net)
                       AND case_id NOT IN (SELECT case_id FROM mem)
                       AND case_id NOT IN (SELECT case_id FROM plugin_runs
                         WHERE ok = 1 AND analyzed = 1 AND plugin NOT IN (?1, ?2, ?3, ?4))",
                    UNSCORED_PLUGINS,
                )
                .map_err(|e| format!("تعذر مسح درجات الفحوص الفاشلة: {e}"))?;
            }
            17 => {
                // Tells a region without the header from one nobody checked.
                add_columns_to(&tx, &[("mem", "header_read", "INTEGER NOT NULL DEFAULT 0")])?;
            }
            other => return Err(format!("ترحيل غير معروف: {other}")),
        }
        tx.pragma_update(None, "user_version", step)
            .map_err(|e| format!("تعذر حفظ إصدار المخطط: {e}"))?;
        tx.commit()
            .map_err(|e| format!("تعذر إنهاء ترحيل قاعدة البيانات: {e}"))?;
        version = step;
    }
    Ok(())
}

/// Run provenance columns (H-09) plus the seal's binding to the run set.
const PROVENANCE_COLUMNS: [(&str, &str, &str); 12] = [
    ("plugin_runs", "argv_json", "TEXT NOT NULL DEFAULT '[]'"),
    ("plugin_runs", "engine_path", "TEXT"),
    ("plugin_runs", "engine_sha256", "TEXT"),
    ("plugin_runs", "engine_label", "TEXT"),
    ("plugin_runs", "vol_version", "TEXT"),
    ("plugin_runs", "symbols_dir", "TEXT"),
    ("plugin_runs", "offline", "INTEGER NOT NULL DEFAULT 0"),
    ("plugin_runs", "parallelism", "TEXT"),
    ("plugin_runs", "timeout_secs", "INTEGER"),
    ("plugin_runs", "raw_files", "TEXT NOT NULL DEFAULT '[]'"),
    (
        "plugin_runs",
        "rows_truncated",
        "INTEGER NOT NULL DEFAULT 0",
    ),
    ("case_seals", "runs_sha256", "TEXT NOT NULL DEFAULT ''"),
];

/// Truncation visibility columns (L-01): rows kept vs total, and raw stream
/// quota flag.
const TRUNCATION_COLUMNS: [(&str, &str, &str); 2] = [
    ("plugin_runs", "kept_rows", "INTEGER"),
    ("plugin_runs", "raw_truncated", "INTEGER NOT NULL DEFAULT 0"),
];

fn add_columns(conn: &Connection) -> Result<(), String> {
    add_columns_to(conn, &ADDED_COLUMNS)
}

fn add_columns_to(conn: &Connection, columns: &[(&str, &str, &str)]) -> Result<(), String> {
    for (table, column, decl) in columns {
        let exists: bool = conn
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info(?1) WHERE name = ?2",
                params![table, column],
                |row| row.get::<_, i64>(0).map(|n| n > 0),
            )
            .map_err(|e| format!("تعذر فحص العمود {table}.{column}: {e}"))?;
        if !exists {
            conn.execute(
                &format!("ALTER TABLE {table} ADD COLUMN {column} {decl}"),
                [],
            )
            .map_err(|e| format!("تعذر إضافة العمود {table}.{column}: {e}"))?;
        }
    }
    Ok(())
}

/// Fills `prev_hash`/`hash` for audit rows written before the chain existed.
/// Recomputing from the stored fields keeps old cases verifiable instead of
/// leaving their whole trail unverifiable.
fn chain_existing_audit(conn: &Connection) -> Result<(), String> {
    let rows: Vec<(i64, String, String, String, String)> = {
        let mut stmt = conn
            .prepare(
                "SELECT id, COALESCE(case_id, ''), utc, action, detail FROM audit ORDER BY id ASC",
            )
            .map_err(|e| format!("تعذر قراءة سجل التدقيق: {e}"))?;
        let iter = stmt
            .query_map([], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            })
            .map_err(|e| e.to_string())?;
        iter.collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?
    };

    let mut prev = CHAIN_SEED.to_string();
    for (id, case_id, utc, action, detail) in rows {
        let hash = audit_hash(&prev, id, &utc, &case_id, &action, &detail);
        conn.execute(
            "UPDATE audit SET prev_hash = ?2, hash = ?3 WHERE id = ?1",
            params![id, prev, hash],
        )
        .map_err(|e| format!("تعذر ربط سطر تدقيق: {e}"))?;
        prev = hash;
    }
    Ok(())
}

/// Installs database-level guards that make a sealed case immutable even if a
/// new command or write path forgets to call `ensure_open`.
///
/// The checks live in SQLite triggers rather than only in Rust so every
/// INSERT/UPDATE/DELETE against a case-scoped table is covered. Reopening and
/// restoring are the only audit actions allowed while a case is sealed.
fn install_seal_guards(conn: &Connection) -> Result<(), String> {
    const TABLES: [&str; 15] = [
        "assessments",
        "evtx_events",
        "file_hashes",
        "findings",
        "flag_hits",
        "info_rows",
        "mem",
        "net",
        "notes",
        "persistence_findings",
        "plugin_runs",
        "procs",
        "scan_plans",
        "timeline",
        "yara_matches",
    ];
    let locked = "القضية مختومة؛ أعد فتحها بسبب مكتوب قبل أي تعديل.";
    let mut sql = String::from(
        r#"
        DROP TRIGGER IF EXISTS seal_guard_cases_update;
        CREATE TRIGGER seal_guard_cases_update
        BEFORE UPDATE OF status, os_name, os_family ON cases
        WHEN OLD.sealed_utc IS NOT NULL
        BEGIN
            SELECT RAISE(ABORT, 'القضية مختومة؛ أعد فتحها بسبب مكتوب قبل أي تعديل.');
        END;

        DROP TRIGGER IF EXISTS seal_guard_audit_insert;
        CREATE TRIGGER seal_guard_audit_insert
        BEFORE INSERT ON audit
        WHEN NEW.case_id IS NOT NULL
         AND NEW.action NOT IN ('case.reopen', 'case.restored', 'package.export')
         AND EXISTS (
             SELECT 1 FROM cases
             WHERE id = NEW.case_id AND sealed_utc IS NOT NULL
         )
        BEGIN
            SELECT RAISE(ABORT, 'القضية مختومة؛ أعد فتحها بسبب مكتوب قبل أي تعديل.');
        END;
        "#,
    );
    // Keep the trigger definitions in one place: dropping and recreating on
    // open applies wording or coverage changes to existing databases.
    for table in TABLES {
        for (op, old_ref, new_ref) in [
            ("INSERT", "", "NEW"),
            ("UPDATE", "OLD", "NEW"),
            ("DELETE", "OLD", ""),
        ] {
            let name = format!("seal_guard_{table}_{}", op.to_ascii_lowercase());
            let sealed = |row: &str| {
                format!(
                    "({row}.case_id IS NOT NULL AND EXISTS (
                        SELECT 1 FROM cases
                        WHERE id = {row}.case_id AND sealed_utc IS NOT NULL
                    ))"
                )
            };
            let condition = match (old_ref.is_empty(), new_ref.is_empty()) {
                (true, false) => sealed(new_ref),
                (false, true) => sealed(old_ref),
                _ => format!("{} OR {}", sealed(old_ref), sealed(new_ref)),
            };
            sql.push_str(&format!(
                "DROP TRIGGER IF EXISTS {name};
                 CREATE TRIGGER {name}
                 BEFORE {op} ON {table}
                 WHEN {condition}
                 BEGIN
                     SELECT RAISE(ABORT, '{locked}');
                 END;\n"
            ));
        }
    }
    conn.execute_batch(&sql)
        .map_err(|e| format!("تعذر تثبيت حماية القضايا المختومة: {e}"))
}

pub fn open(path: &Path) -> Result<Connection, String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("تعذر إنشاء مجلد قاعدة البيانات: {e}"))?;
    }
    let mut conn = Connection::open(path).map_err(|e| format!("تعذر فتح قاعدة البيانات: {e}"))?;
    conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;")
        .map_err(|e| format!("تعذر تهيئة قاعدة البيانات: {e}"))?;
    migrate(&mut conn)?;
    install_seal_guards(&conn)?;
    // Databases written before the index existed get it filled on first open;
    // an interrupted pass is harmless because every rebuild is idempotent.
    ensure_search_index(&conn)?;
    Ok(conn)
}

pub fn insert_case(conn: &Connection, rec: &CaseRecord) -> Result<(), String> {
    conn.execute(
        "INSERT INTO cases (id, image_path, image_name, image_size, sha256, created_utc, analyst, case_dir, status, vol_version, os_name, os_family, acquired_utc, acquisition_tool, image_format)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        params![
            rec.id,
            rec.image_path,
            rec.image_name,
            rec.image_size as i64,
            rec.sha256,
            rec.created_utc,
            rec.analyst,
            rec.case_dir,
            rec.status,
            rec.vol_version,
            rec.os_name,
            rec.os_family,
            rec.acquired_utc,
            rec.acquisition_tool,
            rec.image_format,
        ],
    )
    .map_err(|e| format!("تعذر حفظ القضية: {e}"))?;
    Ok(())
}

fn row_to_case(row: &rusqlite::Row<'_>) -> rusqlite::Result<CaseRecord> {
    Ok(CaseRecord {
        id: row.get(0)?,
        image_path: row.get(1)?,
        image_name: row.get(2)?,
        image_size: row.get::<_, i64>(3)? as u64,
        sha256: row.get(4)?,
        created_utc: row.get(5)?,
        analyst: row.get(6)?,
        case_dir: row.get(7)?,
        status: row.get(8)?,
        vol_version: row.get(9)?,
        os_name: row.get(10)?,
        os_family: row.get(11)?,
        acquired_utc: row.get(12)?,
        acquisition_tool: row.get(13)?,
        image_format: row.get(14)?,
        sealed_utc: row.get(15)?,
    })
}

const CASE_COLS: &str = "id, image_path, image_name, image_size, sha256, created_utc, analyst, case_dir, status, vol_version, os_name, os_family, acquired_utc, acquisition_tool, image_format, sealed_utc";

pub fn get_case(conn: &Connection, id: &str) -> Result<Option<CaseRecord>, String> {
    conn.query_row(
        &format!("SELECT {CASE_COLS} FROM cases WHERE id = ?1"),
        params![id],
        row_to_case,
    )
    .optional()
    .map_err(|e| format!("تعذر قراءة القضية: {e}"))
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct FlagHitRow {
    pub source: String,
    pub path: String,
    pub offset: i64,
    pub encoding: String,
    pub value: String,
    pub context: String,
    pub scanned_utc: String,
}

/// Replaces the case's stored flag results with the latest scan, so the case
/// always shows one reproducible set instead of duplicates from every run.
pub fn replace_flag_hits(
    conn: &mut Connection,
    case_id: &str,
    hits: &[FlagHitRow],
) -> Result<(), String> {
    let tx = conn
        .transaction()
        .map_err(|e| format!("تعذر بدء حفظ نتائج الأعلام: {e}"))?;
    tx.execute("DELETE FROM flag_hits WHERE case_id = ?1", params![case_id])
        .map_err(|e| format!("تعذر مسح نتائج الأعلام السابقة: {e}"))?;
    {
        let mut stmt = tx
            .prepare(
                "INSERT INTO flag_hits
                   (case_id, seq, source, path, offset, encoding, value, context, scanned_utc)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            )
            .map_err(|e| format!("تعذر تحضير حفظ نتائج الأعلام: {e}"))?;
        for (seq, hit) in hits.iter().enumerate() {
            stmt.execute(params![
                case_id,
                seq as i64,
                hit.source,
                hit.path,
                hit.offset,
                hit.encoding,
                hit.value,
                hit.context,
                hit.scanned_utc
            ])
            .map_err(|e| format!("تعذر حفظ نتيجة علم: {e}"))?;
        }
    }
    tx.commit()
        .map_err(|e| format!("تعذر إنهاء حفظ نتائج الأعلام: {e}"))
}

pub fn flag_hits(conn: &Connection, case_id: &str) -> Result<Vec<FlagHitRow>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT source, path, offset, encoding, value, context, scanned_utc
             FROM flag_hits WHERE case_id = ?1 ORDER BY seq",
        )
        .map_err(|e| format!("تعذر قراءة نتائج الأعلام: {e}"))?;
    let rows = stmt
        .query_map(params![case_id], |row| {
            Ok(FlagHitRow {
                source: row.get(0)?,
                path: row.get(1)?,
                offset: row.get(2)?,
                encoding: row.get(3)?,
                value: row.get(4)?,
                context: row.get(5)?,
                scanned_utc: row.get(6)?,
            })
        })
        .map_err(|e| format!("تعذر قراءة نتائج الأعلام: {e}"))?;
    rows.collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("تعذر قراءة نتائج الأعلام: {e}"))
}

pub fn list_cases(conn: &Connection) -> Result<Vec<CaseListItem>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT c.id, c.image_name, c.image_size, c.sha256, c.created_utc, c.status, c.os_name, c.os_family,
                    a.score, a.level
             FROM cases c LEFT JOIN assessments a ON a.case_id = c.id
             ORDER BY c.created_utc DESC LIMIT 200",
        )
        .map_err(|e| e.to_string())?;
    let items = stmt
        .query_map([], |row| {
            Ok(CaseListItem {
                id: row.get(0)?,
                image_name: row.get(1)?,
                image_size: row.get::<_, i64>(2)? as u64,
                sha256: row.get(3)?,
                created_utc: row.get(4)?,
                status: row.get(5)?,
                os_name: row.get(6)?,
                os_family: row.get(7)?,
                score: row.get(8)?,
                level: row.get(9)?,
            })
        })
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    Ok(items)
}

pub fn set_case_status(
    conn: &Connection,
    id: &str,
    status: &str,
    vol_version: Option<&str>,
    os_name: Option<&str>,
) -> Result<(), String> {
    conn.execute(
        "UPDATE cases SET status = ?2,
            vol_version = COALESCE(?3, vol_version),
            os_name = COALESCE(?4, os_name)
         WHERE id = ?1",
        params![id, status, vol_version, os_name],
    )
    .map_err(|e| format!("تعذر تحديث حالة القضية: {e}"))?;
    Ok(())
}

pub fn set_case_os_family(conn: &Connection, id: &str, family: &str) -> Result<(), String> {
    conn.execute(
        "UPDATE cases SET os_family = COALESCE(?2, os_family) WHERE id = ?1",
        params![id, family],
    )
    .map_err(|e| format!("تعذر تحديث نظام التشغيل: {e}"))?;
    Ok(())
}

pub fn set_case_os_name(conn: &Connection, id: &str, name: &str) -> Result<(), String> {
    conn.execute(
        "UPDATE cases SET os_name = COALESCE(?2, os_name) WHERE id = ?1",
        params![id, name],
    )
    .map_err(|e| format!("تعذر تحديث اسم نظام التشغيل: {e}"))?;
    Ok(())
}

pub fn insert_info_rows(
    conn: &mut Connection,
    case_id: &str,
    rows: &[(String, String)],
) -> Result<(), String> {
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    {
        let mut stmt = tx
            .prepare(
                "INSERT INTO info_rows (case_id, key, value) VALUES (?1, ?2, ?3)
                      ON CONFLICT(case_id, key) DO UPDATE SET value = excluded.value",
            )
            .map_err(|e| e.to_string())?;
        for (k, v) in rows {
            stmt.execute(params![case_id, k, v])
                .map_err(|e| format!("تعذر حفظ بيانات النظام: {e}"))?;
        }
    }
    tx.commit().map_err(|e| e.to_string())
}

pub fn info_rows(conn: &Connection, case_id: &str) -> Result<Vec<InfoRow>, String> {
    let mut stmt = conn
        .prepare("SELECT key, value FROM info_rows WHERE case_id = ?1 ORDER BY rowid")
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params![case_id], |row| {
            Ok(InfoRow {
                key: row.get(0)?,
                value: row.get(1)?,
            })
        })
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    Ok(rows)
}

#[allow(clippy::too_many_arguments)] // one parameter per bound column of the INSERT below
pub fn insert_run(
    conn: &Connection,
    case_id: &str,
    plugin: &str,
    started_utc: &str,
    finished_utc: &str,
    exit_code: i64,
    rows: i64,
    duration_ms: i64,
    ok: bool,
    error: Option<&str>,
) -> Result<i64, String> {
    insert_run_with_analysis(
        conn,
        case_id,
        plugin,
        started_utc,
        finished_utc,
        exit_code,
        rows,
        duration_ms,
        ok,
        error,
        ok,
    )
}

/// Records a run whose output was stored but not parsed into typed rows.
#[allow(clippy::too_many_arguments)]
pub fn insert_unparsed_run(
    conn: &Connection,
    case_id: &str,
    plugin: &str,
    started_utc: &str,
    finished_utc: &str,
    exit_code: i64,
    rows: i64,
    duration_ms: i64,
    ok: bool,
    error: Option<&str>,
) -> Result<i64, String> {
    insert_run_with_analysis(
        conn,
        case_id,
        plugin,
        started_utc,
        finished_utc,
        exit_code,
        rows,
        duration_ms,
        ok,
        error,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn insert_run_with_analysis(
    conn: &Connection,
    case_id: &str,
    plugin: &str,
    started_utc: &str,
    finished_utc: &str,
    exit_code: i64,
    rows: i64,
    duration_ms: i64,
    ok: bool,
    error: Option<&str>,
    analyzed: bool,
) -> Result<i64, String> {
    conn.execute(
        "INSERT INTO plugin_runs (case_id, plugin, started_utc, finished_utc, exit_code, rows, duration_ms, ok, analyzed, error)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            case_id,
            plugin,
            started_utc,
            finished_utc,
            exit_code,
            rows,
            duration_ms,
            if ok { 1 } else { 0 },
            if analyzed { 1 } else { 0 },
            error
        ],
    )
    .map_err(|e| format!("تعذر حفظ نتيجة الإضافة: {e}"))?;
    Ok(conn.last_insert_rowid())
}

/// Inserts a run with full provenance. Unlike [`insert_run`], every real
/// plugin invocation (info, scan, dump, YARA) must call this so the report and
/// the seal can bind the exact argv, engine and raw files that produced rows.
#[allow(clippy::too_many_arguments)]
pub fn insert_run_provenance(
    conn: &Connection,
    case_id: &str,
    plugin: &str,
    started_utc: &str,
    finished_utc: &str,
    exit_code: i64,
    rows: i64,
    duration_ms: i64,
    ok: bool,
    analyzed: bool,
    error: Option<&str>,
    prov: &crate::vol::RunProvenance,
) -> Result<i64, String> {
    let argv_json = serde_json::to_string(&prov.argv).unwrap_or_else(|_| "[]".to_string());
    let raw_files = serde_json::to_string(&prov.raw_files).unwrap_or_else(|_| "[]".to_string());
    conn.execute(
        "INSERT INTO plugin_runs (
            case_id, plugin, started_utc, finished_utc, exit_code, rows, duration_ms,
            ok, analyzed, error, argv_json, engine_path, engine_sha256, engine_label,
            vol_version, symbols_dir, offline, parallelism, timeout_secs, raw_files,
            rows_truncated, kept_rows, raw_truncated
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
            ?17, ?18, ?19, ?20, ?21, ?22, ?23
         )",
        params![
            case_id,
            plugin,
            started_utc,
            finished_utc,
            exit_code,
            rows,
            duration_ms,
            if ok { 1 } else { 0 },
            if analyzed { 1 } else { 0 },
            error,
            argv_json,
            prov.engine_path,
            prov.engine_sha256,
            prov.engine_label,
            prov.vol_version,
            prov.symbols_dir,
            if prov.offline { 1 } else { 0 },
            prov.parallelism,
            prov.timeout_secs,
            raw_files,
            if prov.rows_truncated { 1 } else { 0 },
            prov.kept_rows,
            if prov.raw_truncated { 1 } else { 0 },
        ],
    )
    .map_err(|e| format!("تعذر حفظ نتيجة الإضافة: {e}"))?;
    Ok(conn.last_insert_rowid())
}

/// The run that decides where each plugin stands now. `runs` is the history as
/// [`runs`] returns it, oldest first; an earlier success does not outlive a
/// later failure, whose re-run dropped the stored rows, nor the other way round.
pub fn latest_runs(runs: &[PluginRunRow]) -> Vec<&PluginRunRow> {
    let mut seen = std::collections::HashSet::new();
    let mut latest: Vec<&PluginRunRow> = runs
        .iter()
        .rev()
        .filter(|r| seen.insert(r.plugin.as_str()))
        .collect();
    latest.reverse();
    latest
}

pub fn runs(conn: &Connection, case_id: &str) -> Result<Vec<PluginRunRow>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT id, plugin, started_utc, finished_utc, exit_code, rows, duration_ms, ok,
                    analyzed, error, argv_json, engine_path, engine_sha256, engine_label,
                    vol_version, symbols_dir, offline, parallelism, timeout_secs, raw_files,
                    rows_truncated, kept_rows, raw_truncated
             FROM plugin_runs WHERE case_id = ?1 ORDER BY id ASC",
        )
        .map_err(|e| e.to_string())?;
    let items = stmt
        .query_map(params![case_id], |row| {
            let argv_json: Option<String> = row.get(10)?;
            let raw_json: Option<String> = row.get(19)?;
            Ok(PluginRunRow {
                id: row.get(0)?,
                plugin: row.get(1)?,
                started_utc: row.get(2)?,
                finished_utc: row.get(3)?,
                exit_code: row.get(4)?,
                rows: row.get(5)?,
                duration_ms: row.get(6)?,
                ok: row.get::<_, i64>(7)? != 0,
                analyzed: row.get::<_, i64>(8)? != 0,
                error: row.get(9)?,
                argv: argv_json
                    .as_deref()
                    .and_then(|s| serde_json::from_str(s).ok())
                    .unwrap_or_default(),
                engine_path: row.get(11)?,
                engine_sha256: row.get(12)?,
                engine_label: row.get(13)?,
                vol_version: row.get(14)?,
                symbols_dir: row.get(15)?,
                offline: row.get::<_, i64>(16)? != 0,
                parallelism: row.get(17)?,
                timeout_secs: row.get(18)?,
                raw_files: raw_json
                    .as_deref()
                    .and_then(|s| serde_json::from_str(s).ok())
                    .unwrap_or_default(),
                rows_truncated: row.get::<_, i64>(20)? != 0,
                kept_rows: row.get(21)?,
                raw_truncated: row.get::<_, i64>(22)? != 0,
            })
        })
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    Ok(items)
}

/// Removes typed results previously produced by a plugin after a rerun fails.
/// Leaving them would make a failed run look like it still backs the data.
pub fn clear_plugin_results(conn: &Connection, case_id: &str, plugin: &str) -> Result<(), String> {
    let lower = plugin.to_ascii_lowercase();
    if lower.contains("pslist") || lower.contains("pstree") {
        conn.execute(
            "DELETE FROM procs WHERE case_id = ?1 AND source_plugin = ?2",
            params![case_id, plugin],
        )
        .map_err(|e| format!("تعذر مسح نتائج العمليات القديمة: {e}"))?;
        conn.execute(
            "DELETE FROM timeline WHERE case_id = ?1 AND kind != 'event'",
            params![case_id],
        )
        .map_err(|e| format!("تعذر مسح الخط الزمني القديم: {e}"))?;
    } else if lower.contains("cmdline") {
        conn.execute(
            "UPDATE procs SET cmd = NULL WHERE case_id = ?1",
            params![case_id],
        )
        .map_err(|e| format!("تعذر مسح سطور الأوامر القديمة: {e}"))?;
    } else if lower.contains("netscan") || lower.contains("netstat") || lower.contains("sockstat") {
        conn.execute(
            "DELETE FROM net WHERE case_id = ?1 AND source_plugin = ?2",
            params![case_id, plugin],
        )
        .map_err(|e| format!("تعذر مسح نتائج الشبكة القديمة: {e}"))?;
    } else if lower.contains("malfind") {
        conn.execute(
            "DELETE FROM mem WHERE case_id = ?1 AND source_plugin = ?2",
            params![case_id, plugin],
        )
        .map_err(|e| format!("تعذر مسح نتائج الذاكرة القديمة: {e}"))?;
    } else if lower == "windows.info.info" {
        conn.execute("DELETE FROM info_rows WHERE case_id = ?1", params![case_id])
            .map_err(|e| format!("تعذر مسح معلومات النظام القديمة: {e}"))?;
    } else if lower.contains("psxview") || lower.contains("ldrmodules") {
        conn.execute(
            "DELETE FROM listing_findings WHERE case_id = ?1 AND plugin = ?2",
            params![case_id, plugin],
        )
        .map_err(|e| format!("تعذر مسح نتائج مقارنة القوائم القديمة: {e}"))?;
    }
    Ok(())
}

pub fn replace_procs(conn: &mut Connection, case_id: &str, rows: &[ProcRow]) -> Result<(), String> {
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    tx.execute("DELETE FROM procs WHERE case_id = ?1", params![case_id])
        .map_err(|e| e.to_string())?;
    {
        let mut stmt = tx
            .prepare(
                "INSERT INTO procs (case_id, seq, pid, ppid, name, path, cmd, created_utc, exited_utc, depth, source_plugin, source_line)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            )
            .map_err(|e| e.to_string())?;
        for (i, r) in rows.iter().enumerate() {
            stmt.execute(params![
                case_id,
                i as i64,
                r.pid,
                r.ppid,
                r.name,
                r.path,
                r.cmd,
                r.created_utc,
                r.exited_utc,
                r.depth,
                r.source_plugin,
                r.source_line
            ])
            .map_err(|e| format!("تعذر حفظ شجرة العمليات: {e}"))?;
        }
    }
    tx.commit().map_err(|e| e.to_string())
}

pub fn procs(conn: &Connection, case_id: &str) -> Result<Vec<ProcRow>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT pid, ppid, name, path, cmd, created_utc, exited_utc, depth, source_plugin, source_line
             FROM procs WHERE case_id = ?1 ORDER BY seq ASC",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params![case_id], |row| {
            Ok(ProcRow {
                pid: row.get(0)?,
                ppid: row.get(1)?,
                name: row.get(2)?,
                path: row.get(3)?,
                cmd: row.get(4)?,
                created_utc: row.get(5)?,
                exited_utc: row.get(6)?,
                depth: row.get(7)?,
                source_plugin: row.get(8)?,
                source_line: row.get(9)?,
            })
        })
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    Ok(rows)
}

/// Replaces the sockets one plugin reported. Rows of other plugins stay: NetScan
/// finds closed connections that NetStat never lists, so neither may overwrite
/// the other. Rows with no recorded source predate that column and are replaced.
pub fn replace_net(
    conn: &mut Connection,
    case_id: &str,
    plugin: &str,
    rows: &[NetRow],
) -> Result<(), String> {
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    tx.execute(
        "DELETE FROM net WHERE case_id = ?1 AND (source_plugin = ?2 OR source_plugin IS NULL)",
        params![case_id, plugin],
    )
    .map_err(|e| e.to_string())?;
    let first: i64 = tx
        .query_row(
            "SELECT COALESCE(MAX(seq) + 1, 0) FROM net WHERE case_id = ?1",
            params![case_id],
            |row| row.get(0),
        )
        .map_err(|e| e.to_string())?;
    {
        let mut stmt = tx
            .prepare(
                "INSERT INTO net (case_id, seq, owner, pid, proto, local_addr, local_port, foreign_addr, foreign_port, state, created_utc, source_plugin, source_line)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            )
            .map_err(|e| e.to_string())?;
        for (i, r) in rows.iter().enumerate() {
            stmt.execute(params![
                case_id,
                first + i as i64,
                r.owner,
                r.pid,
                r.proto,
                r.local_addr,
                r.local_port,
                r.foreign_addr,
                r.foreign_port,
                r.state,
                r.created_utc,
                plugin,
                r.source_line
            ])
            .map_err(|e| format!("تعذر حفظ اتصالات الشبكة: {e}"))?;
        }
    }
    tx.commit().map_err(|e| e.to_string())
}

/// The case's sockets. One reported identically by two plugins is returned once
/// so it is not counted or scored twice; both rows stay stored, and repeats
/// within a single plugin's output are kept as reported.
pub fn net(conn: &Connection, case_id: &str) -> Result<Vec<NetRow>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT owner, pid, proto, local_addr, local_port, foreign_addr, foreign_port, state, created_utc, source_plugin, source_line
             FROM net WHERE case_id = ?1 ORDER BY seq ASC",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params![case_id], |row| {
            Ok(NetRow {
                owner: row.get(0)?,
                pid: row.get(1)?,
                proto: row.get(2)?,
                local_addr: row.get(3)?,
                local_port: row.get(4)?,
                foreign_addr: row.get(5)?,
                foreign_port: row.get(6)?,
                state: row.get(7)?,
                created_utc: row.get(8)?,
                source_plugin: row.get(9)?,
                source_line: row.get(10)?,
            })
        })
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    let mut first_source: std::collections::HashMap<_, Option<String>> = Default::default();
    Ok(rows
        .into_iter()
        .filter(|r: &NetRow| {
            let socket = (
                r.pid,
                r.proto.clone(),
                r.local_addr.clone(),
                r.local_port,
                r.foreign_addr.clone(),
                r.foreign_port,
                r.state.clone(),
                r.created_utc.clone(),
            );
            let source = first_source
                .entry(socket)
                .or_insert_with(|| r.source_plugin.clone());
            *source == r.source_plugin
        })
        .collect())
}

/// Replaces the process rows of the timeline. Imported event log rows are put
/// back from `evtx_events` in the same transaction: a rescan of the image says
/// nothing about them.
pub fn replace_timeline(
    conn: &mut Connection,
    case_id: &str,
    rows: &[TimelineRow],
) -> Result<(), String> {
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    tx.execute("DELETE FROM timeline WHERE case_id = ?1", params![case_id])
        .map_err(|e| e.to_string())?;
    {
        let mut stmt = tx
            .prepare(
                "INSERT INTO timeline (case_id, seq, utc, kind, label, source, tone) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )
            .map_err(|e| e.to_string())?;
        for (i, r) in rows.iter().enumerate() {
            stmt.execute(params![
                case_id, i as i64, r.utc, r.kind, r.label, r.source, r.tone
            ])
            .map_err(|e| format!("تعذر حفظ الخط الزمني: {e}"))?;
        }
    }
    write_evtx_timeline(&tx, case_id)?;
    tx.commit().map_err(|e| e.to_string())
}

pub fn timeline(conn: &Connection, case_id: &str) -> Result<Vec<TimelineRow>, String> {
    let mut stmt = conn
        .prepare("SELECT utc, kind, label, source, tone FROM timeline WHERE case_id = ?1 ORDER BY seq ASC")
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params![case_id], |row| {
            Ok(TimelineRow {
                utc: row.get(0)?,
                kind: row.get(1)?,
                label: row.get(2)?,
                source: row.get(3)?,
                tone: row.get(4)?,
            })
        })
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    Ok(rows)
}

pub fn replace_mem(conn: &mut Connection, case_id: &str, rows: &[MemRow]) -> Result<(), String> {
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    tx.execute("DELETE FROM mem WHERE case_id = ?1", params![case_id])
        .map_err(|e| e.to_string())?;
    {
        let mut stmt = tx
            .prepare(
                "INSERT INTO mem (case_id, seq, pid, process, protection, start_vpn, end_vpn, starts_mz, header_read, source_plugin, source_line)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            )
            .map_err(|e| e.to_string())?;
        for (i, r) in rows.iter().enumerate() {
            stmt.execute(params![
                case_id,
                i as i64,
                r.pid,
                r.process,
                r.protection,
                r.start_vpn,
                r.end_vpn,
                r.starts_mz,
                r.header_read,
                r.source_plugin,
                r.source_line
            ])
            .map_err(|e| format!("تعذر حفظ مناطق الذاكرة: {e}"))?;
        }
    }
    tx.commit().map_err(|e| e.to_string())
}

/// Open cases holding regions whose first bytes were never looked at.
pub fn cases_with_unread_headers(conn: &Connection) -> Result<Vec<String>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT DISTINCT m.case_id FROM mem m JOIN cases c ON c.id = m.case_id
             WHERE m.header_read = 0 AND c.sealed_utc IS NULL ORDER BY m.case_id",
        )
        .map_err(|e| e.to_string())?;
    let ids = stmt
        .query_map([], |row| row.get(0))
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    Ok(ids)
}

pub fn mem(conn: &Connection, case_id: &str) -> Result<Vec<MemRow>, String> {
    let mut stmt = conn
        .prepare("SELECT pid, process, protection, start_vpn, end_vpn, starts_mz, header_read, source_plugin, source_line FROM mem WHERE case_id = ?1 ORDER BY seq ASC")
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params![case_id], |row| {
            Ok(MemRow {
                pid: row.get(0)?,
                process: row.get(1)?,
                protection: row.get(2)?,
                start_vpn: row.get(3)?,
                end_vpn: row.get(4)?,
                starts_mz: row.get(5)?,
                header_read: row.get(6)?,
                source_plugin: row.get(7)?,
                source_line: row.get(8)?,
            })
        })
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    Ok(rows)
}

/// Replaces the whole assessment: score, per-row findings and rule count.
/// Replaces what one listing comparison (PsXView or LdrModules) reported.
pub fn replace_listing_findings(
    conn: &mut Connection,
    case_id: &str,
    plugin: &str,
    rows: &[FindingRow],
) -> Result<(), String> {
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    clear_plugin_results(&tx, case_id, plugin)?;
    {
        let mut stmt = tx
            .prepare(
                "INSERT INTO listing_findings (case_id, plugin, seq, pid, rule_id, tone, evidence, source_line)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )
            .map_err(|e| e.to_string())?;
        for (i, f) in rows.iter().enumerate() {
            stmt.execute(params![
                case_id,
                plugin,
                i as i64,
                f.pid,
                f.rule_id,
                f.tone,
                f.evidence,
                f.source_line
            ])
            .map_err(|e| format!("تعذر حفظ نتائج مقارنة القوائم: {e}"))?;
        }
    }
    tx.commit().map_err(|e| e.to_string())
}

pub fn listing_findings(conn: &Connection, case_id: &str) -> Result<Vec<FindingRow>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT pid, rule_id, tone, evidence, plugin, source_line
             FROM listing_findings WHERE case_id = ?1 ORDER BY plugin DESC, seq ASC",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params![case_id], |row| {
            Ok(FindingRow {
                kind: "proc".into(),
                pid: row.get(0)?,
                rule_id: row.get(1)?,
                tone: row.get(2)?,
                state: "review".into(),
                weight: 0,
                evidence: row.get(3)?,
                target: None,
                source_plugin: row.get(4)?,
                source_line: row.get(5)?,
                attack_id: None,
                attack_name: None,
                attack_tactic: None,
            })
        })
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    Ok(rows)
}

pub fn replace_assessment(
    conn: &mut Connection,
    case_id: &str,
    assessment: Option<&AssessmentRow>,
    findings: &[FindingRow],
) -> Result<(), String> {
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    // No assessment means nothing was read: an old score must not outlive it.
    if let Some(assessment) = assessment {
        tx.execute(
            "INSERT INTO assessments (case_id, score, level, matched, evaluated_utc, rules_count, warning)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(case_id) DO UPDATE SET score = excluded.score, level = excluded.level,
               matched = excluded.matched, evaluated_utc = excluded.evaluated_utc,
               rules_count = excluded.rules_count, warning = excluded.warning",
            params![
                case_id,
                assessment.score,
                assessment.level,
                assessment.matched,
                assessment.evaluated_utc,
                assessment.rules_count,
                assessment.warning
            ],
        )
        .map_err(|e| format!("تعذر حفظ التقييم: {e}"))?;
    } else {
        tx.execute(
            "DELETE FROM assessments WHERE case_id = ?1",
            params![case_id],
        )
        .map_err(|e| format!("تعذر مسح التقييم السابق: {e}"))?;
    }
    tx.execute("DELETE FROM findings WHERE case_id = ?1", params![case_id])
        .map_err(|e| e.to_string())?;
    {
        let mut stmt = tx
            .prepare(
                "INSERT INTO findings (case_id, seq, kind, pid, rule_id, tone, state, weight, evidence, target, source_plugin, source_line, attack_id, attack_name, attack_tactic)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            )
            .map_err(|e| e.to_string())?;
        for (i, f) in findings.iter().enumerate() {
            stmt.execute(params![
                case_id,
                i as i64,
                f.kind,
                f.pid,
                f.rule_id,
                f.tone,
                f.state,
                f.weight,
                f.evidence,
                f.target,
                f.source_plugin,
                f.source_line,
                f.attack_id,
                f.attack_name,
                f.attack_tactic
            ])
            .map_err(|e| format!("تعذر حفظ نتائج القواعد: {e}"))?;
        }
    }
    tx.commit().map_err(|e| e.to_string())
}

pub fn assessment(conn: &Connection, case_id: &str) -> Result<Option<AssessmentRow>, String> {
    conn.query_row(
        "SELECT score, level, matched, evaluated_utc, rules_count, warning FROM assessments WHERE case_id = ?1",
        params![case_id],
        |row| {
            Ok(AssessmentRow {
                score: row.get(0)?,
                level: row.get(1)?,
                matched: row.get(2)?,
                evaluated_utc: row.get(3)?,
                rules_count: row.get(4)?,
                warning: row.get(5)?,
            })
        },
    )
    .optional()
    .map_err(|e| format!("تعذر قراءة التقييم: {e}"))
}

pub fn findings(conn: &Connection, case_id: &str) -> Result<Vec<FindingRow>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT kind, pid, rule_id, tone, state, weight, evidence, target, source_plugin, source_line, attack_id, attack_name, attack_tactic
             FROM findings WHERE case_id = ?1 ORDER BY seq ASC",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params![case_id], |row| {
            Ok(FindingRow {
                kind: row.get(0)?,
                pid: row.get(1)?,
                rule_id: row.get(2)?,
                tone: row.get(3)?,
                state: row.get(4)?,
                weight: row.get(5)?,
                evidence: row.get(6)?,
                target: row.get(7)?,
                source_plugin: row.get(8)?,
                source_line: row.get(9)?,
                attack_id: row.get(10)?,
                attack_name: row.get(11)?,
                attack_tactic: row.get(12)?,
            })
        })
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    Ok(rows)
}

pub fn audit_rows(conn: &Connection, case_id: &str) -> Result<Vec<AuditRow>, String> {
    let mut stmt = conn
        .prepare("SELECT id, utc, action, detail FROM audit WHERE case_id = ?1 ORDER BY id ASC LIMIT 500")
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params![case_id], |row| {
            Ok(AuditRow {
                id: row.get(0)?,
                utc: row.get(1)?,
                action: row.get(2)?,
                detail: row.get(3)?,
            })
        })
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    Ok(rows)
}

/// One row of the audit chain with everything needed to recompute its hash
/// outside this application: the case id is part of the link.
#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ChainRow {
    pub id: i64,
    pub case_id: String,
    pub utc: String,
    pub action: String,
    pub detail: String,
    pub prev_hash: String,
    pub hash: String,
}

pub fn audit_chain_rows(conn: &Connection) -> Result<Vec<ChainRow>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT id, COALESCE(case_id, ''), utc, action, detail, prev_hash, hash
             FROM audit ORDER BY id ASC",
        )
        .map_err(|e| format!("تعذر قراءة سلسلة التدقيق: {e}"))?;
    let rows = stmt
        .query_map([], |row| {
            Ok(ChainRow {
                id: row.get(0)?,
                case_id: row.get(1)?,
                utc: row.get(2)?,
                action: row.get(3)?,
                detail: row.get(4)?,
                prev_hash: row.get(5)?,
                hash: row.get(6)?,
            })
        })
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    Ok(rows)
}

/// Audit rows for one case, re-linked as a self-contained chain rooted at
/// CHAIN_SEED. The stored hash columns belong to the global chain, so a package
/// can carry a verifiable per-case subchain without exporting other cases.
pub fn audit_case_chain_rows(conn: &Connection, case_id: &str) -> Result<Vec<ChainRow>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT id, utc, action, detail FROM audit
             WHERE case_id = ?1 ORDER BY id ASC",
        )
        .map_err(|e| format!("تعذر قراءة سلسلة القضية: {e}"))?;
    let raw = stmt
        .query_map([case_id], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })
        .map_err(|e| format!("تعذر قراءة سلسلة القضية: {e}"))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|e| format!("تعذر قراءة سلسلة القضية: {e}"))?;

    let mut prev = CHAIN_SEED.to_string();
    let mut rows = Vec::with_capacity(raw.len());
    for (id, utc, action, detail) in raw {
        let hash = audit_hash(&prev, id, &utc, case_id, &action, &detail);
        rows.push(ChainRow {
            id,
            case_id: case_id.to_string(),
            utc,
            action,
            detail,
            prev_hash: prev.clone(),
            hash: hash.clone(),
        });
        prev = hash;
    }
    Ok(rows)
}

pub fn audit(
    conn: &Connection,
    case_id: Option<&str>,
    action: &str,
    detail: &str,
) -> Result<String, String> {
    // One transaction: the previous link, the new row and its hash either all
    // land or none do, so the chain never has a gap.
    let tx = conn
        .unchecked_transaction()
        .map_err(|e| format!("تعذر بدء معاملة التدقيق: {e}"))?;
    let prev: String = tx
        .query_row(
            "SELECT hash FROM audit ORDER BY id DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| format!("تعذر قراءة آخر رابط تدقيق: {e}"))?
        .filter(|hash: &String| !hash.is_empty())
        .unwrap_or_else(|| CHAIN_SEED.to_string());
    let utc = crate::timefmt::now_utc();
    tx.execute(
        "INSERT INTO audit (case_id, utc, action, detail, prev_hash) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![case_id, utc, action, detail, prev],
    )
    .map_err(|e| format!("تعذر كتابة سجل التدقيق: {e}"))?;
    let id = tx.last_insert_rowid();
    let hash = audit_hash(&prev, id, &utc, case_id.unwrap_or(""), action, detail);
    tx.execute(
        "UPDATE audit SET hash = ?2 WHERE id = ?1",
        params![id, hash],
    )
    .map_err(|e| format!("تعذر ربط سجل التدقيق: {e}"))?;
    tx.commit()
        .map_err(|e| format!("تعذر إنهاء سطر التدقيق: {e}"))?;
    Ok(hash)
}

/// Walks the whole chain and returns the first row that does not match.
/// A single edited or deleted row shows up here; nothing else can hide.
pub fn verify_chain(conn: &Connection) -> Result<AuditChain, String> {
    let rows: Vec<(i64, String, String, String, String, String, String)> = {
        let mut stmt = conn
            .prepare(
                "SELECT id, COALESCE(case_id, ''), utc, action, detail, prev_hash, hash
                 FROM audit ORDER BY id ASC",
            )
            .map_err(|e| format!("تعذر قراءة سلسلة التدقيق: {e}"))?;
        let iter = stmt
            .query_map([], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                ))
            })
            .map_err(|e| e.to_string())?;
        iter.collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?
    };

    let mut prev = CHAIN_SEED.to_string();
    let mut ok = true;
    let mut broken_at = None;
    let mut head = CHAIN_SEED.to_string();
    for (id, case_id, utc, action, detail, prev_hash, hash) in &rows {
        let expect = audit_hash(&prev, *id, utc, case_id, action, detail);
        if *prev_hash != prev || *hash != expect {
            ok = false;
            if broken_at.is_none() {
                broken_at = Some(*id);
            }
        }
        // Follow the stored link so a single bad row does not cascade into
        // reporting every later row as broken too.
        prev = hash.clone();
        head = hash.clone();
    }
    Ok(AuditChain {
        ok,
        entries: rows.len() as i64,
        head,
        broken_at,
        checked_utc: crate::timefmt::now_utc(),
    })
}

/// Refuses any change to a sealed case. The message tells the analyst how to
/// reopen it, because a silent refusal would look like a broken button.
pub fn ensure_open(conn: &Connection, case_id: &str) -> Result<(), String> {
    let sealed: Option<String> = conn
        .query_row(
            "SELECT sealed_utc FROM cases WHERE id = ?1",
            params![case_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| format!("تعذر قراءة حالة الختم: {e}"))?
        .flatten();
    match sealed {
        Some(utc) => Err(format!(
            "القضية مختومة منذ {utc}؛ أعد فتحها بسبب مكتوب قبل أي تعديل."
        )),
        None => Ok(()),
    }
}

pub fn set_sealed(
    conn: &Connection,
    case_id: &str,
    sealed_utc: Option<&str>,
) -> Result<(), String> {
    conn.execute(
        "UPDATE cases SET sealed_utc = ?2 WHERE id = ?1",
        params![case_id, sealed_utc],
    )
    .map(|_| ())
    .map_err(|e| format!("تعذر تحديث ختم القضية: {e}"))
}

#[allow(clippy::too_many_arguments)] // one parameter per bound column of the INSERT below
pub fn insert_seal(
    conn: &Connection,
    case_id: &str,
    sealed_utc: &str,
    chain_head: &str,
    reports: &str,
    seal_hash: &str,
    runs_sha256: &str,
    signature: Option<&str>,
    public_key: Option<&str>,
) -> Result<i64, String> {
    conn.execute(
        "INSERT INTO case_seals (case_id, sealed_utc, chain_head, reports, seal_hash, runs_sha256, signature, public_key)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![case_id, sealed_utc, chain_head, reports, seal_hash, runs_sha256, signature, public_key],
    )
    .map_err(|e| format!("تعذر حفظ ختم القضية: {e}"))?;
    Ok(conn.last_insert_rowid())
}

/// The seal that is still in force (not reopened), if any.
pub fn open_seal(conn: &Connection, case_id: &str) -> Result<Option<SealRow>, String> {
    conn.query_row(
        "SELECT id, case_id, sealed_utc, chain_head, reports, seal_hash, runs_sha256, signature, public_key, reopened_utc, reopen_reason
         FROM case_seals WHERE case_id = ?1 AND reopened_utc IS NULL
         ORDER BY id DESC LIMIT 1",
        params![case_id],
        |row| {
            Ok(SealRow {
                id: row.get(0)?,
                case_id: row.get(1)?,
                sealed_utc: row.get(2)?,
                chain_head: row.get(3)?,
                reports: row.get(4)?,
                seal_hash: row.get(5)?,
                runs_sha256: row.get(6)?,
                signature: row.get(7)?,
                public_key: row.get(8)?,
                reopened_utc: row.get(9)?,
                reopen_reason: row.get(10)?,
            })
        },
    )
    .optional()
    .map_err(|e| format!("تعذر قراءة ختم القضية: {e}"))
}

/// The case a note belongs to, used to apply the seal to note edits that only
/// carry a note id.
pub fn note_case_id(conn: &Connection, id: i64) -> Result<Option<String>, String> {
    conn.query_row(
        "SELECT case_id FROM notes WHERE id = ?1",
        params![id],
        |row| row.get(0),
    )
    .optional()
    .map_err(|e| format!("تعذر قراءة ملاحظة: {e}"))
}

pub fn reopen_seal(conn: &Connection, seal_id: i64, utc: &str, reason: &str) -> Result<(), String> {
    conn.execute(
        "UPDATE case_seals SET reopened_utc = ?2, reopen_reason = ?3 WHERE id = ?1",
        params![seal_id, utc, reason],
    )
    .map(|_| ())
    .map_err(|e| format!("تعذر فتح الختم: {e}"))
}

/// Append-only text mirror of the audit trail inside the case folder.
pub fn append_audit_file(
    dir: &Path,
    utc: &str,
    case_id: &str,
    action: &str,
    detail: &str,
) -> Result<(), String> {
    use std::io::Write;
    std::fs::create_dir_all(dir).map_err(|e| format!("تعذر الوصول إلى مجلد القضية: {e}"))?;
    let path = dir.join("audit.log");
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| format!("تعذر فتح سجل التدقيق: {e}"))?;
    writeln!(file, "{utc}\t{case_id}\t{action}\t{detail}")
        .map_err(|e| format!("تعذر الكتابة في سجل التدقيق: {e}"))?;
    Ok(())
}

pub fn insert_note(
    conn: &Connection,
    case_id: &str,
    target_kind: &str,
    target_id: Option<&str>,
    text: &str,
    tag: Option<&str>,
    status: &str,
) -> Result<i64, String> {
    conn.execute(
        "INSERT INTO notes (case_id, target_kind, target_id, text, tag, status, created_utc)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            case_id,
            target_kind,
            target_id,
            text,
            tag,
            status,
            crate::timefmt::now_utc()
        ],
    )
    .map_err(|e| format!("تعذر حفظ الملاحظة: {e}"))?;
    Ok(conn.last_insert_rowid())
}

pub fn notes(conn: &Connection, case_id: &str) -> Result<Vec<NoteRow>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT id, case_id, target_kind, target_id, text, tag, status, created_utc
             FROM notes WHERE case_id = ?1 ORDER BY id DESC",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params![case_id], |row| {
            Ok(NoteRow {
                id: row.get(0)?,
                case_id: row.get(1)?,
                target_kind: row.get(2)?,
                target_id: row.get(3)?,
                text: row.get(4)?,
                tag: row.get(5)?,
                status: row.get(6)?,
                created_utc: row.get(7)?,
            })
        })
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    Ok(rows)
}

pub fn set_note_status(conn: &Connection, id: i64, status: &str) -> Result<(), String> {
    conn.execute(
        "UPDATE notes SET status = ?2 WHERE id = ?1",
        params![id, status],
    )
    .map_err(|e| format!("تعذر تحديث الملاحظة: {e}"))?;
    Ok(())
}

pub fn delete_note(conn: &Connection, id: i64) -> Result<(), String> {
    let case_id: Option<String> = conn
        .query_row(
            "SELECT case_id FROM notes WHERE id = ?1",
            params![id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| format!("تعذر قراءة الملاحظة: {e}"))?;
    conn.execute("DELETE FROM notes WHERE id = ?1", params![id])
        .map_err(|e| format!("تعذر حذف الملاحظة: {e}"))?;
    if let Some(case_id) = case_id {
        let _ = rebuild_search(conn, &case_id);
    }
    Ok(())
}

/// Replaces the stored matches of one plugin, so a re-run supersedes the previous
/// scan of the same plugin while the raw output stays under `raw/`.
pub fn replace_yara_matches(
    conn: &mut Connection,
    case_id: &str,
    plugin: &str,
    rows: &[YaraMatchRow],
) -> Result<(), String> {
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    tx.execute(
        "DELETE FROM yara_matches WHERE case_id = ?1 AND plugin = ?2",
        params![case_id, plugin],
    )
    .map_err(|e| format!("تعذر تحديث مطابقات YARA: {e}"))?;
    {
        let mut stmt = tx
            .prepare(
                "INSERT INTO yara_matches (case_id, seq, rule, component, target, pid, offset, value, plugin, rules_path, rules_sha256, scanned_utc)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            )
            .map_err(|e| e.to_string())?;
        for (i, r) in rows.iter().enumerate() {
            stmt.execute(params![
                case_id,
                i as i64,
                r.rule,
                r.component,
                r.target,
                r.pid,
                r.offset,
                r.value,
                r.plugin,
                r.rules_path,
                r.rules_sha256,
                r.scanned_utc,
            ])
            .map_err(|e| format!("تعذر حفظ مطابقة YARA: {e}"))?;
        }
    }
    tx.commit().map_err(|e| e.to_string())
}

pub fn yara_matches(
    conn: &Connection,
    case_id: &str,
    limit: i64,
) -> Result<Vec<YaraMatchRow>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT rule, component, target, pid, offset, value, plugin, rules_path, rules_sha256, scanned_utc
             FROM yara_matches WHERE case_id = ?1 ORDER BY plugin ASC, seq ASC LIMIT ?2",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params![case_id, limit.max(1)], |row| {
            Ok(YaraMatchRow {
                rule: row.get(0)?,
                component: row.get(1)?,
                target: row.get(2)?,
                pid: row.get(3)?,
                offset: row.get(4)?,
                value: row.get(5)?,
                plugin: row.get(6)?,
                rules_path: row.get(7)?,
                rules_sha256: row.get(8)?,
                scanned_utc: row.get(9)?,
            })
        })
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    Ok(rows)
}

pub fn yara_counts(conn: &Connection, case_id: &str) -> Result<Vec<YaraRuleCount>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT rule, plugin, COUNT(*) FROM yara_matches WHERE case_id = ?1
             GROUP BY rule, plugin ORDER BY COUNT(*) DESC, rule ASC",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params![case_id], |row| {
            Ok(YaraRuleCount {
                rule: row.get(0)?,
                plugin: row.get(1)?,
                count: row.get(2)?,
            })
        })
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    Ok(rows)
}

/// Replaces the stored extracted-file hashes of a case (one row per dumped file).
pub fn replace_file_hashes(
    conn: &mut Connection,
    case_id: &str,
    rows: &[FileHashRow],
) -> Result<(), String> {
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    tx.execute(
        "DELETE FROM file_hashes WHERE case_id = ?1",
        params![case_id],
    )
    .map_err(|e| format!("تعذر تحديث بصمات الملفات: {e}"))?;
    {
        let mut stmt = tx
            .prepare(
                "INSERT INTO file_hashes (case_id, seq, file_name, path, size, sha256, dumped_utc)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )
            .map_err(|e| e.to_string())?;
        for (i, r) in rows.iter().enumerate() {
            stmt.execute(params![
                case_id,
                i as i64,
                r.name,
                r.path,
                r.size,
                r.sha256,
                r.dumped_utc,
            ])
            .map_err(|e| format!("تعذر حفظ بصمة ملف: {e}"))?;
        }
    }
    tx.commit().map_err(|e| e.to_string())
}

pub fn file_hashes(
    conn: &Connection,
    case_id: &str,
    limit: i64,
) -> Result<Vec<FileHashRow>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT file_name, path, size, sha256, dumped_utc FROM file_hashes
             WHERE case_id = ?1 ORDER BY seq ASC LIMIT ?2",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params![case_id, limit.max(1)], |row| {
            Ok(FileHashRow {
                name: row.get(0)?,
                path: row.get(1)?,
                size: row.get(2)?,
                sha256: row.get(3)?,
                dumped_utc: row.get(4)?,
            })
        })
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    Ok(rows)
}

pub fn delete_file_hashes(conn: &Connection, case_id: &str) -> Result<(), String> {
    conn.execute(
        "DELETE FROM file_hashes WHERE case_id = ?1",
        params![case_id],
    )
    .map_err(|e| format!("تعذر مسح بصمات الملفات: {e}"))?;
    Ok(())
}

pub fn file_hash_count(conn: &Connection, case_id: &str) -> Result<i64, String> {
    conn.query_row(
        "SELECT COUNT(*) FROM file_hashes WHERE case_id = ?1",
        params![case_id],
        |row| row.get(0),
    )
    .map_err(|e| format!("تعذر عد بصمات الملفات: {e}"))
}

/// Replaces the stored persistence findings of a case after a fresh analysis.
pub fn replace_persistence_findings(
    conn: &mut Connection,
    case_id: &str,
    findings: &[PersistenceFinding],
    analyzed_utc: &str,
) -> Result<(), String> {
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    tx.execute(
        "DELETE FROM persistence_findings WHERE case_id = ?1",
        params![case_id],
    )
    .map_err(|e| format!("تعذر تحديث نتائج الثبات: {e}"))?;
    {
        let mut stmt = tx
            .prepare(
                "INSERT INTO persistence_findings
                   (case_id, seq, os, kind, path, detail, mitre, confidence, sha256, source_pid, source_process, analyzed_utc)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            )
            .map_err(|e| e.to_string())?;
        for (i, f) in findings.iter().enumerate() {
            stmt.execute(params![
                case_id,
                i as i64,
                f.os,
                f.kind,
                f.path,
                f.detail,
                f.mitre,
                f.confidence,
                f.sha256,
                f.source_pid,
                f.source_process,
                analyzed_utc,
            ])
            .map_err(|e| format!("تعذر حفظ نتيجة ثبات: {e}"))?;
        }
    }
    tx.commit().map_err(|e| e.to_string())
}

pub fn persistence_rows(
    conn: &Connection,
    case_id: &str,
    limit: i64,
) -> Result<Vec<PersistenceRow>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT os, kind, path, detail, mitre, confidence, sha256, source_pid, source_process, analyzed_utc
             FROM persistence_findings WHERE case_id = ?1 ORDER BY seq ASC LIMIT ?2",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params![case_id, limit.max(1)], |row| {
            Ok(PersistenceRow {
                os: row.get(0)?,
                kind: row.get(1)?,
                path: row.get(2)?,
                detail: row.get(3)?,
                mitre: row.get(4)?,
                confidence: row.get(5)?,
                sha256: row.get(6)?,
                source_pid: row.get(7)?,
                source_process: row.get(8)?,
                analyzed_utc: row.get(9)?,
            })
        })
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    Ok(rows)
}

pub fn enrichment_cached(
    conn: &Connection,
    provider: &str,
    hash: &str,
) -> Result<Option<CachedEnrichment>, String> {
    conn.query_row(
        "SELECT provider, hash, status, verdict, detail, fetched_utc
         FROM enrichment_cache WHERE provider = ?1 AND hash = ?2",
        params![provider, hash],
        |row| {
            Ok(CachedEnrichment {
                provider: row.get(0)?,
                hash: row.get(1)?,
                status: row.get(2)?,
                verdict: row.get(3)?,
                detail: row.get(4)?,
                fetched_utc: row.get(5)?,
            })
        },
    )
    .optional()
    .map_err(|e| format!("تعذر قراءة ذاكرة الإثراء: {e}"))
}

pub fn put_enrichment(conn: &Connection, row: &CachedEnrichment) -> Result<(), String> {
    conn.execute(
        "INSERT INTO enrichment_cache (provider, hash, status, verdict, detail, fetched_utc)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(provider, hash) DO UPDATE SET
           status = excluded.status,
           verdict = excluded.verdict,
           detail = excluded.detail,
           fetched_utc = excluded.fetched_utc",
        params![
            row.provider,
            row.hash,
            row.status,
            row.verdict,
            row.detail,
            row.fetched_utc
        ],
    )
    .map_err(|e| format!("تعذر حفظ نتيجة الإثراء: {e}"))?;
    Ok(())
}

pub fn yara_match_total(conn: &Connection, case_id: &str) -> Result<i64, String> {
    conn.query_row(
        "SELECT COUNT(*) FROM yara_matches WHERE case_id = ?1",
        params![case_id],
        |row| row.get(0),
    )
    .map_err(|e| format!("تعذر عد مطابقات YARA: {e}"))
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct SearchRow {
    pub kind: String,
    pub case_id: String,
    pub title: String,
    pub detail: String,
    pub pid: Option<i64>,
}

/// Rebuilds the full-text index of one case from its stored rows.
///
/// Every rebuild starts by deleting the case's rows, so running it twice is the
/// same as running it once, and a stale index is never merged into a fresh one.
pub fn rebuild_search(conn: &Connection, case_id: &str) -> Result<i64, String> {
    let tx = conn
        .unchecked_transaction()
        .map_err(|e| format!("تعذر بدء إعادة بناء الفهرس: {e}"))?;
    tx.execute(
        "DELETE FROM search_index WHERE case_id = ?1",
        params![case_id],
    )
    .map_err(|e| format!("تعذر تفريغ فهرس البحث: {e}"))?;

    let mut rows: Vec<(String, String, String, Option<i64>)> = Vec::new();
    for proc in procs(conn, case_id)? {
        rows.push((
            "process".to_string(),
            format!("{} (PID {})", proc.name, proc.pid),
            format!(
                "{} {}",
                proc.path.clone().unwrap_or_default(),
                proc.cmd.clone().unwrap_or_default()
            )
            .trim()
            .to_string(),
            Some(proc.pid),
        ));
    }
    for conn_row in net(conn, case_id)? {
        rows.push((
            "network".to_string(),
            format!(
                "{} {}:{} → {}:{}",
                conn_row.owner,
                conn_row.local_addr,
                conn_row.local_port,
                conn_row.foreign_addr,
                conn_row.foreign_port
            ),
            format!("{} {}", conn_row.proto, conn_row.state),
            Some(conn_row.pid),
        ));
    }
    // Event rows are already indexed from `evtx_events`; indexing the copied
    // timeline rows as well would return every event twice.
    for event in timeline(conn, case_id)?
        .into_iter()
        .filter(|e| e.kind != "event")
    {
        rows.push((
            "timeline".to_string(),
            event.label,
            format!("{} · {}", event.utc, event.source),
            None,
        ));
    }
    for finding in findings(conn, case_id)? {
        rows.push((
            "finding".to_string(),
            format!("{} · PID {}", finding.rule_id, finding.pid),
            format!(
                "{} {}",
                finding.evidence,
                finding.target.unwrap_or_default()
            ),
            Some(finding.pid),
        ));
    }
    for note in notes(conn, case_id)? {
        rows.push((
            "note".to_string(),
            note.text.chars().take(120).collect(),
            format!("{} · {}", note.status, note.created_utc),
            None,
        ));
    }
    for file in file_hashes(conn, case_id, 100_000)? {
        rows.push((
            "file".to_string(),
            format!("{} ({} B)", file.name, file.size),
            format!("sha256 {} · {}", file.sha256, file.path),
            None,
        ));
    }
    for m in yara_matches(conn, case_id, 100_000)? {
        rows.push((
            "yara".to_string(),
            m.rule,
            format!(
                "{} {} {}",
                m.target.unwrap_or_default(),
                m.component.unwrap_or_default(),
                m.value.unwrap_or_default()
            ),
            m.pid,
        ));
    }
    for event in evtx_events(conn, case_id, 100_000)? {
        rows.push((
            "event".to_string(),
            format!("{} · {}", event.provider, event.event_id),
            format!(
                "{} {} {} {}",
                event.utc,
                event.channel,
                event.process.unwrap_or_default(),
                event.computer
            )
            .trim()
            .to_string(),
            event.pid,
        ));
    }

    {
        let mut stmt = tx
            .prepare(
                "INSERT INTO search_index (case_id, kind, title, detail, pid) VALUES (?1, ?2, ?3, ?4, ?5)",
            )
            .map_err(|e| format!("تعذر تهيئة فهرس البحث: {e}"))?;
        for (kind, title, detail, pid) in &rows {
            stmt.execute(params![case_id, kind, title, detail, pid])
                .map_err(|e| format!("تعذر كتابة فهرس البحث: {e}"))?;
        }
    }
    tx.commit()
        .map_err(|e| format!("تعذر إنهاء إعادة بناء الفهرس: {e}"))?;
    Ok(rows.len() as i64)
}

/// Fills the index of every case that has none, and leaves filled ones alone.
pub fn ensure_search_index(conn: &Connection) -> Result<usize, String> {
    let mut rebuilt = 0;
    for case in list_cases(conn)? {
        let indexed: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM search_index WHERE case_id = ?1",
                params![case.id],
                |row| row.get(0),
            )
            .map_err(|e| format!("تعذر قراءة فهرس البحث: {e}"))?;
        if indexed == 0 && rebuild_search(conn, &case.id)? > 0 {
            rebuilt += 1;
        }
    }
    Ok(rebuilt)
}

/// Drops a case's rows from the index (used when the case is deleted).
pub fn forget_search(conn: &Connection, case_id: &str) -> Result<(), String> {
    conn.execute(
        "DELETE FROM search_index WHERE case_id = ?1",
        params![case_id],
    )
    .map_err(|e| format!("تعذر حذف فهرس البحث: {e}"))?;
    Ok(())
}

/// Turns what the analyst typed into an FTS5 query: every word must appear and
/// the last one may be a prefix, so typing "netsc" still finds "netscan".
/// Quoting each token keeps FTS5 operators (OR, NOT, *, ":") from being
/// interpreted as syntax and turning a search box into an error message.
fn fts_query(raw: &str) -> Option<String> {
    let tokens: Vec<String> = raw
        .split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|t| !t.is_empty())
        .map(|t| t.to_lowercase())
        .collect();
    if tokens.is_empty() {
        return None;
    }
    let last = tokens.len() - 1;
    Some(
        tokens
            .iter()
            .enumerate()
            .map(|(i, t)| {
                if i == last {
                    format!("\"{t}\"*")
                } else {
                    format!("\"{t}\"")
                }
            })
            .collect::<Vec<_>>()
            .join(" AND "),
    )
}

/// Full-text search across every case, best matches first.
pub fn search_rows(conn: &Connection, raw: &str, limit: i64) -> Result<Vec<SearchRow>, String> {
    let Some(query) = fts_query(raw) else {
        return Ok(Vec::new());
    };
    let mut stmt = conn
        .prepare(
            "SELECT kind, case_id, title, detail, pid FROM search_index
             WHERE search_index MATCH ?1 ORDER BY rank LIMIT ?2",
        )
        .map_err(|e| format!("تعذر تهيئة البحث: {e}"))?;
    let rows = stmt
        .query_map(params![query, limit], |row| {
            Ok(SearchRow {
                kind: row.get(0)?,
                case_id: row.get(1)?,
                title: row.get(2)?,
                detail: row.get(3)?,
                pid: row.get(4)?,
            })
        })
        .map_err(|e| format!("تعذر تنفيذ البحث: {e}"))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|e| format!("تعذر قراءة نتيجة بحث: {e}"))?);
    }
    Ok(out)
}

/// One rule after folding every scanner that matched it into a single line.
#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct MergedYaraRule {
    pub rule: String,
    /// high | medium | low — derived from independent sources, not from row count.
    pub confidence: String,
    pub plugins: Vec<String>,
    pub matches: i64,
    pub processes: i64,
    pub offsets: i64,
    pub sample_target: Option<String>,
    pub reason: String,
}

/// Merges YARA matches per rule and grades the agreement between scanners.
///
/// A rule found by both `YaraScan` (physical memory) and `VadYaraScan`
/// (per-process VADs) is two independent observations, which is why repeated
/// rows alone never earn `high`.
pub fn merged_yara_rules(
    conn: &Connection,
    case_id: &str,
    limit: i64,
) -> Result<Vec<MergedYaraRule>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT rule, COUNT(*) AS n, COUNT(DISTINCT plugin), COUNT(DISTINCT pid),
                    COUNT(DISTINCT offset), MIN(target), GROUP_CONCAT(DISTINCT plugin)
             FROM yara_matches WHERE case_id = ?1 GROUP BY rule ORDER BY n DESC LIMIT ?2",
        )
        .map_err(|e| format!("تعذر قراءة مطابقات YARA: {e}"))?;
    let rows = stmt
        .query_map(params![case_id, limit], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, Option<String>>(5)?,
                row.get::<_, Option<String>>(6)?,
            ))
        })
        .map_err(|e| format!("تعذر تنفيذ استعلام YARA: {e}"))?;

    let mut out = Vec::new();
    for row in rows {
        let (rule, matches, plugins, processes, offsets, target, plugin_list) =
            row.map_err(|e| format!("تعذر قراءة مطابقة YARA: {e}"))?;
        let (confidence, reason) = if plugins >= 2 {
            (
                "high",
                format!("مطابقة من {plugins} إضافتين مستقلتين — مصدران يتفقان"),
            )
        } else if processes >= 3 || offsets >= 3 {
            (
                "medium",
                format!("ماسح واحد، لكنها تكررت في {processes} عملية و{offsets} موضعاً"),
            )
        } else {
            (
                "low",
                "مطابقة واحدة من ماسح واحد — تحقق منها قبل الاعتماد".to_string(),
            )
        };
        out.push(MergedYaraRule {
            rule,
            confidence: confidence.to_string(),
            plugins: plugin_list
                .unwrap_or_default()
                .split(',')
                .filter(|p| !p.is_empty())
                .map(|p| p.to_string())
                .collect(),
            matches,
            processes,
            offsets,
            sample_target: target,
            reason,
        });
    }
    out.sort_by_key(|r| match r.confidence.as_str() {
        "high" => 0,
        "medium" => 1,
        _ => 2,
    });
    Ok(out)
}

/// Measured cost of a plugin, averaged over the runs that succeeded.
#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct PluginTiming {
    pub plugin: String,
    pub secs: f64,
    pub samples: i64,
}

pub fn set_scan_plan(conn: &Connection, case_id: &str, plugins: &[String]) -> Result<(), String> {
    let json = serde_json::to_string(plugins).map_err(|e| format!("تعذر حفظ خطة الفحص: {e}"))?;

    conn.execute(
        "INSERT INTO scan_plans(case_id, plugins, updated_utc) VALUES(?1, ?2, ?3)
         ON CONFLICT(case_id) DO UPDATE SET plugins = excluded.plugins, updated_utc = excluded.updated_utc",
        rusqlite::params![case_id, json, crate::timefmt::now_utc()],
    )
    .map_err(|e| format!("تعذر حفظ خطة الفحص: {e}"))?;

    Ok(())
}

pub fn scan_plan(conn: &Connection, case_id: &str) -> Result<Vec<String>, String> {
    let raw: Option<String> = conn
        .query_row(
            "SELECT plugins FROM scan_plans WHERE case_id = ?1",
            [case_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| format!("تعذر قراءة خطة الفحص: {e}"))?;

    let Some(raw) = raw else {
        return Ok(Vec::new());
    };

    serde_json::from_str(&raw).map_err(|e| format!("خطة الفحص المحفوظة غير صالحة: {e}"))
}

pub fn plugin_timings(conn: &Connection) -> Result<Vec<PluginTiming>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT plugin, AVG(duration_ms) / 1000.0, COUNT(*)
             FROM plugin_runs WHERE ok = 1 AND duration_ms > 0 GROUP BY plugin",
        )
        .map_err(|e| format!("تعذر قراءة أزمنة التشغيل: {e}"))?;
    let rows = stmt
        .query_map([], |row| {
            Ok(PluginTiming {
                plugin: row.get(0)?,
                secs: row.get(1)?,
                samples: row.get(2)?,
            })
        })
        .map_err(|e| format!("تعذر تنفيذ استعلام الأزمنة: {e}"))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|e| format!("تعذر قراءة زمن إضافة: {e}"))?);
    }
    Ok(out)
}

/// One imported event log record, already linked to a process when the PID
/// existed in the image at that moment.
#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct EvtxRow {
    pub utc: String,
    pub provider: String,
    pub event_id: String,
    pub channel: String,
    pub computer: String,
    pub pid: Option<i64>,
    pub process: Option<String>,
    /// matched | before-process | no-process
    pub verdict: String,
    pub source: String,
}

/// Replaces the events of one source file, so importing the same log twice
/// updates it instead of doubling it; other logs of the case are kept.
pub fn replace_evtx_events(
    conn: &mut Connection,
    case_id: &str,
    source: &str,
    rows: &[EvtxRow],
) -> Result<(), String> {
    let tx = conn
        .transaction()
        .map_err(|e| format!("تعذر بدء حفظ الأحداث: {e}"))?;
    tx.execute(
        "DELETE FROM evtx_events WHERE case_id = ?1 AND source = ?2",
        params![case_id, source],
    )
    .map_err(|e| format!("تعذر تحديث أحداث المصدر: {e}"))?;
    {
        let mut stmt = tx
            .prepare(
                "INSERT INTO evtx_events (case_id, seq, utc, provider, event_id, channel, computer, pid, process, verdict, source)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            )
            .map_err(|e| format!("تعذر تهيئة حفظ الأحداث: {e}"))?;
        for (i, row) in rows.iter().enumerate() {
            stmt.execute(params![
                case_id,
                i as i64,
                row.utc,
                row.provider,
                row.event_id,
                row.channel,
                row.computer,
                row.pid,
                row.process,
                row.verdict,
                row.source
            ])
            .map_err(|e| format!("تعذر حفظ حدث: {e}"))?;
        }
    }
    tx.commit()
        .map_err(|e| format!("تعذر إنهاء حفظ الأحداث: {e}"))
}

pub fn evtx_events(conn: &Connection, case_id: &str, limit: i64) -> Result<Vec<EvtxRow>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT utc, provider, event_id, channel, computer, pid, process, verdict, source
             FROM evtx_events WHERE case_id = ?1 ORDER BY utc DESC, seq DESC LIMIT ?2",
        )
        .map_err(|e| format!("تعذر قراءة الأحداث: {e}"))?;
    let rows = stmt
        .query_map(params![case_id, limit], |row| {
            Ok(EvtxRow {
                utc: row.get(0)?,
                provider: row.get(1)?,
                event_id: row.get(2)?,
                channel: row.get(3)?,
                computer: row.get(4)?,
                pid: row.get(5)?,
                process: row.get(6)?,
                verdict: row.get(7)?,
                source: row.get(8)?,
            })
        })
        .map_err(|e| format!("تعذر تنفيذ استعلام الأحداث: {e}"))?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|e| format!("تعذر قراءة حدث: {e}"))?);
    }
    Ok(out)
}

pub fn evtx_count(conn: &Connection, case_id: &str) -> Result<i64, String> {
    conn.query_row(
        "SELECT COUNT(*) FROM evtx_events WHERE case_id = ?1",
        params![case_id],
        |row| row.get(0),
    )
    .map_err(|e| format!("تعذر عد الأحداث: {e}"))
}

/// Copies the imported events into the case timeline as `kind = 'event'`, so
/// they sit beside process and network activity instead of in a separate list.
/// A re-import replaces its rows: the source rows are already replaced, so the
/// timeline must not accumulate copies of the same log.
pub fn merge_evtx_timeline(conn: &Connection, case_id: &str) -> Result<i64, String> {
    let tx = conn
        .unchecked_transaction()
        .map_err(|e| format!("تعذر بدء دمج الأحداث: {e}"))?;
    let events = write_evtx_timeline(&tx, case_id)?;
    tx.commit()
        .map_err(|e| format!("تعذر إنهاء دمج الأحداث: {e}"))?;
    Ok(events)
}

/// Rewrites the timeline's event rows from `evtx_events`, after its other rows.
/// Runs inside the caller's transaction.
fn write_evtx_timeline(tx: &rusqlite::Transaction<'_>, case_id: &str) -> Result<i64, String> {
    tx.execute(
        "DELETE FROM timeline WHERE case_id = ?1 AND kind = 'event'",
        params![case_id],
    )
    .map_err(|e| format!("تعذر تحديث أحداث الخط الزمني: {e}"))?;
    let start: i64 = tx
        .query_row(
            "SELECT COALESCE(MAX(seq), -1) FROM timeline WHERE case_id = ?1",
            params![case_id],
            |row| row.get(0),
        )
        .map_err(|e| format!("تعذر قراءة الخط الزمني: {e}"))?;

    let events: Vec<EvtxEventRow> = {
        let mut stmt = tx
            .prepare(
                "SELECT utc, provider, event_id, pid, process, verdict FROM evtx_events
                 WHERE case_id = ?1 ORDER BY utc ASC, seq ASC",
            )
            .map_err(|e| format!("تعذر قراءة الأحداث للخط الزمني: {e}"))?;
        let iter = stmt
            .query_map(params![case_id], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            })
            .map_err(|e| e.to_string())?;
        iter.collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?
    };

    {
        let mut stmt = tx
            .prepare(
                "INSERT INTO timeline (case_id, seq, utc, kind, label, source, tone)
                 VALUES (?1, ?2, ?3, 'event', ?4, 'evtx', ?5)",
            )
            .map_err(|e| format!("تعذر تهيئة دمج الأحداث: {e}"))?;
        for (i, (utc, provider, event_id, pid, process, verdict)) in events.iter().enumerate() {
            let mut label = format!("{provider} #{event_id}");
            match (process, pid) {
                (Some(name), Some(id)) => label.push_str(&format!(" · {name} ({id})")),
                (None, Some(id)) => label.push_str(&format!(" · PID {id}")),
                _ => {}
            }
            let tone = if verdict == "before-process" {
                "warn"
            } else {
                "accent"
            };
            stmt.execute(params![case_id, start + 1 + i as i64, utc, label, tone])
                .map_err(|e| format!("تعذر حفظ حدث في الخط الزمني: {e}"))?;
        }
    }
    Ok(events.len() as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_db(tag: &str) -> (Connection, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("fs-db-{tag}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("test.db");
        (open(&db).unwrap(), dir)
    }

    fn sample(id: &str) -> CaseRecord {
        CaseRecord {
            id: id.into(),
            image_path: "C:\\dump.mem".into(),
            image_name: "dump.mem".into(),
            image_size: 3_748_000_000,
            sha256: "a".repeat(64),
            created_utc: "2026-11-28T03:00:00Z".into(),
            analyst: "analyst".into(),
            case_dir: "C:\\cases\\x".into(),
            status: "created".into(),
            vol_version: None,
            os_name: None,
            os_family: None,
            acquired_utc: None,
            acquisition_tool: None,
            image_format: None,
            sealed_utc: None,
        }
    }

    #[test]
    fn flag_hits_are_replaced_per_case() {
        let (mut conn, _dir) = tmp_db("flag-hits");
        insert_case(&conn, &sample("FS-F")).unwrap();
        let hit = FlagHitRow {
            source: "image".into(),
            path: "C:\\dump.mem".into(),
            offset: 12,
            encoding: "ascii".into(),
            value: "flag{a}".into(),
            context: "flag{a}".into(),
            scanned_utc: "2026-01-01T00:00:00Z".into(),
        };
        replace_flag_hits(&mut conn, "FS-F", std::slice::from_ref(&hit)).unwrap();
        assert_eq!(flag_hits(&conn, "FS-F").unwrap().len(), 1);

        let mut other = hit.clone();
        other.value = "flag{b}".into();
        replace_flag_hits(&mut conn, "FS-F", &[hit, other]).unwrap();
        let rows = flag_hits(&conn, "FS-F").unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1].value, "flag{b}");
    }

    #[test]
    fn roundtrip_case_run_and_info() {
        let (mut conn, _dir) = tmp_db("roundtrip");
        insert_case(&conn, &sample("FS-1")).unwrap();
        insert_case(&conn, &sample("FS-2")).unwrap();

        assert_eq!(list_cases(&conn).unwrap().len(), 2);

        set_case_status(
            &conn,
            "FS-1",
            "info_done",
            Some("2.28.2"),
            Some("Windows 11"),
        )
        .unwrap();
        insert_info_rows(
            &mut conn,
            "FS-1",
            &[("NtBuildLab".into(), "26200.1".into())],
        )
        .unwrap();
        let id = insert_run(
            &conn,
            "FS-1",
            "windows.info.Info",
            "t0",
            "t1",
            0,
            42,
            3300,
            true,
            None,
        )
        .unwrap();
        assert!(id > 0);

        let case = get_case(&conn, "FS-1").unwrap().unwrap();
        assert_eq!(case.status, "info_done");
        assert_eq!(case.vol_version.as_deref(), Some("2.28.2"));
        assert_eq!(case.image_size, 3_748_000_000);

        let detail = CaseDetail {
            record: case,
            info: info_rows(&conn, "FS-1").unwrap(),
            runs: runs(&conn, "FS-1").unwrap(),
            procs: vec![],
            net: vec![],
            timeline: vec![],
            mem: vec![],
            findings: vec![],
            assessment: None,
            contradictions: vec![],
        };
        assert_eq!(detail.info[0].key, "NtBuildLab");
        assert!(detail.runs[0].ok);
        assert!(audit(&conn, Some("FS-1"), "plugin.run", "windows.info.Info").is_ok());
    }

    #[test]
    fn audit_file_appends_lines() {
        let (conn, dir) = tmp_db("audit");
        insert_case(&conn, &sample("FS-9")).unwrap();
        append_audit_file(
            &dir,
            "2026-11-28T03:00:00Z",
            "FS-9",
            "case.created",
            "sha256=aa",
        )
        .unwrap();
        append_audit_file(
            &dir,
            "2026-11-28T03:00:05Z",
            "FS-9",
            "plugin.run",
            "windows.info.Info",
        )
        .unwrap();
        let text = std::fs::read_to_string(dir.join("audit.log")).unwrap();
        assert_eq!(text.lines().count(), 2);
        assert!(text.contains("plugin.run"));
    }

    fn version(conn: &Connection) -> i64 {
        conn.query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap()
    }

    #[test]
    fn imported_events_join_the_timeline_once() {
        let (mut conn, _dir) = tmp_db("evtx-timeline");
        insert_case(&conn, &sample("FS-EVTX")).unwrap();
        let rows = [
            EvtxRow {
                utc: "2026-12-02T09:00:00Z".into(),
                provider: "Service Control Manager".into(),
                event_id: "7036".into(),
                channel: "System".into(),
                computer: "WS01".into(),
                pid: Some(812),
                process: None,
                verdict: "before-process".into(),
                source: "C:\\logs\\System.evtx".into(),
            },
            EvtxRow {
                utc: "2026-12-02T09:58:00Z".into(),
                provider: "Microsoft-Windows-Security-Auditing".into(),
                event_id: "4688".into(),
                channel: "Security".into(),
                computer: "WS01".into(),
                pid: Some(812),
                process: Some("cmd.exe".into()),
                verdict: "matched".into(),
                source: "C:\\logs\\System.evtx".into(),
            },
        ];
        replace_evtx_events(&mut conn, "FS-EVTX", "C:\\logs\\System.evtx", &rows).unwrap();
        assert_eq!(merge_evtx_timeline(&conn, "FS-EVTX").unwrap(), 2);

        let events = timeline(&conn, "FS-EVTX").unwrap();
        assert_eq!(events.len(), 2);
        assert!(events.iter().all(|e| e.kind == "event"));
        assert_eq!(events[0].tone, "warn", "a reused PID must stand out");
        assert!(events[1].label.contains("cmd.exe (812)"));

        // Importing the same log again replaces its rows, so neither the events
        // nor the timeline double up.
        replace_evtx_events(&mut conn, "FS-EVTX", "C:\\logs\\System.evtx", &rows).unwrap();
        assert_eq!(merge_evtx_timeline(&conn, "FS-EVTX").unwrap(), 2);
        assert_eq!(timeline(&conn, "FS-EVTX").unwrap().len(), 2);
    }

    #[test]
    fn the_audit_chain_locates_an_edited_row() {
        let (conn, _dir) = tmp_db("chain");
        insert_case(&conn, &sample("FS-CHAIN")).unwrap();
        audit(&conn, Some("FS-CHAIN"), "case.created", "sha256=aa").unwrap();
        audit(&conn, Some("FS-CHAIN"), "plugin.run", "windows.info.Info").unwrap();
        let head = audit(&conn, Some("FS-CHAIN"), "report.export", "format=pdf").unwrap();
        assert_eq!(head.len(), 64);

        let intact = verify_chain(&conn).unwrap();
        assert!(intact.ok, "a fresh chain must verify");
        assert_eq!(intact.entries, 3);
        assert_eq!(intact.broken_at, None);
        assert_eq!(intact.head, head);

        // Editing a detail in place is the obvious way to alter history; the
        // chain must point at that exact row and nothing else.
        conn.execute(
            "UPDATE audit SET detail = 'windows.netscan.NetScan' WHERE action = 'plugin.run'",
            [],
        )
        .unwrap();
        let broken = verify_chain(&conn).unwrap();
        assert!(!broken.ok);
        assert_eq!(broken.entries, 3);
        assert_eq!(broken.broken_at, Some(2));
    }

    #[test]
    fn rows_written_before_the_chain_are_linked_on_upgrade() {
        let (conn, _dir) = tmp_db("backfill");
        insert_case(&conn, &sample("FS-BACKFILL")).unwrap();
        audit(&conn, Some("FS-BACKFILL"), "case.created", "sha256=bb").unwrap();
        audit(
            &conn,
            Some("FS-BACKFILL"),
            "plugin.run",
            "windows.info.Info",
        )
        .unwrap();
        // The shape a 2.0.6 database has: rows without any link.
        conn.execute("UPDATE audit SET prev_hash = '', hash = ''", [])
            .unwrap();
        assert!(!verify_chain(&conn).unwrap().ok);

        chain_existing_audit(&conn).unwrap();
        let linked = verify_chain(&conn).unwrap();
        assert!(linked.ok && linked.entries == 2);
    }

    fn has_column(conn: &Connection, table: &str, column: &str) -> bool {
        conn.query_row(
            "SELECT COUNT(*) FROM pragma_table_info(?1) WHERE name = ?2",
            params![table, column],
            |row| row.get::<_, i64>(0).map(|n| n > 0),
        )
        .unwrap()
    }

    #[test]
    fn a_new_database_is_at_the_latest_version() {
        let (conn, _dir) = tmp_db("fresh-version");
        assert_eq!(version(&conn), SCHEMA_VERSION);
        for (table, column, _) in ADDED_COLUMNS {
            assert!(has_column(&conn, table, column), "{table}.{column} missing");
        }
        let tables: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'file_hashes'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(tables, 1);
    }

    #[test]
    fn a_legacy_database_upgrades_and_keeps_its_rows() {
        let dir = std::env::temp_dir().join("fs-db-legacy");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("legacy.db");
        {
            // The 2.0.2 shape: no provenance columns, no user_version.
            let conn = Connection::open(&db).unwrap();
            conn.execute_batch(
                "CREATE TABLE cases (id TEXT PRIMARY KEY, image_path TEXT NOT NULL, image_name TEXT NOT NULL,
                   image_size INTEGER NOT NULL, sha256 TEXT NOT NULL, created_utc TEXT NOT NULL,
                   analyst TEXT NOT NULL DEFAULT '', case_dir TEXT NOT NULL, status TEXT NOT NULL,
                   vol_version TEXT, os_name TEXT, os_family TEXT);
                 CREATE TABLE procs (case_id TEXT NOT NULL, seq INTEGER NOT NULL, pid INTEGER NOT NULL,
                   ppid INTEGER NOT NULL, name TEXT NOT NULL, path TEXT, cmd TEXT, created_utc TEXT,
                   exited_utc TEXT, depth INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (case_id, seq));",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO cases (id, image_path, image_name, image_size, sha256, created_utc, case_dir, status)
                 VALUES ('FS-OLD', 'C:\\old.mem', 'old.mem', 10, 'c', '2026-01-01T00:00:00Z', 'C:\\old', 'created')",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO procs (case_id, seq, pid, ppid, name) VALUES ('FS-OLD', 0, 4, 0, 'System')",
                [],
            )
            .unwrap();
        }

        let conn = open(&db).unwrap();
        assert_eq!(version(&conn), SCHEMA_VERSION);
        assert!(has_column(&conn, "procs", "source_plugin"));
        assert!(has_column(&conn, "findings", "attack_tactic"));
        assert!(has_column(&conn, "mem", "starts_mz"));
        assert!(has_column(&conn, "mem", "header_read"));
        assert_eq!(list_cases(&conn).unwrap().len(), 1);
        let rows = procs(&conn, "FS-OLD").unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name, "System");
        assert!(rows[0].source_plugin.is_none());
        // Opening an older database also fills the search index it never had.
        assert_eq!(search_rows(&conn, "system", 10).unwrap().len(), 1);
        // Reopening must not re-run anything or reset the version.
        drop(conn);
        assert_eq!(version(&open(&db).unwrap()), SCHEMA_VERSION);
    }

    #[test]
    fn an_upgrade_drops_zero_scores_that_no_evidence_backs() {
        let (conn, dir) = tmp_db("unread-scores");
        for id in ["FS-UNREAD", "FS-READ", "FS-SEALED"] {
            insert_case(&conn, &sample(id)).unwrap();
            conn.execute(
                "INSERT INTO assessments (case_id, score, level, matched, evaluated_utc, rules_count)
                 VALUES (?1, 0, 'clean', 0, 't', 30)",
                params![id],
            )
            .unwrap();
        }
        conn.execute_batch(
            "INSERT INTO plugin_runs (case_id, plugin, started_utc, ok, analyzed) VALUES
               ('FS-UNREAD', 'windows.info.Info', 't', 1, 1),
               ('FS-UNREAD', 'windows.pslist.PsList', 't', 0, 0),
               ('FS-READ', 'windows.netscan.NetScan', 't', 1, 1);
             UPDATE cases SET sealed_utc = 't' WHERE id = 'FS-SEALED';
             ALTER TABLE mem DROP COLUMN starts_mz;
             ALTER TABLE mem DROP COLUMN header_read;
             PRAGMA user_version = 15;",
        )
        .unwrap();
        let path = conn.path().unwrap().to_string();
        drop(conn);

        let conn = open(Path::new(&path)).unwrap();
        let scored = |id: &str| assessment(&conn, id).unwrap().is_some();
        assert!(!scored("FS-UNREAD"));
        assert!(scored("FS-READ"));
        assert!(scored("FS-SEALED"));
        drop(dir);
    }

    #[test]
    fn runs_record_whether_the_output_was_analyzed() {
        let (conn, _dir) = tmp_db("analyzed-flag");
        insert_case(&conn, &sample("FS-ANALYZED")).unwrap();
        insert_run(
            &conn,
            "FS-ANALYZED",
            "windows.pslist.PsList",
            "t0",
            "t1",
            0,
            10,
            100,
            true,
            None,
        )
        .unwrap();
        insert_unparsed_run(
            &conn,
            "FS-ANALYZED",
            "windows.malware.psxview.PsXView",
            "t0",
            "t1",
            0,
            4,
            100,
            true,
            None,
        )
        .unwrap();
        insert_run(
            &conn,
            "FS-ANALYZED",
            "windows.netscan.NetScan",
            "t0",
            "t1",
            1,
            0,
            100,
            false,
            Some("failed"),
        )
        .unwrap();

        let rows = runs(&conn, "FS-ANALYZED").unwrap();
        let find = |plugin: &str| rows.iter().find(|r| r.plugin == plugin).unwrap();
        assert!(find("windows.pslist.PsList").analyzed);
        let raw = find("windows.malware.psxview.PsXView");
        assert!(raw.ok && !raw.analyzed);
        assert!(!find("windows.netscan.NetScan").analyzed);
    }

    #[test]
    fn clear_plugin_results_removes_stale_rows_of_a_failed_plugin() {
        let (conn, _dir) = tmp_db("clear-results");
        insert_case(&conn, &sample("FS-CLEAR")).unwrap();
        conn.execute_batch(
            "INSERT INTO procs (case_id, seq, pid, ppid, name, cmd, source_plugin) VALUES
               ('FS-CLEAR', 0, 4, 0, 'System', 'x', 'windows.pslist.PsList'),
               ('FS-CLEAR', 1, 8, 4, 'evil.exe', 'y', 'windows.pstree.PsTree');
             INSERT INTO timeline (case_id, seq, utc, kind, label, source, tone) VALUES
               ('FS-CLEAR', 0, 't', 'process', 'p', 's', 'info'),
               ('FS-CLEAR', 1, 't', 'event', 'e', 's', 'info');
             INSERT INTO net (case_id, seq, owner, pid, proto, local_addr, local_port, foreign_addr, foreign_port, state, source_plugin) VALUES
               ('FS-CLEAR', 0, 'evil.exe', 8, 'tcp', '127.0.0.1', 1, '8.8.8.8', 53, 'est', 'windows.netscan.NetScan');
             INSERT INTO mem (case_id, seq, pid, process, protection, start_vpn, end_vpn, source_plugin) VALUES
               ('FS-CLEAR', 0, 8, 'evil.exe', 'RWX', '0', '1', 'windows.malware.malfind.Malfind');
             INSERT INTO info_rows (case_id, key, value) VALUES ('FS-CLEAR', 'NtBuildLab', '1');",
        )
        .unwrap();

        clear_plugin_results(&conn, "FS-CLEAR", "windows.pslist.PsList").unwrap();
        assert_eq!(procs(&conn, "FS-CLEAR").unwrap().len(), 1);
        assert_eq!(timeline(&conn, "FS-CLEAR").unwrap().len(), 1);
        assert_eq!(timeline(&conn, "FS-CLEAR").unwrap()[0].kind, "event");

        clear_plugin_results(&conn, "FS-CLEAR", "windows.netscan.NetScan").unwrap();
        assert!(net(&conn, "FS-CLEAR").unwrap().is_empty());
        clear_plugin_results(&conn, "FS-CLEAR", "windows.malware.malfind.Malfind").unwrap();
        assert!(mem(&conn, "FS-CLEAR").unwrap().is_empty());
        clear_plugin_results(&conn, "FS-CLEAR", "windows.cmdline.CmdLine").unwrap();
        assert!(procs(&conn, "FS-CLEAR").unwrap()[0].cmd.is_none());
        clear_plugin_results(&conn, "FS-CLEAR", "windows.info.Info").unwrap();
        assert!(info_rows(&conn, "FS-CLEAR").unwrap().is_empty());
    }

    #[test]
    fn migration_twelve_backfills_only_analyzed_plugins() {
        let (conn, dir) = tmp_db("v11-analyzed");
        insert_case(&conn, &sample("FS-V11")).unwrap();
        for (plugin, ok) in [
            ("windows.pslist.PsList", true),
            ("windows.malware.malfind.Malfind", true),
            ("windows.malware.psxview.PsXView", true),
            ("windows.malware.ldrmodules.LdrModules", true),
            ("windows.netscan.NetScan", false),
        ] {
            insert_run(
                &conn,
                "FS-V11",
                plugin,
                "t0",
                "t1",
                if ok { 0 } else { 1 },
                0,
                10,
                ok,
                None,
            )
            .unwrap();
        }
        // Reshape it into the version-11 database: no analyzed column yet.
        conn.execute_batch("ALTER TABLE plugin_runs DROP COLUMN analyzed;")
            .unwrap();
        conn.pragma_update(None, "user_version", 11).unwrap();
        drop(conn);

        let conn = open(&dir.join("test.db")).unwrap();
        assert_eq!(version(&conn), SCHEMA_VERSION);
        let rows = runs(&conn, "FS-V11").unwrap();
        let analyzed = |plugin: &str| rows.iter().find(|r| r.plugin == plugin).unwrap().analyzed;
        assert!(analyzed("windows.pslist.PsList"));
        assert!(analyzed("windows.malware.malfind.Malfind"));
        assert!(!analyzed("windows.malware.psxview.PsXView"));
        assert!(!analyzed("windows.malware.ldrmodules.LdrModules"));
        assert!(!analyzed("windows.netscan.NetScan"));
    }

    #[test]
    fn provenance_round_trips_through_runs() {
        let (conn, _dir) = tmp_db("provenance");
        insert_case(&conn, &sample("FS-PROV")).unwrap();
        let prov = crate::vol::RunProvenance {
            argv: vec!["-r".into(), "jsonl".into(), "windows.pslist.PsList".into()],
            engine_path: Some("C:\\vol\\vol.exe".into()),
            engine_sha256: Some("a".repeat(64)),
            engine_label: Some("external".into()),
            vol_version: Some("2.28.2".into()),
            symbols_dir: Some("C:\\sym".into()),
            offline: true,
            parallelism: Some("threads=2".into()),
            timeout_secs: Some(900),
            raw_files: vec!["raw/windows.pslist.PsList.jsonl".into()],
            rows_truncated: true,
            kept_rows: Some(10),
            raw_truncated: true,
        };
        insert_run_provenance(
            &conn,
            "FS-PROV",
            "windows.pslist.PsList",
            "t0",
            "t1",
            0,
            12,
            340,
            true,
            true,
            None,
            &prov,
        )
        .unwrap();
        let rows = runs(&conn, "FS-PROV").unwrap();
        assert_eq!(rows.len(), 1);
        let run = &rows[0];
        assert_eq!(run.argv, prov.argv);
        assert_eq!(run.engine_path, prov.engine_path);
        assert_eq!(run.engine_sha256, prov.engine_sha256);
        assert_eq!(run.engine_label, prov.engine_label);
        assert_eq!(run.vol_version, prov.vol_version);
        assert_eq!(run.symbols_dir, prov.symbols_dir);
        assert!(run.offline);
        assert_eq!(run.parallelism, prov.parallelism);
        assert_eq!(run.timeout_secs, Some(900));
        assert_eq!(run.raw_files, prov.raw_files);
        assert!(run.rows_truncated);
        assert_eq!(run.kept_rows, Some(10));
        assert!(run.raw_truncated);
        assert_eq!(run.rows, Some(12));
    }

    #[test]
    fn migration_thirteen_adds_provenance_with_safe_defaults() {
        let (conn, dir) = tmp_db("v12-provenance");
        insert_case(&conn, &sample("FS-V12")).unwrap();
        // Reshape it into the version-12 database: no provenance columns yet.
        for column in [
            "argv_json",
            "engine_path",
            "engine_sha256",
            "engine_label",
            "vol_version",
            "symbols_dir",
            "offline",
            "parallelism",
            "timeout_secs",
            "raw_files",
            "rows_truncated",
            "kept_rows",
            "raw_truncated",
        ] {
            conn.execute_batch(&format!("ALTER TABLE plugin_runs DROP COLUMN {column};"))
                .unwrap();
        }
        conn.execute_batch("ALTER TABLE case_seals DROP COLUMN runs_sha256;")
            .unwrap();
        conn.execute(
            "INSERT INTO plugin_runs (case_id, plugin, started_utc, finished_utc, exit_code, rows, duration_ms, ok, analyzed, error)
             VALUES ('FS-V12', 'windows.pslist.PsList', 't0', 't1', 0, 2, 10, 1, 1, NULL)",
            [],
        )
        .unwrap();
        conn.pragma_update(None, "user_version", 12).unwrap();
        drop(conn);

        let conn = open(&dir.join("test.db")).unwrap();
        assert_eq!(version(&conn), SCHEMA_VERSION);
        let rows = runs(&conn, "FS-V12").unwrap();
        assert_eq!(rows.len(), 1);
        assert!(rows[0].argv.is_empty());
        assert!(rows[0].raw_files.is_empty());
        assert!(!rows[0].offline);
        assert!(!rows[0].rows_truncated);
        assert!(rows[0].kept_rows.is_none());
        assert!(!rows[0].raw_truncated);
        assert!(rows[0].engine_sha256.is_none());
        assert!(has_column(&conn, "case_seals", "runs_sha256"));
    }

    #[test]
    fn migration_fifteen_adds_the_listing_table_to_an_existing_database() {
        let (conn, dir) = tmp_db("v14-listing");
        insert_case(&conn, &sample("FS-V14")).unwrap();
        conn.execute_batch("DROP TABLE listing_findings;").unwrap();
        conn.pragma_update(None, "user_version", 14).unwrap();
        drop(conn);

        let conn = open(&dir.join("test.db")).unwrap();
        assert_eq!(version(&conn), SCHEMA_VERSION);
        assert!(listing_findings(&conn, "FS-V14").unwrap().is_empty());
    }

    #[test]
    fn a_newer_database_is_not_downgraded() {
        let (conn, dir) = tmp_db("newer");
        conn.pragma_update(None, "user_version", SCHEMA_VERSION + 7)
            .unwrap();
        drop(conn);
        let conn = open(&dir.join("test.db")).unwrap();
        assert_eq!(version(&conn), SCHEMA_VERSION + 7);
    }

    fn proc_row(pid: i64, name: &str, cmd: &str) -> ProcRow {
        ProcRow {
            pid,
            ppid: 4,
            name: name.into(),
            path: Some(format!("C:\\Windows\\{name}")),
            cmd: Some(cmd.into()),
            created_utc: None,
            exited_utc: None,
            depth: 1,
            source_plugin: Some("windows.pslist.PsList".into()),
            source_line: Some(1),
        }
    }

    #[test]
    fn search_index_finds_words_prefixes_and_arabic() {
        let (mut conn, _dir) = tmp_db("fts");
        insert_case(&conn, &sample("FS-FTS")).unwrap();
        replace_procs(
            &mut conn,
            "FS-FTS",
            &[proc_row(
                812,
                "powershell.exe",
                "powershell -enc ZQBjAGgAbwA=",
            )],
        )
        .unwrap();
        insert_note(
            &conn,
            "FS-FTS",
            "case",
            None,
            "خط زمني مشبوه في سجل الخدمات",
            None,
            "review",
        )
        .unwrap();
        let indexed = rebuild_search(&conn, "FS-FTS").unwrap();
        assert!(indexed >= 2, "indexed rows={indexed}");

        let hits = search_rows(&conn, "powersh", 20).unwrap();
        assert_eq!(hits.len(), 1, "prefix search should find powershell");
        assert_eq!(hits[0].kind, "process");
        assert_eq!(hits[0].pid, Some(812));

        let hits = search_rows(&conn, "ZQBjAGgAbwA", 20).unwrap();
        assert_eq!(hits.len(), 1, "command lines are indexed");

        let hits = search_rows(&conn, "الخدمات", 20).unwrap();
        assert_eq!(hits.len(), 1, "Arabic notes are searchable");
        assert_eq!(hits[0].kind, "note");

        // Rebuilding is idempotent, so a re-run never duplicates rows.
        assert_eq!(rebuild_search(&conn, "FS-FTS").unwrap(), indexed);
        // FTS5 operators typed by the analyst are treated as text, not syntax.
        assert!(search_rows(&conn, "OR * :", 20).is_ok());
        assert!(search_rows(&conn, "   ", 20).unwrap().is_empty());
    }

    #[test]
    fn a_deleted_case_leaves_the_index() {
        let (mut conn, _dir) = tmp_db("fts-forget");
        insert_case(&conn, &sample("FS-GONE")).unwrap();
        replace_procs(&mut conn, "FS-GONE", &[proc_row(4, "System", "")]).unwrap();
        rebuild_search(&conn, "FS-GONE").unwrap();
        forget_search(&conn, "FS-GONE").unwrap();
        assert!(search_rows(&conn, "system", 20).unwrap().is_empty());
    }

    #[test]
    fn merged_yara_grades_sources_not_rows() {
        let (mut conn, _dir) = tmp_db("merged");
        insert_case(&conn, &sample("FS-M")).unwrap();
        let row = |rule: &str, plugin: &str, pid: i64, offset: &str| YaraMatchRow {
            rule: rule.into(),
            component: Some("process".into()),
            target: Some("evil.exe".into()),
            pid: Some(pid),
            offset: Some(offset.into()),
            value: Some("MZ".into()),
            plugin: plugin.into(),
            rules_path: "C:\\rules.yar".into(),
            rules_sha256: "d".repeat(64),
            scanned_utc: "2026-12-03T00:00:00Z".into(),
        };
        replace_yara_matches(
            &mut conn,
            "FS-M",
            "yarascan.YaraScan",
            &[
                row("CobaltStrike", "yarascan.YaraScan", 812, "0x10"),
                row("Single", "yarascan.YaraScan", 812, "0x20"),
            ],
        )
        .unwrap();
        replace_yara_matches(
            &mut conn,
            "FS-M",
            "windows.vadyarascan.VadYaraScan",
            &[row(
                "CobaltStrike",
                "windows.vadyarascan.VadYaraScan",
                812,
                "0x10",
            )],
        )
        .unwrap();

        let merged = merged_yara_rules(&conn, "FS-M", 50).unwrap();
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].rule, "CobaltStrike");
        assert_eq!(merged[0].confidence, "high", "two scanners agree");
        assert_eq!(merged[0].plugins.len(), 2);
        assert_eq!(merged[0].matches, 2);
        assert_eq!(merged[1].confidence, "low");
    }

    #[test]
    fn timings_ignore_failed_runs() {
        let (conn, _dir) = tmp_db("timings");
        insert_case(&conn, &sample("FS-T")).unwrap();
        insert_run(
            &conn,
            "FS-T",
            "windows.pslist.PsList",
            "t0",
            "t1",
            0,
            10,
            4000,
            true,
            None,
        )
        .unwrap();
        insert_run(
            &conn,
            "FS-T",
            "windows.pslist.PsList",
            "t2",
            "t3",
            0,
            10,
            6000,
            true,
            None,
        )
        .unwrap();
        insert_run(
            &conn,
            "FS-T",
            "windows.handles.Handles",
            "t4",
            "t5",
            1,
            0,
            9999,
            false,
            Some("no symbols"),
        )
        .unwrap();
        let timings = plugin_timings(&conn).unwrap();
        let ps = timings
            .iter()
            .find(|t| t.plugin == "windows.pslist.PsList")
            .expect("pslist timing");
        assert_eq!(ps.samples, 2);
        assert!((ps.secs - 5.0).abs() < 0.001, "secs={}", ps.secs);
        assert!(!timings
            .iter()
            .any(|t| t.plugin == "windows.handles.Handles"));
    }

    #[test]
    fn persistence_findings_roundtrip() {
        let (mut conn, _dir) = tmp_db("persistence");
        insert_case(&conn, &sample("FS-P")).unwrap();
        let f = crate::persistence::PersistenceFinding {
            os: "macos".into(),
            kind: "launchd".into(),
            path: "Library/LaunchDaemons/com.evil.plist".into(),
            detail: "Label=com.evil".into(),
            mitre: Some("T1543.001".into()),
            confidence: "confirmed".into(),
            sha256: Some("b".repeat(64)),
            source_pid: Some(42),
            source_process: Some("launchd".into()),
        };
        replace_persistence_findings(&mut conn, "FS-P", &[f], "2026-12-04T00:00:00Z").unwrap();
        let rows = persistence_rows(&conn, "FS-P", 100).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].kind, "launchd");
        assert_eq!(rows[0].confidence, "confirmed");
        assert_eq!(rows[0].source_pid, Some(42));
        assert_eq!(rows[0].sha256.as_ref().unwrap().len(), 64);
    }

    #[test]
    fn scan_plan_roundtrip() {
        let (conn, _dir) = tmp_db("scan-plan");
        let id = "FS-PLAN";
        insert_case(&conn, &sample(id)).unwrap();
        assert!(scan_plan(&conn, id).unwrap().is_empty());
        set_scan_plan(
            &conn,
            id,
            &["windows.pslist.PsList".into(), "banners.Banners".into()],
        )
        .unwrap();
        assert_eq!(
            scan_plan(&conn, id).unwrap(),
            vec![
                "windows.pslist.PsList".to_string(),
                "banners.Banners".to_string()
            ]
        );
    }

    #[test]
    fn enrichment_cache_roundtrip() {
        let (conn, _dir) = tmp_db("enrichment");
        let hash = "d".repeat(64);
        assert!(enrichment_cached(&conn, "virustotal", &hash)
            .unwrap()
            .is_none());
        put_enrichment(
            &conn,
            &CachedEnrichment {
                provider: "virustotal".into(),
                hash: hash.clone(),
                status: "found".into(),
                verdict: "malicious".into(),
                detail: "malicious=7".into(),
                fetched_utc: "2026-12-04T00:00:00Z".into(),
            },
        )
        .unwrap();
        let row = enrichment_cached(&conn, "virustotal", &hash)
            .unwrap()
            .unwrap();
        assert_eq!(row.verdict, "malicious");
        assert_eq!(row.detail, "malicious=7");
    }
}
