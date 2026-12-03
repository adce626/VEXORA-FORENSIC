//! SQLite storage: one local database, one row per case, plugin run and audit entry.

use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use std::path::Path;

#[derive(Serialize, Clone, Debug)]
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
    pub error: Option<String>,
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
"#;

/// Schema version stored in `PRAGMA user_version`. Add a step to [`migrate`]
/// and raise this together, never on its own.
pub const SCHEMA_VERSION: i64 = 1;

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

fn add_columns(conn: &Connection) -> Result<(), String> {
    for (table, column, decl) in ADDED_COLUMNS {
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

pub fn open(path: &Path) -> Result<Connection, String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("تعذر إنشاء مجلد قاعدة البيانات: {e}"))?;
    }
    let mut conn = Connection::open(path).map_err(|e| format!("تعذر فتح قاعدة البيانات: {e}"))?;
    conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;")
        .map_err(|e| format!("تعذر تهيئة قاعدة البيانات: {e}"))?;
    migrate(&mut conn)?;
    Ok(conn)
}

pub fn insert_case(conn: &Connection, rec: &CaseRecord) -> Result<(), String> {
    conn.execute(
        "INSERT INTO cases (id, image_path, image_name, image_size, sha256, created_utc, analyst, case_dir, status, vol_version, os_name)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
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
    })
}

const CASE_COLS: &str =
    "id, image_path, image_name, image_size, sha256, created_utc, analyst, case_dir, status, vol_version, os_name";

pub fn get_case(conn: &Connection, id: &str) -> Result<Option<CaseRecord>, String> {
    conn.query_row(
        &format!("SELECT {CASE_COLS} FROM cases WHERE id = ?1"),
        params![id],
        row_to_case,
    )
    .optional()
    .map_err(|e| format!("تعذر قراءة القضية: {e}"))
}

pub fn list_cases(conn: &Connection) -> Result<Vec<CaseListItem>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT c.id, c.image_name, c.image_size, c.sha256, c.created_utc, c.status, c.os_name,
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
                score: row.get(7)?,
                level: row.get(8)?,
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
    conn.execute(
        "INSERT INTO plugin_runs (case_id, plugin, started_utc, finished_utc, exit_code, rows, duration_ms, ok, error)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![case_id, plugin, started_utc, finished_utc, exit_code, rows, duration_ms, if ok { 1 } else { 0 }, error],
    )
    .map_err(|e| format!("تعذر حفظ نتيجة الإضافة: {e}"))?;
    Ok(conn.last_insert_rowid())
}

pub fn runs(conn: &Connection, case_id: &str) -> Result<Vec<PluginRunRow>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT id, plugin, started_utc, finished_utc, exit_code, rows, duration_ms, ok, error
             FROM plugin_runs WHERE case_id = ?1 ORDER BY id ASC",
        )
        .map_err(|e| e.to_string())?;
    let items = stmt
        .query_map(params![case_id], |row| {
            Ok(PluginRunRow {
                id: row.get(0)?,
                plugin: row.get(1)?,
                started_utc: row.get(2)?,
                finished_utc: row.get(3)?,
                exit_code: row.get(4)?,
                rows: row.get(5)?,
                duration_ms: row.get(6)?,
                ok: row.get::<_, i64>(7)? != 0,
                error: row.get(8)?,
            })
        })
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    Ok(items)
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

pub fn replace_net(conn: &mut Connection, case_id: &str, rows: &[NetRow]) -> Result<(), String> {
    let tx = conn.transaction().map_err(|e| e.to_string())?;
    tx.execute("DELETE FROM net WHERE case_id = ?1", params![case_id])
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
                i as i64,
                r.owner,
                r.pid,
                r.proto,
                r.local_addr,
                r.local_port,
                r.foreign_addr,
                r.foreign_port,
                r.state,
                r.created_utc,
                r.source_plugin,
                r.source_line
            ])
            .map_err(|e| format!("تعذر حفظ اتصالات الشبكة: {e}"))?;
        }
    }
    tx.commit().map_err(|e| e.to_string())
}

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
    Ok(rows)
}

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
                "INSERT INTO mem (case_id, seq, pid, process, protection, start_vpn, end_vpn, source_plugin, source_line)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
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
                r.source_plugin,
                r.source_line
            ])
            .map_err(|e| format!("تعذر حفظ مناطق الذاكرة: {e}"))?;
        }
    }
    tx.commit().map_err(|e| e.to_string())
}

pub fn mem(conn: &Connection, case_id: &str) -> Result<Vec<MemRow>, String> {
    let mut stmt = conn
        .prepare("SELECT pid, process, protection, start_vpn, end_vpn, source_plugin, source_line FROM mem WHERE case_id = ?1 ORDER BY seq ASC")
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params![case_id], |row| {
            Ok(MemRow {
                pid: row.get(0)?,
                process: row.get(1)?,
                protection: row.get(2)?,
                start_vpn: row.get(3)?,
                end_vpn: row.get(4)?,
                source_plugin: row.get(5)?,
                source_line: row.get(6)?,
            })
        })
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    Ok(rows)
}

/// Replaces the whole assessment: score, per-row findings and rule count.
pub fn replace_assessment(
    conn: &mut Connection,
    case_id: &str,
    assessment: &AssessmentRow,
    findings: &[FindingRow],
) -> Result<(), String> {
    let tx = conn.transaction().map_err(|e| e.to_string())?;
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

pub fn audit(
    conn: &Connection,
    case_id: Option<&str>,
    action: &str,
    detail: &str,
) -> Result<(), String> {
    conn.execute(
        "INSERT INTO audit (case_id, utc, action, detail) VALUES (?1, ?2, ?3, ?4)",
        params![case_id, crate::timefmt::now_utc(), action, detail],
    )
    .map(|_| ())
    .map_err(|e| format!("تعذر كتابة سجل التدقيق: {e}"))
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
    conn.execute("DELETE FROM notes WHERE id = ?1", params![id])
        .map_err(|e| format!("تعذر حذف الملاحظة: {e}"))?;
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

pub fn yara_match_total(conn: &Connection, case_id: &str) -> Result<i64, String> {
    conn.query_row(
        "SELECT COUNT(*) FROM yara_matches WHERE case_id = ?1",
        params![case_id],
        |row| row.get(0),
    )
    .map_err(|e| format!("تعذر عد مطابقات YARA: {e}"))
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
        }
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
                   vol_version TEXT, os_name TEXT);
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
        assert_eq!(list_cases(&conn).unwrap().len(), 1);
        let rows = procs(&conn, "FS-OLD").unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name, "System");
        assert!(rows[0].source_plugin.is_none());
        // Reopening must not re-run anything or reset the version.
        drop(conn);
        assert_eq!(version(&open(&db).unwrap()), SCHEMA_VERSION);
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
}
