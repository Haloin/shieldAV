use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use engine::{ScanAction, ScanResult, ScanSummary, ThreatLevel};
use rusqlite::{params, Connection};
use std::path::Path;

pub struct ScanHistory {
    conn: Connection,
}

#[derive(Debug, Clone)]
pub struct ThreatRecord {
    pub id:           String,
    pub path:         String,
    pub sha256:       String,
    pub threat_name:  String,
    pub threat_level: ThreatLevel,
    pub action:       String,
    pub detected_at:  DateTime<Utc>,
}

impl ScanHistory {
    pub fn open(db_path: &Path) -> Result<Self> {
        if let Some(p) = db_path.parent() { std::fs::create_dir_all(p)?; }
        let conn = Connection::open(db_path)
            .with_context(|| format!("cannot open history DB {:?}", db_path))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous  = NORMAL;

             CREATE TABLE IF NOT EXISTS scan_jobs (
                 id          TEXT PRIMARY KEY,
                 kind        TEXT NOT NULL,
                 total_files INTEGER,
                 threats     INTEGER,
                 duration_ms INTEGER,
                 started_at  TEXT,
                 finished_at TEXT
             );

             CREATE TABLE IF NOT EXISTS threats (
                 id           TEXT PRIMARY KEY,
                 job_id       TEXT,
                 file_path    TEXT NOT NULL,
                 sha256       TEXT NOT NULL,
                 threat_name  TEXT NOT NULL,
                 threat_level TEXT NOT NULL,
                 action       TEXT NOT NULL DEFAULT 'pending',
                 detected_at  TEXT NOT NULL DEFAULT (datetime('now'))
             );

             CREATE INDEX IF NOT EXISTS idx_threats_time ON threats(detected_at DESC);",
        )?;
        Ok(Self { conn })
    }

    pub fn record_job(&self, summary: &ScanSummary, kind: &str) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO scan_jobs(id,kind,total_files,threats,duration_ms,started_at,finished_at)
             VALUES(?1,?2,?3,?4,?5,?6,?7)",
            params![
                summary.job_id.to_string(), kind,
                summary.scanned_files, summary.threats_found, summary.duration_ms,
                summary.started_at.map(|t| t.to_rfc3339()),
                summary.finished_at.map(|t| t.to_rfc3339()),
            ],
        )?;
        Ok(())
    }

    pub fn record_threat(&self, r: &ScanResult, job_id: &str) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO threats(id,job_id,file_path,sha256,threat_name,threat_level,action,detected_at)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                r.id.to_string(), job_id,
                r.file.path.to_string_lossy().as_ref(),
                r.file.sha256,
                r.threat_name.as_deref().unwrap_or("Unknown"),
                format!("{}", r.threat_level),
                action_str(&r.action_taken),
                r.file.scanned_at.to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    pub fn update_threat_action(&self, id: &str, action: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE threats SET action=?1 WHERE id=?2",
            params![action, id],
        )?;
        Ok(())
    }

    pub fn recent_threats(&self, limit: u32) -> Result<Vec<ThreatRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id,file_path,sha256,threat_name,threat_level,action,detected_at
             FROM threats ORDER BY detected_at DESC LIMIT ?1",
        )?;
        stmt.query_map(params![limit], row_to_record)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    pub fn pending_threats(&self) -> Result<Vec<ThreatRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id,file_path,sha256,threat_name,threat_level,action,detected_at
             FROM threats WHERE action='pending' ORDER BY detected_at DESC",
        )?;
        stmt.query_map([], row_to_record)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    pub fn threat_count_today(&self) -> Result<u64> {
        let n: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM threats WHERE detected_at >= date('now')",
            [], |r| r.get(0),
        )?;
        Ok(n as u64)
    }

    pub fn total_threat_count(&self) -> Result<u64> {
        let n: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM threats", [], |r| r.get(0),
        )?;
        Ok(n as u64)
    }
}

fn row_to_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<ThreatRecord> {
    Ok(ThreatRecord {
        id:           row.get(0)?,
        path:         row.get(1)?,
        sha256:       row.get(2)?,
        threat_name:  row.get(3)?,
        threat_level: parse_level(row.get::<_, String>(4)?.as_str()),
        action:       row.get(5)?,
        detected_at:  row.get::<_, String>(6)?
            .parse::<DateTime<Utc>>()
            .unwrap_or_else(|_| Utc::now()),
    })
}

fn action_str(a: &ScanAction) -> &'static str {
    match a {
        ScanAction::None          => "none",
        ScanAction::Pending       => "pending",
        ScanAction::Quarantined   => "quarantined",
        ScanAction::Deleted       => "deleted",
        ScanAction::AllowedByUser => "allowed",
        ScanAction::Failed(_)     => "failed",
    }
}

fn parse_level(s: &str) -> ThreatLevel {
    match s {
        "Suspicious"           => ThreatLevel::Suspicious,
        "Potentially Unwanted" => ThreatLevel::PotentiallyUnwanted,
        "Malicious"            => ThreatLevel::Malicious,
        "Critical"             => ThreatLevel::Critical,
        _                      => ThreatLevel::Malicious,
    }
}
