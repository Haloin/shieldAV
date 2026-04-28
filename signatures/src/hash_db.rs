use anyhow::{Context, Result};
use engine::{DetectionMethod, FileInfo, ScanResult, ThreatLevel};
use rusqlite::{params, Connection};
use std::path::Path;
use tracing::{debug, info};

pub struct HashDatabase {
    conn: Connection,
}

#[derive(Debug)]
pub struct HashRecord {
    pub sha256:       String,
    pub md5:          Option<String>,
    pub threat_name:  String,
    pub threat_level: ThreatLevel,
    pub source:       String,
}

impl HashDatabase {
    pub fn open(db_path: &Path) -> Result<Self> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(db_path)
            .with_context(|| format!("cannot open hash DB at {:?}", db_path))?;

        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous  = NORMAL;
             PRAGMA cache_size   = -32000;

             CREATE TABLE IF NOT EXISTS hashes (
                 sha256        TEXT PRIMARY KEY NOT NULL,
                 md5           TEXT,
                 threat_name   TEXT NOT NULL,
                 threat_level  TEXT NOT NULL DEFAULT 'malicious',
                 source        TEXT NOT NULL DEFAULT 'builtin',
                 added_at      TEXT NOT NULL DEFAULT (datetime('now'))
             );

             CREATE TABLE IF NOT EXISTS db_meta (
                 key   TEXT PRIMARY KEY,
                 value TEXT
             );

             INSERT OR IGNORE INTO db_meta(key, value)
             VALUES ('version', '0'), ('total_hashes', '0');",
        )?;

        let db = Self { conn };
        info!("hash DB ready — {} hashes", db.count()?);
        Ok(db)
    }

    pub fn lookup_sha256(&self, sha256: &str) -> Result<Option<HashRecord>> {
        let lower = sha256.to_lowercase();
        let mut stmt = self.conn.prepare_cached(
            "SELECT sha256, md5, threat_name, threat_level, source
             FROM hashes WHERE sha256 = ?1 LIMIT 1",
        )?;
        let result = stmt.query_row(params![lower], |row| {
            Ok(HashRecord {
                sha256:       row.get(0)?,
                md5:          row.get(1)?,
                threat_name:  row.get(2)?,
                threat_level: level_from_str(row.get::<_, String>(3)?.as_str()),
                source:       row.get(4)?,
            })
        });
        match result {
            Ok(rec) => {
                debug!("hash match: {} -> {}", lower, rec.threat_name);
                Ok(Some(rec))
            }
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub fn insert(&self, rec: &HashRecord) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO hashes(sha256, md5, threat_name, threat_level, source)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                rec.sha256.to_lowercase(),
                rec.md5,
                rec.threat_name,
                level_to_str(rec.threat_level),
                rec.source,
            ],
        )?;
        Ok(())
    }

    pub fn bulk_import_csv(&mut self, csv: &str, source: &str) -> Result<u64> {
        let tx = self.conn.transaction()?;
        let mut count = 0u64;
        for line in csv.lines().skip(1) {
            let parts: Vec<&str> = line.splitn(4, ',').collect();
            if parts.len() < 2 {
                continue;
            }
            tx.execute(
                "INSERT OR IGNORE INTO hashes(sha256, threat_name, threat_level, source)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    parts[0].trim().to_lowercase(),
                    parts[1].trim(),
                    parts.get(2).copied().unwrap_or("malicious").trim(),
                    parts.get(3).copied().unwrap_or(source).trim(),
                ],
            )?;
            count += 1;
        }
        tx.commit()?;
        info!("imported {} hashes from '{}'", count, source);
        Ok(count)
    }

    pub fn count(&self) -> Result<u64> {
        let n: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM hashes", [], |r| r.get(0))?;
        Ok(n as u64)
    }

    pub fn delete_source(&self, source: &str) -> Result<u64> {
        let n = self
            .conn
            .execute("DELETE FROM hashes WHERE source = ?1", params![source])?;
        Ok(n as u64)
    }

    pub fn check_file(&self, file: &FileInfo, duration_ms: u64) -> Result<Option<ScanResult>> {
        if let Some(rec) = self.lookup_sha256(&file.sha256)? {
            return Ok(Some(ScanResult::threat(
                file.clone(),
                rec.threat_level,
                &rec.threat_name,
                DetectionMethod::HashSignature {
                    hash: file.sha256.clone(),
                },
                duration_ms,
            )));
        }
        Ok(None)
    }
}

fn level_from_str(s: &str) -> ThreatLevel {
    match s {
        "suspicious" => ThreatLevel::Suspicious,
        "pup" | "potentially_unwanted" => ThreatLevel::PotentiallyUnwanted,
        "malicious" => ThreatLevel::Malicious,
        "critical" => ThreatLevel::Critical,
        _ => ThreatLevel::Malicious,
    }
}

fn level_to_str(l: ThreatLevel) -> &'static str {
    match l {
        ThreatLevel::Clean               => "clean",
        ThreatLevel::Suspicious          => "suspicious",
        ThreatLevel::PotentiallyUnwanted => "pup",
        ThreatLevel::Malicious           => "malicious",
        ThreatLevel::Critical            => "critical",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mem_db() -> HashDatabase {
        HashDatabase::open(Path::new(":memory:")).unwrap()
    }

    #[test]
    fn insert_and_lookup() {
        let db = mem_db();
        db.insert(&HashRecord {
            sha256:       "deadbeef".into(),
            md5:          None,
            threat_name:  "Trojan.Test".into(),
            threat_level: ThreatLevel::Malicious,
            source:       "test".into(),
        })
        .unwrap();
        let r = db.lookup_sha256("deadbeef").unwrap();
        assert!(r.is_some());
        assert_eq!(r.unwrap().threat_name, "Trojan.Test");
    }

    #[test]
    fn miss_returns_none() {
        let db = mem_db();
        assert!(db.lookup_sha256("000000").unwrap().is_none());
    }

    #[test]
    fn case_insensitive_lookup() {
        let db = mem_db();
        db.insert(&HashRecord {
            sha256:       "AABBCC".into(),
            md5:          None,
            threat_name:  "Worm.X".into(),
            threat_level: ThreatLevel::Malicious,
            source:       "test".into(),
        })
        .unwrap();
        assert!(db.lookup_sha256("aabbcc").unwrap().is_some());
        assert!(db.lookup_sha256("AABBCC").unwrap().is_some());
    }

    #[test]
    fn bulk_import() {
        let mut db = mem_db();
        let csv = "sha256,threat_name,threat_level,source\n\
                   abc123,Worm.Test,malicious,feed\n\
                   def456,Adware.Foo,pup,feed\n";
        let n = db.bulk_import_csv(csv, "feed").unwrap();
        assert_eq!(n, 2);
        assert_eq!(db.count().unwrap(), 2);
    }
}
