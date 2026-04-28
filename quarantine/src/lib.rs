use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Key, Nonce,
};
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use rand::{rngs::OsRng, RngCore};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use tracing::info;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id:             String,
    pub original_path:  String,
    pub sha256:         String,
    pub threat_name:    String,
    pub threat_level:   String,
    pub file_size:      u64,
    pub quarantined_at: DateTime<Utc>,
    pub vault_file:     String,
}

pub struct QuarantineVault {
    vault_dir: PathBuf,
    cipher:    Aes256Gcm,
    conn:      Connection,
}

impl QuarantineVault {
    pub fn open(vault_dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(vault_dir)
            .with_context(|| format!("cannot create vault dir {:?}", vault_dir))?;

        let key_path = vault_dir.join("vault.key");
        let key_bytes = load_or_create_key(&key_path)?;
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key_bytes));

        let conn = Connection::open(vault_dir.join("vault.db"))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE IF NOT EXISTS entries (
                 id             TEXT PRIMARY KEY,
                 original_path  TEXT NOT NULL,
                 sha256         TEXT NOT NULL,
                 threat_name    TEXT NOT NULL,
                 threat_level   TEXT NOT NULL DEFAULT 'malicious',
                 file_size      INTEGER NOT NULL DEFAULT 0,
                 quarantined_at TEXT NOT NULL,
                 vault_file     TEXT NOT NULL
             );",
        )?;

        info!("quarantine vault ready at {:?}", vault_dir);
        Ok(Self { vault_dir: vault_dir.to_path_buf(), cipher, conn })
    }

    pub fn quarantine(
        &self,
        source: &Path,
        sha256: &str,
        threat_name: &str,
        threat_level: &str,
    ) -> Result<QuarantineEntry> {
        let data = std::fs::read(source)
            .with_context(|| format!("cannot read {:?}", source))?;
        let file_size = data.len() as u64;

        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = self.cipher
            .encrypt(nonce, data.as_ref())
            .map_err(|e| anyhow::anyhow!("encryption failed: {:?}", e))?;

        let id = Uuid::new_v4().to_string();
        let vault_filename = format!("{}.qv", id);
        let vault_path = self.vault_dir.join(&vault_filename);

        let mut out = Vec::with_capacity(12 + ciphertext.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        std::fs::write(&vault_path, &out)?;

        secure_delete(source)?;

        let entry = QuarantineEntry {
            id: id.clone(),
            original_path:  source.to_string_lossy().into_owned(),
            sha256:         sha256.into(),
            threat_name:    threat_name.into(),
            threat_level:   threat_level.into(),
            file_size,
            quarantined_at: Utc::now(),
            vault_file:     vault_filename,
        };

        self.conn.execute(
            "INSERT INTO entries(id,original_path,sha256,threat_name,threat_level,file_size,quarantined_at,vault_file)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                entry.id, entry.original_path, entry.sha256,
                entry.threat_name, entry.threat_level, entry.file_size,
                entry.quarantined_at.to_rfc3339(), entry.vault_file,
            ],
        )?;

        info!("quarantined {:?} as {}", source, id);
        Ok(entry)
    }

    pub fn restore(&self, id: &str, dest: Option<&Path>) -> Result<PathBuf> {
        let entry = self.get(id)?
            .ok_or_else(|| anyhow::anyhow!("no quarantine entry: {}", id))?;

        let raw = std::fs::read(self.vault_dir.join(&entry.vault_file))?;
        anyhow::ensure!(raw.len() > 12, "vault file corrupt");

        let (nonce_bytes, ciphertext) = raw.split_at(12);
        let plaintext = self.cipher
            .decrypt(Nonce::from_slice(nonce_bytes), ciphertext)
            .map_err(|_| anyhow::anyhow!("decryption failed"))?;

        let out_path = dest
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from(&entry.original_path));

        if let Some(p) = out_path.parent() {
            std::fs::create_dir_all(p)?;
        }
        std::fs::write(&out_path, &plaintext)?;

        let _ = std::fs::remove_file(self.vault_dir.join(&entry.vault_file));
        self.conn.execute("DELETE FROM entries WHERE id=?1", params![id])?;

        info!("restored {} to {:?}", id, out_path);
        Ok(out_path)
    }

    pub fn delete_permanently(&self, id: &str) -> Result<()> {
        let entry = self.get(id)?
            .ok_or_else(|| anyhow::anyhow!("no quarantine entry: {}", id))?;
        secure_delete(&self.vault_dir.join(&entry.vault_file))?;
        self.conn.execute("DELETE FROM entries WHERE id=?1", params![id])?;
        info!("permanently deleted quarantine entry {}", id);
        Ok(())
    }

    pub fn list(&self) -> Result<Vec<QuarantineEntry>> {
        let mut stmt = self.conn.prepare(
            "SELECT id,original_path,sha256,threat_name,threat_level,file_size,quarantined_at,vault_file
             FROM entries ORDER BY quarantined_at DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(QuarantineEntry {
                id:             row.get(0)?,
                original_path:  row.get(1)?,
                sha256:         row.get(2)?,
                threat_name:    row.get(3)?,
                threat_level:   row.get(4)?,
                file_size:      row.get(5)?,
                quarantined_at: row.get::<_, String>(6)?
                    .parse::<DateTime<Utc>>()
                    .unwrap_or_else(|_| Utc::now()),
                vault_file:     row.get(7)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn count(&self) -> Result<u64> {
        let n: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM entries", [], |r| r.get(0)
        )?;
        Ok(n as u64)
    }

    fn get(&self, id: &str) -> Result<Option<QuarantineEntry>> {
        let res = self.conn.query_row(
            "SELECT id,original_path,sha256,threat_name,threat_level,file_size,quarantined_at,vault_file
             FROM entries WHERE id=?1",
            params![id],
            |row| Ok(QuarantineEntry {
                id:             row.get(0)?,
                original_path:  row.get(1)?,
                sha256:         row.get(2)?,
                threat_name:    row.get(3)?,
                threat_level:   row.get(4)?,
                file_size:      row.get(5)?,
                quarantined_at: row.get::<_, String>(6)?
                    .parse::<DateTime<Utc>>()
                    .unwrap_or_else(|_| Utc::now()),
                vault_file:     row.get(7)?,
            }),
        );
        match res {
            Ok(e)  => Ok(Some(e)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
}

fn secure_delete(path: &Path) -> Result<()> {
    if !path.exists() { return Ok(()); }
    if let Ok(m) = std::fs::metadata(path) {
        let sz = m.len() as usize;
        if sz > 0 && sz < 128 * 1024 * 1024 {
            let _ = std::fs::write(path, vec![0u8; sz]);
        }
    }
    std::fs::remove_file(path)
        .with_context(|| format!("cannot delete {:?}", path))?;
    Ok(())
}

fn load_or_create_key(path: &Path) -> Result<[u8; 32]> {
    if path.exists() {
        let hex = std::fs::read_to_string(path)?;
        let bytes = hex::decode(hex.trim()).context("invalid vault key")?;
        anyhow::ensure!(bytes.len() == 32, "vault key wrong length");
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        return Ok(arr);
    }
    let mut key = [0u8; 32];
    OsRng.fill_bytes(&mut key);
    std::fs::write(path, hex::encode(key))?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn roundtrip() {
        let dir   = tempdir().unwrap();
        let vault = QuarantineVault::open(dir.path().join("vault").as_path()).unwrap();

        let src = dir.path().join("malware.exe");
        std::fs::write(&src, b"MZfake malware payload").unwrap();

        let entry = vault.quarantine(&src, "aabb", "Trojan.Test", "malicious").unwrap();
        assert!(!src.exists());
        assert_eq!(vault.count().unwrap(), 1);

        let dest = dir.path().join("restored.exe");
        vault.restore(&entry.id, Some(&dest)).unwrap();
        assert!(dest.exists());
        assert_eq!(std::fs::read(&dest).unwrap(), b"MZfake malware payload");
        assert_eq!(vault.count().unwrap(), 0);
    }

    #[test]
    fn delete_permanent() {
        let dir   = tempdir().unwrap();
        let vault = QuarantineVault::open(dir.path().join("vault").as_path()).unwrap();

        let src = dir.path().join("bad.exe");
        std::fs::write(&src, b"badstuff").unwrap();
        let entry = vault.quarantine(&src, "cc", "Worm.X", "critical").unwrap();
        vault.delete_permanently(&entry.id).unwrap();
        assert_eq!(vault.count().unwrap(), 0);
    }
}
