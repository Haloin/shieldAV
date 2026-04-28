use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use tracing::info;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateManifest {
    pub version:        String,
    pub total_hashes:   u64,
    pub released_at:    DateTime<Utc>,
    pub hash_db_url:    String,
    pub hash_db_sha256: String,
    pub rules_url:      String,
    pub rules_sha256:   String,
}

#[derive(Debug)]
pub struct UpdateResult {
    pub updated:      bool,
    pub new_version:  Option<String>,
    pub hashes_added: u64,
}

pub struct DefinitionUpdater {
    update_url:  String,
    defs_dir:    PathBuf,
    current_ver: String,
}

impl DefinitionUpdater {
    pub fn new(update_url: &str, defs_dir: PathBuf, current_ver: &str) -> Self {
        Self {
            update_url:  update_url.to_string(),
            defs_dir,
            current_ver: current_ver.to_string(),
        }
    }

    pub fn current_version(&self) -> &str {
        &self.current_ver
    }

    pub fn check_available(&self) -> Result<Option<UpdateManifest>> {
        let url = format!("{}/manifest.json", self.update_url.trim_end_matches('/'));
        let response = ureq::get(&url)
            .timeout(std::time::Duration::from_secs(15))
            .call()
            .context("manifest fetch failed")?;

        let manifest: UpdateManifest = response
            .into_json()
            .context("invalid manifest JSON")?;

        if manifest.version == self.current_ver {
            info!("definitions up to date ({})", self.current_ver);
            return Ok(None);
        }

        info!("update available: {} -> {}", self.current_ver, manifest.version);
        Ok(Some(manifest))
    }

    pub fn apply(&mut self, manifest: &UpdateManifest) -> Result<UpdateResult> {
        let hash_bytes = download_verified(&manifest.hash_db_url, &manifest.hash_db_sha256)?;
        let rules_bytes = download_verified(&manifest.rules_url, &manifest.rules_sha256)?;

        let tmp_csv = self.defs_dir.join("hashes_new.csv");
        let tmp_zip = self.defs_dir.join("rules_new.zip");
        std::fs::write(&tmp_csv, &hash_bytes)?;
        std::fs::write(&tmp_zip, &rules_bytes)?;

        let rules_dir = self.defs_dir.join("rules");
        extract_zip(&tmp_zip, &rules_dir)?;

        let db_path = self.defs_dir.parent()
            .unwrap_or(&self.defs_dir)
            .join("shield.db");
        let mut db = crate::HashDatabase::open(&db_path)?;
        let csv = String::from_utf8(hash_bytes).context("hash CSV not valid UTF-8")?;
        let added = db.bulk_import_csv(&csv, &manifest.version)?;

        let _ = std::fs::remove_file(&tmp_csv);
        let _ = std::fs::remove_file(&tmp_zip);

        std::fs::write(self.defs_dir.join("version.txt"), &manifest.version)?;
        self.current_ver = manifest.version.clone();

        info!("update applied: {} ({} hashes)", manifest.version, added);
        Ok(UpdateResult { updated: true, new_version: Some(manifest.version.clone()), hashes_added: added })
    }

    pub fn read_version_file(defs_dir: &PathBuf) -> String {
        std::fs::read_to_string(defs_dir.join("version.txt"))
            .unwrap_or_else(|_| "0.0.0-builtin".to_string())
            .trim()
            .to_string()
    }
}

fn download_verified(url: &str, expected_sha256: &str) -> Result<Vec<u8>> {
    let mut buf: Vec<u8> = Vec::new();
    ureq::get(url)
        .timeout(std::time::Duration::from_secs(120))
        .call()
        .context("download failed")?
        .into_reader()
        .read_to_end(&mut buf)
        .context("read failed")?;

    let actual = engine::hash::hash_bytes(&buf).0;
    if actual != expected_sha256.to_lowercase() {
        anyhow::bail!("SHA-256 mismatch for {}: expected {} got {}", url, expected_sha256, actual);
    }
    Ok(buf)
}

fn extract_zip(zip_path: &std::path::Path, dest_dir: &std::path::Path) -> Result<()> {
    use std::io::Read;
    std::fs::create_dir_all(dest_dir)?;
    let file = std::fs::File::open(zip_path)?;
    let mut archive = zip::ZipArchive::new(file).context("invalid ZIP")?;
    for i in 0..archive.len() {
        let mut zf = archive.by_index(i)?;
        let out = dest_dir.join(zf.name());
        if zf.is_dir() {
            std::fs::create_dir_all(&out)?;
        } else {
            if let Some(p) = out.parent() { std::fs::create_dir_all(p)?; }
            let mut f = std::fs::File::create(&out)?;
            std::io::copy(&mut zf, &mut f)?;
        }
    }
    Ok(())
}

trait ReadToEnd: std::io::Read {
    fn read_to_end(&mut self, buf: &mut Vec<u8>) -> std::io::Result<usize> {
        std::io::Read::read_to_end(self, buf)
    }
}
impl<R: std::io::Read> ReadToEnd for R {}
