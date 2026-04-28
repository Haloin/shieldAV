use anyhow::{bail, Result};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tracing::{debug, error, info, warn};

#[derive(Debug, Clone)]
pub struct ScanResult {
    pub sha256: String,
    pub status: ScanStatus,
    pub threat_name: Option<String>,
    pub score: f32,
    pub details: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanStatus {
    Queued,
    Processing,
    Done,
    Failed,
}

#[derive(Debug, Clone)]
pub struct UploadConfig {
    pub chunk_size: usize,
    pub max_file_size: usize,
    pub timeout_secs: u64,
    pub max_retries: u32,
}

impl Default for UploadConfig {
    fn default() -> Self {
        Self {
            chunk_size: 5 * 1024 * 1024,
            max_file_size: 512 * 1024 * 1024,
            timeout_secs: 30,
            max_retries: 3,
        }
    }
}

pub struct CloudClient {
    api_key: String,
    base_url: String,
    config: UploadConfig,
}

impl CloudClient {
    pub fn new(api_key: impl Into<String>, base_url: impl Into<String>) -> Self {
        Self {
            api_key: api_key.into(),
            base_url: base_url.into().trim_end_matches('/').to_string(),
            config: UploadConfig::default(),
        }
    }

    pub fn with_config(mut self, config: UploadConfig) -> Self {
        self.config = config;
        self
    }

    pub fn calculate_sha256<P: AsRef<Path>>(&self, path: P) -> Result<String> {
        let path = path.as_ref();
        let mut file = File::open(path)?;
        let mut hasher = Sha256::new();
        let mut buffer = [0u8; 65536];

        loop {
            let bytes_read = file.read(&mut buffer)?;
            if bytes_read == 0 {
                break;
            }
            hasher.update(&buffer[..bytes_read]);
        }

        Ok(hex::encode(hasher.finalize()))
    }

    pub fn check_existing(&self, sha256: &str) -> Result<Option<ScanResult>> {
        let url = format!("{}/api/processing_status/{}", self.base_url, sha256);
        
        match self.make_request("GET", &url, None) {
            Ok(Some(body)) => {
                if let Ok(status) = serde_json::from_str::<serde_json::Value>(&body) {
                    let status_str = status.get("status").and_then(|s| s.as_str());
                    match status_str {
                        Some("done") => {
                            return Ok(Some(ScanResult {
                                sha256: sha256.to_string(),
                                status: ScanStatus::Done,
                                threat_name: status.get("threat_name").and_then(|t| t.as_str()).map(String::from),
                                score: status.get("score").and_then(|s| s.as_f64()).map(|f| f as f32).unwrap_or(0.0),
                                details: Some(body),
                            }));
                        }
                        Some("processing") | Some("queued") => {
                            return Ok(Some(ScanResult {
                                sha256: sha256.to_string(),
                                status: ScanStatus::Processing,
                                threat_name: None,
                                score: 0.0,
                                details: Some(body),
                            }));
                        }
                        _ => {}
                    }
                }
                Ok(None)
            }
            Ok(None) => Ok(None),
            Err(e) => {
                warn!("Check existing error: {}", e);
                Ok(None)
            }
        }
    }

    pub fn upload_file<P: AsRef<Path>>(&self, path: P) -> Result<Option<ScanResult>> {
        let path = path.as_ref();
        if !path.exists() {
            bail!("File not found: {}", path.display());
        }

        let file_size = std::fs::metadata(path)?.len() as usize;
        if file_size > self.config.max_file_size {
            bail!("File size {} exceeds limit {}", file_size, self.config.max_file_size);
        }

        info!("Calculating SHA256 for {}", path.display());
        let sha256 = self.calculate_sha256(path)?;

        if let Ok(Some(result)) = self.check_existing(&sha256) {
            info!("File {} already on server (status: {:?})", sha256, result.status);
            return Ok(Some(result));
        }

        if file_size > self.config.chunk_size {
            self.upload_chunked(path, &sha256, file_size)
        } else {
            self.upload_standard(path, &sha256)
        }
    }

    fn upload_standard(&self, path: &Path, sha256: &str) -> Result<Option<ScanResult>> {
        let url = format!("{}/api/upload", self.base_url);
        let mut file = File::open(path)?;
        let mut data = Vec::new();
        file.read_to_end(&mut data)?;

        for attempt in 1..=self.config.max_retries {
            debug!("Standard upload attempt {}/{}", attempt, self.config.max_retries);
            let boundary = "----ShieldAVBoundary";
            let mut body = Vec::new();
            body.extend_from_slice(format!("------ShieldAVBoundary\r\n").as_bytes());
            body.extend_from_slice(format!("Content-Disposition: form-data; name=\"file\"; filename=\"{}\"\r\n", 
                path.file_name().unwrap_or_default().to_string_lossy()).as_bytes());
            body.extend_from_slice(b"Content-Type: application/octet-stream\r\n\r\n");
            body.extend_from_slice(&data);
            body.extend_from_slice(b"\r\n------ShieldAVBoundary--\r\n");

            match self.make_request_with_body("POST", &url, &body, Some(boundary)) {
                Ok(Some(resp)) => {
                    if let Ok(json) = serde_json::from_str::<serde_json::Value>(&resp) {
                        let result_sha256 = json.get("url")
                            .and_then(|u| u.as_str())
                            .and_then(|s| s.split('/').last())
                            .unwrap_or(sha256);
                        
                        info!("Upload successful: {}", result_sha256);
                        return Ok(Some(ScanResult {
                            sha256: result_sha256.to_string(),
                            status: ScanStatus::Queued,
                            threat_name: None,
                            score: 0.0,
                            details: Some(resp),
                        }));
                    }
                }
                Ok(None) => {
                    warn!("Upload attempt {} failed, retrying...", attempt);
                    std::thread::sleep(Duration::from_secs(1));
                }
                Err(e) => {
                    warn!("Upload error on attempt {}: {}", attempt, e);
                    if attempt == self.config.max_retries {
                        bail!("Upload failed after {} attempts", self.config.max_retries);
                    }
                }
            }
        }

        bail!("Upload failed")
    }

    fn upload_chunked(&self, path: &Path, sha256: &str, file_size: usize) -> Result<Option<ScanResult>> {
        let total_chunks = (file_size + self.config.chunk_size - 1) / self.config.chunk_size;
        let upload_id = uuid::Uuid::new_v4().to_string();
        info!("Starting chunked upload: {} chunks, ID: {}", total_chunks, upload_id);

        let mut file = File::open(path)?;
        for chunk_idx in 0..total_chunks {
            let mut chunk_data = vec![0u8; self.config.chunk_size];
            let bytes_read = file.read(&mut chunk_data)?;
            chunk_data.truncate(bytes_read);

            let url = format!("{}/api/upload", self.base_url);
            let boundary = format!("----Chunk{}", chunk_idx);
            let mut body = Vec::new();
            
            body.extend_from_slice(format!("--{}\r\n", boundary).as_bytes());
            body.extend_from_slice(format!("Content-Disposition: form-data; name=\"file\"; filename=\"{}\"\r\n",
                path.file_name().unwrap_or_default().to_string_lossy()).as_bytes());
            body.extend_from_slice(b"Content-Type: application/octet-stream\r\n\r\n");
            body.extend_from_slice(&chunk_data);
            body.extend_from_slice(format!("\r\n--{}--\r\n", boundary).as_bytes());
            let extra_headers = vec![
                ("X-Chunk-Index", chunk_idx.to_string()),
                ("X-Total-Chunks", total_chunks.to_string()),
                ("X-Upload-ID", upload_id.clone()),
            ];

            let mut success = false;
            for attempt in 1..=self.config.max_retries {
                debug!("Uploading chunk {}/{}, attempt {}", chunk_idx + 1, total_chunks, attempt);
                match self.make_request_with_headers("POST", &url, &body, &extra_headers) {
                    Ok(Some(_)) => {
                        success = true;
                        break;
                    }
                    Ok(None) | Err(_) => {
                        if attempt < self.config.max_retries {
                            std::thread::sleep(Duration::from_millis(500));
                        }
                    }
                }
            }

            if !success {
                bail!("Failed to upload chunk {}", chunk_idx);
            }
        }

        info!("Chunked upload complete: {}", sha256);
        self.poll_for_result(sha256, Duration::from_secs(60))
    }

    fn poll_for_result(&self, sha256: &str, timeout: Duration) -> Result<Option<ScanResult>> {
        let start = std::time::Instant::now();
        let poll_interval = Duration::from_secs(2);

        while start.elapsed() < timeout {
            if let Ok(Some(result)) = self.check_existing(sha256) {
                if matches!(result.status, ScanStatus::Done | ScanStatus::Failed) {
                    return Ok(Some(result));
                }
            }
            std::thread::sleep(poll_interval);
        }

        warn!("timeout waiting for scan result");
        Ok(Some(ScanResult {
            sha256: sha256.to_string(),
            status: ScanStatus::Processing,
            threat_name: None,
            score: 0.0,
            details: None,
        }))
    }

    fn make_request(&self, method: &str, url: &str, body: Option<&str>) -> Result<Option<String>> {
        self.make_request_with_body(method, url, body.map(|b| b.as_bytes()).unwrap_or_default(), None)
    }

    fn make_request_with_body(&self, method: &str, url: &str, body: &[u8], boundary: Option<&str>) -> Result<Option<String>> {
        let mut req = ureq::request(method, url)
            .set("X-API-Key", &self.api_key)
            .set("User-Agent", "ShieldAV-Cloud/1.0")
            .timeout(Duration::from_secs(self.config.timeout_secs));

        if let Some(b) = boundary {
            req = req.set("Content-Type", &format!("multipart/form-data; boundary={}", b));
        }

        let resp = if body.is_empty() {
            req.call()
        } else {
            req.send_bytes(body)
        };

        match resp {
            Ok(r) => {
                let status = r.status();
                let body = r.into_string()?;
                
                if status == 200 {
                    Ok(Some(body))
                } else if status == 401 {
                    error!("API key invalid");
                    Ok(None)
                } else if status == 404 {
                    Ok(None)
                } else {
                    warn!("HTTP {}: {}", status, body);
                    Ok(None)
                }
            }
            Err(e) => {
                error!("Request error: {}", e);
                Ok(None)
            }
        }
    }

    fn make_request_with_headers(&self, method: &str, url: &str, body: &[u8], headers: &[(impl AsRef<str>, impl AsRef<str>)]) -> Result<Option<String>> {
        let mut req = ureq::request(method, url)
            .set("X-API-Key", &self.api_key)
            .set("User-Agent", "ShieldAV-Cloud/1.0")
            .set("Content-Type", "multipart/form-data; boundary=----Chunk")
            .timeout(Duration::from_secs(self.config.timeout_secs));

        for (key, value) in headers {
            req = req.set(key.as_ref(), value.as_ref());
        }

        match req.send_bytes(body) {
            Ok(r) => {
                let status = r.status();
                let body = r.into_string()?;
                
                if status == 200 {
                    Ok(Some(body))
                } else {
                    Ok(None)
                }
            }
            Err(e) => {
                error!("Request error: {}", e);
                Ok(None)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn test_sha256_calculation() {
        let mut temp = NamedTempFile::new().unwrap();
        temp.write_all(b"test data").unwrap();
        let client = CloudClient::new("test_key", "http://localhost");
        let hash = client.calculate_sha256(temp.path()).unwrap();
        assert!(!hash.is_empty());
        assert_eq!(hash.len(), 64);
    }

    #[test]
    fn test_default_config() {
        let config = UploadConfig::default();
        assert_eq!(config.chunk_size, 5 * 1024 * 1024);
        assert_eq!(config.max_file_size, 512 * 1024 * 1024);
        assert_eq!(config.max_retries, 3);
    }
}
