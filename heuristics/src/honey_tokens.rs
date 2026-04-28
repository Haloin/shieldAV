

use anyhow::{Result, bail};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};

const DEFAULT_HONEY_NAMES: &[&str] = &[
    "ShieldAV_Honey_DoNotTouch.txt",
    "Backup_Secret_Document.txt",
    "Important_Receipt_2024.pdf.honey",
    "Salary_Info_Confidential.xlsx.honey",
    "Passwords_KeepSafe.txt.honey",
];

const HONEY_CONTENTS: &[&str] = &[
    "IMPORTANT BANKING INFORMATION - DO NOT DELETE",
    "Bitcoin Wallet Private Key: 5Kb8kLf9zgWQnogidDA76MzPL6TsZZY36hWXMssSzNydYXYB9KF",
    "CONFIDENTIAL - Employee Social Security Numbers",
    "Wire Transfer Authorization Code: 98475623",
    "=== CREDIT CARD INFORMATION ===\nCard: 4532-1234-5678-9012\nCVV: 123",
];

#[derive(Debug, Clone)]
pub struct FileAccessEvent {
    pub path: PathBuf,
    pub process_id: u32,
    pub process_name: String,
    pub operation: FileOperation,
    pub timestamp: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileOperation {
    Read,
    Write,
    Delete,
    Rename,
    Create,
}


#[derive(Debug, Clone)]
pub struct RansomwareAlert {
    pub process_id: u32,
    pub process_name: String,
    pub detection_reason: String,
    pub affected_honey_files: Vec<PathBuf>,
    pub confidence: f32, 
}


pub struct HoneyTokenSystem {
    honey_paths: Arc<RwLock<Vec<PathBuf>>>,
    access_log: Arc<RwLock<Vec<FileAccessEvent>>>,
    detection_threshold: AtomicU64,
    time_window_secs: u64,
}

impl HoneyTokenSystem {
    pub fn new() -> Self {
        Self {
            honey_paths: Arc::new(RwLock::new(Vec::new())),
            access_log: Arc::new(RwLock::new(Vec::new())),
            detection_threshold: AtomicU64::new(3),
            time_window_secs: 30,
        }
    }

    pub fn deploy(&self, target_dirs: &[PathBuf]) -> Result<Vec<PathBuf>> {
        let mut deployed = Vec::new();
        let mut honey_guard = self.honey_paths.write().unwrap();

        for dir in target_dirs {
            if !dir.exists() {
                fs::create_dir_all(dir)?;
            }

            for (i, name) in DEFAULT_HONEY_NAMES.iter().enumerate() {
                let path = dir.join(name);
                let content = HONEY_CONTENTS[i % HONEY_CONTENTS.len()];
                
            
                if !path.exists() {
                    match fs::write(&path, content) {
                        Ok(_) => {
                            honey_guard.push(path.clone());
                            deployed.push(path);
                        }
                        Err(e) => {
                            warn!("Failed to deploy honey token at {:?}: {}", path, e);
                        }
                    }
                } else {
                    honey_guard.push(path.clone());
                    deployed.push(path);
                }
            }
        }

        info!("deployed {} honey tokens", deployed.len());
        Ok(deployed)
    }

    pub fn is_honey_file<P: AsRef<Path>>(&self, path: P) -> bool {
        let path = path.as_ref();
        let honey_guard = self.honey_paths.read().unwrap();
        honey_guard.iter().any(|h| h == path ||
            path.file_name().and_then(|n| n.to_str()) ==
            h.file_name().and_then(|n| n.to_str()))
    }

    pub fn record_access(&self, event: FileAccessEvent) {
        if !self.is_honey_file(&event.path) {
            return;
        }

        let mut log = self.access_log.write().unwrap();
        log.push(event);

        let cutoff = Instant::now() - Duration::from_secs(self.time_window_secs);
        log.retain(|e| e.timestamp > cutoff);
    }

    pub fn analyze_for_ransomware(&self) -> Option<RansomwareAlert> {
        let log = self.access_log.read().unwrap();
        if log.is_empty() {
            return None;
        }

        let mut by_process: HashMap<u32, Vec<&FileAccessEvent>> = HashMap::new();
        for event in log.iter() {
            by_process.entry(event.process_id).or_default().push(event);
        }

        let threshold = self.detection_threshold.load(Ordering::Relaxed) as usize;

        for (pid, events) in by_process {
            let unique_files: std::collections::HashSet<_> = events.iter()
                .map(|e| e.path.clone())
                .collect();

            if unique_files.len() >= threshold {
                let write_count = events.iter()
                    .filter(|e| matches!(e.operation, FileOperation::Write | FileOperation::Delete | FileOperation::Rename))
                    .count();

                let confidence = if write_count > 0 {
                    (unique_files.len() as f32 / threshold as f32).min(1.0)
                } else {
                    0.5
                };

                let first_event = events.first()?;

                return Some(RansomwareAlert {
                    process_id: pid,
                    process_name: first_event.process_name.clone(),
                    detection_reason: format!(
                        "Process touched {} honey files ({} writes) in {} seconds",
                        unique_files.len(),
                        write_count,
                        self.time_window_secs
                    ),
                    affected_honey_files: unique_files.into_iter().collect(),
                    confidence,
                });
            }
        }
        None
    }

    pub fn cleanup(&self) -> Result<usize> {
        let honey_guard = self.honey_paths.read().unwrap();
        let mut removed = 0;

        for path in honey_guard.iter() {
            if path.exists() {
                match fs::remove_file(path) {
                    Ok(_) => {
                        removed += 1;
                    }
                    Err(e) => {
                        warn!("failed to remove honey token {:?}: {}", path, e);
                    }
                }
            }
        }

        drop(honey_guard);
        self.honey_paths.write().unwrap().clear();
        self.access_log.write().unwrap().clear();

        info!("cleaned up {} honey tokens", removed);
        Ok(removed)
    }

    pub fn set_threshold(&self, threshold: u64) {
        self.detection_threshold.store(threshold, Ordering::Relaxed);
    }

    pub fn list_honey_files(&self) -> Vec<PathBuf> {
        self.honey_paths.read().unwrap().clone()
    }
}

impl Default for HoneyTokenSystem {
    fn default() -> Self {
        Self::new()
    }
}

pub struct HoneyMonitor {
    honey_system: Arc<HoneyTokenSystem>,
    last_check: Instant,
    check_interval: Duration,
}

impl HoneyMonitor {
    pub fn new(honey_system: Arc<HoneyTokenSystem>) -> Self {
        Self {
            honey_system,
            last_check: Instant::now(),
            check_interval: Duration::from_secs(5),
        }
    }

    pub fn poll(&mut self) -> Option<RansomwareAlert> {
        if self.last_check.elapsed() >= self.check_interval {
            self.last_check = Instant::now();
            self.honey_system.analyze_for_ransomware()
        } else {
            None
        }
    }

    pub fn set_check_interval(&mut self, interval: Duration) {
        self.check_interval = interval;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::TempDir;

    #[test]
    fn test_honey_deployment() {
        let temp = TempDir::new().unwrap();
        let honey = HoneyTokenSystem::new();
        let deployed = honey.deploy(&[temp.path().to_path_buf()]).unwrap();
        assert!(!deployed.is_empty());
        for path in &deployed {
            assert!(path.exists());
        }
        honey.cleanup().unwrap();
        for path in &deployed {
            assert!(!path.exists());
        }
    }

    #[test]
    fn test_is_honey_file() {
        let temp = TempDir::new().unwrap();
        let honey = HoneyTokenSystem::new();
        
        honey.deploy(&[temp.path().to_path_buf()]).unwrap();
        
        let honey_path = honey.list_honey_files()[0].clone();
        assert!(honey.is_honey_file(&honey_path));
        
        let not_honey = temp.path().join("normal_file.txt");
        fs::write(&not_honey, "not honey").unwrap();
        assert!(!honey.is_honey_file(&not_honey));
        honey.cleanup().unwrap();
    }

    #[test]
    fn test_ransomware_detection() {
        let honey = HoneyTokenSystem::new();
        let temp = TempDir::new().unwrap();
        honey.deploy(&[temp.path().to_path_buf()]).unwrap();
        honey.set_threshold(2);

        let honey_files = honey.list_honey_files();
        for (i, path) in honey_files.iter().take(3).enumerate() {
            honey.record_access(FileAccessEvent {
                path: path.clone(),
                process_id: 1234,
                process_name: "fake_ransomware.exe".into(),
                operation: FileOperation::Write,
                timestamp: Instant::now(),
            });
        }

        let alert = honey.analyze_for_ransomware();
        assert!(alert.is_some());
        let alert = alert.unwrap();
        assert_eq!(alert.process_id, 1234);
        assert!(alert.confidence > 0.0);
        honey.cleanup().unwrap();
    }
}
