use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThreatLevel {
    Clean,
    Suspicious,
    PotentiallyUnwanted,
    Malicious,
    Critical,
}

impl std::fmt::Display for ThreatLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            ThreatLevel::Clean               => "Clean",
            ThreatLevel::Suspicious          => "Suspicious",
            ThreatLevel::PotentiallyUnwanted => "Potentially Unwanted",
            ThreatLevel::Malicious           => "Malicious",
            ThreatLevel::Critical            => "Critical",
        };
        write!(f, "{}", s)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectionMethod {
    HashSignature { hash: String },
    YaraRule      { rule_name: String },
    HeuristicPe   { score: f32, reasons: Vec<String> },
    BehavioralStatic { score: f32, indicators: Vec<String> },
    SignatureValid { publisher: Option<String> },
    SignatureInvalid { reason: String },
    Combined(Vec<DetectionMethod>),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileInfo {
    pub path:       PathBuf,
    pub size_bytes: u64,
    pub sha256:     String,
    pub md5:        String,
    pub extension:  Option<String>,
    pub is_pe:      bool,
    pub entropy:    f64,
    pub scanned_at: DateTime<Utc>,
}

impl FileInfo {
    pub fn from_path(path: &Path) -> anyhow::Result<Self> {
        let meta = std::fs::metadata(path)?;
        let (sha256, md5) = crate::hash::hash_file(path)?;
        let data = std::fs::read(path)?;
        let entropy = crate::hash::shannon_entropy(&data);
        let is_pe = data.len() > 2 && data[0] == 0x4D && data[1] == 0x5A;
        let extension = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_lowercase());
        Ok(Self {
            path: path.to_path_buf(),
            size_bytes: meta.len(),
            sha256,
            md5,
            extension,
            is_pe,
            entropy,
            scanned_at: Utc::now(),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub id:           Uuid,
    pub file:         FileInfo,
    pub threat_level: ThreatLevel,
    pub threat_name:  Option<String>,
    pub detection:    Option<DetectionMethod>,
    pub action_taken: ScanAction,
    pub duration_ms:  u64,
}

impl ScanResult {
    pub fn clean(file: FileInfo, duration_ms: u64) -> Self {
        Self {
            id: Uuid::new_v4(),
            file,
            threat_level: ThreatLevel::Clean,
            threat_name: None,
            detection: None,
            action_taken: ScanAction::None,
            duration_ms,
        }
    }

    pub fn threat(
        file: FileInfo,
        level: ThreatLevel,
        name: impl Into<String>,
        method: DetectionMethod,
        duration_ms: u64,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            file,
            threat_level: level,
            threat_name: Some(name.into()),
            detection: Some(method),
            action_taken: ScanAction::Pending,
            duration_ms,
        }
    }

    pub fn is_threat(&self) -> bool {
        self.threat_level >= ThreatLevel::Suspicious
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanAction {
    None,
    Pending,
    Quarantined,
    Deleted,
    AllowedByUser,
    Failed(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanJob {
    pub id:      Uuid,
    pub kind:    ScanKind,
    pub created: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanKind {
    QuickScan,
    FullScan,
    CustomScan { paths: Vec<PathBuf> },
    FileScan   { path: PathBuf },
}

impl ScanJob {
    pub fn new(kind: ScanKind) -> Self {
        Self {
            id: Uuid::new_v4(),
            kind,
            created: Utc::now(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ScanSummary {
    pub job_id:        Uuid,
    pub total_files:   u64,
    pub scanned_files: u64,
    pub skipped_files: u64,
    pub threats_found: u64,
    pub quarantined:   u64,
    pub duration_ms:   u64,
    pub started_at:    Option<DateTime<Utc>>,
    pub finished_at:   Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanProgress {
    pub job_id:       Uuid,
    pub current_file: PathBuf,
    pub files_done:   u64,
    pub files_total:  u64,
    pub threats_so_far: u64,
}

impl ScanProgress {
    pub fn percent(&self) -> f32 {
        if self.files_total == 0 {
            return 0.0;
        }
        (self.files_done as f32 / self.files_total as f32) * 100.0
    }
}
