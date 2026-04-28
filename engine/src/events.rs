use crate::types::{ScanProgress, ScanResult, ScanSummary};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EngineEvent {
    ScanStarted {
        job_id:          uuid::Uuid,
        kind:            String,
        estimated_files: u64,
    },
    ScanProgress(ScanProgress),
    ThreatFound(ScanResult),
    ScanFinished(ScanSummary),
    ScanCancelled {
        job_id: uuid::Uuid,
    },
    QuarantineAdded {
        path:        String,
        threat_name: String,
    },
    QuarantineRestored {
        path: String,
    },
    QuarantineDeleted {
        path: String,
    },
    DefinitionsUpdated {
        version:    String,
        total_sigs: u64,
        timestamp:  DateTime<Utc>,
    },
    DefinitionsOutdated {
        days_old: u64,
    },
    RealTimeBlocked {
        path:        String,
        threat_name: String,
    },
    RealTimeEnabled,
    RealTimeDisabled,
    EngineReady,
    EngineError {
        message: String,
    },
}
