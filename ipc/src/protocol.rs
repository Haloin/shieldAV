use engine::{events::EngineEvent, ScanKind};
use quarantine::QuarantineEntry;
use scanner::history::ThreatRecord;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum ServiceCommand {
    StartScan         { kind: ScanKind },
    CancelScan        { job_id: String },
    ScanFile          { path: PathBuf },
    QuarantineList,
    QuarantineRestore { entry_id: String, dest: Option<PathBuf> },
    QuarantineDelete  { entry_id: String },
    AllowThreat       { threat_id: String },
    CheckUpdate,
    ApplyUpdate,
    GetStatus,
    Ping,
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "resp", rename_all = "snake_case")]
pub enum ServiceResponse {
    Ok,
    Error              { message: String },
    Pong,
    ScanStarted        { job_id: String },
    Event              (EngineEvent),
    QuarantineList     { entries: Vec<QuarantineEntry> },
    QuarantineRestored { path: String },
    QuarantineDeleted,
    RecentThreats      { threats: Vec<ThreatRecord> },
    Status {
        version:           String,
        definitions_ver:   String,
        total_signatures:  u64,
        quarantined_count: u64,
        threats_today:     u64,
        realtime_active:   bool,
        last_scan:         Option<String>,
    },
    UpdateAvailable  { version: String },
    NoUpdateAvailable,
    UpdateApplied    { version: String, new_sigs: u64 },
}

pub fn encode<T: Serialize>(msg: &T) -> anyhow::Result<Vec<u8>> {
    let json = serde_json::to_vec(msg)?;
    let len  = json.len() as u32;
    let mut out = Vec::with_capacity(4 + json.len());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&json);
    Ok(out)
}

pub fn decode_length(buf: &[u8; 4]) -> u32 {
    u32::from_le_bytes(*buf)
}
