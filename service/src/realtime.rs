use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use engine::{config::EngineConfig, ScanJob, ScanKind};
use notify::{EventKind, RecursiveMode, Watcher};
use parking_lot::Mutex;
use scanner::FileScanner;
use signatures::{HashDatabase, YaraEngine};
use tracing::{info, warn};

use crate::core::State;

static WATCH_EXTENSIONS: &[&str] = &[
    "exe", "dll", "sys", "scr", "bat", "cmd",
    "ps1", "vbs", "js",  "hta", "msi", "lnk",
];

pub fn run(state: Arc<Mutex<State>>) -> Result<()> {
    let (config, enabled) = {
        let s = state.lock();
        (s.config.clone(), s.config.realtime_enabled)
    };

    if !enabled {
        info!("realtime guard disabled in config");
        return Ok(());
    }

    let watch_dirs = realtime_dirs(&config);
    if watch_dirs.is_empty() {
        warn!("no realtime watch directories found");
        return Ok(());
    }

    let state_watcher = Arc::clone(&state);
    let (tx, rx) = std::sync::mpsc::channel();

    let mut watcher = notify::recommended_watcher(tx)?;

    for dir in &watch_dirs {
        if dir.exists() {
            watcher.watch(dir, RecursiveMode::Recursive)?;
            info!("watching {:?}", dir);
        }
    }

    info!("realtime guard active on {} directories", watch_dirs.len());

    for res in rx {
        match res {
            Ok(event) => {
                if should_scan(&event.kind) {
                    for path in event.paths {
                        if is_risky(&path) {
                            scan_file_realtime(&path, Arc::clone(&state_watcher));
                        }
                    }
                }
            }
            Err(e) => warn!("watcher error: {}", e),
        }
    }

    Ok(())
}

fn scan_file_realtime(path: &PathBuf, state: Arc<Mutex<State>>) {
    let (config, db_path, defs_dir) = {
        let s = state.lock();
        (s.config.clone(), s.config.db_path.clone(), s.config.definitions_dir.clone())
    };

    let hash_db = match HashDatabase::open(&db_path) {
        Ok(db) => db,
        Err(e) => { warn!("realtime db open: {}", e); return; }
    };
    let yara = match YaraEngine::new(&defs_dir) {
        Ok(y) => y,
        Err(e) => { warn!("realtime yara: {}", e); return; }
    };

    let scanner  = FileScanner::new(config, hash_db, yara);
    let job      = ScanJob::new(ScanKind::FileScan { path: path.clone() });
    let (rx, _)  = scanner.start(job);

    for event in rx {
        if let engine::events::EngineEvent::ThreatFound(ref result) = event {
            let threat_name = result.threat_name.clone().unwrap_or_default();
            warn!("realtime: blocked {:?} ({})", path, threat_name);

            if result.threat_level >= engine::ThreatLevel::Malicious {
                let s = state.lock();
                let _ = s.vault.quarantine(
                    path,
                    &result.file.sha256,
                    &threat_name,
                    &format!("{}", result.threat_level),
                );
            }
        }
    }
}

fn should_scan(kind: &EventKind) -> bool {
    matches!(
        kind,
        EventKind::Create(_) | EventKind::Modify(_)
    )
}

fn is_risky(path: &PathBuf) -> bool {
    path.is_file()
        && path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| WATCH_EXTENSIONS.contains(&e.to_lowercase().as_str()))
            .unwrap_or(false)
}

fn realtime_dirs(config: &EngineConfig) -> Vec<PathBuf> {
    let mut dirs = Vec::new();

    if let Ok(profile) = std::env::var("USERPROFILE") {
        dirs.push(PathBuf::from(format!(r"{}\Downloads", profile)));
        dirs.push(PathBuf::from(format!(r"{}\Desktop", profile)));
    }

    dirs.push(PathBuf::from(r"C:\Windows\Temp"));
    dirs.push(PathBuf::from(r"C:\Temp"));

    if let Ok(appdata) = std::env::var("APPDATA") {
        dirs.push(PathBuf::from(format!(
            r"{}\Microsoft\Windows\Start Menu\Programs\Startup", appdata
        )));
    }

    dirs.into_iter().filter(|p| p.exists()).collect()
}
