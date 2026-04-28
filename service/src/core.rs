use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use engine::{config::EngineConfig, events::EngineEvent, ScanJob, ScanKind};
use ipc::{decode_length, encode, ServiceCommand, ServiceResponse};
use parking_lot::Mutex;
use quarantine::QuarantineVault;
use heuristics::HoneyTokenSystem;
use scanner::{FileScanner, ScanHistory};
use signatures::{updater::DefinitionUpdater, HashDatabase, YaraEngine};
use tracing::{error, info, warn};

#[cfg(windows)]
use crate::driver_comms::DriverClient;

pub struct State {
    pub config:       EngineConfig,
    pub hash_db:      HashDatabase,
    pub yara:         YaraEngine,
    pub vault:        QuarantineVault,
    pub history:      ScanHistory,
    pub defs_version: String,
    pub honey:        HoneyTokenSystem,
}

pub struct ServiceCore {
    state: Arc<Mutex<State>>,
    #[cfg(windows)]
    driver: Option<DriverClient>,
}

impl ServiceCore {
    pub fn new() -> Result<Self> {
        let config = load_config()?;
        config.ensure_dirs()?;

        info!("loading hash database");
        let hash_db = HashDatabase::open(&config.db_path)?;
        info!("  {} hashes", hash_db.count()?);

        info!("loading YARA rules");
        let yara = YaraEngine::new(&config.definitions_dir)?;
        info!("  {} rules", yara.rule_count());

        let vault   = QuarantineVault::open(&config.quarantine_dir)?;
        let history = ScanHistory::open(&config.db_path)?;
        let defs_version = DefinitionUpdater::read_version_file(&config.definitions_dir);

        
        let honey = HoneyTokenSystem::new();
        let honey_dirs = vec![
            std::env::var("USERPROFILE").map(|p| std::path::PathBuf::from(format!(r"{}\Documents", p))).ok(),
            std::env::var("USERPROFILE").map(|p| std::path::PathBuf::from(format!(r"{}\Desktop", p))).ok(),
        ].into_iter().flatten().collect::<Vec<_>>();
        
        if let Err(e) = honey.deploy(&honey_dirs) {
            warn!("Failed to deploy honey tokens: {}", e);
        }
        
        let state = Arc::new(Mutex::new(State { config, hash_db, yara, vault, history, defs_version, honey }));

        #[cfg(windows)]
        let driver = DriverClient::new().ok();

        #[cfg(windows)]
        if driver.is_some() {
            info!("connected to kernel driver");
        }

        info!("service core ready");

        #[cfg(windows)]
        Ok(Self { state, driver })

        #[cfg(not(windows))]
        Ok(Self { state })
    }

    pub fn run(self) -> Result<()> {
        let st = Arc::clone(&self.state);
        std::thread::spawn(move || update_loop(st));

        let st = Arc::clone(&self.state);
        std::thread::spawn(move || {
            if let Err(e) = crate::realtime::run(st) {
                warn!("realtime guard stopped: {}", e);
            }
        });

        info!("IPC listening on {}", ipc::PIPE_NAME);
        ipc_server(self.state)
    }
}

fn ipc_server(state: Arc<Mutex<State>>) -> Result<()> {
    #[cfg(not(target_os = "windows"))]
    {
        use std::os::unix::net::UnixListener;
        let sock = ipc::PIPE_NAME;
        let _ = std::fs::remove_file(sock);
        let listener = UnixListener::bind(sock)?;
        for stream in listener.incoming() {
            match stream {
                Ok(mut s) => {
                    let st = Arc::clone(&state);
                    std::thread::spawn(move || {
                        if let Err(e) = client_loop(&mut s, st) {
                            error!("client error: {}", e);
                        }
                    });
                }
                Err(e) => error!("accept: {}", e),
            }
        }
        Ok(())
    }

    #[cfg(target_os = "windows")]
    {
        loop {
            match create_named_pipe() {
                Ok(mut pipe) => {
                    let st = Arc::clone(&state);
                    std::thread::spawn(move || {
                        if let Err(e) = client_loop(&mut pipe, st) {
                            error!("client error: {}", e);
                        }
                    });
                }
                Err(e) => {
                    error!("pipe create: {}", e);
                    std::thread::sleep(Duration::from_secs(1));
                }
            }
        }
    }
}

fn client_loop<S: Read + Write>(stream: &mut S, state: Arc<Mutex<State>>) -> Result<()> {
    loop {
        let mut len_buf = [0u8; 4];
        if stream.read_exact(&mut len_buf).is_err() { break; }
        let len = decode_length(&len_buf) as usize;
        if len == 0 || len > 8 * 1024 * 1024 { break; }

        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload)?;

        let cmd: ServiceCommand = match serde_json::from_slice(&payload) {
            Ok(c)  => c,
            Err(e) => {
                stream.write_all(&encode(&ServiceResponse::Error { message: e.to_string() })?)?;
                continue;
            }
        };

        let is_scan     = matches!(cmd, ServiceCommand::StartScan { .. } | ServiceCommand::ScanFile { .. });
        let is_shutdown = matches!(cmd, ServiceCommand::Shutdown);

        if is_scan {
            handle_scan(cmd, stream, Arc::clone(&state))?;
        } else {
            let resp = dispatch(cmd, Arc::clone(&state));
            stream.write_all(&encode(&resp)?)?;
        }

        if is_shutdown { break; }
    }
    Ok(())
}

fn dispatch(cmd: ServiceCommand, state: Arc<Mutex<State>>) -> ServiceResponse {
    match cmd {
        ServiceCommand::Ping => ServiceResponse::Pong,

        ServiceCommand::GetStatus => {
            let s = state.lock();
            ServiceResponse::Status {
                version:           env!("CARGO_PKG_VERSION").into(),
                definitions_ver:   s.defs_version.clone(),
                total_signatures:  s.hash_db.count().unwrap_or(0),
                quarantined_count: s.vault.count().unwrap_or(0),
                threats_today:     s.history.threat_count_today().unwrap_or(0),
                realtime_active:   s.config.realtime_enabled,
                last_scan:         None,
            }
        }

        ServiceCommand::QuarantineList => {
            let s = state.lock();
            match s.vault.list() {
                Ok(entries) => ServiceResponse::QuarantineList { entries },
                Err(e)      => ServiceResponse::Error { message: e.to_string() },
            }
        }

        ServiceCommand::QuarantineRestore { entry_id, dest } => {
            let s = state.lock();
            match s.vault.restore(&entry_id, dest.as_deref()) {
                Ok(p)  => ServiceResponse::QuarantineRestored { path: p.to_string_lossy().into() },
                Err(e) => ServiceResponse::Error { message: e.to_string() },
            }
        }

        ServiceCommand::QuarantineDelete { entry_id } => {
            let s = state.lock();
            match s.vault.delete_permanently(&entry_id) {
                Ok(())  => ServiceResponse::QuarantineDeleted,
                Err(e)  => ServiceResponse::Error { message: e.to_string() },
            }
        }

        ServiceCommand::AllowThreat { threat_id } => {
            let s = state.lock();
            match s.history.update_threat_action(&threat_id, "allowed") {
                Ok(_)  => ServiceResponse::Ok,
                Err(e) => ServiceResponse::Error { message: e.to_string() },
            }
        }

        ServiceCommand::CheckUpdate => {
            let (url, defs_dir, cur) = {
                let s = state.lock();
                (s.config.update_url.clone(), s.config.definitions_dir.clone(), s.defs_version.clone())
            };
            let updater = DefinitionUpdater::new(&url, defs_dir, &cur);
            match updater.check_available() {
                Ok(Some(m)) => ServiceResponse::UpdateAvailable { version: m.version },
                Ok(None)    => ServiceResponse::NoUpdateAvailable,
                Err(e)      => ServiceResponse::Error { message: e.to_string() },
            }
        }

        ServiceCommand::ApplyUpdate => {
            let (url, defs_dir, cur) = {
                let s = state.lock();
                (s.config.update_url.clone(), s.config.definitions_dir.clone(), s.defs_version.clone())
            };
            let mut updater = DefinitionUpdater::new(&url, defs_dir, &cur);
            match updater.check_available() {
                Ok(Some(manifest)) => match updater.apply(&manifest) {
                    Ok(result) => {
                        let ver = result.new_version.clone().unwrap_or_default();
                        let added = result.hashes_added;
                        if result.updated {
                            let mut s = state.lock();
                            if let Ok(new_yara) = YaraEngine::new(&s.config.definitions_dir) {
                                s.yara = new_yara;
                                s.defs_version = ver.clone();
                                info!("definitions reloaded after update");
                            }
                        }
                        ServiceResponse::UpdateApplied { version: ver, new_sigs: added }
                    }
                    Err(e) => ServiceResponse::Error { message: e.to_string() },
                },
                Ok(None)  => ServiceResponse::NoUpdateAvailable,
                Err(e)    => ServiceResponse::Error { message: e.to_string() },
            }
        }

        ServiceCommand::Shutdown => ServiceResponse::Ok,

        _ => ServiceResponse::Error { message: "unhandled command".into() },
    }
}

fn handle_scan<S: Read + Write>(cmd: ServiceCommand, stream: &mut S, state: Arc<Mutex<State>>) -> Result<()> {
    let kind = match cmd {
        ServiceCommand::StartScan { kind } => kind,
        ServiceCommand::ScanFile  { path } => ScanKind::FileScan { path },
        _ => return Ok(()),
    };

    let (config, hash_db, yara) = {
        let s = state.lock();
        let db   = HashDatabase::open(&s.config.db_path)?;
        let yara = YaraEngine::new(&s.config.definitions_dir)?;
        (s.config.clone(), db, yara)
    };

    let scanner = FileScanner::new(config, hash_db, yara);
    let job     = ScanJob::new(kind);
    let job_id  = job.id.to_string();

    stream.write_all(&encode(&ServiceResponse::ScanStarted { job_id: job_id.clone() })?)?;

    let (rx, _cancel) = scanner.start(job);

    for event in rx {
        let done = matches!(&event, EngineEvent::ScanFinished(_) | EngineEvent::ScanCancelled { .. });

        if let EngineEvent::ThreatFound(ref r) = event {
            let s = state.lock();
            let _ = s.history.record_threat(r, &job_id);
        }
        if let EngineEvent::ScanFinished(ref sum) = event {
            let s = state.lock();
            let _ = s.history.record_job(sum, "scan");
        }

        if stream.write_all(&encode(&ServiceResponse::Event(event))?).is_err() { break; }
        if done { break; }
    }

    Ok(())
}

fn update_loop(state: Arc<Mutex<State>>) {
    loop {
        let (url, defs_dir, interval, cur) = {
            let s = state.lock();
            (
                s.config.update_url.clone(),
                s.config.definitions_dir.clone(),
                s.config.update_check_hours,
                s.defs_version.clone(),
            )
        };

        std::thread::sleep(Duration::from_secs(interval * 3600));

        let mut updater = DefinitionUpdater::new(&url, defs_dir.clone(), &cur);
        match updater.check_available() {
            Ok(Some(manifest)) => {
                info!("update available: {}", manifest.version);
                match updater.apply(&manifest) {
                    Ok(r) if r.updated => {
                        if let Ok(new_yara) = YaraEngine::new(&defs_dir) {
                            let mut s = state.lock();
                            s.yara = new_yara;
                            s.defs_version = manifest.version.clone();
                        }
                        info!("updated to {}", manifest.version);
                    }
                    Ok(_)  => {}
                    Err(e) => warn!("update failed: {}", e),
                }
            }
            Ok(None)  => info!("definitions up to date"),
            Err(e)    => warn!("update check: {}", e),
        }
    }
}

fn load_config() -> Result<EngineConfig> {
    let default = EngineConfig::default();
    let path = default.log_dir
        .parent()
        .unwrap_or(&default.log_dir)
        .join("config.toml");
    if path.exists() {
        EngineConfig::load(&path)
    } else {
        let _ = default.save(&path);
        Ok(default)
    }
}

#[cfg(target_os = "windows")]
fn create_named_pipe() -> Result<impl Read + Write> {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::System::Pipes::*;
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;

    let name: Vec<u16> = ipc::PIPE_NAME
        .encode_utf16()
        .chain(Some(0))
        .collect();

    unsafe {
        let handle = CreateNamedPipeW(
            name.as_ptr(),
            0x00000003,
            0x00000004,
            255,
            65536,
            65536,
            0,
            std::ptr::null_mut(),
        );

        if handle == INVALID_HANDLE_VALUE as _ {
            anyhow::bail!("CreateNamedPipeW failed");
        }

        ConnectNamedPipe(handle, std::ptr::null_mut());
        Ok(std::fs::File::from_raw_handle(handle as _))
    }
}
