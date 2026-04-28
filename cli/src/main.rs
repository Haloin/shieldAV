use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use crossbeam_channel::Receiver;
use engine::{
    config::EngineConfig,
    events::EngineEvent,
    ScanJob, ScanKind,
};
use indicatif::{ProgressBar, ProgressStyle};
use ipc::{
    client::IpcClient,
    protocol::{ServiceCommand, ServiceResponse},
};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name    = "shieldav",
    about   = "ShieldAV — malware scanner and endpoint protection",
    version = env!("CARGO_PKG_VERSION"),
)]
struct Cli {
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    #[arg(short, long, global = true)]
    verbose: bool,

    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand)]
enum Command {
    Scan {
        #[command(subcommand)]
        mode: ScanMode,
    },
    Quarantine {
        #[command(subcommand)]
        action: QuarantineCmd,
    },
    Update,
    Status,
    Signatures {
        #[command(subcommand)]
        action: SigsCmd,
    },
    Service {
        #[command(subcommand)]
        action: ServiceCmd,
    },
}

#[derive(Subcommand)]
enum ScanMode {
    Quick,
    Full,
    Path { path: PathBuf },
    File { path: PathBuf },
}

#[derive(Subcommand)]
enum QuarantineCmd {
    List,
    Restore {
        id: String,
        #[arg(long)]
        dest: Option<PathBuf>,
    },
    Delete { id: String },
}

#[derive(Subcommand)]
enum SigsCmd {
    Import {
        #[arg(long)]
        file: PathBuf,
        #[arg(long, default_value = "custom")]
        source: String,
    },
    Count,
}

#[derive(Subcommand)]
enum ServiceCmd {
    Start,
    Stop,
    Status,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    let level = if cli.verbose { "debug" } else { "info" };
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::new(level))
        .with_target(false)
        .init();

    let config = match &cli.config {
        Some(p) => EngineConfig::load(p)?,
        None => {
            let d = EngineConfig::default();
            let p = d.log_dir.parent().unwrap_or(&d.log_dir).join("config.toml");
            if p.exists() { EngineConfig::load(&p)? } else { d }
        }
    };
    config.ensure_dirs()?;

    match cli.cmd {
        Command::Scan   { mode }   => run_scan(config, mode),
        Command::Quarantine { action } => run_quarantine(config, action),
        Command::Update                => run_update(),
        Command::Status                => run_status(config),
        Command::Signatures { action } => run_signatures(config, action),
        Command::Service { action }    => run_service(action),
    }
}

fn run_scan(config: EngineConfig, mode: ScanMode) -> Result<()> {
    let client = IpcClient::new(ipc::PIPE_NAME);

    if client.ping() {
        return run_scan_via_service(client, mode);
    }

    run_scan_standalone(config, mode)
}

fn run_scan_via_service(client: IpcClient, mode: ScanMode) -> Result<()> {
    let kind = mode_to_kind(mode);
    let bar = make_progress_bar();

    client.send_streaming(&ServiceCommand::StartScan { kind }, |resp| {
        match resp {
            ServiceResponse::ScanStarted { job_id } => {
                bar.set_message(format!("job {}", &job_id[..8]));
            }
            ServiceResponse::Event(EngineEvent::ScanProgress(p)) => {
                bar.set_length(p.files_total.max(1));
                bar.set_position(p.files_done);
                let name = p.current_file
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                bar.set_message(format!("{} threats | {}", p.threats_so_far, name));
            }
            ServiceResponse::Event(EngineEvent::ThreatFound(r)) => {
                bar.println(format!(
                    "  THREAT  {:?}  {}  [{}]",
                    r.file.path,
                    r.threat_name.as_deref().unwrap_or("Unknown"),
                    r.threat_level,
                ));
            }
            ServiceResponse::Event(EngineEvent::ScanFinished(s)) => {
                bar.finish_and_clear();
                print_summary(s.scanned_files, s.threats_found, s.duration_ms);
            }
            ServiceResponse::Error { message } => {
                bar.finish_and_clear();
                eprintln!("error: {}", message);
            }
            _ => {}
        }
    })
}

fn run_scan_standalone(config: EngineConfig, mode: ScanMode) -> Result<()> {
    use signatures::{HashDatabase, YaraEngine};
    use scanner::FileScanner;

    let hash_db = HashDatabase::open(&config.db_path)?;
    let yara    = YaraEngine::new(&config.definitions_dir)?;
    let scanner = FileScanner::new(config, hash_db, yara);
    let kind    = mode_to_kind(mode);
    let job     = ScanJob::new(kind);

    let bar = make_progress_bar();
    let (rx, _cancel) = scanner.start(job);

    let mut threats   = Vec::new();
    let mut scanned   = 0u64;
    let mut duration  = 0u64;

    for event in rx {
        match event {
            EngineEvent::ScanStarted { estimated_files, .. } => {
                bar.set_length(estimated_files.max(1));
            }
            EngineEvent::ScanProgress(p) => {
                bar.set_position(p.files_done);
                scanned = p.files_done;
                let name = p.current_file
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                bar.set_message(format!("{} threats | {}", p.threats_so_far, name));
            }
            EngineEvent::ThreatFound(r) => {
                bar.println(format!(
                    "  THREAT  {}  {}  [{}]",
                    r.file.path.display(),
                    r.threat_name.as_deref().unwrap_or("Unknown"),
                    r.threat_level,
                ));
                threats.push(r);
            }
            EngineEvent::ScanFinished(s) => {
                scanned  = s.scanned_files;
                duration = s.duration_ms;
                bar.finish_and_clear();
                break;
            }
            _ => {}
        }
    }

    print_summary(scanned, threats.len() as u64, duration);

    if !threats.is_empty() {
        prompt_action(&threats, &EngineConfig::default())?;
    }
    Ok(())
}

fn run_quarantine(config: EngineConfig, action: QuarantineCmd) -> Result<()> {
    use quarantine::QuarantineVault;
    let vault = QuarantineVault::open(&config.quarantine_dir)?;

    match action {
        QuarantineCmd::List => {
            let entries = vault.list()?;
            if entries.is_empty() {
                println!("quarantine is empty");
                return Ok(());
            }
            println!("\n{:<36}  {:<30}  {:<12}  {}", "ID", "THREAT", "LEVEL", "ORIGINAL PATH");
            println!("{}", "-".repeat(100));
            for e in &entries {
                println!("{:<36}  {:<30}  {:<12}  {}", e.id, e.threat_name, e.threat_level, e.original_path);
            }
            println!("\n{} quarantined file(s)\n", entries.len());
        }
        QuarantineCmd::Restore { id, dest } => {
            let path = vault.restore(&id, dest.as_deref())?;
            println!("restored to {}", path.display());
        }
        QuarantineCmd::Delete { id } => {
            vault.delete_permanently(&id)?;
            println!("deleted");
        }
    }
    Ok(())
}

fn run_update() -> Result<()> {
    let client = IpcClient::new(ipc::PIPE_NAME);
    if !client.ping() {
        eprintln!("service not running — start with: shieldav service start");
        return Ok(());
    }
    match client.send(&ServiceCommand::CheckUpdate)? {
        ServiceResponse::UpdateAvailable { version } => {
            println!("update available: {}", version);
            match client.send(&ServiceCommand::ApplyUpdate)? {
                ServiceResponse::UpdateApplied { version, new_sigs } => {
                    println!("updated to {} ({} new signatures)", version, new_sigs);
                }
                ServiceResponse::Error { message } => {
                    eprintln!("update failed: {}", message);
                }
                _ => {}
            }
        }
        ServiceResponse::NoUpdateAvailable => println!("definitions are up to date"),
        ServiceResponse::Error { message } => eprintln!("error: {}", message),
        _ => {}
    }
    Ok(())
}

fn run_status(config: EngineConfig) -> Result<()> {
    use signatures::HashDatabase;
    use quarantine::QuarantineVault;
    use signatures::updater::DefinitionUpdater;

    let client = IpcClient::new(ipc::PIPE_NAME);

    if client.ping() {
        if let Ok(ServiceResponse::Status {
            version, definitions_ver, total_signatures,
            quarantined_count, threats_today, realtime_active, ..
        }) = client.send(&ServiceCommand::GetStatus)
        {
            print_status_table(
                &version, &definitions_ver, total_signatures,
                quarantined_count, threats_today, realtime_active, true,
            );
            return Ok(());
        }
    }

    let hash_db = HashDatabase::open(&config.db_path)?;
    let vault   = QuarantineVault::open(&config.quarantine_dir)?;
    let def_ver = DefinitionUpdater::read_version_file(&config.definitions_dir);

    print_status_table(
        env!("CARGO_PKG_VERSION"),
        &def_ver,
        hash_db.count()?,
        vault.count()?,
        0,
        config.realtime_enabled,
        false,
    );
    Ok(())
}

fn run_signatures(config: EngineConfig, action: SigsCmd) -> Result<()> {
    use signatures::HashDatabase;
    match action {
        SigsCmd::Import { file, source } => {
            let mut db = HashDatabase::open(&config.db_path)?;
            let csv = std::fs::read_to_string(&file)?;
            let n = db.bulk_import_csv(&csv, &source)?;
            println!("imported {} hashes from {:?}", n, file);
        }
        SigsCmd::Count => {
            let db = HashDatabase::open(&config.db_path)?;
            println!("{} known hashes", db.count()?);
        }
    }
    Ok(())
}

fn run_service(action: ServiceCmd) -> Result<()> {
    match action {
        ServiceCmd::Start => {
            #[cfg(windows)]
            {
                std::process::Command::new("sc")
                    .args(["start", "ShieldAV"])
                    .status()?;
            }
            #[cfg(not(windows))]
            println!("use: sudo systemctl start shieldav");
        }
        ServiceCmd::Stop => {
            #[cfg(windows)]
            {
                std::process::Command::new("sc")
                    .args(["stop", "ShieldAV"])
                    .status()?;
            }
            #[cfg(not(windows))]
            println!("use: sudo systemctl stop shieldav");
        }
        ServiceCmd::Status => {
            let client = IpcClient::new(ipc::PIPE_NAME);
            if client.ping() {
                println!("service: running");
            } else {
                println!("service: stopped");
            }
        }
    }
    Ok(())
}

fn prompt_action(threats: &[engine::ScanResult], config: &EngineConfig) -> Result<()> {
    use quarantine::QuarantineVault;
    use std::io::{BufRead, Write};

    let vault = QuarantineVault::open(&config.quarantine_dir)?;

    for t in threats {
        println!(
            "\nThreat: {}  ({})\nPath:   {}\n",
            t.threat_name.as_deref().unwrap_or("Unknown"),
            t.threat_level,
            t.file.path.display(),
        );
        print!("[Q]uarantine / [D]elete / [A]llow / [S]kip? ");
        std::io::stdout().flush()?;
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line)?;
        match line.trim().to_lowercase().as_str() {
            "q" => {
                vault.quarantine(
                    &t.file.path,
                    &t.file.sha256,
                    t.threat_name.as_deref().unwrap_or("Unknown"),
                    &t.threat_level.to_string(),
                )?;
                println!("quarantined");
            }
            "d" => {
                std::fs::remove_file(&t.file.path)?;
                println!("deleted");
            }
            "a" => println!("allowed"),
            _   => println!("skipped"),
        }
    }
    Ok(())
}

fn mode_to_kind(mode: ScanMode) -> ScanKind {
    match mode {
        ScanMode::Quick         => ScanKind::QuickScan,
        ScanMode::Full          => ScanKind::FullScan,
        ScanMode::Path { path } => ScanKind::CustomScan { paths: vec![path] },
        ScanMode::File { path } => ScanKind::FileScan { path },
    }
}

fn make_progress_bar() -> ProgressBar {
    let bar = ProgressBar::new(0);
    bar.set_style(
        ProgressStyle::default_bar()
            .template("{bar:44.cyan/dim} {pos}/{len} {msg}")
            .unwrap()
            .progress_chars("█▓░"),
    );
    bar
}

fn print_summary(scanned: u64, threats: u64, duration_ms: u64) {
    println!("\n  files scanned : {}", scanned);
    println!("  threats found : {}", threats);
    println!("  duration      : {:.1}s\n", duration_ms as f64 / 1000.0);
}

fn print_status_table(
    version: &str,
    defs_ver: &str,
    sigs: u64,
    quarantined: u64,
    threats_today: u64,
    realtime: bool,
    service_up: bool,
) {
    println!("\n  ShieldAV v{}", version);
    println!("  {}", "-".repeat(40));
    println!("  service         {}", if service_up { "running" } else { "stopped" });
    println!("  definitions     {}", defs_ver);
    println!("  signatures      {}", sigs);
    println!("  quarantined     {}", quarantined);
    println!("  threats today   {}", threats_today);
    println!("  real-time       {}\n", if realtime { "enabled" } else { "disabled" });
}
