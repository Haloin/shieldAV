use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineConfig {
    pub definitions_dir:  PathBuf,
    pub quarantine_dir:   PathBuf,
    pub log_dir:          PathBuf,
    pub db_path:          PathBuf,

    pub max_file_size_mb:  u64,
    pub scan_threads:      usize,
    pub scan_archives:     bool,
    pub follow_symlinks:   bool,
    pub exclusions:        Vec<PathBuf>,

    pub heuristic_score_suspicious: f32,
    pub heuristic_score_malicious:  f32,

    pub quick_scan_paths: Vec<PathBuf>,

    pub realtime_enabled:   bool,
    pub realtime_pipe_name: String,

    pub update_url:         String,
    pub update_check_hours: u64,
}

impl Default for EngineConfig {
    fn default() -> Self {
        let base = {
            #[cfg(target_os = "windows")]
            {
                PathBuf::from(
                    std::env::var("PROGRAMDATA").unwrap_or_else(|_| r"C:\ProgramData".to_string()),
                )
                .join("ShieldAV")
            }
            #[cfg(not(target_os = "windows"))]
            {
                std::env::var("HOME")
                    .map(PathBuf::from)
                    .unwrap_or_else(|_| PathBuf::from("/tmp"))
                    .join(".shieldav")
            }
        };

        let threads = std::thread::available_parallelism()
            .map(|n| (n.get() / 2).max(1))
            .unwrap_or(2);

        let appdata = std::env::var("APPDATA").unwrap_or_default();

        Self {
            definitions_dir:  base.join("definitions"),
            quarantine_dir:   base.join("quarantine"),
            log_dir:          base.join("logs"),
            db_path:          base.join("shield.db"),

            max_file_size_mb:  256,
            scan_threads:      threads,
            scan_archives:     false,
            follow_symlinks:   false,
            exclusions:        Vec::new(),

            heuristic_score_suspicious: 0.45,
            heuristic_score_malicious:  0.75,

            quick_scan_paths: vec![
                PathBuf::from(r"C:\Users"),
                PathBuf::from(r"C:\Windows\Temp"),
                PathBuf::from(r"C:\Temp"),
                PathBuf::from(
                    r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup",
                ),
                PathBuf::from(format!(
                    r"{}\Microsoft\Windows\Start Menu\Programs\Startup",
                    appdata
                )),
            ],

            realtime_enabled:   false,
            realtime_pipe_name: r"\\.\pipe\ShieldAVService".into(),

            update_url:         "https://defs.shieldav.io/v1".into(),
            update_check_hours: 4,
        }
    }
}

impl EngineConfig {
    pub fn load(path: &std::path::Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)?;
        Ok(toml::from_str(&text)?)
    }

    pub fn save(&self, path: &std::path::Path) -> anyhow::Result<()> {
        let text = toml::to_string_pretty(self)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, text)?;
        Ok(())
    }

    pub fn ensure_dirs(&self) -> anyhow::Result<()> {
        for d in [&self.definitions_dir, &self.quarantine_dir, &self.log_dir] {
            std::fs::create_dir_all(d)?;
        }
        Ok(())
    }
}
