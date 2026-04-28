use thiserror::Error;

#[derive(Debug, Error)]
pub enum EngineError {
    #[error("file not found: {path}")]
    FileNotFound { path: String },

    #[error("file too large ({size_mb} MB): {path}")]
    FileTooLarge { path: String, size_mb: u64 },

    #[error("permission denied: {path}")]
    PermissionDenied { path: String },

    #[error("hash error: {0}")]
    HashError(String),

    #[error("database error: {0}")]
    DatabaseError(String),

    #[error("yara error: {0}")]
    YaraError(String),

    #[error("quarantine error: {0}")]
    QuarantineError(String),

    #[error("ipc error: {0}")]
    IpcError(String),

    #[error("config error: {0}")]
    ConfigError(String),

    #[error(transparent)]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    Other(#[from] anyhow::Error),
}
