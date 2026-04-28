pub mod client;
pub mod protocol;

pub use client::IpcClient;
pub use protocol::{decode_length, encode, ServiceCommand, ServiceResponse};

pub const PIPE_NAME: &str = if cfg!(target_os = "windows") {
    r"\\.\pipe\ShieldAVService"
} else {
    "ShieldAVService"
};
