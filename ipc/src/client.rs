use anyhow::Result;
use std::io::{Read, Write};

use crate::protocol::{decode_length, encode, ServiceCommand, ServiceResponse};

pub struct IpcClient {
    pipe: String,
}

impl IpcClient {
    pub fn new(pipe: &str) -> Self {
        Self { pipe: pipe.to_string() }
    }

    pub fn ping(&self) -> bool {
        self.send(&ServiceCommand::Ping)
            .map(|r| matches!(r, ServiceResponse::Pong))
            .unwrap_or(false)
    }

    pub fn send(&self, cmd: &ServiceCommand) -> Result<ServiceResponse> {
        let mut stream = self.connect()?;
        let msg = encode(cmd)?;
        stream.write_all(&msg)?;

        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf)?;
        let len = decode_length(&len_buf) as usize;
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload)?;

        Ok(serde_json::from_slice(&payload)?)
    }

    pub fn send_streaming(
        &self,
        cmd: &ServiceCommand,
        mut on_event: impl FnMut(ServiceResponse),
    ) -> Result<()> {
        let mut stream = self.connect()?;
        let msg = encode(cmd)?;
        stream.write_all(&msg)?;

        loop {
            let mut len_buf = [0u8; 4];
            if stream.read_exact(&mut len_buf).is_err() {
                break;
            }
            let len = decode_length(&len_buf) as usize;
            if len == 0 {
                break;
            }
            let mut payload = vec![0u8; len];
            stream.read_exact(&mut payload)?;
            let resp: ServiceResponse = serde_json::from_slice(&payload)?;
            let done = matches!(
                resp,
                ServiceResponse::Event(engine::events::EngineEvent::ScanFinished(_))
                    | ServiceResponse::Event(engine::events::EngineEvent::ScanCancelled { .. })
            );
            on_event(resp);
            if done {
                break;
            }
        }
        Ok(())
    }

    #[cfg(windows)]
    fn connect(&self) -> Result<std::fs::File> {
        use std::os::windows::fs::OpenOptionsExt;
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.pipe)?;
        Ok(f)
    }

    #[cfg(not(windows))]
    fn connect(&self) -> Result<std::os::unix::net::UnixStream> {
        use std::time::Duration;
        let sock = self.pipe.trim_start_matches(r"\\.\pipe\");
        let path = format!("/tmp/{}.sock", sock);
        let s = std::os::unix::net::UnixStream::connect(&path)?;
        s.set_read_timeout(Some(Duration::from_secs(60)))?;
        Ok(s)
    }
}
