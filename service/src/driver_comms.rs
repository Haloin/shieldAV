use anyhow::{bail, Result};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::ptr::null_mut;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE, NTSTATUS};
use windows::Win32::Security::SECURITY_ATTRIBUTES;
use windows::Win32::Storage::FileSystem::CreateFileW;
use windows::Win32::Storage::FileSystem::{FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING};
use windows::Win32::System::IO::DeviceIoControl;

const SHIELDAV_PORT_NAME: &str = "ShieldAVPort";
const IOCTL_SHIELDAV_SCAN: u32 = 0x80002000;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub enum MessageType {
    ScanRequest = 1,
    ProcessCreate = 2,
    RegistryAccess = 3,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub enum Action {
    Allow = 0,
    Block = 1,
    Quarantine = 2,
}

#[repr(C)]
#[derive(Debug, Clone)]
pub struct ScanMessage {
    pub msg_type: MessageType,
    pub process_id: u32,
    pub file_path: [u16; 260],
    pub process_name: [u16; 64],
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ScanResponse {
    pub action: Action,
    pub status: i32,
}

pub struct DriverClient {
    handle: HANDLE,
}

impl DriverClient {
    pub fn new() -> Result<Self> {
        let port_name: Vec<u16> = OsStr::new("\\\\.\\").encode_wide().chain(
            OsStr::new(SHIELDAV_PORT_NAME).encode_wide()
        ).chain(Some(0)).collect();

        let handle = unsafe {
            CreateFileW(
                PCWSTR(port_name.as_ptr()),
                FILE_GENERIC_READ.0 | FILE_GENERIC_WRITE.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                null_mut::<SECURITY_ATTRIBUTES>(),
                OPEN_EXISTING,
                windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES(0),
                HANDLE(null_mut()),
            )
        };

        if handle.is_invalid() {
            bail!("failed to connect to driver port");
        }

        Ok(Self { handle })
    }

    pub fn is_connected(&self) -> bool {
        !self.handle.is_invalid()
    }

    pub fn scan_request(&self, process_id: u32, file_path: &str, process_name: &str) -> Result<Action> {
        let mut msg = ScanMessage {
            msg_type: MessageType::ScanRequest,
            process_id,
            file_path: [0; 260],
            process_name: [0; 64],
        };

        let path_wide: Vec<u16> = OsStr::new(file_path).encode_wide().collect();
        let name_wide: Vec<u16> = OsStr::new(process_name).encode_wide().collect();

        let path_len = path_wide.len().min(259);
        let name_len = name_wide.len().min(63);

        msg.file_path[..path_len].copy_from_slice(&path_wide[..path_len]);
        msg.process_name[..name_len].copy_from_slice(&name_wide[..name_len]);

        let mut resp = ScanResponse {
            action: Action::Allow,
            status: 0,
        };

        let mut bytes_returned: u32 = 0;

        let result = unsafe {
            DeviceIoControl(
                self.handle,
                IOCTL_SHIELDAV_SCAN,
                Some(&msg as *const _ as *mut _),
                std::mem::size_of::<ScanMessage>() as u32,
                Some(&mut resp as *mut _ as *mut _),
                std::mem::size_of::<ScanResponse>() as u32,
                Some(&mut bytes_returned),
                None,
            )
        };

        if result.is_err() {
            bail!("device io control failed");
        }

        Ok(resp.action)
    }
}

impl Drop for DriverClient {
    fn drop(&mut self) {
        if !self.handle.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.handle);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_driver_client_creation_fails_without_driver() {
        let client = DriverClient::new();
        assert!(client.is_err());
    }
}
