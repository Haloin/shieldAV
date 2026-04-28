use anyhow::{Result, bail};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use tracing::{debug, error, trace, warn};

#[cfg(windows)]
use windows::{
    core::{GUID, PCWSTR},
    Win32::{
        Foundation::{HANDLE, HWND},
        Security::WinTrust::{
            WinVerifyTrust, WTD_CHOICE_FILE, WTD_REVOKE_NONE,
            WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE, WINTRUST_DATA,
            WINTRUST_DATA_0, WINTRUST_FILE_INFO,
        },
    },
};

#[cfg(windows)]
const WINTRUST_ACTION_GENERIC_VERIFY_V2: GUID =
    GUID::from_u128(0x00AAC56B_CD44_11d0_8CC2_00C04FC295EE);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureStatus {
        Valid,
    Unsigned,
    Invalid,
    Expired,
    Revoked,
    Untrusted,
    Error,
}

impl std::fmt::Display for SignatureStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SignatureStatus::Valid => write!(f, "Valid"),
            SignatureStatus::Unsigned => write!(f, "Unsigned"),
            SignatureStatus::Invalid => write!(f, "Invalid"),
            SignatureStatus::Expired => write!(f, "Expired"),
            SignatureStatus::Revoked => write!(f, "Revoked"),
            SignatureStatus::Untrusted => write!(f, "Untrusted"),
            SignatureStatus::Error => write!(f, "Error"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SignatureInfo {
    pub status: SignatureStatus,
    pub publisher: Option<String>,
    pub timestamp: Option<String>,
    pub thumbprint: Option<String>,
}

pub struct AuthenticodeVerifier;

impl AuthenticodeVerifier {
    pub fn new() -> Self {
        Self
    }

    pub fn verify<P: AsRef<Path>>(&self, path: P) -> SignatureStatus {
        let path = path.as_ref();
        
        #[cfg(windows)]
        {
            match self.verify_windows(path) {
                Ok(status) => status,
                Err(e) => {
                    error!("Signature verification error for {:?}: {}", path, e);
                    SignatureStatus::Error
                }
            }
        }
        
        #[cfg(not(windows))]
        {
            trace!("verification not supported on non-Windows platforms");
            SignatureStatus::Error
        }
    }

    pub fn verify_detailed<P: AsRef<Path>>(&self, path: P) -> Result<SignatureInfo> {
        let path = path.as_ref();
        let status = self.verify(path);
        
        Ok(SignatureInfo {
            status,
            publisher: None,
            timestamp: None,
            thumbprint: None,
        })
    }

    pub fn is_trusted<P: AsRef<Path>>(&self, path: P) -> bool {
        matches!(self.verify(path), SignatureStatus::Valid)
    }

    pub fn is_signed<P: AsRef<Path>>(&self, path: P) -> bool {
        !matches!(self.verify(path), SignatureStatus::Unsigned | SignatureStatus::Error)
    }

    #[cfg(windows)]
    fn verify_windows(&self, path: &Path) -> Result<SignatureStatus> {
        let wide_path: Vec<u16> = OsStr::new(path)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let file_info = WINTRUST_FILE_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: PCWSTR(wide_path.as_ptr()),
            hFile: HANDLE(std::ptr::null_mut()),
            pgKnownSubject: std::ptr::null_mut(),
        };

        let mut data = WINTRUST_DATA {
            cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
            pPolicyCallbackData: std::ptr::null_mut(),
            pSIPClientData: std::ptr::null_mut(),
            dwUIChoice: WTD_UI_NONE.0,
            fdwRevocationChecks: WTD_REVOKE_NONE.0,
            dwUnionChoice: WTD_CHOICE_FILE.0,
            Anonymous: WINTRUST_DATA_0 {
                pFile: &file_info,
            },
            dwStateAction: WTD_STATEACTION_VERIFY.0,
            hWVTStateData: HANDLE(std::ptr::null_mut()),
            pwszURLReference: PCWSTR(std::ptr::null()),
            dwProvFlags: 0,
            dwUIContext: 0,
            pSignatureSettings: std::ptr::null_mut(),
        };

        let result = unsafe {
            WinVerifyTrust(
                HWND(std::ptr::null_mut()),
                &WINTRUST_ACTION_GENERIC_VERIFY_V2,
                &mut data as *mut _ as *mut _,
            )
        };

        data.dwStateAction = WTD_STATEACTION_CLOSE.0;
        unsafe {
            let _ = WinVerifyTrust(
                HWND(std::ptr::null_mut()),
                &WINTRUST_ACTION_GENERIC_VERIFY_V2,
                &mut data as *mut _ as *mut _,
            );
        }

        match result.0 {
            0 => {
                debug!("signature valid for {:?}", path);
                Ok(SignatureStatus::Valid)
            }
            0x800B0100 => {
                trace!("no signature found for {:?}", path);
                Ok(SignatureStatus::Unsigned)
            }
            0x80096010 => {
                warn!("invalid signature (bad digest) for {:?}", path);
                Ok(SignatureStatus::Invalid)
            }
            0x800B0101 => {
                warn!("expired certificate for {:?}", path);
                Ok(SignatureStatus::Expired)
            }
            0x800B010C => {
                warn!("certificate revocation unknown for {:?}", path);
                Ok(SignatureStatus::Untrusted)
            }
            0x800B010D => {
                warn!("revoked certificate for {:?}", path);
                Ok(SignatureStatus::Revoked)
            }
            err => {
                warn!("unknown verification error 0x{:08X} for {:?}", err, path);
                Ok(SignatureStatus::Error)
            }
        }
    }
}

impl Default for AuthenticodeVerifier {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn test_unsigned_file() {
        let mut temp = NamedTempFile::new().unwrap();
        temp.write_all(b"not a pe file").unwrap();
        
        let verifier = AuthenticodeVerifier::new();
        let status = verifier.verify(temp.path());
        
        assert_ne!(status, SignatureStatus::Valid);
    }

    #[test]
    fn test_signature_status_display() {
        assert_eq!(format!("{}", SignatureStatus::Valid), "Valid");
        assert_eq!(format!("{}", SignatureStatus::Unsigned), "Unsigned");
        assert_eq!(format!("{}", SignatureStatus::Invalid), "Invalid");
    }
}
