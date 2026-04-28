use anyhow::{Context, Result};
use engine::{DetectionMethod, FileInfo, ScanResult, ThreatLevel};
use std::path::{Path, PathBuf};
use tracing::{info, warn};

pub struct YaraEngine {
    rules: yara::Rules,
    rule_count: usize,
}

impl YaraEngine {
    pub fn new(rules_dir: &Path) -> Result<Self> {
        let mut compiler = yara::Compiler::new()
            .context("failed to create YARA compiler")?;

        compiler
            .add_rules_str(BUILTIN_RULES)
            .context("failed to compile built-in rules")?;

        let mut loaded = 0usize;

        if rules_dir.exists() {
            for entry in std::fs::read_dir(rules_dir)
                .with_context(|| format!("cannot read rules dir {:?}", rules_dir))?
            {
                let entry = entry?;
                let path = entry.path();
                if path.extension().map_or(false, |e| e == "yar" || e == "yara") {
                    match compiler.add_rules_file(&path) {
                        Ok(()) => loaded += 1,
                        Err(e) => warn!("skipping rule file {:?}: {}", path, e),
                    }
                }
            }
        }

        let rules = compiler
            .compile_rules()
            .context("YARA rule compilation failed")?;

        let rule_count = BUILTIN_RULE_COUNT + loaded;
        info!("YARA engine ready: {} built-in + {} external rules", BUILTIN_RULE_COUNT, loaded);

        Ok(Self { rules, rule_count })
    }

    pub fn rule_count(&self) -> usize {
        self.rule_count
    }

    pub fn scan_bytes(&self, data: &[u8], file: &FileInfo, duration_ms: u64) -> Result<Option<ScanResult>> {
        let matches = self.rules.scan_mem(data, 30)
            .context("YARA scan failed")?;

        if let Some(m) = matches.into_iter().next() {
            let rule_name = m.identifier.to_string();
            let threat_name = m.metadatas
                .iter()
                .find(|md| md.identifier == "threat_name")
                .and_then(|md| {
                    if let yara::MetadataValue::String(s) = &md.value {
                        Some(s.to_string())
                    } else {
                        None
                    }
                })
                .unwrap_or_else(|| rule_name.replace('_', "."));

            let level = m.metadatas
                .iter()
                .find(|md| md.identifier == "severity")
                .and_then(|md| {
                    if let yara::MetadataValue::String(s) = &md.value {
                        Some(s.as_str().to_owned())
                    } else {
                        None
                    }
                })
                .map(|s| level_from_str(&s))
                .unwrap_or(ThreatLevel::Malicious);

            return Ok(Some(ScanResult::threat(
                file.clone(),
                level,
                threat_name,
                DetectionMethod::YaraRule { rule_name },
                duration_ms,
            )));
        }

        Ok(None)
    }

    pub fn scan_file(&self, file: &FileInfo, duration_ms: u64) -> Result<Option<ScanResult>> {
        let data = if file.size_bytes > 32 * 1024 * 1024 {
            read_partial(&file.path, 4 * 1024 * 1024)?
        } else {
            std::fs::read(&file.path)?
        };
        self.scan_bytes(&data, file, duration_ms)
    }
}

fn level_from_str(s: &str) -> ThreatLevel {
    match s {
        "suspicious"          => ThreatLevel::Suspicious,
        "pup"                 => ThreatLevel::PotentiallyUnwanted,
        "malicious"           => ThreatLevel::Malicious,
        "critical"            => ThreatLevel::Critical,
        _                     => ThreatLevel::Malicious,
    }
}

fn read_partial(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut buf = vec![0u8; max_bytes];
    let n = f.read(&mut buf)?;
    buf.truncate(n);
    Ok(buf)
}

const BUILTIN_RULE_COUNT: usize = 8;

const BUILTIN_RULES: &str = r#"
rule EICAR_Test_File {
    meta:
        threat_name = "EICAR-Test-File"
        severity    = "malicious"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule CobaltStrike_Beacon {
    meta:
        threat_name = "HackTool.CobaltStrike.Beacon"
        severity    = "critical"
    strings:
        $s1 = "ReflectiveLoader"
        $s2 = "beacon.dll" nocase
        $s3 = "%s (admin)" nocase
    condition:
        any of them
}

rule Mimikatz {
    meta:
        threat_name = "HackTool.Mimikatz"
        severity    = "critical"
    strings:
        $s1 = "mimikatz" nocase
        $s2 = "sekurlsa::logonpasswords" nocase
        $s3 = "lsadump::sam" nocase
    condition:
        any of them
}

rule Metasploit_Meterpreter {
    meta:
        threat_name = "HackTool.Metasploit.Meterpreter"
        severity    = "critical"
    strings:
        $s1 = "metsrv.dll"
        $s2 = "Meterpreter" nocase
    condition:
        any of them
}

rule Ransomware_Generic_Note {
    meta:
        threat_name = "Ransom.Generic.NoteDropper"
        severity    = "critical"
    strings:
        $s1 = "YOUR FILES HAVE BEEN ENCRYPTED" nocase
        $s2 = "All your files are encrypted" nocase
        $s3 = "bitcoin" nocase
        $s4 = "decrypt" nocase
    condition:
        2 of them
}

rule PowerShell_Encoded_Download {
    meta:
        threat_name = "Suspicious.PowerShell.Dropper"
        severity    = "suspicious"
    strings:
        $enc  = "-EncodedCommand" nocase
        $iex  = "IEX(" nocase
        $dl   = "DownloadString" nocase
        $bypass = "bypass" nocase
    condition:
        2 of them
}

rule Generic_Keylogger {
    meta:
        threat_name = "Spyware.Keylogger.Generic"
        severity    = "malicious"
    strings:
        $s1 = "GetAsyncKeyState"
        $s2 = "SetWindowsHookExA"
    condition:
        any of them
}

rule AutoIT_Compiled {
    meta:
        threat_name = "Suspicious.AutoIT.Compiled"
        severity    = "suspicious"
    strings:
        $s1 = "AU3!EA06"
        $s2 = "This is a compiled AutoIt script" nocase
    condition:
        any of them
}
"#;
