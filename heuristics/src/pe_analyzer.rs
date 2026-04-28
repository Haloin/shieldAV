use std::collections::HashSet;

#[derive(Debug, Clone)]
pub struct PeAnalysis {
    pub is_pe:         bool,
    pub is_64bit:      bool,
    pub section_count: usize,
    pub import_count:  usize,
    pub has_overlay:   bool,
    pub entry_in_text: bool,
    pub indicators:    Vec<Indicator>,
    pub score:         f32,
}

#[derive(Debug, Clone)]
pub struct Indicator {
    pub description: String,
    pub weight:      f32,
}

impl PeAnalysis {
    pub fn reason_strings(&self) -> Vec<String> {
        self.indicators.iter().map(|i| i.description.clone()).collect()
    }
}

static SUSPICIOUS_IMPORTS: &[(&str, f32)] = &[
    ("VirtualAllocEx",             0.30),
    ("WriteProcessMemory",         0.35),
    ("CreateRemoteThread",         0.40),
    ("NtCreateThreadEx",           0.40),
    ("QueueUserAPC",               0.30),
    ("SetWindowsHookExA",          0.25),
    ("SetWindowsHookExW",          0.25),
    ("VirtualAlloc",               0.15),
    ("VirtualProtect",             0.20),
    ("GetProcAddress",             0.10),
    ("IsDebuggerPresent",          0.20),
    ("CheckRemoteDebuggerPresent", 0.25),
    ("NtQueryInformationProcess",  0.20),
    ("HttpSendRequestA",           0.15),
    ("HttpSendRequestW",           0.15),
    ("RegSetValueExA",             0.10),
    ("RegSetValueExW",             0.10),
    ("CryptEncrypt",               0.25),
    ("BCryptEncrypt",              0.25),
];

static STANDARD_SECTIONS: &[&str] = &[
    ".text", ".data", ".rdata", ".bss", ".rsrc", ".reloc",
    ".pdata", ".edata", ".idata", ".tls", ".debug",
    "CODE", "DATA", "BSS",
];

pub fn analyze(data: &[u8]) -> PeAnalysis {
    let mut indicators: Vec<Indicator> = Vec::new();

    let pe = match goblin::pe::PE::parse(data) {
        Ok(p) => p,
        Err(_) => return PeAnalysis {
            is_pe: false,
            is_64bit: false,
            section_count: 0,
            import_count: 0,
            has_overlay: false,
            entry_in_text: false,
            indicators: vec![],
            score: 0.0,
        },
    };

    let section_count = pe.sections.len();
    let ep_rva = pe.entry as u32;
    let mut ep_section: Option<String> = None;
    let mut non_std = 0usize;

    for sec in &pe.sections {
        let name = String::from_utf8_lossy(&sec.name)
            .trim_matches('\0')
            .trim()
            .to_string();

        if !name.is_empty() && !STANDARD_SECTIONS.contains(&name.as_str()) {
            non_std += 1;
        }

        let start = sec.pointer_to_raw_data as usize;
        let size  = sec.size_of_raw_data as usize;
        if size > 0 && start + size <= data.len() {
            let entropy = engine::hash::shannon_entropy(&data[start..start + size]);
            if entropy > 7.2 {
                indicators.push(Indicator {
                    description: format!("section '{}' entropy {:.2}", name, entropy),
                    weight: 0.30,
                });
            }
        }

        if ep_rva >= sec.virtual_address && ep_rva < sec.virtual_address + sec.virtual_size {
            ep_section = Some(name);
        }
    }

    if non_std > 0 {
        indicators.push(Indicator {
            description: format!("{} non-standard PE section name(s)", non_std),
            weight: (non_std as f32 * 0.10).min(0.30),
        });
    }

    let entry_in_text = matches!(ep_section.as_deref(), Some(".text") | Some("CODE"));
    if let Some(ref sec) = ep_section {
        if !entry_in_text {
            indicators.push(Indicator {
                description: format!("entry point in '{}' (not .text)", sec),
                weight: 0.35,
            });
        }
    }

    if section_count == 0 {
        indicators.push(Indicator { description: "no PE sections".into(), weight: 0.50 });
    } else if section_count > 10 {
        indicators.push(Indicator {
            description: format!("{} sections (abnormally many)", section_count),
            weight: 0.15,
        });
    }

    let imports: Vec<String> = pe.imports.iter().map(|i| i.name.to_string()).collect();
    let import_count = imports.len();
    let import_set: HashSet<&str> = imports.iter().map(|s| s.as_str()).collect();

    if import_count == 0 {
        indicators.push(Indicator { description: "no imports (likely packed)".into(), weight: 0.40 });
    }

    for (api, weight) in SUSPICIOUS_IMPORTS {
        if import_set.contains(api) {
            indicators.push(Indicator {
                description: format!("imports {}", api),
                weight: *weight,
            });
        }
    }

    let injection_triad = import_set.contains("VirtualAllocEx")
        && import_set.contains("WriteProcessMemory")
        && import_set.contains("CreateRemoteThread");
    if injection_triad {
        indicators.push(Indicator {
            description: "classic process injection triad".into(),
            weight: 0.60,
        });
    }

    let last_byte = pe.sections.iter()
        .map(|s| s.pointer_to_raw_data as usize + s.size_of_raw_data as usize)
        .max()
        .unwrap_or(0);
    let has_overlay = data.len() > last_byte + 512;
    if has_overlay {
        indicators.push(Indicator {
            description: format!("{} bytes of overlay data", data.len() - last_byte),
            weight: 0.20,
        });
    }

    let score = indicators.iter().map(|i| i.weight).sum::<f32>().min(1.0);

    PeAnalysis {
        is_pe: true,
        is_64bit: pe.is_64,
        section_count,
        import_count,
        has_overlay,
        entry_in_text,
        indicators,
        score,
    }
}
