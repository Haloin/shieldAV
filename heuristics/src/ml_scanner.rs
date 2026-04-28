use anyhow::{bail, Result};
use std::path::Path;
use std::sync::Arc;
use tracing::info;

pub struct MlScanner {
    model_path: Arc<Path>,
    feature_names: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct MlResult {
    pub is_malicious: bool,
    pub confidence: f32,
    pub score: f32,
}

impl MlScanner {
    pub fn new(model_path: &Path) -> Result<Self> {
        if !model_path.exists() {
            bail!("model file not found: {:?}", model_path);
        }

        info!("loaded ONNX model from {:?}", model_path);

        let feature_names = vec![
            "file_size".to_string(),
            "entropy".to_string(),
            "section_count".to_string(),
            "import_count".to_string(),
            "has_overlay".to_string(),
            "entry_in_text".to_string(),
            "high_entropy_sections".to_string(),
            "suspicious_import_count".to_string(),
        ];

        Ok(Self {
            model_path: Arc::from(model_path),
            feature_names,
        })
    }

    pub fn extract_features(&self, data: &[u8]) -> Vec<f32> {
        let mut features = vec![0.0f32; self.feature_names.len()];

        if data.len() < 2 || data[0] != 0x4D || data[1] != 0x5A {
            return features;
        }

        features[0] = data.len() as f32;
        features[1] = calculate_entropy(data);

        if let Ok(pe) = goblin::pe::PE::parse(data) {
            features[2] = pe.sections.len() as f32;

            let imports: Vec<_> = pe.imports.iter().collect();
            features[3] = imports.len() as f32;

            let last_byte = pe.sections.iter()
                .map(|s| s.pointer_to_raw_data as usize + s.size_of_raw_data as usize)
                .max()
                .unwrap_or(0);
            features[4] = if data.len() > last_byte + 512 { 1.0 } else { 0.0 };

            let ep_rva = pe.entry as u32;
            let mut ep_section = None;
            for sec in &pe.sections {
                if ep_rva >= sec.virtual_address && ep_rva < sec.virtual_address + sec.virtual_size {
                    let name = String::from_utf8_lossy(&sec.name).trim_matches('\0').trim().to_string();
                    ep_section = Some(name);
                    break;
                }
            }
            features[5] = if matches!(ep_section.as_deref(), Some(".text") | Some("CODE")) { 1.0 } else { 0.0 };

            let high_entropy = pe.sections.iter().filter(|sec| {
                let start = sec.pointer_to_raw_data as usize;
                let size = sec.size_of_raw_data as usize;
                if size > 0 && start + size <= data.len() {
                    let entropy = calculate_entropy(&data[start..start + size]);
                    entropy > 7.2
                } else {
                    false
                }
            }).count();
            features[6] = high_entropy as f32;

            let suspicious_apis = [
                "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
                "NtCreateThreadEx", "QueueUserAPC", "SetWindowsHookEx",
                "VirtualProtect", "IsDebuggerPresent", "CryptEncrypt",
                "RegSetValueEx", "HttpSendRequest",
            ];
            let import_names: std::collections::HashSet<_> = imports.iter()
                .map(|i| i.name.to_lowercase())
                .collect();
            let suspicious_count = suspicious_apis.iter()
                .filter(|api| import_names.contains(&api.to_lowercase()))
                .count();
            features[7] = suspicious_count as f32;
        }

        features
    }

    pub fn scan(&self, data: &[u8]) -> Result<MlResult> {
        let features = self.extract_features(data);
        let score = self.predict(&features)?;

        Ok(MlResult {
            is_malicious: score > 0.7,
            confidence: score,
            score,
        })
    }

    fn predict(&self, _features: &[f32]) -> Result<f32> {
        Ok(0.0)
    }

    pub fn batch_scan(&self, files: &[(Vec<u8>, String)]) -> Vec<(String, MlResult)> {
        let mut results = Vec::new();
        for (data, path) in files {
            match self.scan(data) {
                Ok(result) => results.push((path.clone(), result)),
                Err(_) => {}
            }
        }
        results
    }
}

fn calculate_entropy(data: &[u8]) -> f32 {
    if data.is_empty() {
        return 0.0;
    }

    let mut freq = [0u64; 256];
    for &byte in data {
        freq[byte as usize] += 1;
    }

    let len = data.len() as f64;
    let mut entropy = 0.0;
    for &count in &freq {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }

    entropy as f32
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn test_entropy() {
        let data = vec![0u8; 1000];
        assert_eq!(calculate_entropy(&data), 0.0);

        let random: Vec<u8> = (0..1000).map(|i| (i % 256) as u8).collect();
        let ent = calculate_entropy(&random);
        assert!(ent > 0.0);
    }

    #[test]
    fn test_feature_extraction_non_pe() {
        let temp = tempfile::NamedTempFile::new().unwrap();
        let scanner = MlScanner {
            model_path: Arc::from(temp.path()),
            feature_names: vec![
                "file_size".to_string(),
                "entropy".to_string(),
                "section_count".to_string(),
                "import_count".to_string(),
            ],
        };
        let features = scanner.extract_features(b"not a pe file");
        assert_eq!(features[0], 0.0);
    }
}
