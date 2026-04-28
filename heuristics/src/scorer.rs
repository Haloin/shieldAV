use engine::{DetectionMethod, FileInfo, ScanResult, ThreatLevel};

use crate::pe_analyzer;

pub struct HeuristicScorer {
    pub suspicious_threshold: f32,
    pub malicious_threshold:  f32,
}

impl HeuristicScorer {
    pub fn new(suspicious_threshold: f32, malicious_threshold: f32) -> Self {
        Self { suspicious_threshold, malicious_threshold }
    }

    pub fn analyze(&self, data: &[u8], file: &FileInfo, duration_ms: u64) -> Option<ScanResult> {
        let (score, reasons) = self.score(data, file);
        if score < self.suspicious_threshold {
            return None;
        }
        let level = if score >= self.malicious_threshold {
            ThreatLevel::Malicious
        } else {
            ThreatLevel::Suspicious
        };
        let name = threat_name_from_reasons(&reasons, level);
        Some(ScanResult::threat(
            file.clone(),
            level,
            name,
            DetectionMethod::HeuristicPe { score, reasons },
            duration_ms,
        ))
    }

    fn score(&self, data: &[u8], file: &FileInfo) -> (f32, Vec<String>) {
        let mut s = 0.0f32;
        let mut r = Vec::<String>::new();

        let entropy = engine::hash::shannon_entropy(data);
        if entropy > 7.5 {
            s += 0.25;
            r.push(format!("very high entropy ({:.2})", entropy));
        } else if entropy > 7.0 {
            s += 0.10;
            r.push(format!("high entropy ({:.2})", entropy));
        }

        if is_pe(data) {
            let analysis = pe_analyzer::analyze(data);
            s += analysis.score;
            r.extend(analysis.reason_strings());
        }

        if let Some(ext) = &file.extension {
            match ext.as_str() {
                "ps1" | "psm1" => {
                    let ps = powershell_score(data);
                    if ps > 0.0 { s += ps; r.push("suspicious PowerShell patterns".into()); }
                }
                "vbs" | "vbe" => {
                    let vs = vbscript_score(data);
                    if vs > 0.0 { s += vs; r.push("suspicious VBScript patterns".into()); }
                }
                "bat" | "cmd" => {
                    let bs = batch_score(data);
                    if bs > 0.0 { s += bs; r.push("suspicious batch patterns".into()); }
                }
                _ => {}
            }

            let pe_ext = matches!(ext.as_str(), "exe" | "dll" | "sys" | "ocx" | "scr");
            let doc_ext = matches!(ext.as_str(), "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "pdf");
            if pe_ext && !is_pe(data) {
                s += 0.20;
                r.push("PE extension on non-PE file".into());
            } else if !pe_ext && !doc_ext && is_pe(data) {
                s += 0.35;
                r.push(format!("PE binary with .{} extension", ext));
            }
        }

        (s.min(1.0), r)
    }
}

fn is_pe(data: &[u8]) -> bool {
    data.len() > 2 && data[0] == 0x4D && data[1] == 0x5A
}

fn powershell_score(data: &[u8]) -> f32 {
    let t = String::from_utf8_lossy(data).to_lowercase();
    let mut s = 0.0f32;
    if t.contains("-encodedcommand") || t.contains("-enc ") { s += 0.40; }
    if t.contains("downloadstring") || t.contains("downloadfile") { s += 0.35; }
    if t.contains("bypass") { s += 0.20; }
    if t.contains("iex(") || t.contains("iex (") || t.contains("invoke-expression") { s += 0.30; }
    if t.contains("set-mppreference") && t.contains("disablerealtimemonitoring") { s += 0.60; }
    s.min(1.0)
}

fn vbscript_score(data: &[u8]) -> f32 {
    let t = String::from_utf8_lossy(data).to_lowercase();
    let mut s = 0.0f32;
    if t.contains("wscript.shell")  { s += 0.20; }
    if t.contains("createobject")   { s += 0.15; }
    if t.contains("shell.exec")     { s += 0.30; }
    if t.contains("winhttp")        { s += 0.20; }
    if t.contains("adodb.stream")   { s += 0.30; }
    s.min(1.0)
}

fn batch_score(data: &[u8]) -> f32 {
    let t = String::from_utf8_lossy(data).to_lowercase();
    let mut s = 0.0f32;
    if t.contains("powershell") && t.contains("-nop") { s += 0.30; }
    if t.contains("bitsadmin")   { s += 0.25; }
    if t.contains("certutil")    { s += 0.25; }
    if t.contains("reg add")     { s += 0.15; }
    s.min(1.0)
}

fn threat_name_from_reasons(reasons: &[String], level: ThreatLevel) -> &'static str {
    let joined = reasons.join(" ").to_lowercase();
    if joined.contains("injection triad")                          { return "Trojan.Injector.Generic"; }
    if joined.contains("powershell")                               { return "Trojan.PowerShell.Encoded"; }
    if joined.contains("encrypt")                                  { return "Ransom.Generic"; }
    if joined.contains("packed") || joined.contains("entropy")     { return "Packed.Unknown"; }
    match level {
        ThreatLevel::Critical  => "Threat.Critical.Unknown",
        ThreatLevel::Malicious => "Heuristic.Malicious.Unknown",
        _                      => "Heuristic.Suspicious.Unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use engine::{FileInfo, ThreatLevel};
    use std::path::PathBuf;
    use chrono::Utc;

    fn dummy_file(ext: &str) -> FileInfo {
        FileInfo {
            path: PathBuf::from(format!("test.{}", ext)),
            size_bytes: 64,
            sha256: "aa".into(),
            md5: "bb".into(),
            extension: Some(ext.into()),
            is_pe: false,
            entropy: 0.0,
            scanned_at: Utc::now(),
        }
    }

    #[test]
    fn clean_file_no_result() {
        let scorer = HeuristicScorer::new(0.45, 0.75);
        let data = b"hello world this is a clean text file with normal content";
        let file = dummy_file("txt");
        assert!(scorer.analyze(data, &file, 0).is_none());
    }

    #[test]
    fn powershell_encoded_cmd_detected() {
        let scorer = HeuristicScorer::new(0.45, 0.75);
        let script = b"-EncodedCommand SQBFAFgA DownloadString bypass";
        let file = dummy_file("ps1");
        let result = scorer.analyze(script, &file, 0);
        assert!(result.is_some());
        assert!(result.unwrap().is_threat());
    }

    #[test]
    fn pe_extension_mismatch_flagged() {
        let scorer = HeuristicScorer::new(0.10, 0.75);
        let data = b"this is not a PE binary at all";
        let file = dummy_file("exe");
        let result = scorer.analyze(data, &file, 0);
        assert!(result.is_some());
    }
}
