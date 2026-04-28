use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use chrono::Utc;
use crossbeam_channel::{bounded, Receiver};
use engine::{
    config::EngineConfig,
    events::EngineEvent,
    DetectionMethod, FileInfo, ScanJob, ScanKind, ScanProgress, ScanResult, ScanSummary,
    ThreatLevel,
};
use heuristics::{HeuristicScorer, MlScanner};
use parking_lot::Mutex;
use rayon::prelude::*;
use signatures::{AuthenticodeVerifier, HashDatabase, SignatureStatus, YaraEngine};
use tracing::{debug, info, warn};
use walkdir::WalkDir;

struct Ctx {
    config:     EngineConfig,
    hash_db:    Arc<Mutex<HashDatabase>>,
    yara:       Arc<YaraEngine>,
    heuristics: Arc<HeuristicScorer>,
    verifier:   Arc<AuthenticodeVerifier>,
    ml:         Option<Arc<MlScanner>>,
    cancelled:  Arc<AtomicBool>,
    done:       Arc<AtomicU64>,
    threats:    Arc<AtomicU64>,
    tx:         crossbeam_channel::Sender<EngineEvent>,
}

pub struct FileScanner {
    config:     EngineConfig,
    hash_db:    Arc<Mutex<HashDatabase>>,
    yara:       Arc<YaraEngine>,
    heuristics: Arc<HeuristicScorer>,
    verifier:   Arc<AuthenticodeVerifier>,
    ml:         Option<Arc<MlScanner>>,
}

impl FileScanner {
    pub fn new(config: EngineConfig, hash_db: HashDatabase, yara: YaraEngine) -> Self {
        let scorer = HeuristicScorer::new(
            config.heuristic_score_suspicious,
            config.heuristic_score_malicious,
        );
        Self {
            config,
            hash_db:    Arc::new(Mutex::new(hash_db)),
            yara:       Arc::new(yara),
            heuristics: Arc::new(scorer),
            verifier:   Arc::new(AuthenticodeVerifier::new()),
            ml:         None,
        }
    }

    pub fn with_ml(mut self, ml: MlScanner) -> Self {
        self.ml = Some(Arc::new(ml));
        self
    }

    pub fn start(&self, job: ScanJob) -> (Receiver<EngineEvent>, CancelHandle) {
        let (tx, rx) = bounded::<EngineEvent>(1024);
        let cancelled = Arc::new(AtomicBool::new(false));
        let handle = CancelHandle(Arc::clone(&cancelled));

        let ctx = Ctx {
            config:     self.config.clone(),
            hash_db:    Arc::clone(&self.hash_db),
            yara:       Arc::clone(&self.yara),
            heuristics: Arc::clone(&self.heuristics),
            verifier:   Arc::clone(&self.verifier),
            ml:         self.ml.as_ref().map(Arc::clone),
            cancelled:  Arc::clone(&cancelled),
            done:       Arc::new(AtomicU64::new(0)),
            threats:    Arc::new(AtomicU64::new(0)),
            tx,
        };

        std::thread::spawn(move || run(ctx, job));
        (rx, handle)
    }
}

#[derive(Clone)]
pub struct CancelHandle(Arc<AtomicBool>);

impl CancelHandle {
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

fn run(ctx: Ctx, job: ScanJob) {
    let job_id = job.id;
    let started = Utc::now();

    let paths = collect(&job.kind, &ctx.config);
    let total = paths.len() as u64;

    let kind_str = match &job.kind {
        ScanKind::QuickScan        => "quick",
        ScanKind::FullScan         => "full",
        ScanKind::CustomScan { .. } => "custom",
        ScanKind::FileScan { .. }  => "file",
    };

    let _ = ctx.tx.send(EngineEvent::ScanStarted {
        job_id,
        kind: kind_str.into(),
        estimated_files: total,
    });

    info!("scan {} started: {} files ({} threads)", job_id, total, ctx.config.scan_threads);

    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(ctx.config.scan_threads)
        .build()
        .unwrap();

    let results: Vec<ScanResult> = pool.install(|| {
        paths
            .par_iter()
            .filter_map(|path| {
                if ctx.cancelled.load(Ordering::Relaxed) {
                    return None;
                }

                if ctx.config.exclusions.iter().any(|ex| path.starts_with(ex)) {
                    return None;
                }

                let result = scan_one(path, &ctx);
                let done = ctx.done.fetch_add(1, Ordering::Relaxed) + 1;

                let is_threat = result.as_ref().map_or(false, |r| r.is_threat());

                if done % 100 == 0 || is_threat {
                    let _ = ctx.tx.send(EngineEvent::ScanProgress(ScanProgress {
                        job_id,
                        current_file: path.clone(),
                        files_done: done,
                        files_total: total,
                        threats_so_far: ctx.threats.load(Ordering::Relaxed),
                    }));
                }

                if let Some(ref r) = result {
                    if r.is_threat() {
                        ctx.threats.fetch_add(1, Ordering::Relaxed);
                        let _ = ctx.tx.send(EngineEvent::ThreatFound(r.clone()));
                    }
                }

                result
            })
            .collect()
    });

    if ctx.cancelled.load(Ordering::Relaxed) {
        let _ = ctx.tx.send(EngineEvent::ScanCancelled { job_id });
        return;
    }

    let threats = results.iter().filter(|r| r.is_threat()).count() as u64;
    let elapsed = started
        .timestamp_millis()
        .abs_diff(Utc::now().timestamp_millis());

    let summary = ScanSummary {
        job_id,
        total_files:   total,
        scanned_files: ctx.done.load(Ordering::Relaxed),
        skipped_files: total.saturating_sub(ctx.done.load(Ordering::Relaxed)),
        threats_found: threats,
        quarantined:   0,
        duration_ms:   elapsed,
        started_at:    Some(started),
        finished_at:   Some(Utc::now()),
    };

    info!("scan {} done: {}/{} files, {} threats in {}ms",
        job_id, summary.scanned_files, total, threats, elapsed);

    let _ = ctx.tx.send(EngineEvent::ScanFinished(summary));
}

fn scan_one(path: &PathBuf, ctx: &Ctx) -> Option<ScanResult> {
    let meta = match std::fs::metadata(path) {
        Ok(m)  => m,
        Err(e) => { debug!("metadata {:?}: {}", path, e); return None; }
    };

    if !meta.is_file() { return None; }

    let size = meta.len();
    if size < 64 { return None; }
    if size > ctx.config.max_file_size_mb * 1024 * 1024 {
        debug!("skip large file: {:?}", path);
        return None;
    }

    let t0 = Instant::now();

    let (sha256, md5) = match engine::hash::hash_file(path) {
        Ok(h)  => h,
        Err(e) => { debug!("hash {:?}: {}", path, e); return None; }
    };

    let data = match std::fs::read(path) {
        Ok(d)  => d,
        Err(e) => { debug!("read {:?}: {}", path, e); return None; }
    };

    let is_pe = data.len() > 2 && data[0] == 0x4D && data[1] == 0x5A;
    let entropy = engine::hash::shannon_entropy(&data);
    let ext = path.extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_lowercase());

    let file = FileInfo {
        path:       path.clone(),
        size_bytes: size,
        sha256:     sha256.clone(),
        md5,
        extension:  ext,
        is_pe,
        entropy,
        scanned_at: Utc::now(),
    };

    let elapsed = t0.elapsed().as_millis() as u64;

    if let Ok(db) = ctx.hash_db.try_lock() {
        if let Ok(Some(r)) = db.check_file(&file, elapsed) {
            return Some(r);
        }
    }

    if let Ok(Some(r)) = ctx.yara.scan_file(&file, elapsed) {
        return Some(r);
    }

    if let Some(r) = ctx.heuristics.analyze(&data, &file, elapsed) {
        return Some(r);
    }

    if let Some(ref ml) = ctx.ml {
        if file.is_pe {
            match ml.scan(&data) {
                Ok(result) if result.is_malicious => {
                    return Some(ScanResult::threat(
                        file,
                        ThreatLevel::Malicious,
                        "MlDetection",
                        DetectionMethod::BehavioralStatic {
                            score: result.confidence,
                            indicators: vec!["ML model flagged as malicious".to_string()],
                        },
                        elapsed,
                    ));
                }
                _ => {}
            }
        }
    }

    if file.is_pe {
        let sig_status = ctx.verifier.verify(path);
        if matches!(sig_status, SignatureStatus::Valid) {
            trace!("file {:?} has valid signature", path);
        } else if matches!(sig_status, SignatureStatus::Invalid | SignatureStatus::Revoked) {
            return Some(ScanResult::threat(
                file,
                ThreatLevel::Malicious,
                "InvalidSignature",
                DetectionMethod::SignatureInvalid { reason: sig_status.to_string() },
                elapsed,
            ));
        }
    }

    Some(ScanResult::clean(file, elapsed))
}

fn collect(kind: &ScanKind, config: &EngineConfig) -> Vec<PathBuf> {
    let roots: Vec<PathBuf> = match kind {
        ScanKind::QuickScan            => config.quick_scan_paths.clone(),
        ScanKind::FullScan             => drive_roots(),
        ScanKind::CustomScan { paths } => paths.clone(),
        ScanKind::FileScan   { path }  => return vec![path.clone()],
    };

    let mut files = Vec::with_capacity(50_000);
    for root in roots {
        if !root.exists() { continue; }
        for e in WalkDir::new(&root)
            .follow_links(config.follow_symlinks)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            if e.file_type().is_file() {
                files.push(e.into_path());
            }
        }
    }
    info!("collected {} files to scan", files.len());
    files
}

#[cfg(target_os = "windows")]
fn drive_roots() -> Vec<PathBuf> {
    (b'C'..=b'Z')
        .map(|c| PathBuf::from(format!("{}:\\", c as char)))
        .filter(|p| p.exists())
        .collect()
}

#[cfg(not(target_os = "windows"))]
fn drive_roots() -> Vec<PathBuf> {
    vec![PathBuf::from("/")]
}
