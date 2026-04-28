# ShieldAV

A modern antivirus engine written in Rust with advanced threat detection capabilities.

## Features

- **Multi-Engine Scanning**: Hash database, YARA rules, heuristics, ML detection, and digital signature verification
- **Real-time Protection**: File system monitoring with honey token ransomware detection
- **Cloud Integration**: Chunked file upload with SHA256 deduplication for cloud analysis
- **Windows Kernel Driver**: Minifilter driver for kernel-level file protection (optional, source only)
- **Quarantine System**: Secure threat isolation with restoration capability

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                      User Mode                          │
├─────────────┬─────────────┬─────────────┬───────────────┤
│   Scanner   │ Heuristics  │  Cloud API  │    Service    │
│             │   + ML      │   Client    │  (IPC/Core)   │
├─────────────┴─────────────┴─────────────┴───────────────┤
│              Signatures │ Engine │ Quarantine           │
├─────────────────────────────────────────────────────────┤
│   Optional: ALPC Communication to Kernel Driver         │
└─────────────────────────────────────────────────────────┘
```

## Components

| Crate | Purpose |
|-------|---------|
| `engine` | Core types and configuration |
| `scanner` | File scanning with parallel processing |
| `signatures` | Hash DB, YARA engine, Authenticode verification |
| `heuristics` | PE analysis, ML detection, honey tokens |
| `cloud` | Cloud API client with chunked upload |
| `quarantine` | Secure threat isolation |
| `ipc` | Inter-process communication |
| `service` | Windows service with optional driver comms |
| `driver/` | Kernel minifilter (C++, source only) |

## Building

### Requirements

- Rust 1.75+
- Windows SDK (for Windows builds)
- LLVM/Clang (for YARA compilation)

### Build

```bash
cargo build --release
```

### Run Tests

```bash
cargo test
```

## Configuration

Edit `config.toml` in the working directory:

```toml
db_path = "./data/signatures.db"
quarantine_path = "./quarantine"
yara_rules_path = "./rules"
heuristic_enabled = true
realtime_enabled = true
```

## Usage

### CLI

```bash
shieldav-cli.exe scan --path C:\path\to\scan
shieldav-cli.exe scan --quick
shieldav-cli.exe service --install
```

### Service

```bash
sc create ShieldAV binPath= "shieldav-service.exe"
sc start ShieldAV
```

## Detection Methods

1. **Hash Database**: SHA256/MD5 signature matching
2. **YARA Rules**: Pattern-based detection
3. **Heuristics**: PE analysis (entropy, imports, sections)
4. **ML Detection**: ONNX model for PE classification
5. **Digital Signatures**: Authenticode verification via WinVerifyTrust
6. **Honey Tokens**: Decoy files to detect ransomware

## Cloud API

Supports cloud-based analysis with:
- SHA256 deduplication (skip known files)
- Chunked upload for large files
- Polling for scan results

## Safety Note

The kernel driver is provided as source code only. It is not loaded or executed automatically. Build and install manually if kernel-level protection is required.

## License

Copyright (c) 2024 Haloin. All rights reserved.  
Contact: middmaxmbollar@gmail.com  
GitHub: https://github.com/Haloin
