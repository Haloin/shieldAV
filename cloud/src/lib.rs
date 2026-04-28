//! Cloud API Client for File Analysis
//! Adapted from PYAS PYAS_Analyze_API.py - Cloud-based malware analysis

pub mod client;

pub use client::{CloudClient, ScanResult, UploadConfig};
