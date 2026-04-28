
#pragma once
#include <QString>
#include <QDateTime>
#include <QVariantMap>

enum class ThreatLevel {
    Clean,
    Suspicious,
    PotentiallyUnwanted,
    Malicious,
    Critical
};

inline QString threatLevelStr(ThreatLevel l) {
    switch (l) {
        case ThreatLevel::Clean:               return "Clean";
        case ThreatLevel::Suspicious:          return "Suspicious";
        case ThreatLevel::PotentiallyUnwanted: return "Potentially Unwanted";
        case ThreatLevel::Malicious:           return "Malicious";
        case ThreatLevel::Critical:            return "Critical";
    }
    return "Unknown";
}

inline QString threatLevelColor(ThreatLevel l) {
    switch (l) {
        case ThreatLevel::Clean:               return "#639922";
        case ThreatLevel::Suspicious:          return "#BA7517";
        case ThreatLevel::PotentiallyUnwanted: return "#BA7517";
        case ThreatLevel::Malicious:           return "#A32D2D";
        case ThreatLevel::Critical:            return "#7E1010";
    }
    return "#888";
}

struct ThreatRecord {
    QString     id;
    QString     filePath;
    QString     sha256;
    QString     threatName;
    ThreatLevel threatLevel;
    QString     action;
    QDateTime   detectedAt;
};

struct QuarantineEntry {
    QString   id;
    QString   originalPath;
    QString   sha256;
    QString   threatName;
    QString   threatLevel;
    qint64    fileSize;
    QDateTime quarantinedAt;
};

struct ScanProgressData {
    QString jobId;
    QString currentFile;
    quint64 filesDone;
    quint64 filesTotal;
    quint64 threatsFound;

    int percent() const {
        if (filesTotal == 0) return 0;
        return static_cast<int>((filesDone * 100) / filesTotal);
    }
};

struct EngineStatus {
    QString   version;
    QString   definitionsVersion;
    quint64   totalSignatures   = 0;
    quint64   quarantinedCount  = 0;
    quint64   threatsToday      = 0;
    bool      realtimeActive    = false;
    QString   lastScan;
    bool      serviceConnected  = false;
};
