
#include "ipcbridge.h"
#include <QJsonDocument>
#include <QJsonArray>
#include <QDataStream>
#include <QDebug>

IpcBridge::IpcBridge(QObject* parent)
    : QObject(parent)
    , m_socket(new QLocalSocket(this))
    , m_reconnectTimer(new QTimer(this))
{
    connect(m_socket, &QLocalSocket::connected,    this, &IpcBridge::onConnected);
    connect(m_socket, &QLocalSocket::disconnected, this, &IpcBridge::onDisconnected);
    connect(m_socket, &QLocalSocket::readyRead,    this, &IpcBridge::onReadyRead);
    connect(m_socket, &QLocalSocket::errorOccurred,this, &IpcBridge::onSocketError);

    m_reconnectTimer->setInterval(3000);
    connect(m_reconnectTimer, &QTimer::timeout, this, &IpcBridge::onReconnectTimer);
}

void IpcBridge::connectToService() {
    m_socket->connectToServer(PIPE_NAME);
    m_reconnectTimer->start();
}

bool IpcBridge::isConnected() const {
    return m_socket->state() == QLocalSocket::ConnectedState;
}

void IpcBridge::requestStatus() {
    sendCommand({{"cmd", "GetStatus"}});
}

void IpcBridge::startQuickScan() {
    sendCommand({{"cmd", "StartScan"},
                 {"kind", QJsonObject{{"QuickScan", QJsonObject{}}}}});
}

void IpcBridge::startFullScan() {
    sendCommand({{"cmd", "StartScan"},
                 {"kind", QJsonObject{{"FullScan", QJsonObject{}}}}});
}

void IpcBridge::startCustomScan(const QString& path) {
    sendCommand({{"cmd", "StartScan"},
                 {"kind", QJsonObject{
                     {"CustomScan", QJsonObject{
                         {"paths", QJsonArray{path}}
                     }}
                 }}});
}

void IpcBridge::cancelScan(const QString& jobId) {
    sendCommand({{"cmd", "CancelScan"}, {"job_id", jobId}});
}

void IpcBridge::scanFile(const QString& path) {
    sendCommand({{"cmd", "ScanFile"}, {"path", path}});
}

void IpcBridge::quarantineList() {
    sendCommand({{"cmd", "QuarantineList"}});
}

void IpcBridge::restoreQuarantine(const QString& id, const QString& dest) {
    QJsonObject cmd{{"cmd", "QuarantineRestore"}, {"entry_id", id}};
    if (!dest.isEmpty()) cmd["dest"] = dest;
    sendCommand(cmd);
}

void IpcBridge::deleteQuarantine(const QString& id) {
    sendCommand({{"cmd", "QuarantineDelete"}, {"entry_id", id}});
}

void IpcBridge::allowThreat(const QString& threatId) {
    sendCommand({{"cmd", "AllowThreat"}, {"threat_id", threatId}});
}

void IpcBridge::checkUpdate() {
    sendCommand({{"cmd", "CheckUpdate"}});
}

void IpcBridge::ping() {
    sendCommand({{"cmd", "Ping"}});
}

void IpcBridge::onConnected() {
    qDebug() << "IPC: connected to service";
    m_reconnectTimer->stop();
    requestStatus();
    emit connected();
}

void IpcBridge::onDisconnected() {
    qDebug() << "IPC: disconnected from service";
    m_reconnectTimer->start();
    emit disconnected();
}

void IpcBridge::onReadyRead() {
    m_readBuffer.append(m_socket->readAll());
    while (true) {
        if (m_expectedBytes == 0) {
            if (m_readBuffer.size() < 4) break;

            quint32 len = 0;
            memcpy(&len, m_readBuffer.constData(), 4);
            m_expectedBytes = len;
            m_readBuffer.remove(0, 4);
        }

        if (static_cast<quint32>(m_readBuffer.size()) < m_expectedBytes) break;

        QByteArray msg = m_readBuffer.left(static_cast<int>(m_expectedBytes));
        m_readBuffer.remove(0, static_cast<int>(m_expectedBytes));
        m_expectedBytes = 0;
        processMessage(msg);
    }
}

void IpcBridge::onSocketError(QLocalSocket::LocalSocketError err) {
    qDebug() << "IPC socket error:" << err << m_socket->errorString();
}

void IpcBridge::onReconnectTimer() {
    if (!isConnected()) {
        m_socket->connectToServer(PIPE_NAME);
    }
}

void IpcBridge::sendCommand(const QJsonObject& cmd) {
    if (!isConnected()) {
        emit errorOccurred("Not connected to ShieldAV service");
        return;
    }
    QByteArray json = QJsonDocument(cmd).toJson(QJsonDocument::Compact);
    quint32 len = static_cast<quint32>(json.size());
    QByteArray frame;
    frame.resize(4);
    memcpy(frame.data(), &len, 4);
    frame.append(json);
    m_socket->write(frame);
}

void IpcBridge::processMessage(const QByteArray& data) {
    QJsonParseError err;
    QJsonDocument doc = QJsonDocument::fromJson(data, &err);
    if (err.error != QJsonParseError::NoError) {
        qWarning() << "IPC: JSON parse error:" << err.errorString();
        return;
    }
    handleResponse(doc.object());
}

void IpcBridge::handleResponse(const QJsonObject& r) {
    const QString type = r["resp"].toString();

    if (type == "Pong") {
        return;
    }
    if (type == "Error") {
        emit errorOccurred(r["message"].toString());
        return;
    }
    if (type == "Ok") {
        return;
    }
    if (type == "Status") {
        EngineStatus s;
        s.version            = r["version"].toString();
        s.definitionsVersion = r["definitions_ver"].toString();
        s.totalSignatures    = static_cast<quint64>(r["total_signatures"].toDouble());
        s.quarantinedCount   = static_cast<quint64>(r["quarantined_count"].toDouble());
        s.threatsToday       = static_cast<quint64>(r["threats_today"].toDouble());
        s.realtimeActive     = r["realtime_active"].toBool();
        s.lastScan           = r["last_scan"].toString();
        s.serviceConnected   = true;
        emit statusReceived(s);
        return;
    }
    if (type == "ScanStarted") {
        emit scanStarted(r["job_id"].toString());
        return;
    }
    if (type == "Event") {
        const QString evType = r["type"].toString();
        if (evType == "scan_progress") {
            const QJsonObject prog = r["0"].toObject();
            ScanProgressData p;
            p.jobId       = prog["job_id"].toString();
            p.currentFile = prog["current_file"].toString();
            p.filesDone   = static_cast<quint64>(prog["files_done"].toDouble());
            p.filesTotal  = static_cast<quint64>(prog["files_total"].toDouble());
            p.threatsFound= static_cast<quint64>(prog["threats_so_far"].toDouble());
            emit scanProgress(p);
        } else if (evType == "threat_found") {
            const QJsonObject threat = r["0"].toObject();
            ThreatRecord t;
            t.id          = threat["id"].toString();
            t.filePath    = threat["path"].toString();
            t.sha256      = threat["sha256"].toString();
            t.threatName  = threat["threat_name"].toString();
            t.action      = threat["action_taken"].toString();
            t.detectedAt  = QDateTime::currentDateTime();
            const QString lvl = threat["threat_level"].toString();
            if (lvl == "Critical")            t.threatLevel = ThreatLevel::Critical;
            else if (lvl == "Malicious")      t.threatLevel = ThreatLevel::Malicious;
            else if (lvl == "Suspicious")     t.threatLevel = ThreatLevel::Suspicious;
            else                              t.threatLevel = ThreatLevel::PotentiallyUnwanted;
            emit threatFound(t);
        } else if (evType == "scan_finished") {
            const QJsonObject summary = r["0"].toObject();
            emit scanFinished(
                static_cast<quint64>(summary["threats_found"].toDouble()),
                static_cast<quint64>(summary["scanned_files"].toDouble()),
                summary["duration_ms"].toDouble() / 1000.0
            );
        }
        return;
    }
    if (type == "QuarantineList") {
        QList<QuarantineEntry> entries;
        for (const QJsonValue& v : r["entries"].toArray()) {
            QJsonObject o = v.toObject();
            QuarantineEntry e;
            e.id            = o["id"].toString();
            e.originalPath  = o["original_path"].toString();
            e.sha256        = o["sha256"].toString();
            e.threatName    = o["threat_name"].toString();
            e.threatLevel   = o["threat_level"].toString();
            e.fileSize      = static_cast<qint64>(o["file_size"].toDouble());
            e.quarantinedAt = QDateTime::fromString(o["quarantined_at"].toString(), Qt::ISODate);
            entries.append(e);
        }
        emit quarantineListReceived(entries);
        return;
    }
    if (type == "UpdateAvailable") {
        emit updateAvailable(r["version"].toString());
        return;
    }
    if (type == "NoUpdateAvailable") {
        return;
    }
    if (type == "QuarantineRestored") {
        return;
    }
    if (type == "QuarantineDeleted") {
        return;
    }
}
