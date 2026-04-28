
#pragma once
#include <QObject>
#include <QLocalSocket>
#include <QTimer>
#include <QJsonObject>
#include <QByteArray>
#include "types.h"
class IpcBridge : public QObject {
    Q_OBJECT
public:
    explicit IpcBridge(QObject* parent = nullptr);
    ~IpcBridge() override = default;

    void connectToService();
    bool isConnected() const;
    void requestStatus();
    void startQuickScan();
    void startFullScan();
    void startCustomScan(const QString& path);
    void cancelScan(const QString& jobId);
    void scanFile(const QString& path);
    void quarantineList();
    void restoreQuarantine(const QString& id, const QString& dest = {});
    void deleteQuarantine(const QString& id);
    void allowThreat(const QString& threatId);
    void checkUpdate();
    void ping();

signals:
    void connected();
    void disconnected();
    void statusReceived(EngineStatus status);
    void scanStarted(QString jobId);
    void scanProgress(ScanProgressData progress);
    void threatFound(ThreatRecord threat);
    void scanFinished(quint64 threatsFound, quint64 filesScanned, double durationSec);
    void quarantineListReceived(QList<QuarantineEntry> entries);
    void updateAvailable(QString version);
    void errorOccurred(QString message);

private slots:
    void onConnected();
    void onDisconnected();
    void onReadyRead();
    void onSocketError(QLocalSocket::LocalSocketError err);
    void onReconnectTimer();

private:
    void sendCommand(const QJsonObject& cmd);
    void processMessage(const QByteArray& data);
    void handleResponse(const QJsonObject& resp);

    QLocalSocket* m_socket;
    QTimer*       m_reconnectTimer;
    QByteArray    m_readBuffer;
    quint32       m_expectedBytes = 0;

    static constexpr const char* PIPE_NAME =
#ifdef Q_OS_WIN
        "\\\\.\\pipe\\ShieldAVService";
#else
        "/tmp/ShieldAVService.sock";
#endif
};
