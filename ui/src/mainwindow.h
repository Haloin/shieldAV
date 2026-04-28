
#pragma once
#include <QMainWindow>
#include <QStackedWidget>
#include <QLabel>
#include <QCloseEvent>
#include <QEvent>
#include "ipcbridge.h"
#include "sidebar.h"
#include "dashboardpage.h"
#include "scannerpage.h"
#include "quarantinepage.h"
#include "settingspage.h"

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit MainWindow(QWidget* parent = nullptr);

public slots:

    void quickScanFromTray();
    void fullScanFromTray();

signals:
    void minimizedToTray();
    void scanningStateChanged(bool scanning);
    void protectionStateChanged(bool clean);
    void threatAlertSignal(QString threatName, QString filePath);

protected:
    void closeEvent(QCloseEvent* event) override;
    void changeEvent(QEvent* event) override;

private slots:
    void onNavigate(int pageIndex);
    void onServiceConnected();
    void onServiceDisconnected();
    void onStatusReceived(EngineStatus status);
    void onThreatFound(ThreatRecord threat);
    void onScanStarted(QString jobId);
    void onScanFinished(quint64 threats, quint64 files, double duration);
    void onAllowThreatRequested(QString threatId);

private:
    void setupUi();
    void setupStyles();

    IpcBridge*      m_ipc;
    Sidebar*        m_sidebar;
    QStackedWidget* m_stack;
    QLabel*         m_statusDot;
    QLabel*         m_statusLabel;

    DashboardPage*  m_dashboard;
    ScannerPage*    m_scanner;
    QuarantinePage* m_quarantine;
    SettingsPage*   m_settings;

    bool m_scanning = false;
    bool m_clean    = true;

    static constexpr int PAGE_DASHBOARD  = 0;
    static constexpr int PAGE_SCANNER    = 1;
    static constexpr int PAGE_QUARANTINE = 2;
    static constexpr int PAGE_SETTINGS   = 3;
};
