
#pragma once
#include <QSystemTrayIcon>
#include <QMenu>
#include <QAction>
#include "types.h"
class TrayIcon : public QObject {
    Q_OBJECT
public:
    explicit TrayIcon(QObject* parent = nullptr);
    ~TrayIcon() override = default;

    void show();
    void setIcon(const QIcon& icon);
    void setProtected(bool clean);
    void setScanning(bool scanning);
    void showThreatAlert(const QString& threatName, const QString& filePath);
    void showBalloon(const QString& title, const QString& msg,
                     QSystemTrayIcon::MessageIcon icon = QSystemTrayIcon::Information);

signals:
    void openRequested();
    void quickScanRequested();
    void fullScanRequested();
    void exitRequested();

private slots:
    void onActivated(QSystemTrayIcon::ActivationReason reason);
    void onScanAnimTimer();

private:
    QSystemTrayIcon* m_tray;
    QMenu*           m_menu;
    QAction*         m_openAction;
    QAction*         m_quickScanAction;
    QAction*         m_fullScanAction;
    QAction*         m_statusAction;
    QTimer*          m_scanAnimTimer;
    int              m_animFrame = 0;
    bool             m_scanning  = false;
};
