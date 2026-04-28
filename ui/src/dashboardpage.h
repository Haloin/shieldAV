
#pragma once
#include <QWidget>
#include <QLabel>
#include <QTableWidget>
#include <QPushButton>
#include <QProgressBar>
#include "types.h"

class MetricCard : public QFrame {
    Q_OBJECT
public:
    MetricCard(const QString& label, QWidget* parent = nullptr);
    void setValue(const QString& value, const QString& color = "#1A1A18");
    void setSub(const QString& sub);
private:
    QLabel* m_value;
    QLabel* m_sub;
};

class DashboardPage : public QWidget {
    Q_OBJECT
public:
    explicit DashboardPage(QWidget* parent = nullptr);

public slots:
    void onStatusReceived(EngineStatus status);
    void onThreatFound(ThreatRecord threat);

signals:
    void quickScanClicked();
    void fullScanClicked();
    void allowThreatRequested(QString threatId);

private:
    void setupUi();
    void updateShieldState(bool clean);
    QLabel*       m_shieldIcon;
    QLabel*       m_statusTitle;
    QLabel*       m_statusSub;
    QPushButton*  m_quickScanBtn;
    QPushButton*  m_fullScanBtn;
    MetricCard*   m_cardFiles;
    MetricCard*   m_cardThreats;
    MetricCard*   m_cardQuarantine;
    MetricCard*   m_cardSigs;
    QTableWidget* m_threatTable;
    QLabel*       m_sigStatus;
    QLabel*       m_heurStatus;
    QLabel*       m_rtStatus;
    QLabel*       m_memStatus;
    QLabel*       m_defsVersion;

    int m_threatCount = 0;
};
