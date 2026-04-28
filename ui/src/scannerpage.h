
#pragma once
#include <QWidget>
#include <QLabel>
#include <QProgressBar>
#include <QPushButton>
#include <QTableWidget>
#include <QLineEdit>
#include <QStackedWidget>
#include "types.h"

class ScannerPage : public QWidget {
    Q_OBJECT
public:
    explicit ScannerPage(QWidget* parent = nullptr);

public slots:
    void onScanStarted(QString jobId);
    void onScanProgress(ScanProgressData progress);
    void onThreatFound(ThreatRecord threat);
    void onScanFinished(quint64 threatsFound, quint64 filesScanned, double durationSec);

signals:
    void quickScanRequested();
    void fullScanRequested();
    void customScanRequested(QString path);
    void cancelRequested(QString jobId);
    void allowThreatRequested(QString threatId);

private:
    void setupUi();
    void setScanning(bool scanning);
    void resetResults();
    QWidget*     m_idleWidget;
    QPushButton* m_quickBtn;
    QPushButton* m_fullBtn;
    QLineEdit*   m_pathEdit;
    QPushButton* m_browseBtn;
    QPushButton* m_customBtn;
    QWidget*     m_scanWidget;
    QLabel*      m_scanLabel;
    QLabel*      m_scanFile;
    QProgressBar*m_progress;
    QLabel*      m_progressPct;
    QLabel*      m_statsLabel;
    QPushButton* m_cancelBtn;
    QTableWidget* m_resultsTable;
    QLabel*       m_summaryLabel;

    QString m_currentJobId;
    bool    m_scanning = false;
};
