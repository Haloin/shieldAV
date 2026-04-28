
#include "scannerpage.h"
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QFileDialog>
#include <QHeaderView>
#include <QScrollArea>
#include <QFrame>

ScannerPage::ScannerPage(QWidget* parent) : QWidget(parent) {
    setupUi();
}

void ScannerPage::setupUi() {
    auto* outer = new QVBoxLayout(this);
    outer->setContentsMargins(0, 0, 0, 0);
    outer->setSpacing(0);
    auto* topBar = new QWidget(this);
    topBar->setFixedHeight(52);
    topBar->setStyleSheet("border-bottom: 1px solid #E5E5E0; background: #FAFAF8;");
    auto* topLay = new QHBoxLayout(topBar);
    topLay->setContentsMargins(24, 0, 24, 0);
    auto* title = new QLabel("File Scanner", topBar);
    title->setStyleSheet("font-size: 18px; font-weight: 500;");
    topLay->addWidget(title);
    topLay->addStretch();
    outer->addWidget(topBar);
    auto* content = new QWidget(this);
    auto* cLay = new QVBoxLayout(content);
    cLay->setContentsMargins(24, 20, 24, 20);
    cLay->setSpacing(16);
    m_idleWidget = new QFrame(content);
    m_idleWidget->setObjectName("card");
    auto* idleLay = new QVBoxLayout(m_idleWidget);
    idleLay->setContentsMargins(20, 18, 20, 18);
    idleLay->setSpacing(12);

    auto* scanTitle = new QLabel("Start a scan", m_idleWidget);
    scanTitle->setStyleSheet("font-size: 14px; font-weight: 500;");
    idleLay->addWidget(scanTitle);

    auto* scanSub = new QLabel(
        "Quick scan checks common infection points. Full scan covers all drives.", m_idleWidget);
    scanSub->setStyleSheet("font-size: 12px; color: #888880;");
    idleLay->addWidget(scanSub);
    auto* btnRow = new QHBoxLayout();
    m_quickBtn = new QPushButton("⚡  Quick Scan", m_idleWidget);
    m_fullBtn  = new QPushButton("🔍  Full Scan",  m_idleWidget);
    m_quickBtn->setObjectName("primaryBtn");
    m_quickBtn->setFixedHeight(36);
    m_fullBtn->setFixedHeight(36);
    btnRow->addWidget(m_quickBtn);
    btnRow->addWidget(m_fullBtn);
    btnRow->addStretch();
    idleLay->addLayout(btnRow);
    auto* customRow = new QHBoxLayout();
    auto* customLbl = new QLabel("Custom path:", m_idleWidget);
    customLbl->setStyleSheet("font-size: 12px; color: #888880;");
    m_pathEdit = new QLineEdit(m_idleWidget);
    m_pathEdit->setPlaceholderText("C:\\Users\\...  or  /home/...");
    m_pathEdit->setFixedHeight(32);
    m_browseBtn = new QPushButton("Browse", m_idleWidget);
    m_browseBtn->setFixedHeight(32);
    m_customBtn = new QPushButton("Scan", m_idleWidget);
    m_customBtn->setFixedHeight(32);
    customRow->addWidget(customLbl);
    customRow->addWidget(m_pathEdit, 1);
    customRow->addWidget(m_browseBtn);
    customRow->addWidget(m_customBtn);
    idleLay->addLayout(customRow);

    connect(m_quickBtn, &QPushButton::clicked, this, &ScannerPage::quickScanRequested);
    connect(m_fullBtn,  &QPushButton::clicked, this, &ScannerPage::fullScanRequested);
    connect(m_browseBtn, &QPushButton::clicked, this, [this]{
        const QString dir = QFileDialog::getExistingDirectory(this, "Select folder to scan");
        if (!dir.isEmpty()) m_pathEdit->setText(dir);
    });
    connect(m_customBtn, &QPushButton::clicked, this, [this]{
        if (!m_pathEdit->text().isEmpty())
            emit customScanRequested(m_pathEdit->text());
    });

    cLay->addWidget(m_idleWidget);
    m_scanWidget = new QFrame(content);
    m_scanWidget->setObjectName("card");
    m_scanWidget->hide();
    auto* scanLay = new QVBoxLayout(m_scanWidget);
    scanLay->setContentsMargins(20, 16, 20, 16);
    scanLay->setSpacing(8);

    auto* scanTopRow = new QHBoxLayout();
    m_scanLabel = new QLabel("Scanning...", m_scanWidget);
    m_scanLabel->setStyleSheet("font-size: 13px; font-weight: 500;");
    m_cancelBtn = new QPushButton("Cancel", m_scanWidget);
    m_cancelBtn->setObjectName("dangerBtn");
    m_cancelBtn->setFixedHeight(28);
    m_cancelBtn->setFixedWidth(70);
    scanTopRow->addWidget(m_scanLabel, 1);
    scanTopRow->addWidget(m_cancelBtn);
    scanLay->addLayout(scanTopRow);

    m_scanFile = new QLabel("", m_scanWidget);
    m_scanFile->setStyleSheet("font-size: 11px; color: #888880; font-family: monospace;");
    m_scanFile->setTextInteractionFlags(Qt::NoTextInteraction);
    scanLay->addWidget(m_scanFile);

    auto* progRow = new QHBoxLayout();
    m_progress = new QProgressBar(m_scanWidget);
    m_progress->setFixedHeight(6);
    m_progress->setRange(0, 100);
    m_progress->setValue(0);
    m_progressPct = new QLabel("0%", m_scanWidget);
    m_progressPct->setStyleSheet("font-size: 12px; color: #888880; min-width: 32px;");
    progRow->addWidget(m_progress, 1);
    progRow->addWidget(m_progressPct);
    scanLay->addLayout(progRow);

    m_statsLabel = new QLabel("", m_scanWidget);
    m_statsLabel->setStyleSheet("font-size: 11px; color: #AAAAAA;");
    scanLay->addWidget(m_statsLabel);

    connect(m_cancelBtn, &QPushButton::clicked, this, [this]{
        emit cancelRequested(m_currentJobId);
    });

    cLay->addWidget(m_scanWidget);
    auto* resultsCard = new QFrame(content);
    resultsCard->setObjectName("card");
    auto* resLay = new QVBoxLayout(resultsCard);
    resLay->setContentsMargins(0, 0, 0, 0);
    resLay->setSpacing(0);

    auto* resHeader = new QHBoxLayout();
    resHeader->setContentsMargins(16, 10, 16, 10);
    auto* resTitle = new QLabel("Scan results", resultsCard);
    resTitle->setStyleSheet("font-size: 12px; font-weight: 500; color: #888880;");
    m_summaryLabel = new QLabel("", resultsCard);
    m_summaryLabel->setStyleSheet("font-size: 12px; color: #888880;");
    resHeader->addWidget(resTitle);
    resHeader->addStretch();
    resHeader->addWidget(m_summaryLabel);

    auto* headerWidget = new QWidget(resultsCard);
    headerWidget->setLayout(resHeader);
    headerWidget->setStyleSheet("border-bottom: 1px solid #EEEEE8;");
    resLay->addWidget(headerWidget);

    m_resultsTable = new QTableWidget(0, 4, resultsCard);
    m_resultsTable->setHorizontalHeaderLabels({"Level", "Threat name", "File path", "Action"});
    m_resultsTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    m_resultsTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    m_resultsTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
    m_resultsTable->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    m_resultsTable->verticalHeader()->hide();
    m_resultsTable->setShowGrid(false);
    m_resultsTable->setAlternatingRowColors(true);
    m_resultsTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_resultsTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_resultsTable->setMinimumHeight(260);
    resLay->addWidget(m_resultsTable, 1);

    cLay->addWidget(resultsCard, 1);
    outer->addWidget(content, 1);
}

void ScannerPage::onScanStarted(QString jobId) {
    m_currentJobId = jobId;
    resetResults();
    setScanning(true);
    m_scanLabel->setText("Scan started...");
    m_summaryLabel->setText("Scanning in progress");
}

void ScannerPage::onScanProgress(ScanProgressData p) {
    m_progress->setValue(p.percent());
    m_progressPct->setText(QString("%1%").arg(p.percent()));
    QString fname = p.currentFile;
    if (fname.length() > 60) fname = "..." + fname.right(57);
    m_scanFile->setText(fname);
    m_statsLabel->setText(
        QString("%1 / %2 files  —  %3 threat(s) found")
            .arg(p.filesDone).arg(p.filesTotal).arg(p.threatsFound));
}

void ScannerPage::onThreatFound(ThreatRecord threat) {
    const int row = m_resultsTable->rowCount();
    m_resultsTable->insertRow(row);
    auto* lvlItem = new QTableWidgetItem(threatLevelStr(threat.threatLevel));
    lvlItem->setForeground(QColor(threatLevelColor(threat.threatLevel)));
    m_resultsTable->setItem(row, 0, lvlItem);

    m_resultsTable->setItem(row, 1, new QTableWidgetItem(threat.threatName));

    QString shortPath = threat.filePath;
    if (shortPath.length() > 60) shortPath = "..." + shortPath.right(57);
    m_resultsTable->setItem(row, 2, new QTableWidgetItem(shortPath));

    auto* qBtn = new QPushButton("Allow", m_resultsTable);
    qBtn->setObjectName("primaryBtn");
    qBtn->setFixedHeight(24);
    connect(qBtn, &QPushButton::clicked, this, [this, threat]() {
        emit allowThreatRequested(threat.id);
    });
    m_resultsTable->setCellWidget(row, 3, qBtn);
    m_resultsTable->scrollToBottom();
}

void ScannerPage::onScanFinished(quint64 threatsFound, quint64 filesScanned, double durationSec) {
    setScanning(false);
    m_progress->setValue(100);

    const QString summary = QString("Finished — %1 files scanned, %2 threat(s) found, %.1fs")
        .arg(filesScanned).arg(threatsFound).arg(durationSec);
    m_scanLabel->setText("Scan complete");
    m_summaryLabel->setText(summary);
}

void ScannerPage::setScanning(bool scanning) {
    m_scanning = scanning;
    m_idleWidget->setVisible(!scanning);
    m_scanWidget->setVisible(scanning);
}

void ScannerPage::resetResults() {
    m_resultsTable->setRowCount(0);
    m_progress->setValue(0);
    m_progressPct->setText("0%");
    m_statsLabel->setText("");
    m_scanFile->setText("");
}
