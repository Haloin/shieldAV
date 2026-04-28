
#include "dashboardpage.h"
#include <QHBoxLayout>
#include <QVBoxLayout>
#include <QGridLayout>
#include <QScrollArea>
#include <QDateTime>
#include <QHeaderView>

MetricCard::MetricCard(const QString& label, QWidget* parent) : QFrame(parent) {
    setObjectName("card");
    setFrameShape(QFrame::StyledPanel);

    auto* lay = new QVBoxLayout(this);
    lay->setContentsMargins(14, 12, 14, 12);
    lay->setSpacing(4);

    auto* lbl = new QLabel(label, this);
    lbl->setStyleSheet("font-size: 11px; color: #888880;");

    m_value = new QLabel("—", this);
    m_value->setStyleSheet("font-size: 22px; font-weight: 500; color: #1A1A18;");

    m_sub = new QLabel("", this);
    m_sub->setStyleSheet("font-size: 10px; color: #AAAAAA;");

    lay->addWidget(lbl);
    lay->addWidget(m_value);
    lay->addWidget(m_sub);
}

void MetricCard::setValue(const QString& value, const QString& color) {
    m_value->setText(value);
    m_value->setStyleSheet(QString("font-size: 22px; font-weight: 500; color: %1;").arg(color));
}

void MetricCard::setSub(const QString& sub) {
    m_sub->setText(sub);
}

DashboardPage::DashboardPage(QWidget* parent) : QWidget(parent) {
    setupUi();
}

void DashboardPage::setupUi() {
    auto* scroll = new QScrollArea(this);
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);
    scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);

    auto* root = new QWidget();
    scroll->setWidget(root);

    auto* outer = new QVBoxLayout(this);
    outer->setContentsMargins(0, 0, 0, 0);
    outer->addWidget(scroll);

    auto* lay = new QVBoxLayout(root);
    lay->setContentsMargins(24, 20, 24, 20);
    lay->setSpacing(16);
    auto* topBar = new QHBoxLayout();
    auto* pageTitle = new QLabel("Dashboard", root);
    pageTitle->setStyleSheet("font-size: 18px; font-weight: 500;");
    topBar->addWidget(pageTitle);
    topBar->addStretch();

    m_quickScanBtn = new QPushButton("Quick Scan", root);
    m_fullScanBtn  = new QPushButton("Full Scan",  root);
    m_quickScanBtn->setObjectName("primaryBtn");
    m_quickScanBtn->setFixedHeight(32);
    m_fullScanBtn->setFixedHeight(32);
    topBar->addWidget(m_fullScanBtn);
    topBar->addWidget(m_quickScanBtn);
    lay->addLayout(topBar);

    connect(m_quickScanBtn, &QPushButton::clicked, this, &DashboardPage::quickScanClicked);
    connect(m_fullScanBtn,  &QPushButton::clicked, this, &DashboardPage::fullScanClicked);
    auto* heroCard = new QFrame(root);
    heroCard->setObjectName("card");
    heroCard->setStyleSheet("QFrame#card { background:#fff; border:1px solid #E5E5E0; border-radius:10px; }");
    auto* heroLay = new QHBoxLayout(heroCard);
    heroLay->setContentsMargins(20, 16, 20, 16);
    heroLay->setSpacing(16);
    m_shieldIcon = new QLabel("🛡", heroCard);
    m_shieldIcon->setFixedSize(52, 52);
    m_shieldIcon->setAlignment(Qt::AlignCenter);
    m_shieldIcon->setStyleSheet(
        "font-size: 26px; background: #E1F5EE; border-radius: 26px; border: 2px solid #1D9E75;");
    heroLay->addWidget(m_shieldIcon);

    auto* textCol = new QVBoxLayout();
    textCol->setSpacing(3);
    m_statusTitle = new QLabel("System is protected", heroCard);
    m_statusTitle->setStyleSheet("font-size: 15px; font-weight: 500; color: #1A1A18;");
    m_statusSub   = new QLabel("All engines active — definitions up to date", heroCard);
    m_statusSub->setStyleSheet("font-size: 12px; color: #888880;");
    textCol->addWidget(m_statusTitle);
    textCol->addWidget(m_statusSub);
    heroLay->addLayout(textCol, 1);
    lay->addWidget(heroCard);
    auto* metricsGrid = new QGridLayout();
    metricsGrid->setSpacing(12);

    m_cardFiles     = new MetricCard("Files scanned",  root);
    m_cardThreats   = new MetricCard("Threats blocked", root);
    m_cardQuarantine= new MetricCard("Quarantined",    root);
    m_cardSigs      = new MetricCard("Signature DB",   root);

    m_cardFiles->setValue("0");
    m_cardFiles->setSub("last 24h");
    m_cardThreats->setValue("0", "#A32D2D");
    m_cardThreats->setSub("this session");
    m_cardQuarantine->setValue("0", "#BA7517");
    m_cardQuarantine->setSub("awaiting review");
    m_cardSigs->setValue("—");
    m_cardSigs->setSub("definitions version");

    metricsGrid->addWidget(m_cardFiles,      0, 0);
    metricsGrid->addWidget(m_cardThreats,    0, 1);
    metricsGrid->addWidget(m_cardQuarantine, 0, 2);
    metricsGrid->addWidget(m_cardSigs,       0, 3);
    lay->addLayout(metricsGrid);
    auto* twoCol = new QHBoxLayout();
    twoCol->setSpacing(16);
    auto* threatCard = new QFrame(root);
    threatCard->setObjectName("card");
    auto* threatLay = new QVBoxLayout(threatCard);
    threatLay->setContentsMargins(0, 0, 0, 0);
    threatLay->setSpacing(0);

    auto* threatHeader = new QLabel("⚠  Recent threats", threatCard);
    threatHeader->setStyleSheet(
        "font-size: 12px; font-weight: 500; color: #888880; padding: 10px 16px;");
    threatLay->addWidget(threatHeader);

    auto* hline = new QFrame(threatCard);
    hline->setFrameShape(QFrame::HLine);
    hline->setStyleSheet("color: #EEEEE8;");
    threatLay->addWidget(hline);

    m_threatTable = new QTableWidget(0, 3, threatCard);
    m_threatTable->setHorizontalHeaderLabels({"Threat", "Path", "Action"});
    m_threatTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    m_threatTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    m_threatTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    m_threatTable->verticalHeader()->hide();
    m_threatTable->setShowGrid(false);
    m_threatTable->setAlternatingRowColors(true);
    m_threatTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_threatTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_threatTable->setMinimumHeight(180);
    threatLay->addWidget(m_threatTable, 1);
    twoCol->addWidget(threatCard, 3);
    auto* engineCard = new QFrame(root);
    engineCard->setObjectName("card");
    auto* engineLay = new QVBoxLayout(engineCard);
    engineLay->setContentsMargins(0, 0, 0, 0);
    engineLay->setSpacing(0);

    auto* engHeader = new QLabel("⚙  Engine status", engineCard);
    engHeader->setStyleSheet(
        "font-size: 12px; font-weight: 500; color: #888880; padding: 10px 16px;");
    engineLay->addWidget(engHeader);

    auto addEngineRow = [&](const QString& name, QLabel*& statusLbl, bool active) {
        auto* row = new QFrame(engineCard);
        row->setStyleSheet("border-bottom: 1px solid #F0F0EC;");
        auto* rowLay = new QHBoxLayout(row);
        rowLay->setContentsMargins(16, 8, 16, 8);
        auto* nameLbl = new QLabel(name, row);
        nameLbl->setStyleSheet("font-size: 12px; color: #1A1A18;");
        statusLbl = new QLabel(active ? "Active" : "Disabled", row);
        statusLbl->setStyleSheet(active
            ? "font-size: 11px; color: #3B6D11;"
            : "font-size: 11px; color: #AAAAAA;");
        rowLay->addWidget(nameLbl, 1);
        rowLay->addWidget(statusLbl);
        engineLay->addWidget(row);
    };

    addEngineRow("Signature engine",     m_sigStatus,  true);
    addEngineRow("Heuristic analyser",   m_heurStatus, true);
    addEngineRow("Real-time file guard", m_rtStatus,   false);
    addEngineRow("Process memory scan",  m_memStatus,  true);

    auto* defsRow = new QWidget(engineCard);
    auto* defsLay = new QHBoxLayout(defsRow);
    defsLay->setContentsMargins(16, 8, 16, 8);
    auto* defsLbl = new QLabel("Definitions version", defsRow);
    defsLbl->setStyleSheet("font-size: 12px; color: #1A1A18;");
    m_defsVersion = new QLabel("—", defsRow);
    m_defsVersion->setStyleSheet("font-size: 11px; color: #888880; font-family: monospace;");
    defsLay->addWidget(defsLbl, 1);
    defsLay->addWidget(m_defsVersion);
    engineLay->addWidget(defsRow);
    engineLay->addStretch();

    twoCol->addWidget(engineCard, 2);
    lay->addLayout(twoCol);
    lay->addStretch();
}

void DashboardPage::onStatusReceived(EngineStatus status) {
    m_cardSigs->setValue(
        status.totalSignatures > 0
            ? QString("%1M").arg(status.totalSignatures / 1000000.0, 0, 'f', 1)
            : "—"
    );
    m_cardSigs->setSub(status.definitionsVersion);
    m_cardQuarantine->setValue(QString::number(status.quarantinedCount), "#BA7517");
    m_cardThreats->setValue(QString::number(status.threatsToday), "#A32D2D");
    m_defsVersion->setText(status.definitionsVersion);
    m_rtStatus->setText(status.realtimeActive ? "Active (Ring 0)" : "Disabled");
    m_rtStatus->setStyleSheet(status.realtimeActive
        ? "font-size: 11px; color: #3B6D11;"
        : "font-size: 11px; color: #AAAAAA;");

    updateShieldState(status.threatsToday == 0);
}

void DashboardPage::onThreatFound(ThreatRecord threat) {
    m_threatCount++;
    m_cardThreats->setValue(QString::number(m_threatCount), "#A32D2D");
    updateShieldState(false);
    const int row = m_threatTable->rowCount();
    m_threatTable->insertRow(row);

    auto* nameItem = new QTableWidgetItem(threat.threatName);
    nameItem->setForeground(QColor(threatLevelColor(threat.threatLevel)));
    m_threatTable->setItem(row, 0, nameItem);
    QString shortPath = threat.filePath;
    if (shortPath.length() > 50)
        shortPath = "..." + shortPath.right(47);
    m_threatTable->setItem(row, 1, new QTableWidgetItem(shortPath));

    auto* actionBtn = new QPushButton("Allow", m_threatTable);
    actionBtn->setObjectName("primaryBtn");
    actionBtn->setFixedHeight(24);
    connect(actionBtn, &QPushButton::clicked, this, [this, threat]() {
        emit allowThreatRequested(threat.id);
    });
    m_threatTable->setCellWidget(row, 2, actionBtn);

    m_threatTable->scrollToBottom();
}

void DashboardPage::updateShieldState(bool clean) {
    if (clean) {
        m_shieldIcon->setStyleSheet(
            "font-size: 26px; background: #E1F5EE; border-radius: 26px; border: 2px solid #1D9E75;");
        m_statusTitle->setText("System is protected");
        m_statusTitle->setStyleSheet("font-size: 15px; font-weight: 500; color: #0F6E56;");
        m_statusSub->setText("All engines active — no threats detected");
    } else {
        m_shieldIcon->setStyleSheet(
            "font-size: 26px; background: #FCEBEB; border-radius: 26px; border: 2px solid #E24B4A;");
        m_statusTitle->setText("Threats detected — action required");
        m_statusTitle->setStyleSheet("font-size: 15px; font-weight: 500; color: #A32D2D;");
        m_statusSub->setText("Review the threats below and quarantine or allow them");
    }
}
