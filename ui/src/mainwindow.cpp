
#include "mainwindow.h"
#include <QHBoxLayout>
#include <QVBoxLayout>
#include <QApplication>
#include <QScreen>
#include <QStatusBar>

MainWindow::MainWindow(QWidget* parent)
    : QMainWindow(parent)
{
    setupStyles();
    setupUi();

    m_ipc = new IpcBridge(this);
    connect(m_ipc, &IpcBridge::connected,         this, &MainWindow::onServiceConnected);
    connect(m_ipc, &IpcBridge::disconnected,       this, &MainWindow::onServiceDisconnected);
    connect(m_ipc, &IpcBridge::statusReceived,     this, &MainWindow::onStatusReceived);
    connect(m_ipc, &IpcBridge::threatFound,        this, &MainWindow::onThreatFound);
    connect(m_ipc, &IpcBridge::scanStarted,        m_scanner,    &ScannerPage::onScanStarted);
    connect(m_ipc, &IpcBridge::scanProgress,       m_scanner,    &ScannerPage::onScanProgress);
    connect(m_ipc, &IpcBridge::threatFound,        m_scanner,    &ScannerPage::onThreatFound);
    connect(m_ipc, &IpcBridge::scanFinished,       m_scanner,    &ScannerPage::onScanFinished);
    connect(m_ipc, &IpcBridge::quarantineListReceived, m_quarantine, &QuarantinePage::onListReceived);
    connect(m_ipc, &IpcBridge::statusReceived,     m_dashboard,  &DashboardPage::onStatusReceived);
    connect(m_ipc, &IpcBridge::threatFound,        m_dashboard,  &DashboardPage::onThreatFound);

    connect(m_dashboard, &DashboardPage::quickScanClicked, this, &MainWindow::quickScanFromTray);
    connect(m_dashboard, &DashboardPage::fullScanClicked,  this, &MainWindow::fullScanFromTray);
    connect(m_dashboard, &DashboardPage::allowThreatRequested, this, &MainWindow::onAllowThreatRequested);
    connect(m_scanner, &ScannerPage::quickScanRequested,  m_ipc, &IpcBridge::startQuickScan);
    connect(m_scanner, &ScannerPage::fullScanRequested,   m_ipc, &IpcBridge::startFullScan);
    connect(m_scanner, &ScannerPage::customScanRequested, m_ipc, &IpcBridge::startCustomScan);
    connect(m_scanner, &ScannerPage::cancelRequested,     m_ipc, &IpcBridge::cancelScan);
    connect(m_scanner, &ScannerPage::allowThreatRequested, this, &MainWindow::onAllowThreatRequested);
    connect(m_quarantine, &QuarantinePage::refreshRequested, m_ipc, &IpcBridge::quarantineList);
    connect(m_quarantine, &QuarantinePage::restoreRequested, m_ipc, &IpcBridge::restoreQuarantine);
    connect(m_quarantine, &QuarantinePage::deleteRequested,  m_ipc, &IpcBridge::deleteQuarantine);
    m_ipc->connectToService();
}

void MainWindow::setupUi() {
    setWindowTitle("ShieldAV");
    setMinimumSize(1000, 660);
    resize(1180, 720);
    if (auto* screen = QApplication::primaryScreen()) {
        const QRect sg = screen->availableGeometry();
        move(sg.center() - rect().center());
    }
    auto* central = new QWidget(this);
    setCentralWidget(central);

    auto* rootLayout = new QHBoxLayout(central);
    rootLayout->setContentsMargins(0, 0, 0, 0);
    rootLayout->setSpacing(0);
    m_sidebar = new Sidebar(this);
    connect(m_sidebar, &Sidebar::pageSelected, this, &MainWindow::onNavigate);
    rootLayout->addWidget(m_sidebar);
    auto* divider = new QFrame(this);
    divider->setFrameShape(QFrame::VLine);
    divider->setFixedWidth(1);
    divider->setStyleSheet("background: #E5E5E0;");
    rootLayout->addWidget(divider);
    m_stack = new QStackedWidget(this);
    m_dashboard  = new DashboardPage(this);
    m_scanner    = new ScannerPage(this);
    m_quarantine = new QuarantinePage(this);
    m_settings   = new SettingsPage(this);

    m_stack->addWidget(m_dashboard);   // 0
    m_stack->addWidget(m_scanner);     // 1
    m_stack->addWidget(m_quarantine);  // 2
    m_stack->addWidget(m_settings);    // 3
    rootLayout->addWidget(m_stack, 1);
    auto* sb = statusBar();
    sb->setStyleSheet("QStatusBar { font-size: 12px; color: #666; border-top: 1px solid #E5E5E0; }");
    m_statusDot   = new QLabel("●", sb);
    m_statusLabel = new QLabel("Connecting to service...", sb);
    m_statusDot->setStyleSheet("color: #BA7517; font-size: 10px;");
    sb->addWidget(m_statusDot);
    sb->addWidget(m_statusLabel);
}

void MainWindow::setupStyles() {
    qApp->setStyle("Fusion");

    const QString css = R"(
        QMainWindow, QWidget {
            background: #FAFAF8;
            font-family: "Segoe UI", system-ui, sans-serif;
            font-size: 13px;
            color: #1A1A18;
        }
        QStackedWidget { background: #FAFAF8; }
        QPushButton {
            background: transparent;
            border: 1px solid #C8C8C0;
            border-radius: 6px;
            padding: 6px 14px;
            font-size: 12px;
            color: #1A1A18;
        }
        QPushButton:hover  { background: #F0F0EC; }
        QPushButton:pressed{ background: #E8E8E4; }
        QPushButton#primaryBtn {
            background: #185FA5;
            color: #fff;
            border: 1px solid #185FA5;
        }
        QPushButton#primaryBtn:hover  { background: #1450880; }
        QPushButton#primaryBtn:pressed{ background: #0F447C; }
        QPushButton#dangerBtn {
            color: #A32D2D;
            border: 1px solid #F09595;
        }
        QPushButton#dangerBtn:hover { background: #FCEBEB; }
        QLineEdit, QComboBox {
            border: 1px solid #C8C8C0;
            border-radius: 6px;
            padding: 5px 10px;
            background: #fff;
        }
        QLineEdit:focus, QComboBox:focus {
            border-color: #185FA5;
            outline: none;
        }
        QTableWidget {
            border: none;
            gridline-color: #EEEEE8;
            background: #fff;
            alternate-background-color: #FAFAF8;
        }
        QTableWidget::item { padding: 6px 12px; }
        QTableWidget::item:selected {
            background: #E6F1FB;
            color: #185FA5;
        }
        QHeaderView::section {
            background: #F5F5F0;
            border: none;
            border-bottom: 1px solid #E0E0D8;
            padding: 6px 12px;
            font-size: 11px;
            font-weight: 600;
            color: #666660;
            text-transform: uppercase;
        }
        QScrollBar:vertical {
            width: 8px;
            background: transparent;
        }
        QScrollBar::handle:vertical {
            background: #C8C8C0;
            border-radius: 4px;
            min-height: 20px;
        }
        QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
        QProgressBar {
            border: none;
            background: #E8E8E4;
            border-radius: 2px;
            height: 4px;
            text-align: center;
        }
        QProgressBar::chunk {
            background: #185FA5;
            border-radius: 2px;
        }
        QLabel#sectionHeader {
            font-size: 11px;
            font-weight: 600;
            color: #888880;
            letter-spacing: 0.05em;
            text-transform: uppercase;
        }
        QFrame#card {
            background: #fff;
            border: 1px solid #E5E5E0;
            border-radius: 10px;
        }
    )";
    qApp->setStyleSheet(css);
}

void MainWindow::onNavigate(int pageIndex) {
    m_stack->setCurrentIndex(pageIndex);
    if (pageIndex == PAGE_QUARANTINE) {
        m_ipc->quarantineList();
    }
}

void MainWindow::onServiceConnected() {
    m_statusDot->setStyleSheet("color: #639922; font-size: 10px;");
    m_statusLabel->setText("Service connected");
    m_ipc->requestStatus();
}

void MainWindow::onServiceDisconnected() {
    m_statusDot->setStyleSheet("color: #A32D2D; font-size: 10px;");
    m_statusLabel->setText("Service disconnected — retrying...");
}

void MainWindow::onStatusReceived(EngineStatus status) {
    Q_UNUSED(status)
    m_statusDot->setStyleSheet("color: #639922; font-size: 10px;");
    m_statusLabel->setText(QString("Definitions: %1 | Signatures: %2")
        .arg(status.definitionsVersion)
        .arg(status.totalSignatures));
}

void MainWindow::onThreatFound(ThreatRecord threat) {

    m_sidebar->setBadgeCount(1, m_sidebar->badgeCount(1) + 1);
    Q_UNUSED(threat)
}

void MainWindow::closeEvent(QCloseEvent* event) {

    hide();
    emit minimizedToTray();
    event->ignore();
}

void MainWindow::changeEvent(QEvent* event) {
    if (event->type() == QEvent::WindowStateChange) {
        if (isMinimized()) {
            hide();
            emit minimizedToTray();
        }
    }
    QMainWindow::changeEvent(event);
}

void MainWindow::quickScanFromTray() {
    m_ipc->startQuickScan();
    onNavigate(PAGE_SCANNER);
    showNormal(); activateWindow();
}

void MainWindow::fullScanFromTray() {
    m_ipc->startFullScan();
    onNavigate(PAGE_SCANNER);
    showNormal(); activateWindow();
}

void MainWindow::onScanStarted(QString jobId) {
    m_scanning = true;
    emit scanningStateChanged(true);
    Q_UNUSED(jobId)
}

void MainWindow::onScanFinished(quint64 threats, quint64 files, double duration) {
    m_scanning = false;
    emit scanningStateChanged(false);
    m_clean = (threats == 0);
    emit protectionStateChanged(m_clean);
    Q_UNUSED(files) Q_UNUSED(duration)
}

void MainWindow::onAllowThreatRequested(QString threatId) {
    m_ipc->allowThreat(threatId);
    m_ipc->requestStatus();
}
