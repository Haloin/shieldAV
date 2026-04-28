
#include "trayicon.h"
#include <QTimer>
#include <QApplication>
#include <QPainter>
#include <QPixmap>
#include <QFont>
static QIcon makeShieldIcon(const QColor& color, const QString& overlay = {}) {
    QPixmap px(64, 64);
    px.fill(Qt::transparent);
    QPainter p(&px);
    p.setRenderHint(QPainter::Antialiasing);
    QPolygonF shield;
    shield << QPointF(32,  4)
           << QPointF(58, 14)
           << QPointF(58, 34)
           << QPointF(32, 60)
           << QPointF( 6, 34)
           << QPointF( 6, 14);

    p.setBrush(color);
    p.setPen(QPen(color.darker(140), 2));
    p.drawPolygon(shield);
    if (!overlay.isEmpty()) {
        p.setPen(Qt::white);
        QFont f("Arial", 22, QFont::Bold);
        p.setFont(f);
        p.drawText(px.rect(), Qt::AlignCenter, overlay);
    }
    p.end();

    return QIcon(px);
}

static QIcon iconProtected() { return makeShieldIcon(QColor("#1D9E75"), "✓"); }
static QIcon iconThreat()    { return makeShieldIcon(QColor("#E24B4A"), "!"); }
static QIcon iconScanning(int frame) {

    QColor c = QColor::fromHsvF(0.58, 0.7, 0.6 + 0.15 * std::sin(frame * 0.4));
    return makeShieldIcon(c);
}

TrayIcon::TrayIcon(QObject* parent)
    : QObject(parent)
    , m_tray(new QSystemTrayIcon(this))
    , m_menu(new QMenu())
    , m_scanAnimTimer(new QTimer(this))
{

    m_statusAction = m_menu->addAction("ShieldAV — Protected");
    m_statusAction->setEnabled(false);
    m_menu->addSeparator();

    m_openAction = m_menu->addAction("Open ShieldAV");
    m_openAction->setFont([]{ QFont f; f.setBold(true); return f; }());

    m_menu->addSeparator();
    m_quickScanAction = m_menu->addAction("⚡  Quick Scan");
    m_fullScanAction  = m_menu->addAction("🔍  Full Scan");
    m_menu->addSeparator();

    auto* exitAction = m_menu->addAction("Exit");
    connect(m_openAction,      &QAction::triggered, this, &TrayIcon::openRequested);
    connect(m_quickScanAction, &QAction::triggered, this, &TrayIcon::quickScanRequested);
    connect(m_fullScanAction,  &QAction::triggered, this, &TrayIcon::fullScanRequested);
    connect(exitAction,        &QAction::triggered, this, &TrayIcon::exitRequested);

    m_tray->setContextMenu(m_menu);
    m_tray->setIcon(iconProtected());
    m_tray->setToolTip("ShieldAV — Protected");

    connect(m_tray, &QSystemTrayIcon::activated,
            this,   &TrayIcon::onActivated);
    m_scanAnimTimer->setInterval(120);
    connect(m_scanAnimTimer, &QTimer::timeout, this, &TrayIcon::onScanAnimTimer);
}

void TrayIcon::show() {
    m_tray->show();
}

void TrayIcon::setIcon(const QIcon& icon) {
    m_tray->setIcon(icon);
}

void TrayIcon::setProtected(bool clean) {
    m_scanning = false;
    m_scanAnimTimer->stop();
    if (clean) {
        m_tray->setIcon(iconProtected());
        m_tray->setToolTip("ShieldAV — Protected");
        m_statusAction->setText("ShieldAV — Protected");
    } else {
        m_tray->setIcon(iconThreat());
        m_tray->setToolTip("ShieldAV — Threats detected");
        m_statusAction->setText("ShieldAV — Action required");
    }
}

void TrayIcon::setScanning(bool scanning) {
    m_scanning = scanning;
    if (scanning) {
        m_scanAnimTimer->start();
        m_statusAction->setText("ShieldAV — Scanning...");
        m_tray->setToolTip("ShieldAV — Scan in progress");
    } else {
        m_scanAnimTimer->stop();
        setProtected(true);
    }
}

void TrayIcon::showThreatAlert(const QString& threatName, const QString& filePath) {
    setProtected(false);
    showBalloon(
        "⚠ Threat detected",
        QString("%1\n%2").arg(threatName, filePath),
        QSystemTrayIcon::Warning
    );
}

void TrayIcon::showBalloon(const QString& title, const QString& msg,
                            QSystemTrayIcon::MessageIcon icon) {
    m_tray->showMessage(title, msg, icon, 5000);
}

void TrayIcon::onActivated(QSystemTrayIcon::ActivationReason reason) {
    if (reason == QSystemTrayIcon::DoubleClick ||
        reason == QSystemTrayIcon::Trigger) {
        emit openRequested();
    }
}

void TrayIcon::onScanAnimTimer() {
    m_tray->setIcon(iconScanning(m_animFrame++));
}
