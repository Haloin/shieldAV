
#include "sidebar.h"
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QPainter>
#include <QMouseEvent>
#include <QFont>

SidebarButton::SidebarButton(const QString& icon, const QString& label, int index, QWidget* parent)
    : QWidget(parent), m_index(index), m_icon(icon), m_label(label)
{
    setFixedHeight(40);
    setCursor(Qt::PointingHandCursor);
}

void SidebarButton::setActive(bool active) {
    m_active = active;
    update();
}

void SidebarButton::setBadge(int count) {
    m_badge = count;
    update();
}

void SidebarButton::mousePressEvent(QMouseEvent*) {
    emit clicked(m_index);
}

void SidebarButton::enterEvent(QEnterEvent*) {
    m_hover = true; update();
}

void SidebarButton::leaveEvent(QEvent*) {
    m_hover = false; update();
}

void SidebarButton::paintEvent(QPaintEvent*) {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);

    const QRect r = rect();
    if (m_active) {
        p.fillRect(0, 8, 3, r.height() - 16, QColor("#185FA5"));
        p.fillRect(3, 0, r.width() - 3, r.height(), QColor("#FFFFFF"));
    } else if (m_hover) {
        p.fillRect(0, 0, r.width(), r.height(), QColor("#F0F0EC"));
    }
    p.setFont(QFont("Segoe UI", 14));
    p.setPen(m_active ? QColor("#185FA5") : QColor("#666660"));
    p.drawText(QRect(16, 0, 24, r.height()), Qt::AlignCenter, m_icon);
    p.setFont(QFont("Segoe UI", 12, m_active ? QFont::Medium : QFont::Normal));
    p.setPen(m_active ? QColor("#185FA5") : QColor("#444440"));
    p.drawText(QRect(46, 0, r.width() - 62, r.height()), Qt::AlignVCenter | Qt::AlignLeft, m_label);
    if (m_badge > 0) {
        const QString badgeTxt = m_badge > 99 ? "99+" : QString::number(m_badge);
        QFont bf("Segoe UI", 9, QFont::Bold);
        p.setFont(bf);
        QFontMetrics fm(bf);
        int bw = fm.horizontalAdvance(badgeTxt) + 10;
        int bh = 16;
        int bx = r.width() - bw - 10;
        int by = (r.height() - bh) / 2;
        p.setBrush(QColor("#A32D2D"));
        p.setPen(Qt::NoPen);
        p.drawRoundedRect(bx, by, bw, bh, 8, 8);
        p.setPen(Qt::white);
        p.drawText(QRect(bx, by, bw, bh), Qt::AlignCenter, badgeTxt);
    }
}

Sidebar::Sidebar(QWidget* parent) : QWidget(parent) {
    setFixedWidth(200);
    setStyleSheet("background: #F5F5F0;");

    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(0);
    auto* brand = new QWidget(this);
    brand->setFixedHeight(56);
    brand->setStyleSheet("background: #F5F5F0; border-bottom: 1px solid #E5E5E0;");
    auto* brandLayout = new QHBoxLayout(brand);
    brandLayout->setContentsMargins(16, 0, 16, 0);

    auto* icon = new QLabel("🛡", brand);
    icon->setStyleSheet("font-size: 18px;");
    auto* nameLabel = new QLabel("<b>ShieldAV</b>", brand);
    nameLabel->setStyleSheet("font-size: 14px; color: #1A1A18;");
    auto* verLabel  = new QLabel("v0.1.0", brand);
    verLabel->setStyleSheet("font-size: 11px; color: #888; margin-top: 2px;");

    brandLayout->addWidget(icon);
    auto* textCol = new QVBoxLayout();
    textCol->setSpacing(0);
    textCol->addWidget(nameLabel);
    textCol->addWidget(verLabel);
    brandLayout->addLayout(textCol);
    brandLayout->addStretch();
    layout->addWidget(brand);
    auto addSection = [&](const QString& title) {
        auto* lbl = new QLabel(title, this);
        lbl->setStyleSheet("font-size: 10px; font-weight: 600; color: #AAAAAA; "
                           "letter-spacing: 0.06em; text-transform: uppercase; "
                           "padding: 12px 16px 4px;");
        layout->addWidget(lbl);
    };

    auto addButton = [&](const QString& icon_str, const QString& label, int idx) {
        auto* btn = new SidebarButton(icon_str, label, idx, this);
        connect(btn, &SidebarButton::clicked, this, &Sidebar::onButtonClicked);
        m_buttons.append(btn);
        layout->addWidget(btn);
    };

    addSection("Overview");
    addButton("⊞",  "Dashboard",      0);
    addButton("🔍", "File Scanner",   1);
    addButton("🛡", "Real-time Guard",2);

    addSection("Detection");
    addButton("◈",  "Heuristics",     3);
    addButton("✎",  "Signatures",     4);
    addButton("◉",  "Processes",      5);

    addSection("Management");
    addButton("⬛", "Quarantine",     6);
    addButton("⚙",  "Settings",       7);

    layout->addStretch();
    auto* bottom = new QLabel("Definitions up to date", this);
    bottom->setStyleSheet("font-size: 11px; color: #888; padding: 10px 16px;");
    bottom->setWordWrap(true);
    layout->addWidget(bottom);
    if (!m_buttons.isEmpty())
        m_buttons[0]->setActive(true);
}

void Sidebar::onButtonClicked(int index) {
    for (auto* btn : m_buttons)
        btn->setActive(btn->index() == index);
    if (m_badges.contains(index)) {
        m_badges[index] = 0;
        for (auto* btn : m_buttons) {
            if (btn->index() == index) btn->setBadge(0);
        }
    }

    m_activeIndex = index;
    int pageIndex = 0;
    if      (index == 0) pageIndex = 0; // Dashboard
    else if (index == 1) pageIndex = 1; // Scanner
    else if (index == 6) pageIndex = 2; // Quarantine
    else if (index == 7) pageIndex = 3; // Settings
    else                 pageIndex = 0; // Placeholder pages → Dashboard

    emit pageSelected(pageIndex);
}

void Sidebar::setBadgeCount(int pageIndex, int count) {
    m_badges[pageIndex] = count;
    for (auto* btn : m_buttons) {
        if (btn->index() == pageIndex) {
            btn->setBadge(count);
        }
    }
}

int Sidebar::badgeCount(int pageIndex) const {
    return m_badges.value(pageIndex, 0);
}
