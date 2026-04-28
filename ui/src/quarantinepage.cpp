
#include "quarantinepage.h"
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QMessageBox>
#include <QFileDialog>

QuarantinePage::QuarantinePage(QWidget* parent) : QWidget(parent) {
    setupUi();
}

void QuarantinePage::setupUi() {
    auto* lay = new QVBoxLayout(this);
    lay->setContentsMargins(0, 0, 0, 0);
    lay->setSpacing(0);
    auto* topBar = new QWidget(this);
    topBar->setFixedHeight(52);
    topBar->setStyleSheet("border-bottom: 1px solid #E5E5E0; background: #FAFAF8;");
    auto* topLay = new QHBoxLayout(topBar);
    topLay->setContentsMargins(24, 0, 24, 0);
    auto* title = new QLabel("Quarantine", topBar);
    title->setStyleSheet("font-size: 18px; font-weight: 500;");
    m_countLabel = new QLabel("0 items", topBar);
    m_countLabel->setStyleSheet("font-size: 12px; color: #888880;");
    topLay->addWidget(title);
    topLay->addWidget(m_countLabel);
    topLay->addStretch();
    m_refreshBtn = new QPushButton("Refresh", topBar);
    m_refreshBtn->setFixedHeight(30);
    topLay->addWidget(m_refreshBtn);
    lay->addWidget(topBar);
    auto* actionBar = new QWidget(this);
    actionBar->setStyleSheet("background: #F5F5F0; border-bottom: 1px solid #E5E5E0;");
    auto* actLay = new QHBoxLayout(actionBar);
    actLay->setContentsMargins(24, 8, 24, 8);
    actLay->setSpacing(8);

    auto* infoLbl = new QLabel(
        "Quarantined files are encrypted and cannot harm your system.", actionBar);
    infoLbl->setStyleSheet("font-size: 11px; color: #888880;");
    actLay->addWidget(infoLbl, 1);

    m_restoreBtn = new QPushButton("Restore selected", actionBar);
    m_deleteBtn  = new QPushButton("Delete permanently", actionBar);
    m_deleteBtn->setObjectName("dangerBtn");
    m_restoreBtn->setFixedHeight(30);
    m_deleteBtn->setFixedHeight(30);
    actLay->addWidget(m_restoreBtn);
    actLay->addWidget(m_deleteBtn);
    lay->addWidget(actionBar);
    m_table = new QTableWidget(0, 5, this);
    m_table->setHorizontalHeaderLabels({"Threat name", "Original path", "Level", "Size", "Quarantined"});
    m_table->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    m_table->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    m_table->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    m_table->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
    m_table->horizontalHeader()->setSectionResizeMode(4, QHeaderView::ResizeToContents);
    m_table->verticalHeader()->hide();
    m_table->setShowGrid(false);
    m_table->setAlternatingRowColors(true);
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    
    lay->addWidget(m_table, 1);
    connect(m_refreshBtn, &QPushButton::clicked, this, &QuarantinePage::refreshRequested);

    connect(m_restoreBtn, &QPushButton::clicked, this, [this]{
        const auto sel = m_table->selectedItems();
        if (sel.isEmpty()) return;
        const int row = m_table->row(sel.first());
        if (row < 0 || row >= m_entries.size()) return;
        const QString& id = m_entries[row].id;
        const QString dest = QFileDialog::getExistingDirectory(this, "Restore to...");
        emit restoreRequested(id, dest);
    });

    connect(m_deleteBtn, &QPushButton::clicked, this, [this]{
        const auto sel = m_table->selectedItems();
        if (sel.isEmpty()) return;
        const int row = m_table->row(sel.first());
        if (row < 0 || row >= m_entries.size()) return;

        const auto btn = QMessageBox::warning(
            this, "Delete permanently",
            QString("Permanently delete %1?\nThis cannot be undone.")
                .arg(m_entries[row].threatName),
            QMessageBox::Yes | QMessageBox::Cancel
        );
        if (btn == QMessageBox::Yes)
            emit deleteRequested(m_entries[row].id);
    });
}

void QuarantinePage::onListReceived(QList<QuarantineEntry> entries) {
    m_entries = entries;
    m_table->setRowCount(0);

    for (const auto& e : entries) {
        const int row = m_table->rowCount();
        m_table->insertRow(row);
        m_table->setItem(row, 0, new QTableWidgetItem(e.threatName));
        m_table->setItem(row, 1, new QTableWidgetItem(e.originalPath));

        auto* lvl = new QTableWidgetItem(e.threatLevel);
        lvl->setForeground(QColor(e.threatLevel == "Critical" ? "#7E1010" :
                                   e.threatLevel == "Malicious" ? "#A32D2D" : "#BA7517"));
        m_table->setItem(row, 2, lvl);

        const QString sizeStr = e.fileSize > 1024*1024
            ? QString("%1 MB").arg(e.fileSize / (1024*1024))
            : QString("%1 KB").arg(e.fileSize / 1024);
        m_table->setItem(row, 3, new QTableWidgetItem(sizeStr));
        m_table->setItem(row, 4, new QTableWidgetItem(
            e.quarantinedAt.toString("yyyy-MM-dd hh:mm")));
    }

    m_countLabel->setText(QString("%1 item%2").arg(entries.size()).arg(entries.size() == 1 ? "" : "s"));
}
