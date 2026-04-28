
#include "settingspage.h"
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QCheckBox>
#include <QSpinBox>
#include <QGroupBox>
#include <QPushButton>
#include <QLineEdit>
#include <QFormLayout>

SettingsPage::SettingsPage(QWidget* parent) : QWidget(parent) {
    auto* outer = new QVBoxLayout(this);
    outer->setContentsMargins(0, 0, 0, 0);
    auto* topBar = new QWidget(this);
    topBar->setFixedHeight(52);
    topBar->setStyleSheet("border-bottom: 1px solid #E5E5E0; background: #FAFAF8;");
    auto* topLay = new QHBoxLayout(topBar);
    topLay->setContentsMargins(24, 0, 24, 0);
    auto* title = new QLabel("Settings", topBar);
    title->setStyleSheet("font-size: 18px; font-weight: 500;");
    topLay->addWidget(title);
    outer->addWidget(topBar);

    auto* content = new QWidget(this);
    auto* cLay = new QVBoxLayout(content);
    cLay->setContentsMargins(24, 20, 24, 20);
    cLay->setSpacing(20);
    auto* scanGroup = new QGroupBox("Scanning", content);
    scanGroup->setStyleSheet(
        "QGroupBox { font-size: 13px; font-weight: 500; border: 1px solid #E5E5E0; "
        "border-radius: 8px; margin-top: 8px; padding-top: 8px; }"
        "QGroupBox::title { subcontrol-origin: margin; left: 12px; padding: 0 4px; }");
    auto* scanForm = new QFormLayout(scanGroup);
    scanForm->setContentsMargins(16, 12, 16, 12);
    scanForm->setSpacing(12);

    auto* scanArchives = new QCheckBox("Scan inside archives (ZIP, RAR)", scanGroup);
    auto* followLinks  = new QCheckBox("Follow symbolic links",           scanGroup);
    auto* maxSize      = new QSpinBox(scanGroup);
    maxSize->setRange(1, 2048);
    maxSize->setValue(256);
    maxSize->setSuffix(" MB");
    maxSize->setFixedWidth(100);
    auto* threads = new QSpinBox(scanGroup);
    threads->setRange(1, 32);
    threads->setValue(4);
    threads->setFixedWidth(60);

    scanForm->addRow("Scan archives:",         scanArchives);
    scanForm->addRow("Follow symlinks:",        followLinks);
    scanForm->addRow("Max file size:",          maxSize);
    scanForm->addRow("Scan threads:",           threads);
    cLay->addWidget(scanGroup);
    auto* heurGroup = new QGroupBox("Heuristic sensitivity", content);
    heurGroup->setStyleSheet(scanGroup->styleSheet());
    auto* heurForm = new QFormLayout(heurGroup);
    heurForm->setContentsMargins(16, 12, 16, 12);
    heurForm->setSpacing(12);

    auto* susThresh = new QSpinBox(heurGroup);
    susThresh->setRange(20, 80);
    susThresh->setValue(45);
    susThresh->setSuffix("%");
    susThresh->setFixedWidth(70);

    auto* malThresh = new QSpinBox(heurGroup);
    malThresh->setRange(50, 99);
    malThresh->setValue(75);
    malThresh->setSuffix("%");
    malThresh->setFixedWidth(70);

    heurForm->addRow("Suspicious threshold:", susThresh);
    heurForm->addRow("Malicious threshold:",  malThresh);
    cLay->addWidget(heurGroup);
    auto* updGroup = new QGroupBox("Definition updates", content);
    updGroup->setStyleSheet(scanGroup->styleSheet());
    auto* updForm = new QFormLayout(updGroup);
    updForm->setContentsMargins(16, 12, 16, 12);
    updForm->setSpacing(12);

    auto* updateUrl = new QLineEdit("https://updates.shieldav.io/v1", updGroup);
    auto* autoUpdate = new QCheckBox("Auto-update definitions", updGroup);
    autoUpdate->setChecked(true);
    auto* checkInterval = new QSpinBox(updGroup);
    checkInterval->setRange(1, 24);
    checkInterval->setValue(4);
    checkInterval->setSuffix(" hours");
    checkInterval->setFixedWidth(100);

    updForm->addRow("Update URL:",      updateUrl);
    updForm->addRow("Auto-update:",     autoUpdate);
    updForm->addRow("Check interval:",  checkInterval);
    cLay->addWidget(updGroup);
    auto* saveRow = new QHBoxLayout();
    saveRow->addStretch();
    auto* saveBtn = new QPushButton("Save settings", content);
    saveBtn->setObjectName("primaryBtn");
    saveBtn->setFixedHeight(34);
    saveBtn->setFixedWidth(140);
    saveRow->addWidget(saveBtn);
    cLay->addLayout(saveRow);
    cLay->addStretch();

    outer->addWidget(content, 1);
}
