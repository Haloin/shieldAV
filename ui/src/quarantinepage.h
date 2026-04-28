
#pragma once
#include <QWidget>
#include <QTableWidget>
#include <QPushButton>
#include <QLabel>
#include "types.h"

class QuarantinePage : public QWidget {
    Q_OBJECT
public:
    explicit QuarantinePage(QWidget* parent = nullptr);
public slots:
    void onListReceived(QList<QuarantineEntry> entries);
signals:
    void refreshRequested();
    void restoreRequested(QString id, QString dest);
    void deleteRequested(QString id);
private:
    void setupUi();
    QTableWidget* m_table;
    QLabel*       m_countLabel;
    QPushButton*  m_restoreBtn;
    QPushButton*  m_deleteBtn;
    QPushButton*  m_refreshBtn;
    QList<QuarantineEntry> m_entries;
};
