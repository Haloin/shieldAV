
#pragma once
#include <QWidget>
#include <QVBoxLayout>
#include <QPushButton>
#include <QLabel>
#include <QMap>

class SidebarButton : public QWidget {
    Q_OBJECT
public:
    SidebarButton(const QString& icon, const QString& label, int index, QWidget* parent = nullptr);
    void setActive(bool active);
    void setBadge(int count);
    int index() const { return m_index; }

signals:
    void clicked(int index);

protected:
    void mousePressEvent(QMouseEvent*) override;
    void enterEvent(QEnterEvent*) override;
    void leaveEvent(QEvent*) override;
    void paintEvent(QPaintEvent*) override;

private:
    int     m_index;
    bool    m_active = false;
    bool    m_hover  = false;
    int     m_badge  = 0;
    QString m_icon;
    QString m_label;
};

class Sidebar : public QWidget {
    Q_OBJECT
public:
    explicit Sidebar(QWidget* parent = nullptr);
    void setBadgeCount(int pageIndex, int count);
    int  badgeCount(int pageIndex) const;

signals:
    void pageSelected(int index);

private slots:
    void onButtonClicked(int index);

private:
    QList<SidebarButton*> m_buttons;
    QMap<int,int>         m_badges;
    int                   m_activeIndex = 0;
};
