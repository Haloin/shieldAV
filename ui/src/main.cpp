
#include <QApplication>
#include <QIcon>
#include <QMessageBox>
#include "mainwindow.h"
#include "trayicon.h"

int main(int argc, char* argv[]) {
    QApplication::setQuitOnLastWindowClosed(false);

    QApplication app(argc, argv);
    app.setApplicationName("ShieldAV");
    app.setApplicationVersion("0.1.0");
    app.setOrganizationName("ShieldAV");
    app.setWindowIcon(QIcon(":/resources/icon.ico"));

    if (!QSystemTrayIcon::isSystemTrayAvailable()) {
        QMessageBox::critical(nullptr, "ShieldAV",
            "System tray is not available on this desktop.");
        return 1;
    }

    MainWindow w;
    w.setWindowIcon(QIcon(":/resources/icon.ico"));

    TrayIcon tray;
    tray.setIcon(QIcon(":/resources/icon.ico"));
    tray.show();
    QObject::connect(&tray, &TrayIcon::openRequested, [&w]{
        w.showNormal(); w.activateWindow(); w.raise();
    });
    QObject::connect(&tray, &TrayIcon::exitRequested, &app, &QApplication::quit);
    QObject::connect(&tray, &TrayIcon::quickScanRequested, &w, &MainWindow::quickScanFromTray);
    QObject::connect(&tray, &TrayIcon::fullScanRequested,  &w, &MainWindow::fullScanFromTray);
    QObject::connect(&w, &MainWindow::minimizedToTray,     [&w]{ w.hide(); });
    QObject::connect(&w, &MainWindow::scanningStateChanged, &tray, &TrayIcon::setScanning);
    QObject::connect(&w, &MainWindow::protectionStateChanged,&tray,&TrayIcon::setProtected);
    QObject::connect(&w, &MainWindow::threatAlertSignal,   &tray, &TrayIcon::showThreatAlert);

    const bool startMin = QApplication::arguments().contains("--minimised");
    if (!startMin) w.show();

    return app.exec();
}
