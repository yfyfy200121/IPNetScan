#include <QApplication>
#include <QIcon>

#include "ui/MainWindow.h"

int main(int argc, char *argv[])
{
    QApplication app(argc, argv);
    QApplication::setOrganizationName(QStringLiteral("IPNetScan"));
    QApplication::setApplicationName(QStringLiteral("IPNetScan"));
    QApplication::setApplicationVersion(QStringLiteral("1.0.0"));
    QApplication::setWindowIcon(QIcon());

    MainWindow w;
    w.show();
    return app.exec();
}
