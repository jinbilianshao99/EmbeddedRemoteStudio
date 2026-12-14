#include "workspace.hpp"

int main(int argc,char** argv) {
    QApplication app(argc,argv);
    QCoreApplication::setApplicationName("HostStudio");
    const bool verify=app.arguments().contains("--self-test");
    if(verify && (!QSslSocket::supportsSsl() || !QSqlDatabase::isDriverAvailable("QSQLITE"))) {
        qCritical()<<"Qt TLS or SQLite plugin unavailable";
        return 1;
    }
    Workspace window;
    window.show();
    if(verify) QTimer::singleShot(100,&app,[&]{
        const auto ok=window.isVisible() && window.saveWorkspace();
        if(ok) qInfo()<<"Host Studio startup, TLS and SQLite passed";
        app.exit(ok?0:1);
    });
    return app.exec();
}
