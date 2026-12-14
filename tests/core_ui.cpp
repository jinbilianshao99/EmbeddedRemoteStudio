// Synthetic Debug page records only. No access to kernel configuration or dumps.
#include "../host/debug.hpp"
#include <stdexcept>

#define CHECK(condition) do { if(!(condition)) throw std::runtime_error(#condition); } while(false)

int main(int argc,char** argv) {
    QApplication app(argc,argv);
    app.setAttribute(Qt::AA_DontUseNativeDialogs);
    const auto original=QDir::currentPath();
    QTemporaryDir scratch;
    CHECK(scratch.isValid() && QDir::setCurrent(scratch.path()));
    QSettings::setPath(QSettings::NativeFormat,QSettings::UserScope,scratch.path());
    DebugCenter page;
    auto summary=page.findChild<QLabel*>("coreDumpSummary");
    auto list=page.findChild<QTreeWidget*>("coreDumpEntries");
    auto download=page.findChild<QPushButton*>("downloadCoreDump");
    CHECK(summary && list && download);
    page.setSupported(true);
    for(const auto owner:{"systemd-coredump","apport"}) {
        QJsonObject info{{"core_mode","pipe"},{"pipe_owner",owner},{"cores",QJsonArray{}}};
        page.showReply("CORE_LIST",{{"status","success"},{"data",info}});
        CHECK(summary->textFormat()==Qt::PlainText && summary->text().contains(owner));
        CHECK(summary->text().contains("交给") && !summary->text().contains("没有"));
        CHECK(!list->topLevelItemCount() && !download->isEnabled());
    }

    const auto select=[&] {
        QJsonObject row{{"path","/fixture/core.sample"},{"name","core.sample"},{"size",4096}};
        QJsonObject data{{"core_mode","file"},{"cores",QJsonArray{row}}};
        page.showReply("CORE_LIST",{{"status","success"},{"data",data}});
        CHECK(list->topLevelItemCount()==1);
        list->setCurrentItem(list->topLevelItem(0));
    };
    select();
    CHECK(!download->isEnabled());
    const QJsonObject allowed{{"coredump",true},{"max_core_download_bytes",4096}};
    // Debug support on an older peer is not authorization to use DOWNLOAD.
    for(const auto& missing:QList<QJsonObject>{
         {},{{"max_core_download_bytes",4096}},{{"coredump",true}},
         {{"coredump",false},{"max_core_download_bytes",4096}},
         {{"coredump",true},{"max_core_download_bytes","4096"}},
         {{"coredump",true},{"max_core_download_bytes",0}},
         {{"coredump",true},{"max_core_download_bytes",4095}},
         {{"coredump",true},{"max_core_download_bytes",(qint64(1)<<40)+1}}}) {
        page.configureCoreDownload(allowed);
        CHECK(page.coreDownloadLimit()==4096 && download->isEnabled());
        page.configureCoreDownload(missing);
        CHECK(!download->isEnabled() && !download->toolTip().isEmpty());
    }
    page.configureCoreDownload(allowed);
    page.reset();
    CHECK(!page.coreDownloadLimit() && !download->isEnabled());
    page.setSupported(true);
    select();
    CHECK(!page.coreDownloadLimit() && !download->isEnabled());
    page.configureCoreDownload(allowed);
    CHECK(download->isEnabled());
    // Even the same path and advertised limit on a replacement session do
    // not authorize the save dialog opened on the previous one.
    const auto target=scratch.filePath("destination");
    int started=0;
    page.startDownload=[&](const QString& source,const QString& path) {
        if(source=="/fixture/core.sample" && path==target) ++started;
    };
    for(bool reconnect:{true,false}) {
        bool dialogSeen=false;
        QTimer::singleShot(0,&page,[&] {
            auto dialog=qobject_cast<QFileDialog*>(QApplication::activeModalWidget());
            if(!dialog) return;
            dialogSeen=true;
            if(reconnect) {
                page.reset();
                page.setSupported(true);
                page.configureCoreDownload(allowed);
                select();
            }
            dialog->selectFile(target);
            QMetaObject::invokeMethod(dialog,"accept");
        });
        download->click();
        CHECK(dialogSeen && started==(reconnect?0:1));
        CHECK(!QFileInfo::exists(target));
    }
    page.setSupported(false);
    CHECK(!page.coreDownloadLimit() && !download->isEnabled());
    CHECK(QDir::setCurrent(original));
    qInfo()<<"Core collector pipe summary, negotiated limits and stale save dialog guard passed";
}
