#include "../host/hex_editor.hpp"

int main(int argc,char** argv) {
    QApplication app(argc,argv);
    HexEditor editor;
    editor.setSupported(true);
    editor.openPath("/dev/fixture");
    const auto sent=editor.takeRequest();
    const QJsonObject data{{"block_device",true},{"sector_size",512},{"editable",true},
        {"offset",0},{"size",512},{"version","fixture-v1"},{"hex",QString(1024,'0')}};
    editor.showReply(sent,{{"status","success"},{"data",data}});
    editor.findChild<QPlainTextEdit*>("hexPageText")->setPlainText(QString(1024,'a'));
    auto save=editor.findChild<QPushButton*>("saveHexPage");
    for(int step=0;step<3;++step) {
        bool seen=false;
        if(!save->isEnabled()) return 1;
        QTimer::singleShot(0,&editor,[&]{
            auto prompt=qobject_cast<QMessageBox*>(QApplication::activeModalWidget());
            if(!prompt) return;
            seen=prompt->defaultButton()==prompt->button(QMessageBox::Cancel) &&
                 prompt->informativeText().contains("/dev/fixture");
            if(step==2) editor.disconnectSession();
            prompt->button(step==0?QMessageBox::Cancel:QMessageBox::Yes)->click();
        });
        save->click();
        if(!seen || editor.pending()!=(step==1)) return 2;
        if(step==1) {
            const auto write=editor.takeRequest();
            if(!write["danger_mode"].toBool() || write["version"]!="fixture-v1" ||
               write["operation"]!="SAVE_HEX" || write["path"]!="/dev/fixture") return 3;
            editor.showReply(write,{{"status","error"},{"error","fixture"}});
        }
    }
}
