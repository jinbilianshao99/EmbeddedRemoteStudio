// Host controls only; no socket or device interaction.
#include "../host/editor.hpp"
#include "../host/files.hpp"
#include "../host/hex_editor.hpp"
#include <iostream>

namespace {
void check(bool ok,const char* why){if(!ok) throw std::runtime_error(why);}
QJsonObject success(QJsonObject body){return {{"status","success"},{"data",body}};}
void textPages() {
    TextEditor editor;
    editor.setSupported(true);
    editor.openPath("/fixture/text");
    auto initial=editor.takeRequest();
    check(initial["operation"]=="READ_TEXT" && initial["max_bytes"].toInt()>0,"Bounded first page");
    auto first=success({{"version","a"},{"text","a\r\n"},{"offset",0},{"page_bytes",3},{"size",6},
                        {"encoding","ASCII"},{"backup_before_save",true}});
    editor.showReply(initial,first);
    auto before=editor.findChild<QPushButton*>("previousTextPage");
    auto after=editor.findChild<QPushButton*>("nextTextPage");
    auto content=editor.findChild<QPlainTextEdit*>("remoteEditorText");
    auto save=editor.findChild<QPushButton*>("saveRemoteText");
    check(before && after && save && content && !before->isEnabled() && after->isEnabled(),"Page controls");
    after->click();
    auto second=editor.takeRequest();
    check(second["offset"]==3 && second["expected_version"]=="a","Next page carries version");
    editor.showReply(second,success({{"version","a"},{"text","b\r\n"},{"offset",3},{"page_bytes",3},{"size",6}}));
    check(before->isEnabled() && !after->isEnabled(),"Last text page");
    content->moveCursor(QTextCursor::Start);
    content->insertPlainText("c");
    check(!before->isEnabled() && save->isEnabled(),"Unsaved edits protected");
    save->click();
    auto write=editor.takeRequest();
    check(write["operation"]=="SAVE_TEXT" && write["page_bytes"]==3 && write["offset"]==3 &&
          write["version"]=="a" && write["text"]=="cb\r\n","Range edit and EOL");
    editor.showReply(write,success({{"version","b"},{"offset",3},{"page_bytes",4},{"size",7},{"backup","backup/fixture"}}));
    before->click();
    auto previous=editor.takeRequest();
    check(previous["offset"]==0 && previous["expected_version"]=="b","Previous page uses saved version");
    editor.showReply(previous,success({{"version","b"},{"text","a\r\n"},{"offset",0},{"page_bytes",3},{"size",7}}));
    after->click();
    editor.showReply(editor.takeRequest(),{{"status","error"},{"code",int(studio::ErrorCode::VersionConflict)}});
    check(!save->isEnabled() && content->toPlainText()=="a\n","Page conflict preserves visible text");
}
void browser() {
    Files files;
    files.setFileOps(true);
    files.openDirectory("/fixture");
    files.request();
    files.showPage(success({{"entries",QJsonArray()}}));
    auto hidden=files.findChild<QCheckBox*>("remoteShowHidden");
    auto sort=files.findChild<QCheckBox*>("remoteSortNames");
    auto pattern=files.findChild<QLineEdit*>("remoteNamePattern");
    auto lookup=files.findChild<QPushButton*>("searchRemoteNames");
    check(hidden && sort && pattern && lookup,"File filters");
    hidden->setChecked(false);
    sort->setChecked(true);
    const auto filtered=files.request();
    check(!filtered["show_hidden"].toBool() && filtered["sort"]=="name","Filter request");
    files.showPage(success({{"entries",QJsonArray()}}));
    pattern->setText("*.log");
    lookup->click();
    const auto names=files.request();
    check(names["operation"]=="SEARCH_NAME" && names["root"]=="/fixture" && names["limit"]==500,"Bounded name search");
    files.showPage(success({{"matches",QJsonArray{QJsonObject{{"path","/fixture/log/a.log"},{"type","file"}}}}}));
    auto list=files.findChild<QListWidget*>("remoteNameResults");
    check(list && list->count()==1 && list->item(0)->data(Qt::UserRole)=="/fixture/log","Search results");
    files.reset();
}
void hexPages() {
    HexEditor editor;
    editor.setSupported(true);
    const auto name=QString("/fixture/blob");
    auto next=editor.findChild<QPushButton*>("nextHexWindow");
    auto before=editor.findChild<QPushButton*>("previousHexWindow");
    auto preview=editor.findChild<QTableView*>("hexWindow");
    auto edit=editor.findChild<QPlainTextEdit*>("hexPageText");
    auto save=editor.findChild<QPushButton*>("saveHexPage");
    auto undo=editor.findChild<QPushButton*>("undoHexWrite");
    check(next && before && preview && edit && save && undo,"HEX widgets");
    const int chunk=64*1024;
    auto deliver=[&](int offset,QString version,QString bytes) {
        auto read=editor.takeRequest();
        check(read["operation"]=="READ_HEX" && read["path"]==name && read["offset"]==offset &&
              read["length"]==chunk,"64 KiB subrequest");
        if(offset && offset<4*chunk) check(read["expected_version"]=="a","Pin version across window");
        editor.showReply(read,success({{"version",version},{"editable",true},{"range_io",true},{"offset",offset},
                           {"size",4*chunk+3},{"hex",bytes}}));
    };
    editor.openPath(name);
    for(int i=0;i<4;++i) deliver(i*chunk,"a",QString(chunk*2,QChar('0'+i)));
    check(!editor.pending() && next->isEnabled() && !before->isEnabled() && preview->model()->rowCount()==16384,
          "Virtual 256 KiB window");
    const auto row=preview->model()->index(4096,1);
    check(row.data().toString().startsWith("11 11"),"Virtual cell rendering");
    preview->doubleClicked(row);
    check(edit->toPlainText().startsWith("11 11") && !editor.dirty(),"Switch editable region");
    next->click();
    deliver(4*chunk,"a","00ff42");
    check(!next->isEnabled() && before->isEnabled() && edit->toPlainText()=="00 FF 42","HEX final fragment");
    edit->setPlainText("AC 01 42");
    save->click();
    auto write=editor.takeRequest();
    check(write["operation"]=="SAVE_HEX" && write["offset"]==4*chunk && write["length"]==3 &&
          write["version"]=="a" && write["hex"]=="ac0142","Save exact range");
    editor.showReply(write,success({{"version","b"},{"size",4*chunk+3},{"verified",true},{"backup","fixture"}}));
    deliver(4*chunk,"b","ac0142");
    check(undo->isEnabled() && !editor.dirty(),"Undo bound to verified new version");
    bool cancelDefault=false;
    QTimer::singleShot(0,&editor,[&]{
        auto prompt=qobject_cast<QMessageBox*>(QApplication::activeModalWidget());
        if(!prompt) return;
        cancelDefault=prompt->defaultButton()==prompt->button(QMessageBox::Cancel);
        prompt->button(QMessageBox::Yes)->click();
    });
    undo->click();
    auto revert=editor.takeRequest();
    check(cancelDefault && revert["hex"]=="00ff42" && revert["version"]=="b" && revert["length"]==3,
          "Confirmed rollback request");
    editor.disconnectSession();
    check(!editor.pending() && !undo->isEnabled(),"No stale undo after disconnect");
}
}
int main(int argc,char** argv) try {
    QApplication app(argc,argv);
    textPages();
    browser();
    hexPages();
    std::cout<<"Directory controls, text paging, HEX window and confirmed undo passed\n";
    return 0;
} catch(const std::exception& error) {
    std::cerr<<error.what()<<'\n';
    return 1;
}
