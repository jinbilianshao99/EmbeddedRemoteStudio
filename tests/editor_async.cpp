// Exercise the actual editor controls over a delayed, entirely in-memory RPC.
#include "../host/editor.hpp"
#include <iostream>

namespace {
void check(bool ok,const char* why) { if(!ok) throw std::runtime_error(why); }
QJsonObject success(QJsonObject body) { return {{"status","success"},{"data",body}}; }
}

int main(int argc,char** argv) try {
    QApplication app(argc,argv);
    TextEditor editor;
    editor.show();
    auto field=editor.findChild<QPlainTextEdit*>("remoteEditorText");
    auto save=editor.findChild<QPushButton*>("saveRemoteText");
    auto cancel=editor.findChild<QPushButton*>("cancelQueuedSave");
    auto bar=editor.findChild<QProgressBar*>("textSaveProgress");
    auto status=editor.findChild<QLabel*>("textEditorStatus");
    check(field && save && cancel && bar && status && !editor.pending(),"controls");
    const QString path="/fixture/document";
    const qint64 total=64*1024*1024;
    const QJsonObject page{{"version","v1"},{"text","a\r\n"},{"size",total},{"offset",0},{"page_bytes",3}};
    editor.setSupported(true);
    editor.openPath(path);
    auto stale=editor.takeRequest();
    editor.disconnectSession();
    editor.setSupported(true);
    editor.openPath(path);
    auto fresh=editor.takeRequest();
    check(!fresh["editor_request_id"].toString().isEmpty() && fresh!=stale,"request identity");
    editor.showReply(stale,success(page));
    check(field->toPlainText().isEmpty() && field->isReadOnly(),"ignore old-session reply");
    editor.showReply(fresh,success(page));
    check(field->toPlainText()=="a\n" && !field->isReadOnly(),"open");
    field->insertPlainText("!");
    save->click();
    check(editor.saveInProgress() && bar->isVisible() && cancel->isVisible() && field->isReadOnly(),"queued");
    cancel->click();
    check(!editor.pending() && editor.dirty() && save->isEnabled() && !bar->isVisible(),"withdraw queued save");
    save->click();
    auto sent=editor.takeRequest();
    check(sent["text"]=="!a\r\n" && sent["expected_version"]=="v1" && sent["page_bytes"]==3,"bounded page save");
    check(editor.takeRequest().isEmpty() && editor.saveInProgress() && !cancel->isVisible(),"no duplicate or false cancel");
    bool tick=false;
    QTimer::singleShot(0,&editor,[&]{tick=true;});
    app.processEvents();
    check(tick && field->isReadOnly() && bar->isVisible(),"UI remains responsive");
    editor.showReply(sent,{{"status","error"},{"error","storage full"}});
    check(editor.dirty() && status->text()=="storage full" && save->isEnabled(),"preserve rejected draft");
    save->click();
    const auto retry=editor.takeRequest();
    const auto receipt=success({{"version","v2"},{"new_version","v2"},{"size",total+1},{"page_bytes",4},{"offset",0}});
    editor.showReply(sent,receipt);
    check(editor.saveInProgress() && editor.dirty(),"late receipt cannot acknowledge retry");
    editor.showReply(retry,receipt);
    check(!editor.saveInProgress() && !editor.dirty() && !bar->isVisible(),"confirmed receipt");
    field->insertPlainText("?");
    save->click();
    auto unconfirmed=editor.takeRequest();
    check(unconfirmed["version"]=="v2","new save uses acknowledged version");
    editor.disconnectSession();
    editor.setSupported(true);
    editor.showReply(unconfirmed,receipt);
    check(editor.dirty() && !editor.pending() && !save->isEnabled() && status->text().contains("未确认"),
          "no automatic replay or late acknowledgement");
    TextEditor invalid;
    invalid.setSupported(true);
    invalid.openPath(path);
    invalid.showReply(invalid.takeRequest(),success(page));
    auto draft=invalid.findChild<QPlainTextEdit*>("remoteEditorText");
    draft->insertPlainText("z");
    auto submit=invalid.findChild<QPushButton*>("saveRemoteText");
    submit->click();
    invalid.showReply(invalid.takeRequest(),success({{"version","v2"},{"offset",1},{"page_bytes",4},{"size",total+1}}));
    check(invalid.dirty() && draft->toPlainText()=="za\n" && !submit->isEnabled(),"wrong offset preserves dirty draft");
    std::cout<<"editor asynchronous UI: PASS\n";
    return 0;
} catch(const std::exception& e) {
    std::cerr<<e.what()<<'\n';
    return 1;
}
