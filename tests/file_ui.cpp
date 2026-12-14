#include "../host/files.hpp"
#include "../host/editor.hpp"
#include "../host/editor_stream.hpp"
#include <iostream>

namespace {
void check(bool ok,const char* message) {
    if(!ok) throw std::runtime_error(message);
}

void bookmarks() {
    Files files;
    files.setEndpoint("device-A:certificate-A");
    files.openDirectory("/example");
    const auto listing=files.request();
    check(listing["path"]=="/example","directory request");
    const auto data=QJsonObject{{"entries",QJsonArray{QJsonObject{{"name","note"},{"type","file"},{"size",6}}}}};
    files.showPage({{"status","success"},{"data",data}});
    auto bookmark=files.findChild<QPushButton*>("bookmarkRemoteDirectory");
    auto favorites=files.findChild<QToolButton*>("remoteFavorites");
    auto entries=files.findChild<QTreeWidget*>("fileEntries");
    check(entries && entries->topLevelItemCount()==1 && !entries->topLevelItem(0)->icon(0).isNull(),"file icon");
    check(bookmark && bookmark->isEnabled() && favorites,"bookmark controls");
    QTemporaryFile source;
    check(source.open(),"local file");
    source.close();
    int uploads=0;
    files.startUpload=[&](QString local,QString remote){
        check(local==source.fileName() && remote=="/example/"+QFileInfo(local).fileName(),"upload path");
        ++uploads;
    };
    QMimeData mime;
    mime.setUrls({QUrl::fromLocalFile(source.fileName())});
    for(const bool confirm:{false,true}) {
        auto viewport=entries->viewport();
        QDragEnterEvent enter(QPoint(2,2),Qt::CopyAction,&mime,Qt::LeftButton,Qt::NoModifier);
        QApplication::sendEvent(viewport,&enter);
        check(enter.isAccepted(),"valid local file drag");
        bool cancelDefault=false;
        QTimer::singleShot(0,[&]{
            auto prompt=qobject_cast<QMessageBox*>(QApplication::activeModalWidget());
            if(!prompt) return;
            cancelDefault=prompt->defaultButton()==prompt->button(QMessageBox::Cancel);
            prompt->button(confirm?QMessageBox::Yes:QMessageBox::Cancel)->click();
        });
        QDropEvent drop(QPointF(2,2),Qt::CopyAction,&mime,Qt::LeftButton,Qt::NoModifier);
        QApplication::sendEvent(viewport,&drop);
        check(cancelDefault && uploads==int(confirm),"drop requires explicit confirmation");
    }
    bookmark->click();
    check(favorites->menu()->actions().size()==1,"bookmark added");
    files.reset();
    files.setEndpoint("device-A:certificate-B");
    check(favorites->menu()->actions().isEmpty(),"certificate identity isolates bookmarks");
    files.setEndpoint("device-A:certificate-A");
    check(favorites->menu()->actions().size()==1,"persistent bookmark");
    favorites->menu()->actions().first()->trigger();
    check(files.request()["path"]=="/example","restore bookmarked path");
    files.showPage({{"status","success"},{"data",data}});
    bookmark->click();
    check(favorites->menu()->actions().isEmpty(),"remove bookmark");
}

void streamValidation() {
    auto fails=[](auto f) {
        try { f(); } catch(const std::runtime_error&) { return true; }
        return false;
    };
    EditorStream stream;
    stream.configure(true,true,{"/dev/fixture"});
    const QJsonObject open{{"operation","READ_TEXT"},{"path","/note"},{"editor_request_id","local"}};
    auto body=stream.begin(open);
    check(body["operation"]=="OPEN_TEXT" && body["content_stream"]==true && !body.contains("editor_request_id"),"stream header");
    studio::Header h;
    h.stream=5;
    h.flags=studio::Fin;
    h.sequence=1;
    check(fails([&]{stream.receive(h,"abc");}),"sequence gap accepted");
    h.sequence=0;
    stream.receive(h,QByteArray::fromHex("efbbbf610d0a"));
    check(fails([&]{stream.receive(h,"again");}),"repeated FIN accepted");
    QJsonObject reply{{"status","success"},{"data",QJsonObject{{"stream_id",5},{"content_bytes",6}}}};
    stream.finish(reply);
    check(reply["data"].toObject()["text"].toString().startsWith(QChar(0xfeff)),"lost UTF-8 BOM");
    const auto empty=stream.begin({{"operation","SAVE_TEXT"},{"text",""}});
    check(!empty.contains("text") && empty["content_bytes"]==0,"save payload in JSON");
    h.stream=0;
    h.flags=studio::More;
    int frames=0;
    const auto grant=QJsonObject{{"status","success"},{"data",QJsonObject{{"stream_id",5},{"ready",true},{"window_bytes",393216}}}};
    auto send=[&](auto chunk,const QByteArray& data){
        check(chunk.stream==5 && chunk.flags==studio::Fin && data.isEmpty(),"empty stream FIN");
        ++frames;
    };
    stream.ready(h,grant,send);
    check(frames==1 && fails([&]{stream.ready(h,grant,send);}),"save grant replayed");
    stream.finish(reply);
    body=stream.begin({{"operation","SAVE_HEX"},{"path","/normal"},{"hex","aabb"}});
    check(body["content_stream"]==true && body["content_bytes"]==2 && !body.contains("hex"),"binary HEX");
    QJsonObject conflict{{"status","error"},{"code",0x3003}};
    stream.finish(conflict);
    check(!stream.active(),"preflight failure left stream active");
    body=stream.begin({{"operation","SAVE_HEX"},{"path","/dev/fixture"},{"hex","00"},{"danger_mode",true}});
    check(!body.contains("content_stream") && body["danger_mode"]==true,"block path policy changed");
    stream.configure(false);
    check(stream.begin(open)["operation"]=="READ_TEXT" && !stream.active(),"legacy compatibility");
}

void textEditing() {
    const auto raw=QString(QChar(0xfeff))+"line1\r\nline2\rline3\n";
    const RemoteTextFormat decoded(raw);
    check(decoded.serialize(decoded.normalized)==raw,"mixed-EOL identity");
    check(decoded.serialize("line1\nnew\nline2\nline3\n")==QString(QChar(0xfeff))+"line1\r\nnew\r\nline2\rline3\n",
          "line insertion preserves outer terminators");
    check(RemoteTextFormat("a\rb\r").serialize("a!\nb\n")=="a!\rb\r","classic CR");
    check(RemoteTextFormat("first").serialize("first\n")=="first\n","no prior delimiter");

    TextEditor editor;
    editor.setSupported(true);
    editor.openPath("/example/note");
    editor.showReply(editor.takeRequest(),{{"status","success"},{"data",QJsonObject{{"text",raw},{"version","before"}}}});
    auto text=editor.findChild<QPlainTextEdit*>("remoteEditorText");
    auto save=editor.findChild<QPushButton*>("saveRemoteText");
    auto compare=editor.findChild<QPushButton*>("compareRemoteText");
    check(text && save && compare && text->toPlainText()==decoded.normalized,"editor content");
    text->moveCursor(QTextCursor::Start);
    text->insertPlainText("!");
    save->click();
    auto request=editor.takeRequest();
    check(request["version"]=="before" && request["text"]==QString(QChar(0xfeff))+"!line1\r\nline2\rline3\n",
          "round-trip encoded save");
    editor.showReply(request,{{"status","error"},{"code",int(studio::ErrorCode::VersionConflict)}});
    check(!save->isEnabled() && editor.dirty(),"preserve dirty text on conflict");
    compare->click();
    editor.showReply(editor.takeRequest(),{{"status","success"},{"data",QJsonObject{{"text",raw},{"version","after"}}}});
    auto summary=editor.findChild<QLabel*>("comparisonSummary");
    check(summary && summary->text().contains("第 1 行") && !save->isEnabled(),"compare never adopts automatically");
    editor.disconnectSession();
    check(!save->isEnabled() && editor.dirty(),"disconnect keeps local draft");
}
}

int main(int argc,char** argv) try {
    QApplication app(argc,argv);
    QTemporaryDir folder;
    check(folder.isValid(),"temporary settings");
    QCoreApplication::setOrganizationName("StudioFixture");
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat,QSettings::UserScope,folder.path());
    bookmarks();
    streamValidation();
    textEditing();
    std::cout<<"file browser, text round trip and conflict display passed\n";
    return 0;
} catch(const std::exception& error) {
    std::cerr<<error.what()<<'\n';
    return 1;
}
