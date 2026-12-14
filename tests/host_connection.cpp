#define STUDIO_HOST_TEST
#include "../host/workspace.hpp"

#include <functional>
#include <iostream>

namespace {
bool waitFor(const std::function<bool()>& ready,int milliseconds=5000) {
    // Wake the predicate every 5 ms as before, but let Qt handle socket, TLS
    // and UI events continuously between polls, just like QApplication::exec().
    // Sleeping on the GUI thread stalls an entire transfer window on each poll.
    if(ready()) return true;
    QEventLoop events;
    QTimer poll,deadline;
    deadline.setSingleShot(true);
    QObject::connect(&deadline,&QTimer::timeout,&events,&QEventLoop::quit);
    bool seen=false;
    QObject::connect(&poll,&QTimer::timeout,&events,[&] {
        if(ready()) {
            seen=true;
            events.quit();
        }
    });
    poll.start(5);
    deadline.start(milliseconds);
    events.exec();
    return seen || ready();
}

void acceptFileDialog(QWidget& host,const QString& path) {
    QTimer::singleShot(0,&host,[path]{
        auto dialog=qobject_cast<QFileDialog*>(QApplication::activeModalWidget());
        if(!dialog) return;
        dialog->selectFile(path);
        QMetaObject::invokeMethod(dialog,"accept");
    });
}
}

#include "host_owner_fixture.hpp"

int main(int argc, char** argv) {
    QApplication app(argc, argv);
    app.setAttribute(Qt::AA_DontUseNativeDialogs);
    if (argc != 3 && argc != 4 && argc != 6) return 1;
    const auto remoteRoot=qEnvironmentVariable("STUDIO_TEST_REMOTE_ROOT",QDir::currentPath());
    Monitor host;
    host.show();

    auto button = host.findChild<QPushButton*>("connectDevice");
    auto state = host.findChild<QLabel*>("connectionState");
    auto metrics = host.findChild<QTreeWidget*>("systemMetrics");
    auto token = host.findChild<QLineEdit*>("deviceToken");
    host.findChild<QSpinBox*>("controlPort")->setValue(QString::fromLocal8Bit(argv[1]).toInt());
    host.findChild<QSpinBox*>("dataPort")->setValue(QString::fromLocal8Bit(argv[2]).toInt());
    const bool isolated=argc==6 && QByteArray(argv[3])=="isolation";
    QFile credential(isolated?"a/credential":"credential");
    QFile certificate(argc==6?"test-ca.crt":"device.crt");
    if (!credential.open(QIODevice::ReadOnly) || !certificate.open(QIODevice::ReadOnly)) return 1;

    auto expect = [&](const char* step, const std::function<bool()>& ready, int milliseconds=5000) {
        if (waitFor(ready,milliseconds)) return true;
        std::cerr << step << ": " << state->text().toStdString() << '\n';
        return false;
    };
    const auto secret=QString::fromUtf8(credential.readAll()).trimmed();
    const auto pem=certificate.readAll();
    token->setText(secret);
    if(argc==4 && QByteArray(argv[3]).startsWith("test-task-owner-"))
        return verifyTaskOwner(host,QString::fromLatin1(argv[3]).mid(QStringLiteral("test-task-owner-").size()),pem);
    const bool legacyEditor=argc==4 && QByteArray(argv[3])=="test-editor-stream-legacy";
    const bool eventsEditor=argc==4 && QByteArray(argv[3])=="test-editor-stream-events";
    if(legacyEditor || eventsEditor || (argc==4 && QByteArray(argv[3])=="test-editor-stream")) {
        host.setTrustForTest(pem);
        button->click();
        auto ready=[&]{return host.sessionForTest() && host.batchReadyForTest();};
        if(!expect("editor authentication",ready)) return 1;
        auto feed=host.findChild<QLabel*>("taskEventState");
        if(eventsEditor && !expect("event subscription",[&]{return feed->text().contains("实时任务");})) {
            qWarning()<<feed->text(); return 1;
        }
        if(legacyEditor && !feed->text().contains("兼容模式")) return 1;
        auto editor=static_cast<TextEditor*>(host.findChild<QWidget*>("textEditor"));
        auto page=host.findChild<QTabWidget*>();
        page->setCurrentWidget(editor);
        const auto path=QDir::current().filePath("fixture.txt");
        auto content=[&]{
            QFile file(path);
            return file.open(QIODevice::ReadOnly)?file.readAll():QByteArray();
        };
        const auto original=content();
        auto text=editor->findChild<QPlainTextEdit*>("remoteEditorText");
        auto save=editor->findChild<QPushButton*>("saveRemoteText");
        auto versions=editor->findChild<QPushButton*>("listTextBackups");
        auto status=editor->findChild<QLabel*>("textEditorStatus");
        editor->openPath(path);
        if(!expect("multi-frame text with BOM",[&]{
            return (legacyEditor?versions->isHidden():versions->isEnabled()) && !text->isReadOnly() &&
                   text->toPlainText().startsWith("initial") && original.size()>65536;
        })) { qWarning()<<status->text(); return 1; }
        text->moveCursor(QTextCursor::Start);
        text->insertPlainText("edit-");
        if(versions->isEnabled() || !save->isEnabled()) return 1;
        save->click();
        if(!expect("streamed save",[&]{return !editor->saveInProgress() && !editor->dirty();}) ||
            content()!=QByteArray(original).insert(3,"edit-")) { qWarning()<<status->text(); return 1; }
        if(legacyEditor) {
            button->click();
            qInfo()<<"Qt legacy text page read and save with byte-exact BOM and CRLF passed";
            return 0;
        }
        versions->click();
        if(!expect("backup metadata",[&]{return editor->findChild<QTreeWidget*>("textBackupList")!=nullptr;})) {
            qWarning()<<status->text(); return 1;
        }
        auto preview=editor->findChild<QPushButton*>("previewTextBackup");
        if(!preview || !preview->isEnabled()) return 1;
        preview->click();
        if(!expect("binary preview",[&]{
            auto view=editor->findChild<QPlainTextEdit*>("backupTextForRestore");
            return view && view->isReadOnly() && view->toPlainText().startsWith("initial");
        })) { qWarning()<<status->text(); return 1; }
        auto restore=editor->findChild<QPushButton*>("restoreTextBackup");
        for(auto answer:{QMessageBox::Cancel,QMessageBox::Yes}) {
            restore->click();
            auto box=editor->findChild<QMessageBox*>("confirmTextRestore");
            if(!box || box->defaultButton()!=box->button(QMessageBox::Cancel)) return 1;
            box->button(answer)->click();
            if(answer==QMessageBox::Cancel) {
                QApplication::sendPostedEvents(nullptr,QEvent::DeferredDelete);
                if(editor->saveInProgress() || content()==original) return 1;
            }
        }
        if(!expect("restore and verify current version",[&]{
            return text->toPlainText().startsWith("initial") && versions->isEnabled() &&
                   status->text().contains("已恢复并核对");
        }) || content()!=original) {qWarning()<<status->text(); return 1;}
        text->moveCursor(QTextCursor::Start);
        text->insertPlainText("draft-");
        QFile remote(path);
        if(!remote.open(QIODevice::WriteOnly|QIODevice::Truncate) || remote.write("changed")!=7) return 1;
        remote.close();
        save->click();
        if(!expect("conflict before save credit",[&]{
            return !editor->saveInProgress() && editor->dirty() && !save->isEnabled() &&
                status->text().contains("远端文件已修改") && text->toPlainText().startsWith("draft-");
        }) || content()!="changed") return 1;
        const auto binPath=QDir::current().filePath("fixture.bin");
        auto hex=static_cast<HexEditor*>(host.findChild<QWidget*>("hexEditor"));
        page->setCurrentWidget(hex);
        auto hexText=hex->findChild<QPlainTextEdit*>("hexPageText");
        auto hexSave=hex->findChild<QPushButton*>("saveHexPage");
        hex->openPath(binPath);
        if(!expect("HEX range",[&]{return !hexText->isReadOnly() && hexText->toPlainText().startsWith("00 01 02");})) return 1;
        auto edit=hexText->toPlainText();
        edit.replace(0,2,"AB");
        hexText->setPlainText(edit);
        if(!hexSave->isEnabled()) return 1;
        hexSave->click();
        if(!expect("HEX readback",[&]{return !hexText->isReadOnly() && !hex->dirty() &&
                hexText->toPlainText().startsWith("AB 01 02");})) return 1;
        QFile bin(binPath);
        if(!bin.open(QIODevice::ReadOnly) || bin.read(3)!=QByteArray::fromHex("ab0102")) return 1;
        if(eventsEditor) {
            const auto copy=QDir::current().filePath("verified-copy.bin");
            host.downloadForTest(binPath,copy);
            if(!expect("private file download",[&]{
                return !host.transferBusyForTest() && QFileInfo(copy).size()==bin.size();
            })) return 1;
            const auto receipts=[&]{
                QHash<QString,int> count;
                for(const auto& value:host.taskSummary()) {
                    const auto row=value.toObject();
                    if(!row["task_id"].toString().startsWith("t-")) continue;
                    if(row["status"]!="SUCCEEDED" || row["cancelable"].toBool() ||
                       row.contains("detail") || row.contains("owner_key") || row.contains("path")) return false;
                    ++count[row["operation"].toString()];
                }
                return count.size()==4 && count["SAVE_TEXT"]==1 && count["RESTORE_TEXT_BACKUP"]==1 &&
                    count["SAVE_HEX"]==1 && count["FILE_DOWNLOAD"]==1;
            };
            if(!expect("one terminal receipt per operation",receipts)) {
                qWarning()<<feed->text()<<host.taskSummary();
                return 1;
            }
            const auto table=host.findChild<QTreeWidget*>("taskEntries");
            if(!expect("task rows visible",[&]{return table->findItems("File · SAVE_TEXT",Qt::MatchExactly,1).size()==1 &&
                table->findItems("Xfer · FILE_DOWNLOAD",Qt::MatchExactly,1).size()==1;})) return 1;
            qInfo()<<"Qt task events: one read-only receipt per committed operation, no READY duplication";
        }
        button->click();
        qInfo()<<"Qt binary text: BOM, CRLF, preview, Cancel-default restore, version-pinned readback and conflict passed";
        return 0;
    }
    const bool legacyPty=argc==4 && QByteArray(argv[3])=="test-pty-legacy";
    if(legacyPty || (argc==4 && QByteArray(argv[3])=="test-pty")) {
        // The runner starts a disposable loopback Agent with /bin/cat, not
        // a command shell. Markers exercise line echo and independent output.
        host.setTrustForTest(pem);
        button->click();
        auto ready=[&]{return host.sessionForTest() && host.batchReadyForTest();};
        auto mode=host.findChild<QLabel*>("ptyMode");
        auto tabs=host.findChild<QTabWidget*>("ptyTabs");
        auto open=host.findChild<QPushButton*>("openPty");
        auto close=host.findChild<QPushButton*>("closePty");
        auto restore=host.findChild<QPushButton*>("restorePty");
        if(!expect("PTY authentication",ready) || !mode ||
           !mode->text().contains(legacyPty?"兼容模式":"二进制")) return 1;
        const auto initial=host.sessionForTest();
        auto pages=host.findChild<QTabWidget*>();
        pages->setCurrentWidget(tabs->parentWidget());
        auto view=[&](int i){return static_cast<TerminalConsole*>(tabs->widget(i));};
        auto line=[&](int i,QString text){
            tabs->setCurrentIndex(i);
            QInputMethodEvent event;
            event.setCommitString(text+"\r");
            QApplication::sendEvent(view(i),&event);
        };
        for(int i=0;i<4;++i) {
            open->click();
            if(!expect("PTY_OPEN",[&]{return tabs->count()==i+1;})) return 1;
        }
        if(open->isEnabled()) return 1;
        for(int i=0;i<4;++i) line(i,QString("QtMarker%1").arg(i));
        if(!expect("four independent PTY echoes",[&]{
            for(int i=0;i<4;++i) {
                const auto text=view(i)->visibleText();
                if(text.count(QString("QtMarker%1").arg(i))!=2 || text.count("QtMarker")!=2) return false;
            }
            return ready();
        })) return 1;
        button->click();
        if(tabs->count()!=4 || restore->isEnabled()) return 1;
        QTimer::singleShot(250,button,&QPushButton::click);
        if(!expect("PTY reconnect",[&]{return ready() && host.sessionForTest()!=initial;})) return 1;
        pages->setCurrentWidget(tabs->parentWidget());
        for(int i=0;i<4;++i) {
            tabs->setCurrentIndex(i);
            if(!restore->isEnabled()) return 1; // never restore without explicit consent
            restore->click();
            if(!expect("PTY_ATTACH",[&]{return ready() && !restore->isEnabled() &&
                                      !tabs->tabText(i).contains("待恢复");})) return 1;
            line(i,QString("ResumeMark%1").arg(i));
            if(!expect("PTY resume without duplicate input",[&]{
                const auto text=view(i)->visibleText();
                return text.count(QString("ResumeMark%1").arg(i))==2 && text.count("QtMarker")==2;
            })) return 1;
        }
        while(tabs->count()) {
            const auto count=tabs->count();
            close->click();
            if(!expect("PTY_CLOSE",[&]{return tabs->count()==count-1;})) return 1;
        }
        qInfo()<<"Qt:"<<(legacyPty?"legacy":"binary")
               <<"four terminals, isolation, explicit reattach and no input replay passed";
        button->click();
        return 0;
    }
    if(isolated) {
        auto profile=[&](int c,int d){
            return QJsonObject{{"address","localhost"},{"control_port",QString::fromLocal8Bit(argv[c]).toInt()},
                {"data_port",QString::fromLocal8Bit(argv[d]).toInt()},{"ca_pem",QString::fromLatin1(pem.toBase64())}};
        };
        DeviceIdentity store;
        store.saveProfiles({{"device-a","A",profile(1,2)},{"device-b","B",profile(4,5)}});
        Workspace workspace;
        workspace.show();
        auto tabs=workspace.findChild<QTabWidget*>("deviceWorkspaceTabs");
        if(!tabs || tabs->count()!=2) return 1;
        QFile other("b/credential");
        if(!other.open(QIODevice::ReadOnly)) return 1;
        const auto second=QString::fromUtf8(other.readAll()).trimmed();
        if(second.isEmpty() || second==secret) return 1;
        Monitor* pane[2]={static_cast<Monitor*>(tabs->widget(0)),static_cast<Monitor*>(tabs->widget(1))};
        auto stateOf=[&](int i){return pane[i]->findChild<QLabel*>("connectionState")->text();};
        for(int i=0;i<2;++i) {
            pane[i]->setTrustForTest(pem);
            pane[i]->findChild<QLineEdit*>("deviceToken")->setText(i?second:secret);
            pane[i]->findChild<QPushButton*>("connectDevice")->click();
        }
        if(!expect("workspace sessions",[&]{
            return stateOf(0)=="单通道已连接" && stateOf(1)=="双通道已连接" &&
                pane[0]->batchReadyForTest() && pane[1]->batchReadyForTest();
        },10000)) return 1;
        const auto session=pane[1]->sessionForTest();
        if(!session || !pane[0]->sessionForTest()) return 1;
        pane[0]->findChild<QPushButton*>("connectDevice")->click();
        if(stateOf(0)!="已断开") return 1;
        const auto path=QDir::current().filePath("from-b");
        pane[1]->downloadForTest(QDir::current().filePath("b/payload"),path);
        if(!expect("second session still functional",[&]{
            return !pane[1]->transferBusyForTest() && QFileInfo(path).size()==262144 &&
                pane[1]->sessionForTest()==session && stateOf(1)=="双通道已连接";
        })) return 1;
        if(!workspace.saveWorkspace()) return 1;
        const auto saved=store.profiles();
        if(saved.size()!=2) return 1;
        for(const auto& item:saved) {
            auto content=QJsonDocument(item.data).toJson();
            if(content.contains(secret.toUtf8()) || content.contains(second.toUtf8())) return 1;
        }
        QFile marker("rotate-now");
        if(!marker.open(QIODevice::WriteOnly)) return 1;
        marker.close();
        return expect("new certificate same CA, different key",[&]{
            return stateOf(1).contains("设备公钥指纹已变更") && stateOf(0)=="已断开" &&
                pane[1]->findChild<QPushButton*>("connectDevice")->text()=="连接";
        },15000)?0:1;
    }
    if(argc==4 && (QByteArray(argv[3])=="test-single" || QByteArray(argv[3])=="test-dual")) {
        const bool dual=QByteArray(argv[3])=="test-dual";
        host.setTrustForTest(pem);
        button->click();
        if(!expect("Qt local listener",[&]{return state->text()==(dual?"双通道已连接":"单通道已连接");})) return 1;
        const auto id=host.sessionForTest();
        const auto folder=QDir::current();
        const auto source=folder.filePath("source");
        const auto target=folder.filePath("uploaded");
        const auto checked=folder.filePath("downloaded");
        if(!id || QFileInfo(source).size()!=8*1024*1024) return 1;
        host.uploadForTest(source,target);
        bool interrupted=false;
        if(!expect("same-session upload",[&]{
            if(dual && !interrupted) interrupted=host.interruptDataForTest();
            return !host.transferBusyForTest() && QFileInfo(target).size()==QFileInfo(source).size();
        },15000)) return 1;
        if(dual!=interrupted || id!=host.sessionForTest() || state->text()!="单通道已连接") return 1;
        host.downloadForTest(target,checked);
        if(!expect("same-session download",[&]{
            return !host.transferBusyForTest() && QFileInfo(checked).size()==QFileInfo(source).size();
        },15000)) return 1;
        if(id!=host.sessionForTest()) return 1;
        return 0;
    }
    if(argc==4 && QByteArray(argv[3])=="transfer") {
        host.setTrustForTest(pem);
        button->click();
        if(!expect("connect transfer fixture",[&]{return state->text()=="双通道已连接";})) return 1;
        const auto folder=QDir::current();
        QElapsedTimer upload;
        upload.start();
        host.uploadForTest(folder.filePath("source"),folder.filePath("uploaded"));
        bool disconnected=false;
        if(!waitFor([&] {
            disconnected|=state->text().startsWith("连接中断");
            return !host.transferBusyForTest() && QFileInfo(folder.filePath("uploaded")).size()==100*1024*1024;
        },30000) || !disconnected) {
            std::cerr << "Upload resume failed: " << state->text().toStdString() << '\n';
            return 1;
        }
        const auto uploadElapsed=upload.nsecsElapsed();
        QElapsedTimer continuousUpload;
        continuousUpload.start();
        host.uploadForTest(folder.filePath("source"),folder.filePath("uploaded-fast"));
        if(!waitFor([&]{return !host.transferBusyForTest() && QFileInfo(folder.filePath("uploaded-fast")).size()==100*1024*1024;},30000))
            return 1;
        const auto continuousElapsed=continuousUpload.nsecsElapsed();
        QElapsedTimer download;
        download.start();
        host.downloadForTest(folder.filePath("uploaded"),folder.filePath("downloaded"));
        if(!waitFor([&]{return QFileInfo(folder.filePath("downloaded")).size()==100*1024*1024;},30000))
            return 1;
        constexpr double fileMegabytes=100.0*1024*1024/1.0e6;
        const auto uploadRate=fileMegabytes*1.0e9/continuousElapsed;
        const auto downloadRate=fileMegabytes*1.0e9/download.nsecsElapsed();
        std::cout << "Upload resume seconds " << uploadElapsed/1.0e9
                  << " continuous upload MB/s " << uploadRate << " download MB/s " << downloadRate << '\n';
        if(uploadRate<60 || downloadRate<60) return 1;
        return 0;
    }
    host.findChild<QLineEdit*>("deviceAddress")->setText("127.0.0.1");
    const auto trustPath=QDir::current().filePath(certificate.fileName());
    acceptFileDialog(host,trustPath);
    host.findChild<QPushButton*>("selectCertificate")->click();
    host.acceptTrustForTest=true;
    button->click();
    if (!expect("wrong certificate identity", [&] {
        return button->text() == "连接" && state->text() != "双通道已连接";
    })) return 1;

    host.findChild<QLineEdit*>("deviceAddress")->setText("localhost");
    auto correctToken=token->text();
    token->setText(QString(64, 'x'));
    button->click();
    if (!expect("authentication rejection", [&] { return state->text().startsWith("[8198]"); }))
        return 1;

    token->setText(correctToken);
    for (int attempt = 0; attempt < 2; ++attempt) {
        button->click();
        if (!expect("system response", [&] {
            return state->text() == "双通道已连接" &&
                metrics->findItems("主机名", Qt::MatchExactly).size() == 1 &&
                metrics->findItems("内存已用 / 总量", Qt::MatchExactly).size() == 1;
        })) return 1;
        if (attempt==0 && !expect("second CPU sample", [&] {
            const auto rows=metrics->findItems("CPU 总利用率",Qt::MatchExactly);
            return rows.size()==1 && rows.first()->text(1).endsWith('%');
        })) return 1;
        if (attempt==0) {
            auto center=host.findChild<QWidget*>("taskCenter");
            host.findChild<QTabWidget*>()->setCurrentWidget(center);
            center->findChild<QPushButton*>("runDiagnostic")->click();
            if (!expect("diagnostic task", [&] {
                auto rows=center->findChild<QTreeWidget*>("taskEntries");
                return rows->topLevelItemCount()>=1 &&
                    rows->topLevelItem(0)->text(2)=="SUCCEEDED" &&
                    !center->findChild<QPlainTextEdit*>("diagnosticOutput")->toPlainText().isEmpty();
            })) {
                auto entries=center->findChild<QTreeWidget*>("taskEntries");
                qWarning()<<"Task state"<<entries->topLevelItemCount()
                          <<(entries->topLevelItemCount()?entries->topLevelItem(0)->text(2):QString())
                          <<center->findChild<QPushButton*>("runDiagnostic")->isEnabled();
                return 1;
            }
            const auto taskTarget=QDir::current().filePath("qt-task-output");
            acceptFileDialog(host,taskTarget);
            center->findChild<QPushButton*>("saveTaskOutput")->click();
            if(!expect("task output export",[&]{return QFileInfo(taskTarget).size()>0;})) return 1;
            QFile taskOutput(taskTarget);
            if(!taskOutput.open(QIODevice::ReadOnly) || !taskOutput.readAll().startsWith("Linux ")) return 1;
            auto tabs=host.findChild<QTabWidget*>();
            auto panes=host.findChild<QTabWidget*>("ptyTabs");
            tabs->setCurrentWidget(panes->parentWidget());
            host.findChild<QPushButton*>("openPty")->click();
            if(!expect("interactive terminal",[&]{return panes->count()==1;})) return 1;
            auto console=static_cast<TerminalConsole*>(panes->currentWidget());
            auto key=[&](int code,Qt::KeyboardModifiers modifiers=Qt::NoModifier) {
                QKeyEvent event(QEvent::KeyPress,code,modifiers);
                QApplication::sendEvent(console,&event);
            };
            auto line=[&](const QString& text) {
                QInputMethodEvent event;
                event.setCommitString(text);
                QApplication::sendEvent(console,&event);
                key(Qt::Key_Return);
            };
            line("printf '\\033[31mRED\\033[0m\\n'; sleep 12");
            if(!expect("terminal red foreground",[&]{return console->hasRedCell();})) return 1;
            key(Qt::Key_C,Qt::ControlModifier);
            line("printf 'interrupt-%s\\n' ok");
            if(!expect("terminal interrupt",[&]{return console->visibleText().contains("interrupt-ok");})) return 1;
            host.findChild<QPushButton*>("resizePty")->click();
            const QFontMetrics font(console->font());
            const auto rows=qBound(5,console->height()/qMax(1,font.lineSpacing()),250);
            const auto cols=qBound(20,console->width()/qMax(1,font.horizontalAdvance('M')),500);
            line("stty size");
            if(!expect("terminal resize",[&]{
                return console->visibleText().contains(QString("%1 %2").arg(rows).arg(cols));
            })) return 1;
            line("stty -echo -icanon min 1; printf 'keys-%s\\n' ready; head -c 3 | od -An -tx1; stty sane");
            if(!expect("terminal arrow input ready",[&]{return console->visibleText().contains("keys-ready");})) return 1;
            key(Qt::Key_Up);
            if(!expect("terminal arrow input",[&]{return console->visibleText().contains("1b 5b 41");})) return 1;
            host.findChild<QPushButton*>("closePty")->click();
            if(!expect("terminal close",[&]{return panes->count()==0;})) return 1;
            auto profiles=host.findChild<QTreeWidget*>("programEntries");
            tabs->setCurrentWidget(profiles->parentWidget());
            auto sleeper=[&]() {
                const auto matches=profiles->findItems("sleep",Qt::MatchExactly);
                return matches.isEmpty()?nullptr:matches.first();
            };
            if(!expect("program profiles",[&]{return sleeper()!=nullptr;})) return 1;
            profiles->setCurrentItem(sleeper());
            host.findChild<QPushButton*>("startProgram")->click();
            if(!expect("program start",[&]{return sleeper() && sleeper()->text(2)=="RUNNING";})) return 1;
            host.findChild<QPushButton*>("killProgram")->click();
            if(!expect("program kill confirmation",[&]{
                return qobject_cast<QMessageBox*>(QApplication::activeModalWidget())!=nullptr;
            })) return 1;
            auto dialog=qobject_cast<QMessageBox*>(QApplication::activeModalWidget());
            dialog->button(QMessageBox::Yes)->click();
            if(!expect("program stopped",[&]{return sleeper() && sleeper()->text(2)=="STOPPED";})) return 1;
            if(!expect("device resource status",[&]{
                return host.findChild<QLabel*>("resourceStats")->text().contains("传输 0/1");
            },6500)) return 1;
            auto auditEntries=host.findChild<QTreeWidget*>("auditEntries");
            auto auditCenter=auditEntries->parentWidget();
            tabs->setCurrentWidget(auditCenter);
            if(!expect("initial audit query",[&]{return auditEntries->topLevelItemCount()>0;})) return 1;
            auditCenter->findChild<QLineEdit*>("auditOperation")->setText("RUN_DIAGNOSTIC");
            auditCenter->findChild<QPushButton*>("searchAudit")->click();
            if(!expect("filtered audit query",[&]{
                const auto count=auditEntries->topLevelItemCount();
                if(!count) return false;
                // Operation filters match substrings, including the task completion event.
                bool submitted=false,finished=false;
                for(int i=0;i<count;++i) {
                    const auto op=auditEntries->topLevelItem(i)->text(2);
                    if(op=="RUN_DIAGNOSTIC") submitted=true;
                    else if(op=="RUN_DIAGNOSTIC_FINISHED") finished=true;
                    else return false;
                }
                return submitted && finished;
            })) return 1;
            const auto auditTarget=QDir::current().filePath("qt-audit.csv");
            acceptFileDialog(host,auditTarget);
            auditCenter->findChild<QPushButton*>("exportAudit")->click();
            if(!expect("filtered audit export",[&]{return QFileInfo(auditTarget).size()>0;})) return 1;
            QFile auditFile(auditTarget);
            if(!auditFile.open(QIODevice::ReadOnly)) return 1;
            const auto csv=auditFile.readAll();
            if(!csv.startsWith("time_ms,") || !csv.contains("RUN_DIAGNOSTIC") ||
               csv.contains("test-key") || csv.contains(secret.toUtf8())) return 1;
            tabs->setCurrentWidget(host.findChild<QWidget*>("interfacePage"));
            if(!expect("interface address and policy rule tables",[&]{
                auto addresses=host.findChild<QTreeWidget*>("ipDetails");
                auto rules=host.findChild<QTreeWidget*>("policyRules");
                return addresses && rules && rules->topLevelItemCount()>0 &&
                       !addresses->findItems("127.0.0.1",Qt::MatchExactly,1).isEmpty();
            })) return 1;
            auto diagnostics=host.findChild<QWidget*>("networkDiagnostics");
            tabs->setCurrentWidget(diagnostics);
            auto diagnosticChoice=diagnostics->findChild<QComboBox*>("diagnosticKind");
            diagnosticChoice->setCurrentIndex(diagnosticChoice->findData("DNS_LOOKUP"));
            diagnostics->findChild<QLineEdit*>("diagnosticTarget")->setText("localhost");
            diagnostics->findChild<QPushButton*>("runNetworkDiagnostic")->click();
            if(!expect("localhost DNS query",[&]{
                return diagnostics->findChild<QPlainTextEdit*>("networkDiagnosticOutput")->toPlainText().contains("127.0.0.1");
            })) return 1;
            auto coreList=host.findChild<QTreeWidget*>("coreDumpEntries");
            tabs->setCurrentWidget(coreList->parentWidget());
            auto sources=host.findChild<QComboBox*>("logSource");
            const auto index=sources->findData(remoteRoot+"/system-test.log");
            if(index<0) return 1;
            sources->setCurrentIndex(index);
            host.findChild<QPushButton*>("readSystemLog")->click();
            if(!expect("filtered system log",[&]{
                const auto text=host.findChild<QPlainTextEdit*>("debugOutput")->toPlainText();
                return text.contains("demo alert token=***") && !text.contains("concealed");
            })) return 1;
            host.findChild<QPushButton*>("listCoreDumps")->click();
            if(!expect("core dump list",[&]{
                return coreList->topLevelItemCount()==1 &&
                    coreList->topLevelItem(0)->text(0)=="core.fixture" &&
                    coreList->topLevelItem(0)->text(3)==remoteRoot+"/crash-dumps/core.fixture";
            })) return 1;
            const auto coreTarget=QDir::current().filePath("qt-core-download");
            coreList->setCurrentItem(coreList->topLevelItem(0));
            acceptFileDialog(host,coreTarget);
            host.findChild<QPushButton*>("downloadCoreDump")->click();
            if(!expect("core dump download",[&]{return QFileInfo::exists(coreTarget);})) return 1;
            QFile coreFile(coreTarget);
            if(!coreFile.open(QIODevice::ReadOnly) ||
               coreFile.readAll()!=QByteArray(1024*1024,'\xff')+"core end") return 1;
            auto directory=host.findChild<QLineEdit*>("remoteDirectory");
            tabs->setCurrentWidget(directory->parentWidget());
            directory->setText(remoteRoot+"/browse-editor");
            QMetaObject::invokeMethod(directory,"returnPressed");
            auto entries=host.findChild<QTreeWidget*>("fileEntries");
            if (!expect("remote directory", [&] {
                return entries->findItems("qt.txt",Qt::MatchExactly).size()==1;
            })) return 1;
            entries->setCurrentItem(entries->findItems("qt.txt",Qt::MatchExactly).first());
            host.findChild<QPushButton*>("editRemoteText")->click();
            auto editor=host.findChild<QPlainTextEdit*>("remoteEditorText");
            if (!expect("open text", [&] { return editor->toPlainText()=="hello\n"; })) return 1;
            auto cursor=editor->textCursor();
            cursor.movePosition(QTextCursor::EndOfLine);
            cursor.insertText("!");
            host.findChild<QPushButton*>("saveRemoteText")->click();
            if (!expect("save text", [&] { return !editor->document()->isModified(); })) return 1;
            tabs->setCurrentWidget(directory->parentWidget());
            entries->setCurrentItem(entries->findItems("qt.bin",Qt::MatchExactly).first());
            host.findChild<QPushButton*>("openRemoteHex")->click();
            auto hex=host.findChild<QPlainTextEdit*>("hexPageText");
            if (!expect("open HEX page", [&] { return hex->toPlainText()=="00 FF 42" && !hex->isReadOnly(); })) return 1;
            hex->setPlainText("AC 01 42");
            auto saveHex=host.findChild<QPushButton*>("saveHexPage");
            if (!saveHex->isEnabled()) return 1;
            saveHex->click();
            if (!expect("save and reopen HEX page", [&] { return hex->toPlainText()=="AC 01 42" && !hex->isReadOnly(); })) return 1;
            tabs->setCurrentIndex(0);
        }
        button->click();
        if (state->text() != "已断开" || metrics->topLevelItemCount() != 0) return 1;
    }
    button->click();
    if (!expect("connect before restart", [&] { return state->text() == "双通道已连接"; })) return 1;
    const auto uploadTarget=QDir::current().filePath("qt-upload-target");
    host.uploadForTest(QDir::current().filePath("qt-upload-source"),remoteRoot+"/qt-upload-target");
    if (!expect("upload published", [&] { return QFileInfo(uploadTarget).size()>0; })) return 1;
    QFile ready("ready-to-restart");
    if (!ready.open(QIODevice::WriteOnly)) return 1;
    ready.close();
    if (!expect("reconnect state", [&] { return state->text().startsWith("连接中断"); })) return 1;
    QFile observed("observed-disconnect");
    if (!observed.open(QIODevice::WriteOnly)) return 1;
    observed.close();
    if (!expect("single channel fallback after restart", [&] {
        return state->text() == "单通道已连接" &&
            metrics->findItems("主机名",Qt::MatchExactly).size()==1;
    },10000)) return 1;
    const auto singleTarget=QDir::current().filePath("qt-upload-single");
    host.uploadForTest(QDir::current().filePath("qt-upload-source"),remoteRoot+"/qt-upload-single");
    if (!expect("single channel upload", [&] { return QFileInfo(singleTarget).size()>0; })) return 1;
    if(argc==6 && QByteArray(argv[3])=="workspace") {
        button->click();
        auto profile=[&](int control,int data){
            return QJsonObject{{"address","localhost"},{"control_port",QString::fromLocal8Bit(argv[control]).toInt()},
                {"data_port",QString::fromLocal8Bit(argv[data]).toInt()},{"ca_pem",QString::fromLatin1(pem.toBase64())}};
        };
        DeviceIdentity store;
        store.saveProfiles({{"device-a","设备 A",profile(1,2)},{"device-b","设备 B",profile(4,5)}});
        Workspace workspace;
        workspace.show();
        auto tabs=workspace.findChild<QTabWidget*>("deviceWorkspaceTabs");
        if(!tabs || tabs->count()!=2) return 1;
        const QString labels[]{"单通道已连接","双通道已连接"};
        for(int i=0;i<2;++i) {
            auto pane=static_cast<Monitor*>(tabs->widget(i));
            pane->setTrustForTest(pem);
            pane->findChild<QLineEdit*>("deviceToken")->setText(secret);
            pane->findChild<QPushButton*>("connectDevice")->click();
        }
        for(int i=0;i<2;++i) {
            auto pane=tabs->widget(i);
            if(!expect("workspace simultaneous connection",[&]{
                return pane->findChild<QLabel*>("connectionState")->text()==labels[i] &&
                    pane->findChild<QTreeWidget*>("systemMetrics")->topLevelItemCount()>0;
            },10000)) return 1;
        }
        bool batchOk=false;
        QTimer::singleShot(0,&workspace,[&]{
            auto dialog=QApplication::activeModalWidget();
            if(!dialog) return;
            auto run=[&]{
                auto rows=dialog->findChild<QTreeWidget*>("batchTargets");
                auto action=dialog->findChild<QComboBox*>("batchAction");
                auto execute=dialog->findChild<QPushButton*>("batchExecute");
                if(!rows || rows->topLevelItemCount()!=2 || !action || action->count()!=4 || !execute) return false;
                for(int i=0;i<2;++i) rows->topLevelItem(i)->setCheckState(0,Qt::Checked);
                auto ready=[&]{
                    for(int i=0;i<2;++i)
                        if(!static_cast<Monitor*>(tabs->widget(i))->batchReadyForTest()) return false;
                    return execute->isEnabled();
                };
                if(!waitFor(ready)) return false;
                execute->click();
                if(!waitFor(ready)) return false;
                for(int i=0;i<2;++i)
                    if(!rows->topLevelItem(i)->text(1).contains(" · ")) return false;
                action->setCurrentIndex(1);
                dialog->findChild<QLineEdit*>("batchSource")->setText(QDir::current().filePath("qt-upload-source"));
                dialog->findChild<QLineEdit*>("batchArgument")->setText("/proc/self/cwd/qt-batch");
                auto confirm=[&](bool accept,int selected=-1) {
                    bool listed=false;
                    QTimer::singleShot(0,dialog,[&]{
                        auto box=qobject_cast<QMessageBox*>(QApplication::activeModalWidget());
                        if(!box) return;
                        listed=box->informativeText().contains("设备 A")==(selected!=1) &&
                               box->informativeText().contains("设备 B")==(selected!=0);
                        box->button(accept && listed?QMessageBox::Yes:QMessageBox::Cancel)->click();
                    });
                    execute->click();
                    return listed && waitFor(ready);
                };
                if(!confirm(false) || QFileInfo::exists("qt-batch") || QFileInfo::exists("peer/qt-batch")) return false;
                if(!confirm(true)) return false;
                // Both agents must enforce the /proc mutation ban, including through cwd.
                for(int i=0;i<2;++i)
                    if(!rows->topLevelItem(i)->text(1).contains("outside the permitted file service scope")) return false;
                if(QFileInfo::exists("qt-batch") || QFileInfo::exists("peer/qt-batch")) return false;
                // The two local agents share one filesystem. Give each its own absolute target.
                for(int i=0;i<2;++i) {
                    rows->topLevelItem(i)->setCheckState(0,Qt::Checked);
                    rows->topLevelItem(1-i)->setCheckState(0,Qt::Unchecked);
                    const auto target=remoteRoot+(i?"/peer/qt-batch":"/qt-batch");
                    dialog->findChild<QLineEdit*>("batchArgument")->setText(target);
                    if(!confirm(true,i) || !rows->topLevelItem(i)->text(1).contains("上传完成")) return false;
                }
                for(int i=0;i<2;++i) rows->topLevelItem(i)->setCheckState(0,Qt::Checked);
                for(int index:{2,3}) {
                    action->setCurrentIndex(index);
                    dialog->findChild<QLineEdit*>("batchArgument")->setText("sleep");
                    if(!confirm(true)) return false;
                    for(int i=0;i<2;++i)
                        if(!rows->topLevelItem(i)->text(1).contains(index==2?"PROCESS_START":"PROCESS_STOP")) return false;
                }
                return true;
            };
            batchOk=run();
            if(!batchOk) {
                if(auto action=dialog->findChild<QComboBox*>("batchAction"))
                    std::cerr<<"Batch action: "<<action->currentText().toStdString()<<'\n';
                if(auto rows=dialog->findChild<QTreeWidget*>("batchTargets"))
                    for(int i=0;i<rows->topLevelItemCount();++i)
                        std::cerr<<"Target "<<i<<": "<<rows->topLevelItem(i)->text(1).toStdString()<<'\n';
            }
            dialog->close();
        });
        workspace.findChild<QAction*>("batchDevices")->trigger();
        if(!batchOk) { std::cerr<<"Multi-device operation failed\n"; return 1; }
        auto first=tabs->widget(0);
        first->findChild<QPushButton*>("connectDevice")->click();
        if(first->findChild<QLabel*>("connectionState")->text()!="已断开") return 1;
        auto second=tabs->widget(1);
        auto list=second->findChild<QTreeWidget*>("coreDumpEntries");
        second->findChild<QTabWidget*>()->setCurrentWidget(list->parentWidget());
        second->findChild<QPushButton*>("listCoreDumps")->click();
        if(!expect("second device still serves requests",[&]{
            return second->findChild<QLabel*>("connectionState")->text()==labels[1] &&
                list->topLevelItemCount()==1 && list->topLevelItem(0)->text(0)=="core.peer";
        })) return 1;
        if(!workspace.saveWorkspace()) return 1;
        const auto profiles=store.profiles();
        if(profiles.size()!=2 || profiles[1].id!="device-b" || profiles[1].data.contains("token")) return 1;
        button->click();
        if(!expect("connect before pinned-key change",[&]{return state->text()=="单通道已连接";},10000)) return 1;
        QFile rotation("ready-for-pin-change");
        if(!rotation.open(QIODevice::WriteOnly)) return 1;
        rotation.close();
        if(!expect("changed TLS public key",[&]{
            return state->text().contains("设备公钥指纹已变更") && button->text()=="连接";
        },15000)) return 1;
    }
    return 0;
}
