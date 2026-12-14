#pragma once

#include "errors.hpp"
#include "protocol.hpp"
#include "code_edit.hpp"
#include "text_format.hpp"
#include "text_backups.hpp"

#include <QtWidgets>
#include <functional>
#include <utility>

class TextEditor : public QWidget {
    CodeEdit text;
    QLineEdit search, replacement;
    QPushButton find{"查找下一个"}, replace{"替换选中项"};
    QLabel title{"从文件浏览页选择文本文件"}, message;
    QPushButton save{"保存并备份"}, compare{"读取远端对照"}, versions{"备份历史"};
    bool historyEnabled=false;
    QString path, version,encoding;
    QVector<qint64> starts;
    QLabel range;
    QPushButton previous{"上一页"},next{"下一页"},remoteDiff{"比较两个远端文件"};
    qint64 offset=0,bytes=0,total=0;
    bool paged=false,backup=true;
    static constexpr qint64 pageLimit=96*1024;
    void updateRange() {
        range.setText(paged?QString("字节 %1–%2 / %3").arg(offset).arg(offset+bytes).arg(total):QString());
        save.setText(backup?"保存并备份":"保存（无备份）");
    }
    void readPage(qint64 start,bool back) {
        QJsonObject body{{"operation","READ_TEXT"},{"path",path},{"offset",start},{"max_bytes",pageLimit},
                         {"expected_version",version},{"page_direction",back?-1:1}};
        if(back && offset>start) body["max_bytes"]=offset-start;
        if(encoding=="GBK") body["encoding"]=encoding;
        request(body);
    }
    QJsonObject queued, inFlight;
    QPushButton cancelSave{"取消排队"};
    QProgressBar progress;
    QTimer queueDeadline;
    quint64 sessionGeneration=0;
    int saveRevision=0;
    RemoteTextFormat format;
    bool busy=false, supported=false, conflict=false;

    void updateActions() {
        text.setReadOnly(busy || path.isEmpty() || (supported && version.isEmpty() && !dirty()));
        progress.setVisible(saveInProgress());
        cancelSave.setVisible(!queued.isEmpty() && saveInProgress());
        save.setEnabled(supported && !busy && !version.isEmpty() && !conflict && dirty());
        compare.setEnabled(supported && !busy && !path.isEmpty() && !version.isEmpty());
        const bool ready=supported && !busy && !version.isEmpty() && !dirty() && !conflict;
        versions.setVisible(historyEnabled);
        versions.setEnabled(historyEnabled && ready);
        previous.setEnabled(ready && !starts.isEmpty());
        next.setEnabled(ready && offset+bytes<total);
        remoteDiff.setEnabled(supported && !busy && !version.isEmpty());
    }

    void request(QJsonObject body) {
        if(busy || !supported) return;
        // UI-only correlation, stripped by Host before JSON serialization. A
        // re-open of the same path on another session is a different request.
        body["editor_request_id"]=QUuid::createUuid().toString(QUuid::WithoutBraces);
        queued=std::move(body);
        busy=true;
        if(saveInProgress()) {
            saveRevision=text.document()->revision();
            message.setText("正在排队，尚未发送到设备。");
            queueDeadline.start();
        }
        updateActions();
        if(wake) wake();
    }

    void withdrawSave(const QString& reason) {
        if(queued.isEmpty() || !saveInProgress()) return;
        queueDeadline.stop();
        queued={};
        busy=false;
        message.setText(reason);
        updateActions();
    }

    bool validPage(const QJsonObject& sent,const QJsonObject& body,bool saving) const {
        const auto token=body["version"].toString();
        if(token.isEmpty() || (saving && token==version)) return false;
        if(!saving && (!body["text"].isString() || !body["recognized"].toBool(true))) return false;
        const auto value=(saving?sent:body)["text"].toString();
        const bool gbk=saving?encoding=="GBK":body["encoding"]=="GBK";
        const auto length=value.toUtf8().size();
        if(length>qsizetype(studio::maxEditorBytes)*(gbk?3:1)) return false;
        // Older agents return a complete unpaged document without offsets.
        if(!body.contains("page_bytes"))
            return !body.contains("offset") && !body.contains("size") &&
                (!sent.contains("offset") || (sent["compare"].toBool() && !paged)) && (!saving || !paged);
        const auto start=body["offset"].toInteger(-1);
        const auto count=body["page_bytes"].toInteger(-1);
        const auto size=body["size"].toInteger(-1);
        if(start!=sent["offset"].toInteger(0) || start<0 || count<0 ||
           count>qint64(studio::maxEditorBytes) || size>qint64(studio::maxTransfer) ||
           start>size || count>size-start || (!gbk && length!=count) ||
           (gbk && (value.isEmpty()!=(count==0)))) return false;
        if(saving) return size==total-bytes+count &&
            (!body.contains("new_version") || body["new_version"]==body["version"]);
        return (count>0 || start==size) && count<=sent["max_bytes"].toInteger();
    }

    void showComparison(const QString& remote,const QString& remoteVersion,const QJsonObject& snapshot) {
        auto dialog=new QDialog(this);
        dialog->setAttribute(Qt::WA_DeleteOnClose);
        dialog->setWindowTitle("本地修改与远端文件");
        auto outer=new QVBoxLayout(dialog);
        const auto local=RemoteTextFormat(format.serialize(localText()));
        const auto incoming=RemoteTextFormat(remote);
        const auto left=local.normalized.split('\n');
        const auto right=incoming.normalized.split('\n');
        const auto common=qMin(left.size(),right.size());
        qsizetype first=0,tail=0;
        while(first<common && left[first]==right[first]) ++first;
        while(tail<common-first && left[left.size()-1-tail]==right[right.size()-1-tail]) ++tail;
        auto summary=new QLabel(dialog);
        summary->setObjectName("comparisonSummary");
        summary->setText(first==left.size() && first==right.size()?
            (local.endings==incoming.endings && local.bom==incoming.bom?"内容一致":"文本一致，编码标记或换行符不同"):
            QString("首处差异：第 %1 行。高亮范围从首处差异到最后一处差异。").arg(first+1));
        outer->addWidget(summary);
        auto layout=new QHBoxLayout;
        outer->addLayout(layout);
        auto column=[&](const QString& label,const RemoteTextFormat& data,qsizetype count) {
            auto box=new QGroupBox(label+" · "+data.description(),dialog);
            auto area=new QVBoxLayout(box);
            auto view=new CodeEdit;
            view->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
            view->setLineWrapMode(QPlainTextEdit::NoWrap);
            view->setReadOnly(true);
            view->setPlainText(data.normalized);
            if(first<count-tail) {
                auto start=view->document()->findBlockByNumber(int(first));
                auto end=view->document()->findBlockByNumber(int(count-tail-1));
                QTextEdit::ExtraSelection selection;
                selection.cursor=QTextCursor(start);
                selection.cursor.setPosition(end.position()+end.length()-1,QTextCursor::KeepAnchor);
                auto color=view->palette().highlight().color();
                color.setAlpha(64);
                selection.format.setBackground(color);
                selection.format.setProperty(QTextFormat::FullWidthSelection,true);
                view->setExtraSelections({selection});
                view->setTextCursor(QTextCursor(start));
            }
            area->addWidget(view);
            layout->addWidget(box);
            return view;
        };
        auto lhs=column("本地",local,left.size());
        auto rhs=column("远端",incoming,right.size());
        auto link=[](QScrollBar* a,QScrollBar* b) {
            connect(a,&QScrollBar::valueChanged,b,[b](int value){QSignalBlocker guard(b); b->setValue(value);});
        };
        link(lhs->verticalScrollBar(),rhs->verticalScrollBar());
        link(rhs->verticalScrollBar(),lhs->verticalScrollBar());
        if(conflict && !remoteVersion.isEmpty() && (!paged ||
           (offset==0 && bytes==total && snapshot["page_bytes"]==snapshot["size"]))) {
            auto adopt=new QPushButton("保留本地修改，以远端对照版本为保存基线",dialog);
            outer->addWidget(adopt);
            connect(adopt,&QPushButton::clicked,dialog,[this,dialog,remoteVersion,snapshot,openedPath=path,oldVersion=version,generation=sessionGeneration]{
                if(supported && !busy && sessionGeneration==generation && conflict && path==openedPath && version==oldVersion) {
                    version=remoteVersion;
                    conflict=false;
                    bytes=snapshot["page_bytes"].toInteger(bytes);
                    total=snapshot["size"].toInteger(total);
                    encoding=snapshot["encoding"].toString(encoding);
                    backup=snapshot["backup_before_save"].toBool(backup);
                    updateRange();
                    message.setText("已更新保存基线，请检查内容后再保存。");
                    updateActions();
                }
                dialog->close();
            });
        }
        dialog->resize(920,520);
        dialog->show();
    }

    void historyReply(const QJsonObject& sent,const QJsonObject& body) {
        const auto op=sent["operation"].toString();
        const auto token=body["version"].toString();
        const auto identifier=body["backup_id"].toString();
        if(!historyEnabled || sent["path"]!=path || sent["expected_version"]!=version ||
           token.isEmpty() || dirty()) {
            message.setText("历史版本的上下文已变更，未替换当前内容。请重新读取。");
            return;
        }
        if(op=="RESTORE_TEXT_BACKUP") {
            // No blind retry. Even a successful commit must be reread using
            // the returned version before allowing edits of the new file.
            const bool valid=token!=version && body["new_version"]==token &&
                body["size"].toInteger(-1)==sent["editor_backup_size"].toInteger(-2);
            version.clear();
            conflict=true;
            if(!valid) {
                message.setText("无法确认恢复结果，请重新打开文件核对。");
                return;
            }
            message.setText("已恢复备份，正在核对恢复版本…");
            request({{"operation","READ_TEXT"},{"path",path},{"max_bytes",pageLimit},{"offset",0},
                     {"expected_version",token},{"editor_restore_refresh",true}});
            return;
        }
        if(token!=version) {
            conflict=true;
            message.setText("远端版本已变更，不能恢复。请重新读取。");
            return;
        }
        auto submit=[this,original=path,expected=version,generation=sessionGeneration](QJsonObject next){
            if(!supported || !historyEnabled || busy || dirty() || conflict || generation!=sessionGeneration ||
               path!=original || version!=expected) return;
            next["path"]=path;
            next["expected_version"]=version;
            request(next);
        };
        if(op=="LIST_TEXT_BACKUPS" && body["backups"].isArray()) text_backups::list(this,body,submit);
        else if(op=="PREVIEW_TEXT_BACKUP" && !identifier.isEmpty() && identifier==sent["backup_id"] &&
                body["size"]==sent["editor_backup_size"] && !body["confirm_token"].toString().isEmpty() &&
                body["confirm_token"].toString().size()<=256 && validPage(sent,body,false))
            text_backups::preview(this,path,localText(),offset,body,submit);
        else message.setText("备份元数据与预览不匹配，未进行恢复。");
    }

    QString localText() const {
        auto result=text.document()->toRawText();
        result.replace(QChar(0x2029),'\n');
        return result;
    }

public:
    std::function<void()> wake;

    TextEditor() {
        title.setTextFormat(Qt::PlainText);
        message.setTextFormat(Qt::PlainText);
        message.setWordWrap(true);
        auto layout=new QVBoxLayout(this);
        layout->addWidget(&title);
        auto bar=new QHBoxLayout;
        bar->addWidget(&save);
        bar->addWidget(&compare);
        bar->addWidget(&remoteDiff);
        bar->addWidget(&versions);
        versions.setObjectName("listTextBackups");
        versions.setToolTip("仅在本地内容未修改时可预览并恢复整份备份");
        connect(&versions,&QPushButton::clicked,this,[this]{
            if(!historyEnabled || dirty() || version.isEmpty() || conflict) return;
            request({{"operation","LIST_TEXT_BACKUPS"},{"path",path},{"expected_version",version}});
        });
        bar->addStretch();
        bar->addWidget(&previous);
        bar->addWidget(&range);
        bar->addWidget(&next);
        previous.setObjectName("previousTextPage");
        next.setObjectName("nextTextPage");
        range.setObjectName("textByteRange");
        connect(&previous,&QPushButton::clicked,this,[this]{if(!starts.isEmpty()) readPage(starts.back(),true);});
        connect(&next,&QPushButton::clicked,this,[this]{readPage(offset+bytes,false);});
        connect(&remoteDiff,&QPushButton::clicked,this,[this]{
            const auto token=version,source=path;
            const auto generation=sessionGeneration;
            bool ok=false;
            auto other=QInputDialog::getText(this,"远端逐行比较","另一份文件的绝对路径",QLineEdit::Normal,{},&ok);
            if(!ok || !supported || busy || generation!=sessionGeneration || token!=version || source!=path || !other.startsWith('/')) return;
            request({{"operation","DIFF"},{"path_a",path},{"path_b",other}});
        });
        layout->addLayout(bar);
        auto searchBar=new QHBoxLayout;
        search.setPlaceholderText("查找文本");
        replacement.setPlaceholderText("替换为");
        for(QWidget* widget:QList<QWidget*>{&search,&find,&replacement,&replace}) searchBar->addWidget(widget);
        layout->addLayout(searchBar);
        auto findNext=[this]{
            if(search.text().isEmpty()) return;
            if(text.find(search.text())) return;
            const auto previous=text.textCursor();
            text.moveCursor(QTextCursor::Start);
            if(!text.find(search.text())) {
                text.setTextCursor(previous);
                message.setText("未找到匹配文本");
            }
        };
        connect(&find,&QPushButton::clicked,this,findNext);
        connect(&search,&QLineEdit::returnPressed,this,findNext);
        connect(&replace,&QPushButton::clicked,this,[this,findNext]{
            if(text.isReadOnly() || search.text().isEmpty()) return;
            auto cursor=text.textCursor();
            if(cursor.hasSelection() && cursor.selectedText()==search.text()) {
                cursor.insertText(replacement.text());
                text.setTextCursor(cursor);
            }
            findNext();
        });
        text.setObjectName("remoteEditorText");
        text.setLineWrapMode(QPlainTextEdit::NoWrap);
        text.setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
        layout->addWidget(&text);
        message.setObjectName("textEditorStatus");
        layout->addWidget(&message);
        auto saveBar=new QHBoxLayout;
        progress.setObjectName("textSaveProgress");
        progress.setAccessibleName("等待远端保存结果");
        progress.setRange(0,0); // No byte-level acknowledgement on the RPC.
        saveBar->addWidget(&progress);
        cancelSave.setObjectName("cancelQueuedSave");
        saveBar->addWidget(&cancelSave);
        layout->addLayout(saveBar);
        queueDeadline.setSingleShot(true);
        queueDeadline.setInterval(30000);
        connect(&queueDeadline,&QTimer::timeout,this,[this]{
            withdrawSave("排队超时，未发送保存请求。本地修改已保留。");
        });
        connect(&cancelSave,&QPushButton::clicked,this,[this]{
            withdrawSave("已取消排队，未发送保存请求。本地修改已保留。");
        });
        save.setObjectName("saveRemoteText");
        connect(&text,&QPlainTextEdit::modificationChanged,this,[this]{updateActions();});
        connect(&save,&QPushButton::clicked,this,[this]{
            if(text.document()->characterCount()-1>int(studio::maxEditorBytes)) {
                message.setText("本页超过 128 KiB，请分次编辑");
                return;
            }
            const auto value=format.serialize(localText());
            if(value.toUtf8().size()>qsizetype(studio::maxEditorBytes)*(encoding=="GBK"?3:1)) {
                message.setText("本页超过 128 KiB，请分次编辑");
                return;
            }
            QJsonObject body{{"operation","SAVE_TEXT"},{"path",path},{"version",version},{"expected_version",version},{"text",value}};
            if(paged) {
                body["offset"]=offset;
                body["page_bytes"]=bytes;
            }
            if(encoding=="GBK") body["encoding"]=encoding;
            request(body);
        });
        compare.setObjectName("compareRemoteText");
        connect(&compare,&QPushButton::clicked,this,[this]{
            QJsonObject body{{"operation","READ_TEXT"},{"path",path},{"compare",true},{"offset",offset},
                             {"max_bytes",paged && bytes>0?bytes:pageLimit}};
            if(encoding=="GBK") body["encoding"]=encoding;
            request(body);
        });
        connect(new QShortcut(QKeySequence::Save,this),&QShortcut::activated,&save,&QPushButton::click);
        updateActions();
    }

    bool dirty() const { return text.document()->isModified(); }
    bool pending() const { return !queued.isEmpty(); }
    bool saveInProgress() const {
        const auto op=(queued.isEmpty()?inFlight:queued).value("operation");
        return op=="SAVE_TEXT" || op=="RESTORE_TEXT_BACKUP";
    }
    QJsonObject takeRequest() {
        if(!pending() || !inFlight.isEmpty()) return {};
        queueDeadline.stop();
        inFlight=std::exchange(queued,QJsonObject{});
        if(saveInProgress()) {
            message.setText("正在等待设备确认保存结果，请勿关闭工作区。");
            updateActions();
        }
        return inFlight;
    }

    void setSupported(bool enabled,bool history=false) {
        supported=enabled;
        historyEnabled=enabled && history;
        updateActions();
    }

    void openPath(const QString& source) {
        if(!supported || busy) return;
        const auto generation=sessionGeneration;
        if(dirty() && QMessageBox::question(this,"打开远端文件","放弃当前未保存的修改？",
            QMessageBox::Discard|QMessageBox::Cancel,QMessageBox::Cancel)!=QMessageBox::Discard) return;
        if(generation!=sessionGeneration) return;
        request({{"operation","READ_TEXT"},{"path",source},{"max_bytes",pageLimit}});
    }

    void disconnectSession() {
        ++sessionGeneration;
        const bool unconfirmed=inFlight.value("operation")=="SAVE_TEXT";
        const bool restorePending=inFlight.value("operation")=="RESTORE_TEXT_BACKUP";
        historyEnabled=false;
        queueDeadline.stop();
        queued={};
        inFlight={};
        starts.clear();
        for(auto dialog:findChildren<QDialog*>(QString(),Qt::FindDirectChildrenOnly)) dialog->close();
        busy=false;
        supported=false;
        version.clear();
        conflict=false;
        if(dirty()) message.setText(unconfirmed?
            "连接已断开，保存结果未确认。本地修改已保留，请核对远端文件，不会自动重试。":
            "连接已断开。本地修改已保留，未发送新的保存请求。");
        else {
            path.clear();
            text.clear();
            title.setText("从文件浏览页选择文本文件");
            range.clear();
            offset=bytes=total=0;
            encoding.clear();
            message.setText(restorePending?"连接已断开，恢复结果未知。请重新打开文件核对，未自动重试。":"");
        }
        updateActions();
    }

    void showReply(const QJsonObject& sent,const QJsonObject& reply) {
        if(!busy || inFlight.isEmpty() || sent!=inFlight) return;
        inFlight={};
        busy=false;
        const bool saving=sent["operation"]=="SAVE_TEXT";
        const auto op=sent["operation"].toString();
        const bool history=op=="LIST_TEXT_BACKUPS" || op=="PREVIEW_TEXT_BACKUP" || op=="RESTORE_TEXT_BACKUP";
        if(reply["status"]!="success") {
            if((saving || history || sent.contains("page_direction")) && reply["code"].toInt()==static_cast<int>(studio::ErrorCode::VersionConflict)) {
                conflict=true;
                message.setText("远端文件已修改。本地修改已保留，可读取远端对照。");
            } else {
                message.setText(reply["error"].toString("编辑请求失败"));
            }
        } else {
            const auto body=reply["data"].toObject();
            if(history) {
                historyReply(sent,body);
                updateActions();
                return;
            }
            if(sent["editor_restore_refresh"].toBool() &&
               (body["version"]!=sent["expected_version"] || dirty())) {
                message.setText("恢复后的文件版本已变更，请重新打开文件核对。");
                updateActions();
                return;
            }
            if(sent["operation"]!="DIFF" && !validPage(sent,body,saving)) {
                if(saving) {
                    conflict=true;
                    message.setText("无法核实保存回执。本地修改已保留，请读取远端对照。");
                } else message.setText("远端返回的版本、编码或区间无效，已保留当前内容。");
                updateActions();
                return;
            }
            if(sent["operation"]=="DIFF") {
                if(sent.contains("version_a") && (sent["version_a"]!=body["version_a"] || sent["version_b"]!=body["version_b"])) {
                    message.setText("远端文件已变化，请从头重新比较。");
                    updateActions();
                    return;
                }
                QStringList rows;
                for(const auto& line:body["lines"].toArray())
                    rows.append(QString::number(line.toObject()["line"].toInteger()));
                auto dialog=new QDialog(this);
                dialog->setAttribute(Qt::WA_DeleteOnClose);
                dialog->setWindowTitle("远端逐行差异");
                auto layout=new QVBoxLayout(dialog);
                auto output=new QPlainTextEdit(dialog);
                output->setReadOnly(true);
                output->setPlainText(rows.isEmpty()?"本段逐行一致":"不同行号："+rows.join("，"));
                layout->addWidget(output);
                if(body["more"].toBool()) {
                    auto more=new QPushButton("继续比较",dialog);
                    layout->addWidget(more);
                    connect(more,&QPushButton::clicked,dialog,[this,dialog,body,sent,token=version,generation=sessionGeneration]{
                        if(supported && !busy && generation==sessionGeneration && version==token && path==sent["path_a"].toString()) {
                            auto continuation=sent;
                            continuation["offset_a"]=body["next_a"];
                            continuation["offset_b"]=body["next_b"];
                            continuation["line"]=body["next_line"];
                            continuation["version_a"]=body["version_a"];
                            continuation["version_b"]=body["version_b"];
                            request(continuation);
                        }
                        dialog->close();
                    });
                }
                dialog->resize(560,320);
                dialog->show();
            } else if(saving) {
                version=body["version"].toString();
                format=RemoteTextFormat(sent["text"].toString());
                const bool newer=text.document()->revision()!=saveRevision;
                text.document()->setModified(newer);
                bytes=body["page_bytes"].toInteger(sent["text"].toString().toUtf8().size());
                total=body["size"].toInteger(bytes);
                updateRange();
                QString messageText=newer?"已保存提交时的内容，后续修改尚未保存":"已保存";
                if(body.contains("backup"))
                    messageText+=(body["backup_region"].toBool()?"，区间备份：":"，备份：")+body["backup"].toString();
                else messageText+="，未生成备份";
                if(body["allocation_warning"].toBool()) messageText+="。文件系统不支持预分配。";
                if(body.contains("warning")) messageText+="。其他硬链接仍指向原内容。";
                message.setText(messageText);
            } else if(sent["compare"].toBool()) {
                showComparison(body["text"].toString(),body["version"].toString(),body);
            } else {
                const auto direction=sent["page_direction"].toInt();
                if(direction && (sent["expected_version"]!=body["version"] || sent["offset"]!=body["offset"])) {
                    conflict=true;
                    message.setText("响应与请求的版本或区间不符，已保留当前页。");
                    updateActions();
                    return;
                }
                if(direction>0) starts.append(offset);
                else if(direction<0 && !starts.isEmpty()) starts.removeLast();
                else starts.clear();
                offset=body["offset"].toInteger();
                bytes=body["page_bytes"].toInteger(body["text"].toString().toUtf8().size());
                total=body["size"].toInteger(bytes);
                encoding=body["encoding"].toString();
                backup=body["backup_before_save"].toBool(true);
                paged=body.contains("page_bytes");
                updateRange();
                format=RemoteTextFormat(body["text"].toString());
                path=sent["path"].toString();
                version=body["version"].toString();
                conflict=false;
                title.setText(body.contains("resolved_path")?path+" → "+body["resolved_path"].toString():path);
                text.setPlainText(format.normalized);
                text.document()->setModified(false);
                auto description=format.description();
                if(encoding=="GBK") description="GBK · "+description.section(" · ",1);
                if(sent["editor_restore_refresh"].toBool()) description.prepend("已恢复并核对版本 · ");
                message.setText(description+(backup?" · 保存前自动备份":" · 设备已关闭文本备份")+
                    (paged && bytes<total?" · 查找和替换只作用于本页，修改后请先保存再翻页":""));
            }
        }
        updateActions();
    }
};
