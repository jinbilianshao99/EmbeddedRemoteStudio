#pragma once
#include <QtWidgets>
#include <functional>
#include <utility>

class Files : public QWidget {
    QTreeWidget entries;
    QLineEdit path{"/"},pattern;
    QCheckBox hidden{"显示隐藏项"},sortNames{"按名称排序"};
    QSpinBox depth;
    QPushButton search{"查找文件名"};
    QString pendingAction;
    QPushButton open{"打开"}, parent{"上一级"}, next{"下一页"};
    QPushButton download{"下载选中文件"};
    QJsonArray blockNodes;
    QPushButton bookmark{"收藏当前目录"};
    QToolButton favorites;
    QMenu saved;
    QString settingsKey;
    QStringList directories;
    bool readOnlyDirectory=false;
    quint64 generation=0;

    void rebuildBookmarks() {
        saved.clear();
        for(const auto& directory:directories) {
            auto action=saved.addAction(QString(directory).replace("&","&&"));
            connect(action,&QAction::triggered,this,[this,directory]{openDirectory(directory);});
        }
        favorites.setEnabled(!directories.isEmpty());
        bookmark.setEnabled(!settingsKey.isEmpty() && directoryLoaded);
        bookmark.setText(directories.contains(requestedPath)?"取消收藏":"收藏当前目录");
    }
    bool canDrop(const QMimeData* mime) const {
        if(!mime || !mime->hasUrls() || !startUpload || !upload.isEnabled() || !directoryLoaded ||
           queued || operationInFlight || readOnlyDirectory || QDir::cleanPath(path.text())!=requestedPath) return false;
        const auto urls=mime->urls();
        if(urls.size()!=1 || !urls.first().isLocalFile()) return false;
        const QFileInfo file(urls.first().toLocalFile());
        return file.isFile() && !file.isSymLink() && file.isReadable();
    }
    bool eventFilter(QObject* watched,QEvent* event) override {
        if(watched==entries.viewport() && (event->type()==QEvent::DragEnter ||
           event->type()==QEvent::DragMove || event->type()==QEvent::Drop)) {
            auto drop=static_cast<QDropEvent*>(event);
            drop->ignore();
            if(!(drop->possibleActions()&Qt::CopyAction) || !canDrop(drop->mimeData())) return true;
            if(event->type()==QEvent::Drop) {
                const auto source=drop->mimeData()->urls().first().toLocalFile();
                const auto target=child(QFileInfo(source).fileName());
                const auto initial=generation;
                QMessageBox prompt(QMessageBox::Question,"确认上传","将以下本地文件上传到当前设备？",
                                   QMessageBox::Yes|QMessageBox::Cancel,this);
                prompt.setTextFormat(Qt::PlainText);
                prompt.setInformativeText(source+"\n→ "+target+"\n不会覆盖已有文件。");
                prompt.setDefaultButton(QMessageBox::Cancel);
                if(prompt.exec()!=QMessageBox::Yes || initial!=generation ||
                   !canDrop(drop->mimeData()) || child(QFileInfo(source).fileName())!=target) return true;
                startUpload(source,target);
            }
            drop->setDropAction(Qt::CopyAction);
            drop->accept();
            return true;
        }
        return QWidget::eventFilter(watched,event);
    }
    QPushButton upload{"上传到当前目录"}, edit{"编辑选中文件"}, hexEdit{"以 HEX 打开"}, elf{"分析 ELF"};
    QLabel message, transfer;
    QString requestedPath;
    QJsonObject nextOperation;
    bool fileOps=false, operationInFlight=false, directoryLoaded=false;
    bool queued = true, continuation = false, editorSupported = false, hexSupported = false, debugSupported = false;
    QString child(const QString& name) const {
        return (requestedPath.endsWith('/')?requestedPath:requestedPath+"/")+name;
    }
    bool safeName(const QString& name) {
        if(!name.isEmpty() && name!="." && name!=".." && !name.contains('/') && !name.contains(QChar())) return true;
        message.setText("请输入不含斜杠的文件名");
        return false;
    }
    void operation(QJsonObject body) {
        nextOperation=std::move(body);
        queued=true;
        if(wake) wake();
    }
    void showDetails(const QJsonObject& page) {
        auto dialog=new QDialog(this);
        dialog->setAttribute(Qt::WA_DeleteOnClose);
        auto layout=new QVBoxLayout(dialog);
        if(pendingAction=="SEARCH_NAME") {
            dialog->setWindowTitle("文件名匹配结果");
            auto list=new QListWidget(dialog);
            list->setObjectName("remoteNameResults");
            for(const auto& value:page["matches"].toArray()) {
                const auto row=value.toObject();
                const auto full=row["path"].toString();
                if(!full.startsWith('/') || full.contains(QChar())) continue;
                auto item=new QListWidgetItem(full,list);
                item->setData(Qt::UserRole,row["type"]=="directory"?full:full.section('/',0,-2));
            }
            layout->addWidget(new QLabel(QString("%1 项，跳过 %2 项%3。双击打开所在目录。")
                .arg(list->count()).arg(page["skipped"].toInteger()).arg(page["truncated"].toBool()?"，结果已截断":""),dialog));
            layout->addWidget(list);
            connect(list,&QListWidget::itemDoubleClicked,dialog,[this,dialog,token=generation](QListWidgetItem* item){
                if(token!=generation || !directoryLoaded || operationInFlight || queued) return;
                auto target=item->data(Qt::UserRole).toString();
                openDirectory(target.isEmpty()?"/":target);
                dialog->accept();
            });
        } else {
            dialog->setWindowTitle(pendingAction=="STAT"?"文件属性":"符号链接目标");
            auto details=new QPlainTextEdit(dialog);
            details->setReadOnly(true);
            if(pendingAction=="READLINK") details->setPlainText(page["target"].toString());
            else {
                auto rows=page["entries"].toArray();
                if(!rows.isEmpty()) {
                    auto row=rows.first().toObject();
                    details->setPlainText(QString("路径：%1\n类型：%2\n大小：%3\n权限：%4\nUID:GID：%5:%6\n硬链接数：%7\n修改时间：%8")
                        .arg(row["path"].toString(),row["type"].toString(),row["virtual"].toBool()?QString("虚拟"):row["size"].toVariant().toString(),
                             QString::number(row["mode"].toInt(),8),row["uid"].toVariant().toString(),row["gid"].toVariant().toString(),
                             row["nlink"].toVariant().toString(),QDateTime::fromMSecsSinceEpoch(row["mtime_ms"].toInteger()).toString(Qt::ISODateWithMs)));
                }
            }
            layout->addWidget(details);
        }
        dialog->resize(600,340);
        dialog->show();
    }
    void fileMenu(const QPoint& point) {
        if(!fileOps || !directoryLoaded || queued || operationInFlight || readOnlyDirectory) return;
        auto item=entries.itemAt(point);
        const auto name=item?item->text(0):QString();
        const auto kind=item?item->text(1):QString();
        const auto originalDirectory=requestedPath;
        const auto originalGeneration=generation;
        QMenu menu(this);
        auto makeFile=menu.addAction("新建空文件");
        auto makeDirectory=menu.addAction("新建目录");
        auto rename=menu.addAction("重命名");
        auto remove=menu.addAction("删除文件或空目录");
        auto copy=menu.addAction("复制到…");
        auto move=menu.addAction("移动到…");
        auto owner=menu.addAction("设置数字属主和组");
        auto mode=menu.addAction("修改权限");
        auto time=menu.addAction("修改时间…");
        auto info=menu.addAction("文件属性");
        auto link=menu.addAction("读取链接目标");
        info->setEnabled(item!=nullptr);
        link->setEnabled(kind=="symlink");
        time->setEnabled(kind=="file" || kind=="directory");
        rename->setEnabled(item!=nullptr);
        remove->setEnabled(item!=nullptr);
        mode->setEnabled(kind=="file" || kind=="directory");
        owner->setEnabled(mode->isEnabled());
        copy->setEnabled(kind=="file");
        move->setEnabled(item!=nullptr);
        auto chosen=menu.exec(entries.viewport()->mapToGlobal(point));
        if(!chosen || !fileOps || originalGeneration!=generation || originalDirectory!=requestedPath) return;
        bool ok=false;
        if(chosen==info) operation({{"operation","STAT"},{"paths",QJsonArray{child(name)}}});
        else if(chosen==link) operation({{"operation","READLINK"},{"path",child(name)}});
        else if(chosen==time) {
            const auto input=QInputDialog::getText(this,"设置修改时间","ISO 8601 日期与时间（含时区）",
                QLineEdit::Normal,QDateTime::currentDateTime().toString(Qt::ISODateWithMs),&ok);
            if(!ok || !fileOps || originalGeneration!=generation || originalDirectory!=requestedPath) return;
            const auto date=QDateTime::fromString(input,Qt::ISODateWithMs);
            if(!date.isValid() || date.toMSecsSinceEpoch()<0) {message.setText("日期或时间无效");return;}
            operation({{"operation","UTIME"},{"path",child(name)},{"mtime_ms",date.toMSecsSinceEpoch()}});
        } else if(chosen==makeFile || chosen==makeDirectory || chosen==rename) {
            const auto filename=QInputDialog::getText(this,chosen->text(),"名称",QLineEdit::Normal,
                chosen==rename?name:QString(),&ok);
            if(!ok || !fileOps || originalGeneration!=generation || originalDirectory!=requestedPath || !safeName(filename)) return;
            if(chosen==rename) operation({{"operation","RENAME_ENTRY"},{"path",child(name)},{"destination",child(filename)}});
            else operation({{"operation",chosen==makeFile?"CREATE_FILE":"CREATE_DIRECTORY"},{"path",child(filename)}});
        } else if(chosen==remove) {
            if(QMessageBox::question(this,"确认删除",QString("永久删除 %1？").arg(child(name)),
                QMessageBox::Yes|QMessageBox::No,QMessageBox::No)==QMessageBox::Yes &&
                fileOps && originalGeneration==generation && originalDirectory==requestedPath)
                operation({{"operation","REMOVE_ENTRY"},{"path",child(name)}});
        } else if(chosen==copy || chosen==move) {
            auto destination=QInputDialog::getText(this,chosen->text(),"远端目标绝对路径",
                QLineEdit::Normal,child(name),&ok);
            if(!ok || !fileOps || originalGeneration!=generation || originalDirectory!=requestedPath || !destination.startsWith('/')) return;
            operation({{"operation",chosen==copy?"COPY_FILE":"RENAME_ENTRY"},
                {"path",child(name)},{"destination",destination}});
        } else if(chosen==owner) {
            auto ids=QInputDialog::getText(this,"修改属主和组","输入 UID:GID",
                QLineEdit::Normal,{},&ok).split(':');
            if(!ok || !fileOps || originalGeneration!=generation || originalDirectory!=requestedPath || ids.size()!=2) return;
            bool groupOk=false;
            const auto uid=ids[0].toUInt(&ok);
            const auto gid=ids[1].toUInt(&groupOk);
            if(!ok || !groupOk || uid==0xffffffffu || gid==0xffffffffu) {
                message.setText("请输入有效 UID 和 GID");
                return;
            }
            operation({{"operation","CHOWN"},{"path",child(name)},{"uid",qint64(uid)},{"gid",qint64(gid)}});
        } else {
            const auto answer=QInputDialog::getText(this,"修改权限","八进制权限（000 至 777）",QLineEdit::Normal,{},&ok);
            if(!ok || !fileOps || originalGeneration!=generation || originalDirectory!=requestedPath) return;
            const auto value=answer.toUInt(&ok,8);
            if(!ok || value>0777) { message.setText("权限必须是 000 至 777 的八进制数"); return; }
            operation({{"operation","CHMOD"},{"path",child(name)},{"mode",static_cast<int>(value)}});
        }
    }
public:
    std::function<void()> wake;
    std::function<void(QString)> openEditor, openHex, analyzeElf;
    std::function<void(QString, QString)> startDownload, startUpload;
    // Called only after certificate verification. A changed public key starts a new collection.
    void setEndpoint(const QString& verifiedEndpoint) {
        ++generation;
        settingsKey.clear();
        directories.clear();
        if(!verifiedEndpoint.isEmpty()) {
            settingsKey="fileBookmarks/"+QString::fromLatin1(
                QCryptographicHash::hash(verifiedEndpoint.toUtf8(),QCryptographicHash::Sha256).toHex());
            const auto stored=QSettings(QSettings::IniFormat,QSettings::UserScope,"EmbeddedRemoteStudio","HostStudio").value(settingsKey).toStringList();
            for(const auto& directory:stored) {
                if(directories.size()>=32) break;
                if(directory.startsWith('/') && !directory.contains(QChar()) && !directories.contains(directory))
                    directories.append(directory);
            }
        }
        rebuildBookmarks();
    }
    Files() {
        auto layout = new QVBoxLayout(this);
        auto bar = new QHBoxLayout;
        layout->addLayout(bar);
        for (QWidget* widget : QList<QWidget*>{&parent,&path,&open,&next}) bar->addWidget(widget);
        auto filters=new QHBoxLayout;
        layout->addLayout(filters);
        hidden.setChecked(true);
        hidden.setObjectName("remoteShowHidden");
        sortNames.setObjectName("remoteSortNames");
        pattern.setPlaceholderText("文件名，例如 *.cpp");
        pattern.setObjectName("remoteNamePattern");
        depth.setRange(0,8);
        depth.setValue(1);
        depth.setPrefix("子目录深度 ");
        search.setObjectName("searchRemoteNames");
        search.setEnabled(false);
        for(QWidget* w:QList<QWidget*>{&hidden,&sortNames,&pattern,&depth,&search}) filters->addWidget(w);
        connect(&hidden,&QCheckBox::toggled,this,[this]{schedule(false);});
        connect(&sortNames,&QCheckBox::toggled,this,[this]{schedule(false);});
        connect(&search,&QPushButton::clicked,this,[this]{
            if(!directoryLoaded || readOnlyDirectory || queued || operationInFlight) return;
            if(pattern.text().isEmpty() || pattern.text().contains('/')) {message.setText("请输入不含斜杠的文件名模式");return;}
            operation({{"operation","SEARCH_NAME"},{"root",requestedPath},{"pattern",pattern.text()},
                       {"show_hidden",hidden.isChecked()},{"max_depth",depth.value()},{"limit",500}});
        });
        connect(&pattern,&QLineEdit::returnPressed,&search,&QPushButton::click);
        bookmark.setObjectName("bookmarkRemoteDirectory");
        favorites.setObjectName("remoteFavorites");
        favorites.setText("收藏夹");
        favorites.setPopupMode(QToolButton::InstantPopup);
        favorites.setMenu(&saved);
        bar->addWidget(&bookmark);
        bar->addWidget(&favorites);
        connect(&bookmark,&QPushButton::clicked,this,[this]{
            if(!directoryLoaded || settingsKey.isEmpty() || queued || operationInFlight || !requestedPath.startsWith('/')) return;
            auto changed=directories;
            if(!changed.removeOne(requestedPath)) {
                if(changed.size()>=32) {message.setText("每台设备最多收藏 32 个目录");return;}
                changed.prepend(requestedPath);
            }
            QSettings settings(QSettings::IniFormat,QSettings::UserScope,"EmbeddedRemoteStudio","HostStudio");
            settings.setValue(settingsKey,changed);
            settings.sync();
            if(settings.status()!=QSettings::NoError) {message.setText("无法保存收藏夹");return;}
            directories=changed;
            rebuildBookmarks();
        });
        rebuildBookmarks();
        entries.setHeaderLabels({"名称","类型","字节","权限","属主:组","修改时间"});
        entries.setAcceptDrops(true);
        entries.viewport()->setAcceptDrops(true);
        entries.viewport()->installEventFilter(this);
        entries.setToolTip("可将单个本地普通文件拖到这里，确认后上传到当前目录");
        entries.header()->setSectionResizeMode(0,QHeaderView::Stretch);
        layout->addWidget(&entries);
        message.setTextFormat(Qt::PlainText);
        entries.setContextMenuPolicy(Qt::CustomContextMenu);
        connect(&entries,&QTreeWidget::customContextMenuRequested,this,[this](const QPoint& point){fileMenu(point);});
        layout->addWidget(&message);
        layout->addWidget(&download);
        layout->addWidget(&upload);
        layout->addWidget(&edit);
        layout->addWidget(&hexEdit);
        layout->addWidget(&elf);
        elf.setEnabled(false);
        connect(&elf,&QPushButton::clicked,this,[this]{
            auto item=entries.currentItem();
            if(item && analyzeElf) analyzeElf((requestedPath.endsWith('/')?requestedPath:requestedPath+"/")+item->text(0));
        });
        hexEdit.setObjectName("openRemoteHex");
        hexEdit.setEnabled(false);
        connect(&hexEdit,&QPushButton::clicked,this,[this]{
            auto item=entries.currentItem();
            if(item && openHex) openHex((requestedPath.endsWith('/')?requestedPath:requestedPath+"/")+item->text(0));
        });
        entries.setObjectName("fileEntries");
        path.setObjectName("remoteDirectory");
        edit.setObjectName("editRemoteText");
        edit.setEnabled(false);
        connect(&edit,&QPushButton::clicked,this,[this]{
            auto item=entries.currentItem();
            if(!item || !openEditor) return;
            openEditor((requestedPath.endsWith('/')?requestedPath:requestedPath+"/")+item->text(0));
        });
        upload.setEnabled(false);
        connect(&upload,&QPushButton::clicked,this,[this]{
            auto directory=requestedPath;
            const auto initial=generation;
            auto source=QFileDialog::getOpenFileName(this,"选择上传文件");
            if(source.isEmpty() || !startUpload || initial!=generation || directory!=requestedPath || !upload.isEnabled()) return;
            auto target=(directory.endsWith('/')?directory:directory+"/")+QFileInfo(source).fileName();
            startUpload(source,target);
        });
        layout->addWidget(&transfer);
        download.setEnabled(false);
        connect(&entries,&QTreeWidget::currentItemChanged,this,[this](QTreeWidgetItem* item){
            download.setEnabled(!readOnlyDirectory && item && item->text(1)=="file");
            edit.setEnabled(!readOnlyDirectory && editorSupported && item && (item->text(1)=="file" || item->text(1)=="symlink"));
            hexEdit.setEnabled(!readOnlyDirectory && hexSupported && item && (item->text(1)=="file" || item->text(1)=="symlink" ||
                (item->text(1)=="block" && blockNodes.contains(QDir::cleanPath(requestedPath+"/"+item->text(0))))));
            elf.setEnabled(debugSupported && item && item->text(1)=="file");
        });
        connect(&download,&QPushButton::clicked,this,[this]{
            auto item=entries.currentItem();
            if(!item || !startDownload) return;
            auto name=item->text(0);
            auto source=(requestedPath.endsWith('/')?requestedPath:requestedPath+"/")+name;
            const auto initial=generation;
            auto target=QFileDialog::getSaveFileName(this,"保存远程文件",name);
            if(!target.isEmpty() && initial==generation && download.isEnabled()) startDownload(source,target);
        });
        next.setEnabled(false);
        connect(&open,&QPushButton::clicked,this,[this]{schedule(false);});
        connect(&path,&QLineEdit::returnPressed,this,[this]{schedule(false);});
        connect(&parent,&QPushButton::clicked,this,[this]{
            auto base=requestedPath.section('/',0,-2);
            path.setText(base.isEmpty()?"/":base);
            schedule(false);
        });
        connect(&next,&QPushButton::clicked,this,[this]{path.setText(requestedPath); schedule(true);});
        connect(&entries,&QTreeWidget::itemDoubleClicked,this,[this](QTreeWidgetItem* item){
            if(item->text(1)!="directory") return;
            path.setText((requestedPath.endsWith('/')?requestedPath:requestedPath+"/")+item->text(0));
            schedule(false);
        });
    }
    void schedule(bool more) {
        queued=true;
        continuation=more;
        if(wake) wake();
    }
    bool pending() const { return queued; }
    QJsonObject request() {
        queued=false;
        if(!nextOperation.isEmpty()) {
            operationInFlight=true;
            pendingAction=nextOperation["operation"].toString();
            setEnabled(false);
            return std::exchange(nextOperation,QJsonObject{});
        }
        ++generation;
        requestedPath=QDir::cleanPath(path.text());
        setEnabled(false);
        return {{"operation",continuation?"NEXT_DIRECTORY_PAGE":"LIST_DIRECTORY"},{"path",requestedPath},
            {"sort",sortNames.isChecked()?"name":"none"},{"show_hidden",hidden.isChecked()}};
    }
    void showPage(const QJsonObject& reply) {
        if(operationInFlight) {
            setEnabled(true);
            operationInFlight=false;
            if(reply["status"]=="success") {
                if(pendingAction=="SEARCH_NAME" || pendingAction=="STAT" || pendingAction=="READLINK") {
                    showDetails(reply["data"].toObject());
                    return;
                }
                path.setText(requestedPath);
                schedule(false);
            } else message.setText(reply["error"].toString());
            return;
        }
        directoryLoaded=reply["status"]=="success";
        entries.clear();
        setEnabled(true);
        auto page=reply["data"].toObject();
        next.setEnabled(page["more"].toBool());
        readOnlyDirectory=page["read_only"].toBool();
        upload.setEnabled(directoryLoaded && !readOnlyDirectory);
        search.setEnabled(directoryLoaded && !readOnlyDirectory);
        rebuildBookmarks();
        message.setText(reply.contains("error")?reply["error"].toString():requestedPath);
        for(const auto& entry:page["entries"].toArray()) {
            auto row=entry.toObject();
            const auto name=row["name"].toString();
            if(name.isEmpty() || name=="." || name==".." || name.contains('/') || name.contains(QChar())) continue;
            const auto kind=row["type"].toString("unknown");
            auto size=row["size"].toVariant().toString();
            if(row["virtual"].toBool()) size="虚拟";
            if(row.contains("major")) size=QString("%1:%2").arg(row["major"].toInteger()).arg(row["minor"].toInteger());
            const auto owner=row.contains("uid")?QString("%1:%2").arg(row["uid"].toInteger()).arg(row["gid"].toInteger()):QString();
            const auto modified=row.contains("mtime_ms")?QDateTime::fromMSecsSinceEpoch(row["mtime_ms"].toInteger())
                .toString("yyyy-MM-dd HH:mm:ss"):QString();
            auto item=new QTreeWidgetItem(&entries,{name,kind,size,
                row.contains("mode")?QString::number(row["mode"].toInt(),8):QString(),owner,modified});
            const auto icon=kind=="directory"?QStyle::SP_DirIcon:kind=="symlink"?QStyle::SP_FileLinkIcon:
                kind=="block" || kind=="character"?QStyle::SP_DriveHDIcon:QStyle::SP_FileIcon;
            item->setIcon(0,style()->standardIcon(icon));
            if(row["kernel_interface"].toBool()) item->setToolTip(0,"内核接口（只读）");
        }
    }
    void setFileOps(bool supported) { fileOps=supported; }
    void setEditorSupported(bool supported) { editorSupported=supported; edit.setEnabled(false); }
    void setHexSupported(bool supported,QJsonArray nodes={}) { blockNodes=nodes; hexSupported=supported; hexEdit.setEnabled(false); }
    void setDebugSupported(bool supported) { debugSupported=supported; elf.setEnabled(false); }
    void openDirectory(const QString& directory) { path.setText(directory); schedule(false); }
    void showTransfer(const QString& text) { transfer.setText(text); }
    void reset() {
        entries.clear();
        nextOperation={};
        search.setEnabled(false);
        pendingAction.clear();
        for(auto dialog:findChildren<QDialog*>(QString(),Qt::FindDirectChildrenOnly)) dialog->close();
        operationInFlight=directoryLoaded=false;
        setEndpoint({});
        message.clear();
        queued=true;
        continuation=false;
        upload.setEnabled(false);
        setEnabled(true);
        next.setEnabled(false);
    }
};
