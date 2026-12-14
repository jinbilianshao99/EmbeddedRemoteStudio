#pragma once

#include "protocol.hpp"
#include "errors.hpp"
#include <QtWidgets>
#include <functional>
#include <utility>

class HexEditor : public QWidget {
    QPlainTextEdit hex;
    QTableView preview;
    QPushButton compare{"本页对比"},undo{"撤销上次写入"};
    QLabel editLabel;
    QLineEdit search, jump;
    QLabel title{"从文件浏览页选择二进制文件"}, status;
    QPushButton previous{"上一页"}, next{"下一页"}, go{"跳转（十六进制）"},
        reload{"重新读取"}, save{"保存并备份"}, find{"本页查找"}, findRemote{"搜索远端文件"}, nextSearch{"继续搜索"};
    QByteArray original;
    bool blockDevice=false;
    QString path, version, savedNotice;
    QJsonObject queued;
    QString previousSearch;
    qint64 nextSearchOffset=-1;
    qint64 offset=0, length=0;
    bool enabled=false, busy=false, editable=false, conflict=false, modified=false;

    static bool parse(const QString& text,QByteArray& bytes) {
        QByteArray compact;
        for(auto ch:text) {
            if(ch.isSpace()) continue;
            if(!((ch>='0' && ch<='9') || (ch>='A' && ch<='F') || (ch>='a' && ch<='f')) ||
               compact.size()>=qsizetype(studio::hexPageBytes*2)) return false;
            compact.append(ch.toLatin1());
        }
        if(compact.size()%2) return false;
        bytes=QByteArray::fromHex(compact);
        return true;
    }

    static QString address(qint64 value) {
        return QString::number(value,16).toUpper().rightJustified(8,'0');
    }

    // A 256 KiB read-only virtual table with one bounded 4 KiB edit pane.
    // Only visible cells are formatted. Four 64 KiB reads share one version.
    struct Window : QAbstractTableModel {
        QByteArray bytes,edits;
        qint64 base=0,editPosition=0;
        int rowCount(const QModelIndex& parent={}) const override {return parent.isValid()?0:int((bytes.size()+15)/16);}
        int columnCount(const QModelIndex& parent={}) const override {return parent.isValid()?0:3;}
        QVariant headerData(int section,Qt::Orientation orientation,int role) const override {
            if(role!=Qt::DisplayRole) return {};
            if(orientation==Qt::Vertical) return section+1;
            return section==0?"偏移":section==1?"HEX 字节":"ASCII";
        }
        QVariant data(const QModelIndex& index,int role) const override {
            if(!index.isValid() || (role!=Qt::DisplayRole && role!=Qt::FontRole)) return {};
            const auto pos=index.row()*16;
            const auto local=pos-editPosition;
            const auto row=local>=0 && local<edits.size()?edits.mid(local,16):bytes.mid(pos,16);
            if(role==Qt::FontRole) {
                if(row==bytes.mid(pos,16)) return {};
                auto font=QFontDatabase::systemFont(QFontDatabase::FixedFont);
                font.setBold(true);
                return font;
            }
            if(index.column()==0) return address(base+pos);
            if(index.column()==1) return QString::fromLatin1(row.toHex(' ').toUpper());
            QString printable;
            for(unsigned char byte:row) printable+=byte>=32 && byte<=126?QChar(byte):QChar('.');
            return printable;
        }
        void replace(qint64 start,QByteArray value) {
            beginResetModel();
            bytes=std::move(value);
            edits.clear();
            base=start;
            editPosition=0;
            endResetModel();
        }
        void edit(qint64 start,const QByteArray& value) {
            editPosition=start-base;
            edits=value;
            if(rowCount()) emit dataChanged(index(0,0),index(rowCount()-1,2));
        }
    } model;
    static constexpr qint64 small=studio::hexPageBytes,windowSize=256*1024;
    qint64 target=0,fetchBase=0;
    QByteArray incoming;
    QJsonObject first;
    QJsonObject undoWrite;
    bool wide=false;
    qint64 stride() const {return wide?windowSize:small;}
    void draw(const QByteArray& bytes) {
        model.edit(offset,bytes.size()==original.size()?bytes:QByteArray{});
    }
    void selectPosition(qint64 position) {
        offset=qMax(model.base,position/small*small);
        original=model.bytes.mid(offset-model.base,small);
        QString formatted;
        for(qsizetype i=0;i<original.size();i+=16) {
            if(i) formatted+='\n';
            formatted+=QString::fromLatin1(original.mid(i,16).toHex(' ').toUpper());
        }
        const QSignalBlocker block(hex);
        hex.setPlainText(formatted);
        modified=false;
        draw(original);
        jump.setText(address(position));
        const int row=int((position-model.base)/16);
        if(row>=0 && row<model.rowCount()) {
            preview.selectRow(row);
            preview.scrollTo(model.index(row,0));
        }
        editLabel.setText(QString("定长编辑区 · 0x%1 · %2 字节（双击上方任一行切换区间）")
            .arg(address(offset)).arg(original.size()));
        updateActions();
    }
    bool discard() {
        return !modified || QMessageBox::question(this,"未保存的 HEX 修改","放弃本页的修改？",
            QMessageBox::Discard|QMessageBox::Cancel,QMessageBox::Cancel)==QMessageBox::Discard;
    }

    void updateActions() {
        const bool ready=enabled && !busy && !path.isEmpty();
        previous.setEnabled(ready && model.base>=stride());
        next.setEnabled(ready && length-model.base>stride());
        compare.setEnabled(ready && !blockDevice && !modified);
        undo.setEnabled(ready && !modified && !conflict && !blockDevice && !undoWrite.isEmpty() &&
                        undoWrite["version"].toString()==version && undoWrite["path"].toString()==path);
        go.setEnabled(ready);
        reload.setEnabled(ready);
        hex.setReadOnly(busy || !editable || path.isEmpty());
        QByteArray bytes;
        const bool valid=parse(hex.toPlainText(),bytes);
        save.setEnabled(ready && editable && !version.isEmpty() && !conflict && modified && valid && bytes.size()==original.size());
        find.setEnabled(ready && valid && bytes.size()==original.size());
        findRemote.setEnabled(ready && !blockDevice);
        nextSearch.setEnabled(ready && !blockDevice && nextSearchOffset>=0 && search.text()==previousSearch);
    }

    void request(QJsonObject body) {
        queued=std::move(body);
        busy=true;
        updateActions();
        if(wake) wake();
    }

    void load(const QString& file,qint64 position) {
        first={};
        incoming.clear();
        target=position;
        fetchBase=position/(file==path?stride():windowSize)*(file==path?stride():windowSize);
        request({{"operation","READ_HEX"},{"path",file},{"offset",fetchBase},{"length",qint64(studio::chunkSize)}});
    }

    void navigate(qint64 position) {
        const auto token=version;
        if(discard() && enabled && !busy && !token.isEmpty() && token==version) load(path,position);
    }

public:
    std::function<void()> wake;

    HexEditor() {
        title.setTextFormat(Qt::PlainText);
        status.setTextFormat(Qt::PlainText);
        status.setWordWrap(true);
        status.setObjectName("hexStatus");
        auto layout=new QVBoxLayout(this);
        layout->addWidget(&title);
        auto bar=new QHBoxLayout;
        layout->addLayout(bar);
        previous.setObjectName("previousHexWindow");
        next.setObjectName("nextHexWindow");
        undo.setObjectName("undoHexWrite");
        compare.setObjectName("compareHexWindow");
        jump.setObjectName("jumpHexOffset");
        go.setObjectName("jumpHexButton");
        jump.setPlaceholderText("偏移");
        jump.setMaximumWidth(120);
        for(QWidget* widget:QList<QWidget*>{&previous,&next,&jump,&go,&reload,&save}) bar->addWidget(widget);
        auto searchBar=new QHBoxLayout;
        layout->addLayout(searchBar);
        search.setPlaceholderText("例如 7E 01 A3");
        searchBar->addWidget(&search);
        searchBar->addWidget(&find);
        searchBar->addWidget(&findRemote);
        searchBar->addWidget(&nextSearch);
        searchBar->addWidget(&compare);
        connect(&compare,&QPushButton::clicked,this,[this]{
            const auto token=version,source=path;
            bool ok=false;
            auto other=QInputDialog::getText(this,"按 4 KiB 块比较","另一份文件的绝对路径",QLineEdit::Normal,{},&ok);
            if(!ok || !enabled || busy || modified || source!=path || token!=version || !other.startsWith('/')) return;
            request({{"operation","HEX_DIFF"},{"path_a",path},{"path_b",other},{"offset",model.base},{"length",stride()}});
        });
        connect(&undo,&QPushButton::clicked,this,[this]{
            const auto restore=undoWrite;
            QMessageBox confirm(QMessageBox::Question,"撤销上次定长写入",
                "用上次保存前的字节还原该区间？还原前也会备份。",QMessageBox::Yes|QMessageBox::Cancel,this);
            confirm.setDefaultButton(QMessageBox::Cancel);
            confirm.setTextFormat(Qt::PlainText);
            confirm.setInformativeText(QString("%1 · 0x%2 · %3 字节").arg(path)
                .arg(address(restore["offset"].toInteger())).arg(restore["length"].toInteger()));
            if(confirm.exec()!=QMessageBox::Yes || !enabled || busy || !undo.isEnabled() || restore!=undoWrite) return;
            request(restore);
        });
        connect(&search,&QLineEdit::textChanged,this,[this]{updateActions();});
        auto remoteSearch=[this](qint64 start){
            QByteArray pattern;
            if(!parse(search.text(),pattern) || pattern.isEmpty() || pattern.size()>256) {
                status.setText("远端搜索支持 1 至 256 个连续字节");
                return;
            }
            previousSearch=search.text();
            nextSearchOffset=-1;
            request({{"operation","FIND_HEX"},{"path",path},{"offset",start},{"pattern",QString::fromLatin1(pattern.toHex())}});
        };
        connect(&findRemote,&QPushButton::clicked,this,[remoteSearch]{remoteSearch(0);});
        connect(&nextSearch,&QPushButton::clicked,this,[this,remoteSearch]{remoteSearch(nextSearchOffset);});
        preview.setModel(&model);
        preview.setObjectName("hexWindow");
        connect(&preview,&QTableView::doubleClicked,this,[this](const QModelIndex& row){
            if(!row.isValid() || !enabled || busy) return;
            const auto selected=model.base+qint64(row.row())*16;
            const auto token=version;
            if(discard() && enabled && !busy && token==version) selectPosition(selected);
        });
        preview.horizontalHeader()->setSectionResizeMode(1,QHeaderView::Stretch);
        preview.setEditTriggers(QAbstractItemView::NoEditTriggers);
        preview.setSelectionBehavior(QAbstractItemView::SelectRows);
        preview.setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
        layout->addWidget(&preview,2);
        hex.setObjectName("hexPageText");
        save.setObjectName("saveHexPage");
        hex.setFont(preview.font());
        hex.setPlaceholderText("修改当前页的十六进制字节。空格和换行用于排版。");
        auto editBar=new QHBoxLayout;
        editBar->addWidget(&editLabel);
        editBar->addStretch();
        editBar->addWidget(&undo);
        layout->addLayout(editBar);
        layout->addWidget(&hex,1);
        layout->addWidget(&status);

        connect(&previous,&QPushButton::clicked,this,[this]{navigate(model.base-stride());});
        connect(&next,&QPushButton::clicked,this,[this]{navigate(model.base+stride());});
        connect(&reload,&QPushButton::clicked,this,[this]{
            navigate(offset);
        });
        connect(&go,&QPushButton::clicked,this,[this]{
            bool ok=false;
            auto value=jump.text().toLongLong(&ok,16);
            if(!ok || value<0 || value>=length) { status.setText("偏移超出文件范围"); return; }
            navigate(value);
        });
        connect(&find,&QPushButton::clicked,this,[this]{
            QByteArray pattern, bytes;
            if(!parse(search.text(),pattern) || pattern.isEmpty() || !parse(hex.toPlainText(),bytes)) {
                status.setText("请输入完整的十六进制字节");
                return;
            }
            auto view=model.bytes;
            view.replace(offset-model.base,original.size(),bytes);
            auto index=view.indexOf(pattern);
            if(index<0) status.setText("本页未找到");
            else {
                preview.selectRow(index/16);
                preview.scrollTo(model.index(index/16,0));
                status.setText("本页匹配偏移 0x"+address(model.base+index));
            }
        });
        connect(&hex,&QPlainTextEdit::textChanged,this,[this]{
            QByteArray data;
            const bool valid=parse(hex.toPlainText(),data);
            modified=!valid || data!=original;
            if(valid) {
                draw(data);
                if(data.size()!=original.size()) status.setText("定长编辑，保存前请恢复到原页字节数");
            }
            else status.setText("请输入完整的十六进制字节，每页最多 4096 字节");
            updateActions();
        });
        connect(&save,&QPushButton::clicked,this,[this]{
            QByteArray bytes;
            if(!parse(hex.toPlainText(),bytes)) return;
            QJsonObject edit{{"operation","SAVE_HEX"},{"path",path},{"offset",offset},{"version",version},
                             {"hex",QString::fromLatin1(bytes.toHex())}};
            if(blockDevice) {
                const auto expected=version;
                QMessageBox prompt(QMessageBox::Warning,"确认直接写入块设备",
                    "本次写入没有备份，无法自动撤销。请确认设备、偏移和字节数。",
                    QMessageBox::Yes|QMessageBox::Cancel,this);
                prompt.setTextFormat(Qt::PlainText);
                prompt.setDefaultButton(QMessageBox::Cancel);
                prompt.setInformativeText(QString("%1 · 偏移 %2 · %3 字节").arg(path).arg(offset).arg(bytes.size()));
                if(prompt.exec()!=QMessageBox::Yes || !enabled || busy || expected!=version || version.isEmpty()) return;
                edit["danger_mode"]=true;
            } else edit["length"]=qint64(bytes.size());
            request(edit);
        });
        updateActions();
    }

    bool dirty() const { return modified; }
    bool pending() const { return !queued.isEmpty(); }
    QJsonObject takeRequest() { return std::exchange(queued,QJsonObject{}); }
    void setSupported(bool supported) { enabled=supported; updateActions(); }

    void openPath(const QString& file) {
        if(!enabled || busy || !discard()) return;
        if(enabled && !busy) load(file,0);
    }

    void disconnectSession() {
        queued={};
        first={};
        undoWrite={};
        incoming.clear();
        savedNotice.clear();
        nextSearchOffset=-1;
        busy=false;
        enabled=false;
        version.clear();
        if(modified) status.setText("连接已断开。本地修改已保留，保存结果请以远端为准。");
        else {
            path.clear();
            original.clear();
            hex.clear();
            model.replace(0,{});
            editLabel.clear();
            title.setText("从文件浏览页选择二进制文件");
            status.clear();
            editable=false;
        }
        updateActions();
    }

    void showReply(const QJsonObject& sent,const QJsonObject& reply) {
        busy=false;
        if(reply["status"]!="success") {
            first={};
            incoming.clear();
            conflict=conflict || reply["code"].toInt()==static_cast<int>(studio::ErrorCode::VersionConflict);
            if(!savedNotice.isEmpty()) {
                status.setText(savedNotice+"。重新读取失败："+reply["error"].toString());
                savedNotice.clear();
                updateActions();
                return;
            }
            status.setText(reply["error"].toString("HEX 请求失败"));
        } else {
            auto data=reply["data"].toObject();
            if(sent["operation"]=="FIND_HEX") {
                QStringList matches;
                for(const auto& value:data["matches"].toArray()) matches.append("0x"+address(value.toInteger()));
                nextSearchOffset=data["more"].toBool()?data["next_offset"].toInteger(-1):-1;
                status.setText(matches.isEmpty()?"本次扫描无匹配":QString("匹配 %1 处：%2").arg(matches.size()).arg(matches.join(", ")));
                status.setWordWrap(true);
            } else if(sent["operation"]=="HEX_DIFF") {
                if(data["version_a"].toString()!=version) {
                    conflict=true;
                    status.setText("远端已修改，请重新读取后再比较。");
                } else {
                    QStringList rows;
                    for(const auto& block:data["blocks"].toArray())
                        rows.append("0x"+address(block.toObject()["offset"].toInteger()));
                    status.setText(rows.isEmpty()?"本页范围无差异":QString("本页 %1 个不同块：%2").arg(rows.size()).arg(rows.join(", ")));
                }
            } else if(sent["operation"]=="SAVE_HEX") {
                if(!blockDevice && data["verified"].toBool() && !sent["undo"].toBool()) {
                    undoWrite={{"operation","SAVE_HEX"},{"path",path},{"offset",offset},{"length",qint64(original.size())},
                               {"hex",QString::fromLatin1(original.toHex())},{"version",data["version"]},{"undo",true}};
                } else undoWrite={};
                modified=false;
                length=data["size"].toInteger();
                version=data["version"].toString();
                savedNotice=blockDevice?"块设备已写入并回读校验":
                    (sent["undo"].toBool()?"上次写入已撤销，回读校验通过。备份：":"已保存，备份：")+data["backup"].toString();
                status.setText(savedNotice);
                conflict=true;
                editable=false;
                load(path,sent["offset"].toInteger());
            } else {
                const auto position=data["offset"].toInteger(-1);
                const auto size=data["size"].toInteger(-1);
                const auto supplied=data["hex"].toString().toLatin1();
                const auto chunk=QByteArray::fromHex(supplied);
                const bool large=data["range_io"].toBool() && !data["block_device"].toBool();
                const auto step=large?qint64(studio::chunkSize):small;
                const auto available=size>=position && position>=0?size-position:-1;
                if(position!=sent["offset"].toInteger() || position!=fetchBase+incoming.size() ||
                   available<0 || chunk.size()!=qMin(step,available) || supplied.size()!=chunk.size()*2 ||
                   chunk.toHex()!=supplied.toLower() || incoming.size()+chunk.size()>windowSize ||
                   data["version"].toString().isEmpty() ||
                   (!first.isEmpty() && (first["version"]!=data["version"] || first["size"]!=data["size"] || !large))) {
                    first={};
                    incoming.clear();
                    status.setText("分页响应不完整或版本已变化，已保留原页。请重新读取。");
                    updateActions();
                    return;
                }
                if(first.isEmpty()) first=data;
                incoming+=chunk;
                if(large && incoming.size()<windowSize && incoming.size()<size-fetchBase) {
                    request({{"operation","READ_HEX"},{"path",sent["path"]},{"offset",fetchBase+incoming.size()},
                             {"length",qint64(studio::chunkSize)},{"expected_version",first["version"]}});
                    return;
                }
                if(path!=sent["path"].toString() || data["version"].toString()!=version) nextSearchOffset=-1;
                path=sent["path"].toString();
                length=size;
                version=first["version"].toString();
                if(undoWrite["path"]!=sent["path"] || undoWrite["version"]!=first["version"]) undoWrite={};
                blockDevice=first["block_device"].toBool();
                wide=large;
                save.setText(blockDevice?"直接写入并校验":"保存并备份");
                editable=first["editable"].toBool();
                conflict=false;
                model.replace(fetchBase,std::exchange(incoming,QByteArray{}));
                selectPosition(length>0?qBound(fetchBase,target,length-1):0);
                const auto shown=first.contains("resolved_path")?path+" → "+first["resolved_path"].toString():path;
                title.setText(shown+" · "+QLocale().formattedDataSize(length)+
                    (wide?QString(" · 256 KiB 窗口 · 0x%1").arg(address(model.base)):QString()));
                if(!savedNotice.isEmpty()) status.setText(std::exchange(savedNotice,QString{}));
                else if(blockDevice) status.setText(QString("块设备 · 扇区 %1 字节 · 直接写入无备份").arg(first["sector_size"].toInt()));
                else status.setText(editable?"修改后按原长度写入，写前备份。加粗行表示与原始字节不同。":"文件只读或不可安全覆写。");
                first={};
            }
        }
        updateActions();
    }
};
