#pragma once

#include <QtWidgets>
#include <functional>
#include <utility>
#include <memory>

class AuditCenter : public QWidget {
    QTreeWidget entries;
    QLineEdit filter;
    QComboBox result;
    QCheckBox timeRange{"限定时间"};
    QDateTimeEdit since, until;
    QPushButton search{"查询"}, newer{"上一页"}, older{"下一页"};
    QPushButton exportRecords{"导出 JSON 或 CSV"};
    QLabel status;
    QJsonArray records, filtered;
    QWidget *queryBar, *timeBar;
    QJsonObject queued, applied;
    QList<qint64> cursors;
    qint64 offset=0, nextOffset=0;
    QString exportPath;
    bool snapshot=false;
    int sequence=0;
    std::unique_ptr<QSaveFile> destination;
    bool paged=false, loaded=false, busy=false, more=false;

    static QStringList columns(const QJsonObject& record) {
        const auto time=record["time_ms"].toInteger(record["time"].toInteger()*1000);
        return {QDateTime::fromMSecsSinceEpoch(time).toLocalTime().toString(Qt::ISODateWithMs),
                record["peer"].toString(),record["operation"].toString(),record["outcome"].toString()};
    }

    void actions() {
        search.setEnabled(!busy);
        newer.setEnabled(!busy && !cursors.isEmpty() && loaded);
        older.setEnabled(!busy && more);
        exportRecords.setEnabled(!busy && !filtered.isEmpty());
    }

    void render() {
        entries.clear();
        filtered={};
        const auto needle=paged?QString():filter.text().trimmed();
        for(const auto& record:records) {
            auto cells=columns(record.toObject());
            if(!needle.isEmpty() && !cells.join(" ").contains(needle,Qt::CaseInsensitive)) continue;
            filtered.append(record);
            new QTreeWidgetItem(&entries,cells);
        }
        actions();
    }
    static QByteArray csv(const QJsonArray& rows) {
        QByteArray data="time,peer,operation,outcome\r\n";
        for(const auto& row:rows) {
            auto fields=columns(row.toObject());
            for(auto& value:fields) {
                if(!value.isEmpty() && QString("=+-@").contains(value.front())) value.prepend('\'');
                value.replace("\"","\"\"");
                value='"'+value+'"';
            }
            data+=fields.join(',').toUtf8()+"\r\n";
        }
        return data;
    }

    bool beginQuery() {
        const auto cutoff=timeRange.isChecked()?until.dateTime():QDateTime::currentDateTime();
        QJsonObject params{{"until_ms",cutoff.toMSecsSinceEpoch()},{"operation",filter.text().trimmed()},
                           {"result",result.currentData().toString()}};
        if(timeRange.isChecked()) {
            if(since.dateTime()>cutoff) {
                status.setText("开始时间必须早于结束时间");
                return false;
            }
            params["since_ms"]=since.dateTime().toMSecsSinceEpoch();
        }
        applied=std::move(params);
        cursors.clear();
        return true;
    }

    QJsonObject query(qint64 start) const {
        auto params=applied;
        params["offset"]=start;
        params["limit"]=100;
        return {{"operation","QUERY_AUDIT"},{"params",params}};
    }

    void schedule(QJsonObject request) {
        queued=std::move(request);
        busy=true;
        actions();
        if(wake) wake();
    }

    void save(const QString& path,const QByteArray& body,const QString& completed) {
        QSaveFile target(path);
        if(!target.open(QIODevice::WriteOnly) || target.write(body)!=body.size() || !target.commit())
            status.setText(target.errorString());
        else status.setText(completed);
    }
public:
    std::function<void()> wake;

    AuditCenter() {
        auto layout=new QVBoxLayout(this);
        filter.setObjectName("auditOperation");
        entries.setObjectName("auditEntries");
        search.setObjectName("searchAudit");
        exportRecords.setObjectName("exportAudit");
        entries.setHeaderLabels({"本地时间","客户端","操作","结果"});
        entries.header()->setSectionResizeMode(QHeaderView::ResizeToContents);
        layout->addWidget(&filter);
        queryBar=new QWidget(this);
        auto queries=new QHBoxLayout(queryBar);
        queries->setContentsMargins(0,0,0,0);
        result.addItem("全部结果","");
        result.addItem("成功","success");
        result.addItem("失败","failure");
        queries->addWidget(&result);
        queries->addWidget(&search);
        queries->addWidget(&newer);
        queries->addWidget(&older);
        queries->addStretch();
        layout->addWidget(queryBar);
        timeBar=new QWidget(this);
        auto times=new QHBoxLayout(timeBar);
        times->setContentsMargins(0,0,0,0);
        times->addWidget(&timeRange);
        for(auto* time:{&since,&until}) {
            time->setDisplayFormat("yyyy-MM-dd HH:mm:ss");
            time->setCalendarPopup(true);
            time->setEnabled(false);
            times->addWidget(time);
        }
        times->addStretch();
        until.setDateTime(QDateTime::currentDateTime());
        since.setDateTime(until.dateTime().addDays(-1));
        layout->addWidget(timeBar);
        layout->addWidget(&entries);
        layout->addWidget(&exportRecords);
        status.setTextFormat(Qt::PlainText);
        layout->addWidget(&status);
        setPaged(false,false);
        actions();
        connect(&filter,&QLineEdit::textChanged,this,[this]{if(!paged) render();});
        connect(&filter,&QLineEdit::returnPressed,&search,&QPushButton::click);
        connect(&timeRange,&QCheckBox::toggled,this,[this](bool selected){
            since.setEnabled(selected);
            until.setEnabled(selected);
        });
        connect(&search,&QPushButton::clicked,this,[this]{if(!busy && beginQuery()) schedule(query(0));});
        connect(&older,&QPushButton::clicked,this,[this]{
            cursors.append(offset);
            schedule(query(nextOffset));
        });
        connect(&newer,&QPushButton::clicked,this,[this]{schedule(query(cursors.takeLast()));});
        connect(&exportRecords,&QPushButton::clicked,this,[this]{
            auto selected=filtered;
            auto path=QFileDialog::getSaveFileName(this,"导出审计记录",paged?"audit.jsonl":"audit.json",
                paged?"JSON Lines (*.jsonl);;CSV (*.csv)":"JSON (*.json);;CSV (*.csv)");
            if(path.isEmpty()) return;
            const bool commaSeparated=path.endsWith(".csv",Qt::CaseInsensitive);
            if(snapshot) {
                destination=std::make_unique<QSaveFile>(path);
                if(!destination->open(QIODevice::WriteOnly)) {
                    status.setText(destination->errorString());
                    destination.reset();
                    return;
                }
                sequence=0;
                schedule({{"operation","AUDIT_EXPORT_START"},{"format",commaSeparated?"csv":"json"},{"params",applied}});
            } else if(paged) {
                exportPath=path;
                schedule({{"operation","EXPORT_AUDIT"},{"format",commaSeparated?"csv":"json"},{"params",applied}});
            } else {
                save(path,commaSeparated?csv(selected):QJsonDocument(selected).toJson(),
                     QString("已导出 %1 条记录").arg(selected.size()));
            }
        });
    }

    void setPaged(bool enabled,bool snapshots) {
        snapshot=enabled && snapshots;
        paged=enabled;
        queryBar->setVisible(enabled);
        timeBar->setVisible(enabled);
        filter.setPlaceholderText(enabled?"按操作筛选，例如 LOGIN":"按地址、操作或结果筛选");
    }
    bool pending() const { return !queued.isEmpty(); }
    bool needsRefresh() const { return !paged || (!loaded && !busy); }
    QJsonObject request() {
        if(pending()) return std::exchange(queued,QJsonObject{});
        if(paged && beginQuery()) {
            loaded=true;
            busy=true;
            actions();
            return query(0);
        }
        return {{"operation","AUDIT_RECENT"}};
    }
    void showReply(const QString& operation,const QJsonObject& reply) {
        busy=false;
        if(reply["status"]!="success") {
            exportPath.clear();
            destination.reset();
            status.setText(reply["error"].toString("无法获取审计记录"));
            actions();
            return;
        }
        if(operation=="AUDIT_EXPORT_STOP") { actions(); return; }
        if(operation=="AUDIT_EXPORT_START" || operation=="AUDIT_EXPORT_NEXT") {
            const auto body=reply["data"].toObject();
            const auto bytes=body["content"].toString().toUtf8();
            if(!destination || !body["content"].isString() || !body["more"].isBool() ||
               body["sequence"].toInteger(-1)!=sequence || destination->write(bytes)!=bytes.size()) {
                status.setText("审计导出失败，原文件已保留");
                destination.reset();
                schedule({{"operation","AUDIT_EXPORT_STOP"}});
                return;
            }
            if(body["more"].toBool()) {
                status.setText(QString("已导出 %1 条").arg(body["total"].toInteger()));
                schedule({{"operation","AUDIT_EXPORT_NEXT"},{"sequence",++sequence}});
                return;
            }
            if(!destination->commit()) status.setText(destination->errorString());
            else status.setText(QString("已导出 %1 条，跳过 %2 条异常记录")
                                .arg(body["total"].toInteger()).arg(body["skipped_lines"].toInteger()));
            destination.reset();
            actions();
            return;
        }
        if(operation=="EXPORT_AUDIT") {
            const auto body=reply["data"].toObject();
            const auto path=std::exchange(exportPath,QString());
            if(!path.isEmpty()) save(path,body["content"].toString().toUtf8(),
                body["truncated"].toBool()?"已导出最近的匹配记录，达到单次导出上限":"审计记录已导出");
            actions();
            return;
        }
        if(operation=="QUERY_AUDIT") {
            loaded=true;
            const auto body=reply["data"].toObject();
            records=body["events"].toArray();
            offset=body["offset"].toInteger();
            nextOffset=offset+records.size();
            more=body["truncated"].toBool() && !records.isEmpty();
            status.setText(QString("本页 %1 条 · 共 %2 条").arg(records.size()).arg(body["total"].toInteger()));
            render();
            return;
        }
        auto data=reply["data"].toArray();
        if(data!=records) {
            records=std::move(data);
            render();
        }
    }
    void reset() {
        queued={};
        applied={};
        destination.reset();
        exportPath.clear();
        cursors.clear();
        loaded=busy=more=false;
        records={};
        render();
        status.clear();
    }
};
