#pragma once

#include <QtWidgets>
#include "task_history.hpp"
#include "task_events.hpp"
#include <algorithm>
#include <functional>
#include <memory>
#include <utility>
#include <vector>

class Tasks : public QWidget {
    QComboBox commands;
    QPushButton run{"运行"}, cancel{"取消选中任务"}, saveOutput{"保存输出…"};
    QTreeWidget entries;
    QPlainTextEdit output;
    QLabel message,eventLabel;
    TaskEvents feed;
    QTimer paintEvents;
    QComboBox shells;
    QLineEdit shellCommand;
    bool shellAllowed=true;
    QSpinBox shellTimeout;
    QPushButton shellRun{"执行"};
    QJsonObject queued;
    TaskHistory history;
    QString submittedKey;
    bool historyReady=false;
    QJsonArray remote, local, templates;
    std::unique_ptr<QSaveFile> outputFile;
    QString outputTask, selectTask;
    qint64 outputOffset=0, outputTargetSize=-1;
    unsigned transferSequence=0;
    bool supported=false, outputPaged=false;
    bool running=false, submitting=false, syncNeeded=false, resumeNeeded=false;

    bool fillParameters(const QJsonArray& parameters,QJsonObject& values) {
        if(parameters.isEmpty()) return true;
        QDialog dialog(this);
        dialog.setWindowTitle("诊断参数");
        auto layout=new QVBoxLayout(&dialog);
        auto form=new QFormLayout;
        layout->addLayout(form);
        struct Input {
            QString name;
            QCheckBox* include=nullptr;
            std::function<QJsonValue()> read;
        };
        std::vector<Input> fields;
        QCheckBox* previous=nullptr;
        for(const auto& value:parameters) {
            const auto parameter=value.toObject();
            const auto name=parameter["name"].toString();
            const auto type=parameter["type"].toString();
            Input field;
            field.name=name;
            QWidget* widget=nullptr;
            if(type=="integer") {
                auto input=new QSpinBox(&dialog);
                input->setRange(parameter["min"].toInt(),parameter["max"].toInt());
                widget=input;
                field.read=[input]{return QJsonValue(input->value());};
            } else if(type=="enum") {
                auto input=new QComboBox(&dialog);
                for(const auto& option:parameter["values"].toArray()) input->addItem(option.toString());
                widget=input;
                field.read=[input]{return QJsonValue(input->currentText());};
            } else if(type=="boolean") {
                auto input=new QCheckBox(&dialog);
                widget=input;
                field.read=[input]{return QJsonValue(input->isChecked());};
            } else {
                auto input=new QLineEdit(&dialog);
                input->setMaxLength(256);
                const auto pattern=parameter["pattern"].toString();
                if(!pattern.isEmpty()) input->setPlaceholderText("格式："+pattern);
                else if(type=="path") input->setPlaceholderText("设备上的绝对路径");
                widget=input;
                field.read=[input]{return QJsonValue(input->text());};
            }
            widget->setObjectName("diagnostic_"+name);
            if(parameter["required"].toBool(true)) form->addRow(name+" *",widget);
            else {
                auto include=new QCheckBox(name+"（可选）",&dialog);
                include->setObjectName("include_"+name);
                widget->setEnabled(false);
                connect(include,&QCheckBox::toggled,widget,&QWidget::setEnabled);
                if(previous) {
                    include->setEnabled(false);
                    connect(previous,&QCheckBox::toggled,include,[include](bool enabled) {
                        include->setEnabled(enabled);
                        if(!enabled) include->setChecked(false);
                    });
                }
                form->addRow(include,widget);
                field.include=previous=include;
            }
            fields.push_back(std::move(field));
        }
        auto warning=new QLabel(&dialog);
        warning->setTextFormat(Qt::PlainText);
        layout->addWidget(warning);
        auto buttons=new QDialogButtonBox(QDialogButtonBox::Ok|QDialogButtonBox::Cancel,&dialog);
        connect(buttons,&QDialogButtonBox::accepted,&dialog,[&]{
            QJsonObject supplied;
            for(const auto& field:fields) {
                if(field.include && !field.include->isChecked()) continue;
                const auto input=field.read();
                if(input.isString() && (input.toString().isEmpty() || input.toString().toUtf8().size()>256)) {
                    warning->setText(field.name+"：请输入 1 至 256 字节的有效值");
                    return;
                }
                supplied[field.name]=input;
            }
            values=supplied;
            dialog.accept();
        });
        connect(buttons,&QDialogButtonBox::rejected,&dialog,&QDialog::reject);
        layout->addWidget(buttons);
        if(dialog.exec()!=QDialog::Accepted) return false;
        return true;
    }

    // Project events onto the command list without replacing rich command
    // output/history with a redacted event or treating receipts as commands.
    QJsonArray projected() const {
        if(!feed.ready()) return {};
        auto result=remote;
        QHash<QString,int> indexes;
        for(int i=0;i<result.size();++i)
            indexes.insert(result.at(i).toObject()["task_id"].toString(),i);
        for(const auto& value:feed.rows()) {
            const auto row=value.toObject();
            const auto index=indexes.value(row["task_id"].toString(),-1);
            if(index>=0) {
                auto richer=result.at(index).toObject();
                if(richer["rev"].toInteger()>=row["rev"].toInteger()) continue;
                for(auto it=row.begin();it!=row.end();++it) richer[it.key()]=it.value();
                result[index]=richer;
            } else {
                auto item=row;
                item["cancelable"]=false;
                item["command"]=row["module"].toString()+" · "+row["operation"].toString();
                if(row["receipt"].toBool()) {
                    const auto detail=QString("设备回执 · %1 · 修订 %2").arg(item["command"].toString())
                        .arg(row["rev"].toInteger());
                    item["detail"]=detail+"\n只读记录。请在对应模块核对最终结果。";
                }
                result.append(item);
            }
        }
        return result;
    }

    void updateSelection() {
        auto row=entries.currentItem();
        const auto status=row?row->data(0,Qt::UserRole+1).toString():QString();
        cancel.setEnabled(available() && !submitting && queued.isEmpty() && row &&
            (status=="RUNNING" || status=="QUEUED") && row->data(0,Qt::UserRole+3).toBool());
        saveOutput.setEnabled(available() && outputPaged && !outputFile && row && row->data(0,Qt::UserRole+2).toLongLong()>0);
        const auto text=row?row->data(0,Qt::UserRole).toString():QString();
        if (output.toPlainText()!=text) output.setPlainText(text);
    }

    void finishOutput(const QString& status) {
        outputFile.reset();
        outputTask.clear();
        message.setText(status);
        updateSelection();
    }

    void receiveOutput(const QJsonObject& reply) {
        if(!outputFile) return;
        if(reply["status"]!="success") {
            finishOutput(reply["error"].toString("读取任务输出失败"));
            return;
        }
        const auto data=reply["data"].toObject();
        const auto body=QByteArray::fromBase64Encoding(data["base64"].toString().toLatin1(),
                                                      QByteArray::AbortOnBase64DecodingErrors);
        if(outputTargetSize<0) outputTargetSize=data["output_size"].toInteger(-1);
        if(!body || data["offset"].toInteger(-1)!=outputOffset || outputTargetSize<outputOffset ||
           (body.decoded.isEmpty() && outputOffset<outputTargetSize)) {
            finishOutput("任务输出响应无效");
            return;
        }
        const auto count=qMin<qint64>(body.decoded.size(),outputTargetSize-outputOffset);
        if(outputFile->write(body.decoded.constData(),count)!=count) {
            finishOutput(outputFile->errorString());
            return;
        }
        outputOffset+=count;
        if(outputOffset==outputTargetSize) {
            if(!outputFile->commit()) finishOutput(outputFile->errorString());
            else finishOutput(QString("已保存 %L1 字节").arg(outputOffset));
        } else if(wake) wake();
    }

public:
    std::function<void()> wake;
    Tasks() {
        auto layout=new QVBoxLayout(this);
        auto form=new QHBoxLayout;
        layout->addLayout(form);
        commands.addItem("内核与架构（uname -a）","uname");
        commands.addItem("运行时间和负载（uptime）","uptime");
        commands.addItem("文件系统容量（df -h）","df");
        form->addWidget(&commands,1);
        form->addWidget(&run);
        form->addWidget(&cancel);
        saveOutput.setObjectName("saveTaskOutput");
        form->addWidget(&saveOutput);
        buildShellRow(*layout);
        entries.setObjectName("taskEntries");
        run.setObjectName("runDiagnostic");
        entries.setHeaderLabels({"任务 ID","命令 / 操作","状态","退出码","模块","修订"});
        eventLabel.setObjectName("taskEventState");
        eventLabel.setTextFormat(Qt::PlainText);
        eventLabel.setWordWrap(true);
        layout->addWidget(&eventLabel);
        paintEvents.setSingleShot(true);
        paintEvents.setInterval(30);
        connect(&paintEvents,&QTimer::timeout,this,[this]{
            render();
            if(wake && (feed.pending() || hasPending())) wake();
        });
        layout->addWidget(&entries);
        output.setObjectName("diagnosticOutput");
        output.setReadOnly(true);
        layout->addWidget(&output);
        message.setTextFormat(Qt::PlainText);
        layout->addWidget(&message);
        setSupported(false);
        connect(&run,&QPushButton::clicked,this,[this]{
            const auto device=history.device();
            const auto id=commands.currentData().toString();
            QJsonArray parameters;
            for(const auto& value:templates) if(value.toObject()["id"].toString()==id)
                parameters=value.toObject()["parameters"].toArray();
            QJsonObject arguments;
            if(!fillParameters(parameters,arguments) || !available() || id.isEmpty() || submitting ||
               !queued.isEmpty() || history.device()!=device) return;
            QString key;
            bool reused=false;
            if(!historyReady || !history.prepare(id,arguments,key,reused)) {
                message.setText("无法提交本地任务记录，未发送诊断请求");
                return;
            }
            if(reused && QMessageBox::question(this,"上次提交结果未知",
                "是否使用原来的幂等键重新提交这项诊断？如果设备已清理记录，可能再次执行。",
                QMessageBox::Yes|QMessageBox::No,QMessageBox::No)!=QMessageBox::Yes) return;
            if(!available() || history.device()!=device || submitting || !queued.isEmpty()) return;
            queued={{"operation","RUN_DIAGNOSTIC"},{"command",id},{"arguments",arguments},{"idempotency_key",key}};
            submittedKey=key;
            submitting=true;
            setSupported(supported);
            if(wake) wake();
        });
        connect(&cancel,&QPushButton::clicked,this,[this]{
            auto row=entries.currentItem();
            if(!available() || !row || submitting || !queued.isEmpty() || !row->data(0,Qt::UserRole+3).toBool()) return;
            queued={{"operation","CANCEL_TASK"},{"task_id",row->text(0)}};
            setSupported(supported);
            if(wake) wake();
        });
        connect(&entries,&QTreeWidget::currentItemChanged,this,[this]{updateSelection();});
        connect(&saveOutput,&QPushButton::clicked,this,[this]{
            const auto row=entries.currentItem();
            if(!row || outputFile) return;
            const auto id=row->text(0);
            const auto target=QFileDialog::getSaveFileName(this,"保存任务输出",QString("task-%1.log").arg(id));
            if(target.isEmpty() || !supported) return;
            auto file=std::make_unique<QSaveFile>(target);
            if(!file->open(QIODevice::WriteOnly)) {
                message.setText(file->errorString());
                return;
            }
            outputFile=std::move(file);
            outputTask=id;
            outputOffset=0;
            outputTargetSize=-1;
            saveOutput.setEnabled(false);
            if(wake) wake();
        });
    }

    void buildShellRow(QVBoxLayout& layout) {
        auto row=new QHBoxLayout;
        layout.addLayout(row);
        shellCommand.setPlaceholderText("由设备配置的 Shell 执行");
        shellCommand.setClearButtonEnabled(true);
        shellRun.setObjectName("runShell");
        shellTimeout.setObjectName("shellTimeout");
        shellTimeout.setRange(0,3600);
        shellTimeout.setValue(60);
        shellTimeout.setSuffix(" 秒");
        shellTimeout.setToolTip("超时后设备会终止命令进程组");
        row->addWidget(new QLabel("Shell"),0);
        row->addWidget(&shellCommand,1);
        row->addWidget(&shellTimeout,0);
        row->addWidget(&shellRun,0);
        connect(&shellRun,&QPushButton::clicked,this,[this]{
            const auto command=shellCommand.text().trimmed();
            if(!shellAllowed || command.isEmpty() || !available() || submitting || !queued.isEmpty()) return;
            queued={{"operation","EXECUTE"},{"command",command}};
            if(shellTimeout.value()) queued.insert("timeout_ms",shellTimeout.value()*1000);
            submitting=true;
            setSupported(supported);
            if(wake) wake();
        });
        connect(&shellCommand,&QLineEdit::returnPressed,&shellRun,&QPushButton::click);
    }

    void bindHistory(const QSqlDatabase& database,const QString& deviceId) {
        QJsonArray restored;
        const bool changed=history.device()!=deviceId;
        historyReady=history.bind(database,deviceId,restored);
        if(changed || remote.isEmpty()) {
            if(changed) { local={}; selectTask.clear(); }
            remote=restored;
            render();
        }
        if(!historyReady) message.setText("任务数据库不可用，已停用诊断提交");
    }

    QJsonArray summary() const {
        QJsonArray result;
        const auto combined=projected();
        for(auto records:{&combined,&local}) for(const auto& value:*records) {
            const auto row=value.toObject();
            QJsonObject item;
            for(auto key:{"task_id","status","operation","module","progress"}) if(row.contains(key)) item[key]=row[key];
            item["cancelable"]=records==&combined && !row["receipt"].toBool() && row["cancelable"].toBool(!row["cached"].toBool()) &&
                (row["status"]=="QUEUED" || row["status"]=="RUNNING");
            item["error_code"]=row["error_code"].toInt();
            item["exit_code"]=row["exit_code"].toInt(-1);
            if(records==&local) { item["local_transfer"]=true; item["module"]="File"; item["operation"]=row["command"]; }
            result.append(item);
        }
        return result;
    }

    // 重连恢复（design.md §6.7）：带上已见最大 rev 与已知任务，让 Agent 只回增量并补报丢失的。
    void requestResume() { resumeNeeded=true; }

    QJsonObject resumeRequest() {
        resumeNeeded=false;
        qint64 lastRev=0;
        QJsonArray known;
        for(const auto& value:remote) {
            const auto row=value.toObject();
            lastRev=qMax(lastRev,row["rev"].toInteger());
            known.append(row["task_id"].toString());
        }
        return {{"operation","RESUME_SESSION"},{"last_seen_rev",lastRev},{"known_task_ids",known}};
    }

    bool needsResume() const { return resumeNeeded; }
    void setPagedOutput(bool enabled) { outputPaged=enabled; updateSelection(); }

    void setShellPolicy(bool allowed,int timeoutMs) {
        shellAllowed=allowed;
        shellTimeout.setSpecialValueText(QString("设备默认（%1 秒）").arg(qBound(1000,timeoutMs,3600000)/1000.0));
        shellTimeout.setValue(0);
        shellTimeout.setEnabled(allowed);
        shellCommand.setEnabled(allowed);
        shellCommand.setPlaceholderText(allowed?"由设备配置的 Shell 执行":"设备已禁用自由命令");
        if(!allowed) shellCommand.clear();
        setSupported(supported);
    }

    void setTemplates(const QJsonArray& data) {
        if(data.isEmpty()) return;
        templates=data;
        commands.clear();
        for(const auto& value:data) {
            auto row=value.toObject();
            commands.addItem(row["label"].toString(),row["id"].toString());
        }
    }
    void setSupported(bool enabled) {
        supported=enabled;
        run.setEnabled(available() && historyReady && !submitting && queued.isEmpty());
        shellRun.setEnabled(shellAllowed && available() && !submitting && queued.isEmpty());
        updateSelection();
    }

    bool hasPending() const { return !queued.isEmpty() || bool(outputFile) || syncNeeded; }
    void requestSync() { syncNeeded=true; }
    bool hasRunning() const { return running; }
    bool available() const { return supported && feed.ready(); }
    bool polling() const { return feed.legacy(); }

    bool liveEvents() const { return feed.active(); }
    QByteArray vaultRecord(const QString& target) const { return feed.vaultRecord(target); }
    QString historyScope() const { return feed.historyScope(); }
    void configureEvents(bool enabled,const QString& verifiedEndpoint,const QByteArray& record={}) {
        feed.configure(enabled,verifiedEndpoint,record);
        render();
    }
    bool eventPending() const { return feed.pending(); }
    bool eventWaiting() const { return feed.waiting(); }
    QJsonObject eventRequest() { return feed.request(); }
    void eventFrame(const studio::Header& frame,const QByteArray& payload) {
        const bool command=feed.receive(frame,payload);
        // Hydrate output only after a command update, never poll a receipt.
        if(command && supported) syncNeeded=true;
        if(!paintEvents.isActive()) paintEvents.start();
    }
    void eventReply(const QString& operation,const QJsonObject& response) {
        feed.reply(operation,response);
        if(operation=="SUBSCRIBE_TASKS" && feed.ready() && !feed.legacy()) {
            // The authoritative snapshot may have a different visibility
            // scope from a previously cached command list for the same host.
            QSet<QString> visible;
            for(const auto& value:feed.rows()) visible.insert(value.toObject()["task_id"].toString());
            for(int i=int(remote.size())-1;i>=0;--i)
                if(!visible.contains(remote.at(i).toObject()["task_id"].toString())) remote.removeAt(i);
        }
        if(!feed.ready() && !feed.opening()) {
            syncNeeded=resumeNeeded=false;
            // A rejected event grant may cross a pending user action. Do not
            // keep waking the dispatcher or defer an unsent action to reconnect.
            queued={};
            submittedKey.clear();
            submitting=false;
            if(outputFile) finishOutput("任务事件已中断，未保存输出");
        }
        if(operation=="SUBSCRIBE_TASKS" || !feed.ready()) render();
    }

    QJsonObject request() {
        if (!queued.isEmpty()) return std::exchange(queued,QJsonObject{});
        if(outputFile) return {{"operation","READ_TASK_OUTPUT"},{"task_id",outputTask},{"offset",outputOffset}};
        syncNeeded=false;
        return {{"operation","LIST_TASKS"}};
    }

    void showReply(const QJsonObject& reply,const QString& operation) {
        if(operation=="READ_TASK_OUTPUT") {
            receiveOutput(reply);
            return;
        }
        QString key;
        if(operation=="RUN_DIAGNOSTIC") key=std::exchange(submittedKey,QString{});
        if(operation=="RUN_DIAGNOSTIC" || operation=="EXECUTE") submitting=false;
        setSupported(supported);
        if (reply["status"]=="error") {
            message.setText(QString("[%1] %2").arg(reply["code"].toInt()).arg(reply["error"].toString()));
            if(!key.isEmpty() && !history.reject(key,reply["code"].toInt()))
                message.setText(message.text()+"（本地状态未写入）");
            if(operation=="RESUME_SESSION") syncNeeded=true;
            return;
        }
        if(operation=="RESUME_SESSION") {
            const auto data=reply["data"].toObject();
            QHash<QString,QJsonObject> indexed;
            for(const auto& value:remote) {
                const auto row=value.toObject();
                indexed.insert(row["task_id"].toString(),row);
            }
            for(const auto& value:data["tasks"].toArray()) {
                const auto row=value.toObject();
                const auto id=row["task_id"].toString();
                if(!id.isEmpty() && row["rev"].toInteger()>indexed.value(id)["rev"].toInteger()) {
                    if(!history.merge(row)) message.setText("未能更新本地记录，请核对设备返回的状态");
                    indexed.insert(id,row);
                }
            }
            for(const auto& id:data["missing_ids"].toArray()) {
                auto row=indexed.find(id.toString());
                if(row!=indexed.end()) {
                    (*row)["status"]="UNKNOWN";
                    (*row)["missing"]=true;
                    (*row)["cancelable"]=false;
                    (*row)["output_size"]=0;
                    (*row).remove("output_base64");
                }
            }
            auto sorted=indexed.values();
            std::sort(sorted.begin(),sorted.end(),[](const QJsonObject& left,const QJsonObject& right){
                return left["task_id"].toString().toULongLong()>right["task_id"].toString().toULongLong();
            });
            remote={};
            for(const auto& row:sorted) remote.append(row);
            syncNeeded=true;
            render();
            return;
        }
        if(operation=="CANCEL_TASK") {
            syncNeeded=true;
            return;
        }
        if (reply["data"].isObject()) {
            running=true;
            syncNeeded=true;
            run.setEnabled(false);
            selectTask=reply["data"].toObject()["task_id"].toString();
            message.setText("已提交任务 "+selectTask);
            if(!key.isEmpty() && !history.merge(reply["data"].toObject(),key))
                message.setText("设备已接收任务，但本地记录未更新。请勿重复提交");
            return;
        }
        if (!reply["data"].isArray()) return;
        QHash<QString,QJsonObject> previous;
        for(const auto& value:remote) {
            auto row=value.toObject();
            previous.insert(row["task_id"].toString(),row);
        }
        QJsonArray updated;
        for(const auto& value:reply["data"].toArray()) {
            auto row=value.toObject();
            const auto id=row["task_id"].toString();
            if(id.isEmpty()) continue;
            const auto old=previous.take(id);
            const auto rev=row["rev"].toInteger(), prior=old["rev"].toInteger();
            // An equal revision may hydrate a metadata-only row loaded from
            // SQLite, but must never change its state.
            if(old.contains("rev") && (prior>rev || (prior==rev &&
               (!old["cached"].toBool() || old["status"]!=row["status"])))) updated.append(old);
            else {
                if(!history.merge(row)) message.setText("未能更新本地记录，请核对设备返回的状态");
                updated.append(row);
            }
        }
        for(auto it=previous.cbegin();it!=previous.cend() && updated.size()<128;++it)
            if(it.value()["missing"].toBool()) updated.append(it.value());
        remote=std::move(updated);
        render();
    }

    void transferStarted(const QString& operation,const QString& path) {
        local.prepend(QJsonObject{{"task_id",QString("F%1").arg(++transferSequence)},
            {"command",operation},{"status","RUNNING"},{"detail",path}});
        if(local.size()>10) local.removeLast();
        render();
    }

    void transferFinished(const QString& status,const QString& detail) {
        if(local.isEmpty()) return;
        auto row=local.first().toObject();
        if(row["status"]!="RUNNING") return;
        row["status"]=status;
        row["detail"]=row["detail"].toString()+"\n"+detail;
        local[0]=row;
        render();
    }

    void render() {
        eventLabel.setText(feed.label());
        const auto selected=entries.currentItem()?entries.currentItem()->text(0):QString();
        QSignalBlocker block(entries);
        entries.clear();
        running=false;
        QTreeWidgetItem *previous=nullptr,*submitted=nullptr;
        auto append=[&](const QJsonArray& rows,bool remoteTask) {
            for (const auto& value:rows) {
                const auto row=value.toObject();
                const auto status=row["status"].toString();
                const bool command=remoteTask && !row["receipt"].toBool();
                running|=command && (status=="RUNNING" || status=="QUEUED" || status=="CANCEL_REQUESTED");
                const auto code=row["exit_code"].toInt(-1);
                auto item=new QTreeWidgetItem(&entries,{row["task_id"].toString(),row["command"].toString(),status,
                    code<0?QString("—"):QString::number(code),row["module"].toString(remoteTask?"Command":"File"),
                    row.contains("rev")?QString::number(row["rev"].toInteger()):QString("—")});
                const auto preview=QByteArray::fromBase64(row["output_base64"].toString().toLatin1());
                auto text=command?QString::fromUtf8(preview):row["detail"].toString();
                const auto size=row["output_size"].toInteger();
                if(outputPaged && size>preview.size()) text+="\n[预览已结束，可保存保留的输出]";
                if (row["truncated"].toBool()) text+="\n[输出已截断]";
                if(status=="UNKNOWN") text+=row["missing"].toBool()?
                    "\n[设备已无此任务记录，结果未知，不会自动重试]":"\n[任务结果未知，等待设备确认，不会自动重试]";
                if(row["recovery_observation"]=="LEADER_ALIVE") text+="\n[已核实原进程仍在运行，仅跟踪状态]";
                if(row["recovery_observation"]=="LEADER_UNCONFIRMED") text+="\n[无法继续确认进程身份，未推断退出结果]";
                if(row["recovery_observation"]=="BOOT_CHANGED") text+="\n[设备已重新启动，无法确认原命令结果]";
                if(!row["cancel_rejected"].toString().isEmpty()) text+="\n[任务已先结束，未取消]";
                item->setData(0,Qt::UserRole,text);
                if(command) {
                    item->setData(0,Qt::UserRole+1,status);
                    item->setData(0,Qt::UserRole+2,size);
                    item->setData(0,Qt::UserRole+3,row["cancelable"].toBool(!row["cached"].toBool()));
                }
                if(selected==item->text(0)) previous=item;
                if(selectTask==item->text(0)) submitted=item;
            }
        };
        append(projected(),true);
        append(local,false);
        if(submitted) {
            entries.setCurrentItem(submitted);
            selectTask.clear();
        } else if(previous) entries.setCurrentItem(previous);
        else if(entries.topLevelItemCount()) entries.setCurrentItem(entries.topLevelItem(0));
        setSupported(supported);
    }

    void reset(bool preserve=false) {
        paintEvents.stop();
        feed.reset(preserve);
        const bool exporting=bool(outputFile);
        outputFile.reset();
        outputTask.clear();
        selectTask.clear();
        outputPaged=false;
        queued={};
        submittedKey.clear();
        submitting=false;
        syncNeeded=false;
        resumeNeeded=false;
        running=false;
        if(!preserve) remote={};
        render();
        message.setText(exporting?"连接中断，输出文件未保存":QString());
        setSupported(false);
    }
};
