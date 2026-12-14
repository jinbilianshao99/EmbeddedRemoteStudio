#pragma once

#include "program_log.hpp"
#include <QtWidgets>
#include <functional>
#include <utility>

class Programs : public QWidget {
    QTreeWidget entries;
    QTabWidget logs;
    QPlainTextEdit output, errors;
    QPushButton start{"启动"}, stop{"停止"}, restart{"重启"}, kill{"强制停止"};
    QLabel status;
    QJsonObject queued;
    bool enabled=false,serverConfirmation=false;
    QPointer<QMessageBox> confirmation;

    void showSelection() {
        auto row=entries.currentItem();
        if(enabled && row) live.select(row->text(0));
        const auto active=row && (row->text(3)!="—" || row->data(0,Qt::UserRole+2).toBool());
        start.setEnabled(enabled && row && !active);
        const bool waiting=row && row->text(2)=="RESTART_WAIT";
        stop.setText(waiting?"取消重启":"停止");
        stop.setEnabled(enabled && (active || waiting));
        restart.setEnabled(enabled && row);
        kill.setEnabled(enabled && active && !confirmation);
        auto out=row?row->data(0,Qt::UserRole).toString():QString();
        auto err=row?row->data(0,Qt::UserRole+1).toString():QString();
        if(output.toPlainText()!=out) output.setPlainText(out);
        if(errors.toPlainText()!=err) errors.setPlainText(err);
    }

    void submit(const QString& operation) {
        auto row=entries.currentItem();
        if(!enabled || !row || !queued.isEmpty()) return;
        const auto id=row->text(0);
        if((operation=="PROCESS_STOP" || (!serverConfirmation && operation=="PROCESS_KILL") || operation=="PROCESS_RESTART") &&
            QMessageBox::question(this,"确认程序操作",QString("对设备上的程序 %1 执行此操作？").arg(id),
                QMessageBox::Yes|QMessageBox::No,QMessageBox::No)!=QMessageBox::Yes) return;
        if(!enabled) return;
        queued={{"operation",operation},{"id",id}};
        if(wake) wake();
    }
public:
    ProgramLog live;
    std::function<void()> wake;
    Programs() {
        auto layout=new QVBoxLayout(this);
        entries.setObjectName("programEntries");
        start.setObjectName("startProgram");
        kill.setObjectName("killProgram");
        entries.setHeaderLabels({"档案","名称","状态","PID","退出码","说明","窗口内重启次数","本次退避"});
        entries.header()->setSectionResizeMode(QHeaderView::ResizeToContents);
        layout->addWidget(&entries);
        auto controls=new QHBoxLayout;
        for(auto* button:{&start,&stop,&restart,&kill}) controls->addWidget(button);
        layout->addLayout(controls);
        output.setReadOnly(true);
        errors.setReadOnly(true);
        logs.addTab(&output,"标准输出 · 快照");
        logs.addTab(&errors,"标准错误 · 快照");
        logs.addTab(&live,"实时日志");
        live.wake=[this]{if(wake) wake();};
        connect(&logs,&QTabWidget::currentChanged,&live,[this]{if(logs.currentWidget()!=&live) live.suspend();});
        layout->addWidget(&logs);
        status.setTextFormat(Qt::PlainText);
        layout->addWidget(&status);
        connect(&entries,&QTreeWidget::currentItemChanged,this,[this]{showSelection();});
        connect(&start,&QPushButton::clicked,this,[this]{submit("PROCESS_START");});
        connect(&stop,&QPushButton::clicked,this,[this]{submit("PROCESS_STOP");});
        connect(&restart,&QPushButton::clicked,this,[this]{submit("PROCESS_RESTART");});
        connect(&kill,&QPushButton::clicked,this,[this]{submit("PROCESS_KILL");});
        showSelection();
    }
    void setSupported(bool support,bool challenge=false,bool streaming=false,const QString& peer={}) {
        enabled=support;
        serverConfirmation=challenge;
        if(enabled) live.configure(streaming,peer);
        showSelection();
    }
    bool available() const { return enabled; }
    bool pending() const { return !queued.isEmpty(); }
    QJsonObject request() {
        if(queued.isEmpty()) return {{"operation","PROCESS_LIST"}};
        return std::exchange(queued,QJsonObject{});
    }
    void showReply(const QJsonObject& reply) {
        if(serverConfirmation && reply["code"].toInt()==0x3007) {
            const auto id=reply["id"].toString();
            const auto token=reply["token"].toString();
            if(confirmation || token.isEmpty() || !entries.currentItem() || entries.currentItem()->text(0)!=id) return;
            confirmation=new QMessageBox(QMessageBox::Warning,"确认强制停止",
                QString("立即终止 %1 的整个进程组？未保存的数据可能丢失。").arg(id),
                QMessageBox::Yes|QMessageBox::Cancel,this);
            confirmation->setDefaultButton(QMessageBox::Cancel);
            confirmation->setAttribute(Qt::WA_DeleteOnClose);
            kill.setEnabled(false);
            connect(confirmation,&QDialog::finished,this,[this,id,token](int result){
                confirmation=nullptr;
                showSelection();
                if(result!=QMessageBox::Yes || !enabled || !queued.isEmpty() ||
                   !entries.currentItem() || entries.currentItem()->text(0)!=id) return;
                queued={{"operation","PROCESS_KILL"},{"id",id},{"confirm_token",token}};
                if(wake) wake();
            });
            QTimer::singleShot(30000,confirmation,&QDialog::reject);
            confirmation->open();
            return;
        }
        if(reply["status"]!="success") {
            status.setText(reply["error"].toString("程序操作失败"));
            return;
        }
        const auto selected=entries.currentItem()?entries.currentItem()->text(0):live.selected();
        QSignalBlocker block(entries);
        entries.clear();
        auto decode=[](const QJsonObject& data,const char* key) {
            return QString::fromUtf8(QByteArray::fromBase64(data[key].toString().toLatin1()));
        };
        for(const auto& value:reply["data"].toArray()) {
            auto row=value.toObject();
            const auto pid=row["pid"].toInt(-1), code=row["exit_code"].toInt(-1);
            auto note=row["note"].toString();
            if(row["status"]=="FAILED_PERMANENT") note+=" 重启次数已达上限，请检查日志后手动启动";
            if(row["status"]=="STOP_TIMEOUT") note+=" 已超过停止宽限期，未自动强杀";
            if(row["term_signal"].toInt()) note+=QString(" 退出信号 %1").arg(row["term_signal"].toInt());
            if(row["log_mode"]=="copytruncate") note+=" 复制截断期间可能丢失日志";
            const auto dropped=row["dropped_bytes"].toInteger();
            if(dropped) note+=QString(" 已丢弃 %L1 字节").arg(dropped);
            if(row["truncated"].toBool()) note+=" 日志仅保留末尾";
            const auto remaining=row["restart_remaining_ms"].toInt(row["restart_delay_ms"].toInt());
            auto item=new QTreeWidgetItem(&entries,{row["id"].toString(),row["name"].toString(),
                row["status"].toString(),pid<0?"—":QString::number(pid),code<0?"—":QString::number(code),note,
                QString::number(row["restart_count"].toInt()),remaining?
                    QString("%1 ms").arg(remaining):"—"});
            if(row.contains("identity")) item->setToolTip(2,
                QString("身份校验：%1；停止宽限：%2 ms；自动强杀：%3；重启窗口：%4 ms，最多 %5 次")
                    .arg(row["identity"].toString()).arg(row["grace_timeout_ms"].toInt())
                    .arg(row["force_kill"].toBool()?"是":"否").arg(row["restart_window_ms"].toInt())
                    .arg(row["restart_max"].toInt()));
            item->setData(0,Qt::UserRole+2,row["cgroup"].toBool());
            item->setData(0,Qt::UserRole,decode(row,"stdout_base64"));
            item->setData(0,Qt::UserRole+1,decode(row,"stderr_base64"));
            if(item->text(0)==selected) entries.setCurrentItem(item);
        }
        if(!entries.currentItem() && entries.topLevelItemCount()) entries.setCurrentItem(entries.topLevelItem(0));
        if(!entries.currentItem()) live.select({});
        showSelection();
        status.clear();
    }
    void reset(bool preserve=false) { live.reset(preserve); if(confirmation) confirmation->reject(); queued={}; entries.clear(); status.clear(); setSupported(false); }
};
