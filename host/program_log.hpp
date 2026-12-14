#pragma once

#include "protocol.hpp"
#include <QtWidgets>
#include <functional>
#include <limits>

// One read-only subscription per control connection. The two PROCESS_LIST
// snapshots are deliberately separate: they must never fill gaps in this view.
class ProgramLog final : public QWidget {
    QComboBox channel;
    QPushButton follow{"订阅末尾"},resume{"从断点继续"},pause{"暂停"};
    QLabel state;
    QPlainTextEdit text;
    QTimer flush;
    QString peer,profile,epoch;
    QByteArray tail;
    quint32 sequence=0,credit=0,window=0;
    qint64 offset=0;
    bool supported=false,active=false,opening=false,closing=false,discard=false;
    QString sent;
    static constexpr int limit=64*1024;

    void controls() {
        const bool idle=supported && !profile.isEmpty() && !active && !opening && !closing && sent.isEmpty();
        follow.setEnabled(idle);
        resume.setEnabled(idle && !epoch.isEmpty());
        pause.setEnabled((opening || active) && !closing);
        channel.setEnabled(supported && !active && !opening && !closing && sent.isEmpty());
    }
    void forget() {
        flush.stop();
        epoch.clear();
        offset=0;
        tail.clear();
        text.clear();
    }
    void begin(bool fromCursor) {
        if(!fromCursor) forget();
        opening=true;
        state.setText(fromCursor?"正在从断点继续…":"正在订阅…");
        controls();
        if(wake) wake();
    }
    void render() {
        flush.stop();
        auto* bar=text.verticalScrollBar();
        const auto position=bar->value();
        const bool atEnd=position==bar->maximum();
        text.setPlainText(QString::fromUtf8(tail));
        bar->setValue(atEnd?bar->maximum():position);
    }
    void fail(const QString& error,bool gap) {
        if(gap) epoch.clear();
        state.setText(error);
        active=opening=closing=false;
        credit=0;
        controls();
    }
public:
    std::function<void()> wake;
    ProgramLog() {
        auto layout=new QVBoxLayout(this);
        auto row=new QHBoxLayout;
        channel.addItem("标准输出","stdout");
        channel.addItem("标准错误","stderr");
        channel.setObjectName("programLogChannel");
        row->addWidget(&channel);
        for(auto* button:{&follow,&resume,&pause}) row->addWidget(button);
        follow.setObjectName("programLogFollow");
        resume.setObjectName("programLogResume");
        pause.setObjectName("programLogPause");
        text.setObjectName("programLogText");
        text.setReadOnly(true);
        text.setUndoRedoEnabled(false);
        text.setLineWrapMode(QPlainTextEdit::NoWrap);
        state.setTextFormat(Qt::PlainText);
        state.setObjectName("programLogState");
        state.setWordWrap(true);
        layout->addLayout(row);
        layout->addWidget(&text);
        layout->addWidget(&state);
        connect(&follow,&QPushButton::clicked,this,[this]{begin(false);});
        connect(&resume,&QPushButton::clicked,this,[this]{begin(true);});
        connect(&pause,&QPushButton::clicked,this,[this]{suspend();});
        connect(&channel,&QComboBox::currentIndexChanged,this,[this]{
            forget();
            state.setText("尚未订阅");
            controls();
        });
        flush.setSingleShot(true);
        connect(&flush,&QTimer::timeout,this,[this]{render();});
        controls();
    }
    void reset(bool preserve) {
        if(!preserve) { peer.clear(); profile.clear(); forget(); }
        else if(flush.isActive()) render();
        supported=active=opening=closing=discard=false;
        sent.clear();
        credit=0;
        state.setText("未连接");
        controls();
    }
    void configure(bool available,const QString& identity) {
        if(!available || identity!=peer) reset(false);
        peer=identity;
        supported=available;
        state.setText(!available?"此设备不支持实时日志，仅提供快照":
                      epoch.isEmpty()?"尚未订阅":"连接已恢复，可从断点继续");
        controls();
    }
    QString selected() const { return profile; }
    void select(const QString& id) {
        if(id==profile) return;
        suspend();
        profile=id;
        forget();
        if(supported && !closing) state.setText("尚未订阅");
        controls();
    }
    void suspend() {
        if((!active && !opening) || closing) return;
        if(opening && sent.isEmpty()) opening=false;
        else closing=true;
        state.setText(closing?"正在暂停…":"已取消订阅");
        controls();
        if(closing && wake) wake();
    }
    bool pending() const { return sent.isEmpty() && (opening || closing || credit); }
    QJsonObject request() {
        if(closing) {
            sent="CLOSE_STREAM";
            return {{"operation",sent},{"stream_id",6}};
        }
        if(opening) {
            sent="SUBSCRIBE_LOG";
            QJsonObject body{{"operation",sent},{"profile_id",profile},{"which",channel.currentData().toString()}};
            // Let Agent select the largest window allowed by its queue budget.
            if(epoch.isEmpty()) body["tail_bytes"]=24576;
            else { body["epoch"]=epoch; body["offset"]=offset; }
            return body;
        }
        sent="WINDOW_UPDATE";
        const auto bytes=credit;
        credit=0;
        return {{"operation",sent},{"stream_id",6},{"sequence",qint64(sequence)},{"credit_bytes",qint64(bytes)}};
    }
    void reply(const QString& op,const QJsonObject& message) {
        if(sent.isEmpty() || op!=sent) throw std::runtime_error("程序日志响应与请求不符");
        sent.clear();
        if(discard) { discard=closing=false; controls(); return; }
        if(message["status"]!="success") {
            const auto code=message["code"].toInt();
            const bool gap=code==0x7006;
            const auto reason=gap?QString("日志断点已过期，存在缺口。请重新订阅末尾"):
                QString("订阅失败 [%1]：%2").arg(code).arg(message["error"].toString().left(160));
            fail(reason,gap);
            if(op=="WINDOW_UPDATE" && code!=0x7005 && !gap) { closing=discard=true; controls(); }
            return;
        }
        if(op=="SUBSCRIBE_LOG") {
            const auto data=message["data"].toObject();
            const auto tag=data["epoch"].toString();
            const auto first=data["offset"].toInteger(-1);
            const auto size=data["window_bytes"].toInt();
            if(data["kind"]!="LOG_STREAM" || data["stream_id"].toInt()!=6 || data["sequence"].toInt(-1)!=0 ||
               size<limit || size>1024*1024 || tag.isEmpty() || tag.size()>256 || first<0 ||
               (!closing && !epoch.isEmpty() && (tag!=epoch || first!=offset)))
                throw std::runtime_error("程序日志订阅参数无效");
            opening=false;
            active=true;
            window=size;
            sequence=credit=0;
            if(!closing) {
                epoch=tag;
                offset=first;
                state.setText("实时订阅中 · 本地仅保留最近 64 KiB");
            }
        } else if(op=="CLOSE_STREAM") {
            closing=active=false;
            credit=0;
            state.setText(epoch.isEmpty()?"已停止订阅":"已暂停，可从断点继续");
        }
        controls();
    }
    void chunk(quint32 seq,quint32 flags,const QByteArray& bytes) {
        if(closing) return; // Drain frames ordered before CLOSE; resume from last displayed byte.
        if(!active || seq!=sequence) throw std::runtime_error("程序日志序号错误");
        if(flags==(studio::Fin|studio::Failed)) {
            discard=!sent.isEmpty();
            fail("实时日志已中断，存在缺口。请重新订阅末尾",true);
            return;
        }
        if(flags!=studio::More || bytes.isEmpty() || bytes.size()>window-credit ||
           offset>std::numeric_limits<qint64>::max()-bytes.size())
            throw std::runtime_error("程序日志数据无效");
        ++sequence;
        credit+=bytes.size();
        offset+=bytes.size();
        // Copy: decoder payload is borrowed until its next consume() call.
        tail.append(bytes.constData(),bytes.size());
        if(tail.size()>limit) tail.remove(0,tail.size()-limit);
        if(!flush.isActive()) flush.start(50);
        if(wake) wake();
    }
};
