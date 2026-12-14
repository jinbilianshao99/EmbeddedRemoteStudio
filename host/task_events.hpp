#pragma once
#include "protocol.hpp"
#include "errors.hpp"
#include "task_owner.hpp"
#include <QtCore>
#include <stdexcept>
#include <utility>

// This view is deliberately a metadata projection, separate from the command
// history, executable request queue and transfer/resume state. It can observe a
// receipt but can never turn it into a command, cancellation or automatic retry.
class TaskEvents {
    enum class Mode { None, Legacy, Opening, Active, Blocked };
    Mode mode=Mode::None;
    QString peer;
    TaskOwner owner;
    bool recovered=false;
    QJsonArray latest;
    quint32 sequence=0;
    int credit=0,inFlight=0,issue=0;
    bool sent=false,gap=false;
    static constexpr int streamId=0x7ffffffe,window=65536;

    static void expect(bool ok) {
        if(!ok) throw std::runtime_error("任务事件内容或顺序无效，未重放任何操作");
    }

    bool merge(const QJsonObject& source) {
        static const QStringList modules={"Command","File","Xfer","Process","Network"};
        static const QStringList states={"QUEUED","RUNNING","CANCEL_REQUESTED","CANCELLED","SUCCEEDED","FAILED","UNKNOWN"};
        static const QRegularExpression commandId("^[1-9][0-9]{0,9}$"),receiptId("^t-[0-9]{1,19}-[0-9]{1,19}$"),
            operation("^[A-Z][A-Z0-9_]{0,63}$");
        const auto id=source["task_id"].toString(),module=source["module"].toString();
        const auto status=source["status"].toString(),op=source["operation"].toString();
        const auto rev=source["rev"].toInteger(-1);
        const auto progress=source["progress"].toInt(-1);
        const bool receipt=source["receipt"].toBool();
        expect(rev>0 && (receipt?receiptId:commandId).match(id).hasMatch() &&
               modules.contains(module) && (receipt!=(module=="Command")) && operation.match(op).hasMatch() &&
               states.contains(status) && (progress==65535 || (progress>=0 && progress<=1000)));
        QJsonObject row{{"task_id",id},{"module",module},{"operation",op},{"rev",rev},
            {"status",status},{"receipt",receipt},{"progress",progress==65535?-1:progress},
            {"error_code",source["error_code"].toInt()},{"exit_code",source["exit_code"].toInt(-1)},
            {"cancelable",!receipt && source["cancelable"].toBool()}};
        for(int i=0;i<latest.size();++i) {
            const auto old=latest.at(i).toObject();
            if(old["task_id"]!=id) continue;
            if(old["rev"].toInteger()>=rev) return false;
            latest.removeAt(i);
            break;
        }
        latest.prepend(row);
        int count=0;
        for(int i=0;i<latest.size();++i) {
            if(latest.at(i).toObject()["receipt"].toBool()==receipt && ++count>64) {
                latest.removeAt(i);
                break;
            }
        }
        return !receipt;
    }
public:
    void reset(bool preserve) {
        if(!preserve) { owner.forget(); peer.clear(); recovered=false; }
        mode=Mode::None;
        latest={};
        sent=gap=false;
        sequence=credit=inFlight=issue=0;
    }
    void configure(bool enabled,const QString& verifiedEndpoint,const QByteArray& record={}) {
        reset(enabled && !verifiedEndpoint.isEmpty() && verifiedEndpoint==peer);
        if(!enabled) { expect(record.isEmpty()); mode=Mode::Legacy; return; }
        expect(!verifiedEndpoint.isEmpty());
        peer=verifiedEndpoint;
        if(!record.isEmpty()) {
            expect(owner.restore(peer,record));
            recovered=true;
        }
        owner.ensure();
        mode=Mode::Opening;
    }
    bool active() const { return mode==Mode::Active; }
    QByteArray vaultRecord(const QString& target) const {
        return active() && peer==target?owner.record(target):QByteArray{};
    }
    QString historyScope() const { return owner.historyScope(peer); }
    bool legacy() const { return mode==Mode::Legacy || mode==Mode::None; }
    bool ready() const { return legacy() || mode==Mode::Active; }
    bool waiting() const { return sent; }
    bool pending() const { return !sent && (mode==Mode::Opening || (mode==Mode::Active && credit>0)); }
    bool opening() const { return mode==Mode::Opening; }
    QString label() const {
        if(mode==Mode::Blocked) return QString("任务订阅失败 [%1]。已暂停任务操作，请重新连接。").arg(issue);
        if(mode==Mode::Opening) return gap?"事件流有缺口，正在重新读取快照…":"正在订阅当前连接的任务…";
        if(mode==Mode::Legacy) return "兼容模式 · 设备不支持任务事件，仅轮询命令任务";
        if(mode==Mode::Active) return gap?"事件流已恢复 · 中断期间可能缺少变更":"实时任务 · 跨模块回执仅供查看";
        return {};
    }
    const QJsonArray& rows() const { return latest; }
    QJsonObject request() {
        if(!pending()) return {};
        sent=true;
        if(opening()) return {{"operation","SUBSCRIBE_TASKS"},{"window_bytes",window},
                              {"last_seen_rev",0},{"owner_key",owner.subscriptionKey()}};
        inFlight=std::exchange(credit,0);
        return {{"operation","WINDOW_UPDATE"},{"stream_id",streamId},
                {"sequence",qint64(sequence)},{"credit_bytes",inFlight}};
    }
    void reply(const QString& op,const QJsonObject& obj) {
        const bool subscribe=op=="SUBSCRIBE_TASKS";
        expect(sent && (subscribe || op=="WINDOW_UPDATE"));
        sent=false;
        inFlight=0;
        if(!subscribe && opening()) return; // WINDOW_UPDATE crossed a TASK_RESET
        if(obj["status"]!="success") {
            issue=obj["code"].toInt(-1);
            // Never switch to a differently scoped legacy history after a live stream gap.
            mode=subscribe && !gap && !recovered && issue==int(studio::ErrorCode::UnsupportedOperation)?Mode::Legacy:Mode::Blocked;
            latest={};
            return;
        }
        if(!subscribe) return;
        const auto data=obj["data"].toObject();
        expect(opening() && data["stream_id"].toInteger()==streamId && data["window_bytes"].toInt()==window &&
               data["sequence"].toInt(-1)==0 && data["tasks"].isArray() && data["tasks"].toArray().size()<=128);
        latest={};
        for(const auto& entry:data["tasks"].toArray()) merge(entry.toObject());
        mode=Mode::Active;
        sequence=credit=0;
    }
    bool receive(const studio::Header& frame,const QByteArray& bytes) {
        expect(frame.stream==streamId && !frame.request && bytes.size()<=2048);
        if(mode==Mode::Blocked) return false; // Withhold credit after a rejected ACK.
        expect(mode==Mode::Active && frame.sequence==sequence && !bytes.isEmpty());
        const auto event=QJsonDocument::fromJson(bytes).object();
        if(frame.flags==(studio::Fin|studio::Failed) && event["event"]=="TASK_RESET" &&
           event["code"].toInt()==int(studio::ErrorCode::StreamReset)) {
            mode=Mode::Opening;
            gap=true;
            latest={};
            credit=0;
            return false;
        }
        expect(!frame.flags && event["event"]=="TASK_UPDATED" && bytes.size()<=window-credit-inFlight);
        ++sequence;
        credit+=int(bytes.size());
        return merge(event);
    }
};
