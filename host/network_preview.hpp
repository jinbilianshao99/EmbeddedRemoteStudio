#pragma once
#include <QtCore>

// Original user input is kept locally; the Agent can supply a plan identifier
// and human-readable differences, never a replacement operation or parameters.
class NetworkPreview {
    QJsonObject original;
    QString plan;
    quint64 generation=0;
    QDeadlineTimer expires;
public:
    bool pending() const { return !original.isEmpty(); }
    void clear() { original={}; plan.clear(); generation=0; }
    bool begin(QJsonObject& request,quint64 current) {
        static const QSet<QString> editable{"SET_MTU","CHANGE_ADDRESS","CHANGE_ROUTE","SET_DNS",
                                             "SET_LINK_SETTINGS","SET_DHCP","CHANGE_TOPOLOGY"};
        if(pending() || !editable.contains(request["operation"].toString()) ||
           request["iface"].toString().isEmpty() || request.contains("plan_id") || request.contains("dry_run"))
            return false;
        original=request;
        generation=current;
        request["dry_run"]=true;
        return true;
    }
    QString describe(const QJsonObject& result,quint64 current,qint64 roundTrip) {
        const auto diff=result["diff"].toObject();
        const auto before=diff["before"].toString(),after=diff["after"].toString();
        const auto id=result["plan_id"].toString();
        static const QRegularExpression valid(R"(\A[0-9a-f]{64}\z)");
        const int seconds=result["seconds"].toInt();
        if(!pending() || current!=generation || !plan.isEmpty() || result["state"]!="PREVIEW" ||
           !valid.match(id).hasMatch() || result["iface"]!=original["iface"] || before.isEmpty() || after.isEmpty() ||
           before.size()>4096 || after.size()>4096 || seconds<30 || seconds>300) {
            clear();
            return {};
        }
        if(original["operation"]=="CHANGE_TOPOLOGY" &&
           (result["kind"]!="topology" || result["backend"]!="NetworkManager" || !result["persist"].toBool() ||
            result["target"]!=original["target"] || result["link_type"]!=original["link_type"] ||
            result.value("vlan_id")!=original.value("vlan_id") || !result["new_present"].isBool() ||
            result["new_present"].toBool()!=(original["action"]=="add"))) {
            clear();
            return {};
        }
        plan=id;
        expires.setRemainingTime(qMax<qint64>(0,qBound(0,result["plan_ttl_ms"].toInt(60000),60000)-
            qMax<qint64>(0,roundTrip)),Qt::PreciseTimer);
        return QString("接口：%1   后端：%2\n变更前：%3\n变更后：%4\n%5\n\n应用后请在 %6 秒内确认，否则设备将尝试回滚。")
            .arg(result["iface"].toString(),result["backend"].toString("未报告"),before,after,
                result["persist"].toBool()?"持久化配置":"未声明持久化").arg(seconds);
    }
    QJsonObject take(quint64 current,bool approved) {
        QJsonObject request;
        if(approved && pending() && !plan.isEmpty() && current==generation && !expires.hasExpired()) {
            request=original;
            request["plan_id"]=plan;
        }
        clear();
        return request;
    }
};

// A read-only member plan is intentionally not a NetworkPreview. It has no
// approval method, no confirmation token and no path to a mutation request.
class MemberPreview {
    QJsonObject original;
    quint64 generation=0;
public:
    bool pending() const {return !original.isEmpty();}
    void clear() {original={}; generation=0;}
    bool begin(const QJsonObject& request,quint64 current) {
        const auto names=request["members"].toArray();
        static const QRegularExpression port(R"(\A[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}\z)");
        static const QRegularExpression lab(R"(\Aers-[a-z0-9]{1,11}\z)");
        if(pending() || request.size()!=6 || request["operation"]!="PREVIEW_TOPOLOGY_MEMBERS" ||
           !request["dry_run"].toBool() || !lab.match(request["target"].toString()).hasMatch() ||
           (request["link_type"]!="bridge" && request["link_type"]!="bond") || names.size()<2 ||
           names.size()>4 || names.first()!=request["iface"]) return false;
        QSet<QString> used{"lo","Unknown",request["target"].toString()};
        for(const auto& item:names) {
            const auto name=item.toString();
            if(!port.match(name).hasMatch() || used.contains(name)) return false;
            used.insert(name);
        }
        original=request;
        generation=current;
        return true;
    }
    QString finish(const QJsonObject& result,quint64 current) {
        const auto request=original;
        const bool active=pending() && current==generation;
        clear();
        if(!active || result["state"]!="PREVIEW_ONLY" || result["kind"]!="member_preview" ||
           result["backend"]!="NetworkManager" || result["apply_allowed"]!=false ||
           result.contains("id") || result.contains("plan_id") || result["iface"]!=request["iface"] ||
           result["target"]!=request["target"] || result["link_type"]!=request["link_type"] ||
           result["members"]!=request["members"]) return {};
        const auto control=result["control_iface"].toString(), target=result["target"].toString();
        if(control.isEmpty() || control=="Unknown" || control==target || control.size()>15 ||
           request["members"].toArray().contains(control)) return {};
        QStringList forward,reverse;
        QJsonArray steps,undo;
        steps.append(QJsonObject{{"action","create"},{"iface",target}});
        undo.append(QJsonObject{{"action","remove"},{"iface",target}});
        for(const auto& item:request["members"].toArray()) {
            forward.append(item.toString());
            reverse.prepend(item.toString());
            steps.append(QJsonObject{{"action","attach"},{"iface",item}});
            undo.prepend(QJsonObject{{"action","detach"},{"iface",item}});
        }
        if(result["steps"]!=steps || result["rollback_steps"]!=undo) return {};
        return QString("只读预演，未修改设备。控制口：%1\n创建 %2 %3，再依次接入：%4\n逆序恢复：%5，最后移除 %3。\n当前版本不提供成员应用操作。")
            .arg(control,request["link_type"]=="bond"?"Bond (active-backup)":"Bridge",
                 target,forward.join(" → "),reverse.join(" → "));
    }
};
