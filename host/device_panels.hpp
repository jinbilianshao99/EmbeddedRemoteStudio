#pragma once
#include <QtWidgets>
#include "credential_store.hpp"

// Device-supplied capability names are display data, not executable commands.
// Only a built-in, reviewed, read-only adapter can issue a wire operation.
class ExtensionPanel : public QWidget {
    QTreeWidget catalog,results;
    QPushButton fetch{"读取选中项"};
    QLabel message;
    bool requested=false,waiting=false;
    bool selectedGpio() const {
        const auto selected=catalog.currentItem();
        return selected && selected->data(0,Qt::UserRole).toBool();
    }
    void controls() { fetch.setEnabled(selectedGpio() && !requested && !waiting); }
public:
    std::function<void()> wake;
    ExtensionPanel() {
        auto layout=new QVBoxLayout(this);
        catalog.setObjectName("extensionCatalog");
        catalog.setHeaderLabels({"扩展","版本","ABI","操作","模式"});
        catalog.header()->setSectionResizeMode(QHeaderView::ResizeToContents);
        results.setObjectName("extensionReadings");
        results.setHeaderLabels({"GPIO","标签","电平","方向"});
        results.header()->setSectionResizeMode(QHeaderView::Stretch);
        message.setTextFormat(Qt::PlainText);
        fetch.setObjectName("readExtension");
        layout->addWidget(&catalog);
        layout->addWidget(&fetch);
        layout->addWidget(&message);
        layout->addWidget(&results);
        connect(&catalog,&QTreeWidget::currentItemChanged,this,[this]{
            if(!waiting) requested=false;
            results.clear();
            controls();
        });
        connect(&fetch,&QPushButton::clicked,this,[this]{
            if(!selectedGpio() || waiting) return;
            requested=true;
            controls();
            if(wake) wake();
        });
        controls();
    }
    bool configure(const QJsonObject& capabilities) {
        requested=waiting=false;
        catalog.clear();
        results.clear();
        message.setText("仅可读取已支持的只读扩展，其他操作只显示能力信息。");
        auto modules=capabilities["extensions"].toObject();
        if(!capabilities.contains("extensions") && capabilities["gpio"].toBool())
            modules["gpio"]=QJsonObject{{"abi_version",1},{"operations",QJsonArray{"GPIO_READ"}},{"read_only",true}};
        QTreeWidgetItem* preferred=nullptr;
        for(auto it=modules.constBegin();it!=modules.constEnd() && catalog.topLevelItemCount()<32;++it) {
            const auto module=it.value().toObject();
            const auto abi=module["abi_version"].toInt();
            const auto name=it.key();
            const auto ops=module["operations"].toArray();
            if(name.isEmpty() || name.size()>64 || ops.isEmpty() || ops.size()>64) continue;
            auto group=new QTreeWidgetItem(&catalog,{name,module["version"].toString("—").left(64),QString::number(abi)});
            for(const auto& value:ops) {
                const auto op=value.toString();
                if(op.isEmpty() || op.size()>64) continue;
                const auto enabled=name=="gpio" && op=="GPIO_READ" && abi==1 && module["read_only"].toBool();
                auto child=new QTreeWidgetItem(group,{name,"","",op,enabled?"只读":"仅展示"});
                child->setData(0,Qt::UserRole,enabled);
                if(enabled) preferred=child;
            }
            group->setExpanded(true);
        }
        if(preferred) catalog.setCurrentItem(preferred);
        controls();
        return catalog.topLevelItemCount()>0;
    }
    bool pending() const { return requested && selectedGpio(); }
    QJsonObject request() {
        if(!pending()) return {};
        requested=false;
        waiting=true;
        controls();
        return {{"operation","GPIO_READ"}};
    }
    void reply(const QString& op,const QJsonObject& response) {
        const auto show=waiting && selectedGpio() && op=="GPIO_READ";
        waiting=false;
        controls();
        if(!show) return;
        const auto success=response["status"]=="success" && response["data"].isArray();
        message.setText(success?"GPIO · 只读结果":"读取失败，请检查设备端扩展状态");
        results.clear();
        if(!success) return;
        for(const auto& entry:response["data"].toArray()) {
            const auto row=entry.toObject();
            new QTreeWidgetItem(&results,{QString::number(row["pin"].toInt()),row["label"].toString().left(128),
                row["available"].toBool()?QString::number(row["value"].toInt()):"不可读取",row["direction"].toString("—")});
            if(results.topLevelItemCount()>=32) break;
        }
    }
};

class DeviceSettings : public QWidget {
    QLabel endpoint,pin;
    QTreeWidget features;
    static void showProbes(QTreeWidgetItem* group,const QJsonObject& probes) {
        // A probe never grants permissions. Show only known names and reasons:
        // do not echo remote paths, credentials or arbitrary diagnostic text.
        static const QStringList names={
            "epoll","pidfd","cgroup_v2","openat2","mem_available","netlink_route",
            "ethtool_netlink","ethtool_ioctl","ethtool_cmd","systemd","thermal",
            "proc_stat","proc_net","sysfs_net","readelf_cmd","file_cmd","objdump_cmd",
            "core_pipe","tcpdump_cmd","ss_cmd","ping_cmd","tracepath_cmd"};
        static const QHash<QString,QString> reasons={
            {"probe_timeout","探测超时"},{"version_not_verified","未验证工具版本"},
            {"not found","找不到工具"},{"no systemctl","找不到 systemctl"},
            {"no /run/systemd/system","未检测到 systemd 环境"},
            {"no readable thermal zone","没有可读的温度传感器"},
            {"no MemAvailable","内核未提供 MemAvailable"},
            {"core_pattern is not a pipe","当前由文件系统保存 Core"},
            {"no ethtool family","未检测到 ethtool 接口"},
            {"no cgroup.controllers","未检测到 cgroup v2"},
            {"no SYS_openat2","构建环境未提供 openat2"},
            {"no SYS_pidfd_open","构建环境未提供 pidfd_open"},
            {"ENOSYS","内核不支持此调用"},{"EACCES","访问被拒绝"},{"EPERM","权限不足"},
            {"ENOENT","找不到目标"},{"ENODEV","设备不存在"},{"EOPNOTSUPP","不支持此操作"}};
        for(const auto& key:names) {
            auto item=probes.value(key);
            if(item.isUndefined() && key.endsWith("_cmd")) item=probes.value(key.chopped(4));
            if(!item.isObject()) continue;
            const auto info=item.toObject();
            const auto available=info.value("available");
            const auto status=info.value("status");
            const bool known=status.isUndefined() ||
                (available.toBool()?status=="available":status=="unavailable");
            QString summary=!known || !available.isBool()?"未确认":available.toBool()?"可用":"不可用";
            if(!known || !available.toBool()) {
                const auto reason=reasons.value(info.value("reason").toString());
                summary+=" · "+(reason.isEmpty()?QString("未提供可显示的原因"):reason);
            }
            new QTreeWidgetItem(group,{key,summary});
        }
        group->setText(1,QString("%1 项").arg(group->childCount()));
        group->setExpanded(true);
    }
public:
    QPushButton save{"将本次 Token 保存至系统凭据库"},remove{"删除系统凭据"};
    QPushButton saveOwner{"保存当前任务身份"},removeOwner{"删除已保存的任务身份"};
    QCheckBox restoreOwner{"恢复已保存的任务身份"};
    QLabel details,ownerDetails;
    DeviceSettings() {
        auto layout=new QVBoxLayout(this);
        for(auto* label:{&endpoint,&pin,&details}) {
            label->setTextFormat(Qt::PlainText);
            label->setWordWrap(true);
            label->setTextInteractionFlags(Qt::TextSelectableByMouse);
            layout->addWidget(label);
        }
        auto actions=new QHBoxLayout;
        actions->addWidget(&save);
        actions->addWidget(&remove);
        layout->addLayout(actions);
        auto owners=new QHBoxLayout;
        restoreOwner.setObjectName("restoreTaskOwner");
        saveOwner.setObjectName("saveTaskOwner");
        removeOwner.setObjectName("removeTaskOwner");
        saveOwner.setEnabled(false);
        removeOwner.setEnabled(false);
        restoreOwner.setEnabled(CredentialStore::supported());
        owners->addWidget(&restoreOwner);
        owners->addWidget(&saveOwner);
        owners->addWidget(&removeOwner);
        layout->addLayout(owners);
        ownerDetails.setObjectName("taskOwnerDetails");
        ownerDetails.setTextFormat(Qt::PlainText);
        ownerDetails.setWordWrap(true);
        ownerDetails.setText(CredentialStore::supported()?
            "连接前可选择恢复任务身份。必须使用相同档案、地址、公钥和设备 ID。":
            "系统凭据库不可用，任务身份仅保存在内存中。");
        layout->addWidget(&ownerDetails);
        features.setHeaderLabels({"设备能力","状态 / 上限"});
        features.setObjectName("capabilityList");
        features.header()->setSectionResizeMode(QHeaderView::Stretch);
        layout->addWidget(&features);
        save.setObjectName("saveCredential");
        remove.setObjectName("removeCredential");
        save.setEnabled(false);
        remove.setEnabled(false);
        details.setText(CredentialStore::supported()?"Token 默认仅用于本次会话，保存需确认。":
            "系统凭据工具不可用，Token 仅保存在本次会话内存中。");
    }
    void reset() {
        endpoint.clear();
        pin.clear();
        features.clear();
        save.setEnabled(false);
        saveOwner.setEnabled(false);
        removeOwner.setEnabled(false);
    }
    void connected(const QString& host,int control,int data,const QByteArray& spki,const QJsonObject& caps) {
        endpoint.setText(QString("地址 %1  ·  控制端口 %2  ·  数据端口 %3  ·  TLS 已验证").arg(host).arg(control).arg(data));
        pin.setText("SPKI SHA-256  "+QString::fromLatin1(spki.toHex(':').toUpper()));
        features.clear();
        for(auto it=caps.constBegin();it!=caps.constEnd() && features.topLevelItemCount()<128;++it) {
            const auto name=it.key();
            const auto value=it.value();
            if(name.size()>64 || name.contains(QRegularExpression("(?i)secret|pass|token|key|ticket|credential"))) continue;
            QString summary;
            if(value.isBool()) summary=value.toBool()?"已启用":"未启用";
            else if(value.isDouble()) summary=QString::number(value.toDouble());
            else if(value.isObject()) summary=QString("%1 项").arg(value.toObject().size());
            else if(value.isArray()) summary=QString("%1 项").arg(value.toArray().size());
            else if(name=="agent_version") summary=value.toString().left(64);
            else continue;
            auto row=new QTreeWidgetItem(&features,{name,summary});
            if(name=="probe" && value.isObject()) showProbes(row,value.toObject());
        }
    }
};
