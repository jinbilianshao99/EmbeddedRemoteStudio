#pragma once

#include "sample.hpp"
#include <QtWidgets>

// Each mapping belongs to this device's current subscription. Unknown indices
// are rendered as indices, never guessed by array position.
class MonitorDetails {
    static QHash<quint32,QString> names(const QJsonArray& rows,const char* label) {
        QHash<quint32,QString> result;
        for(const auto& item:rows) {
            const auto row=item.toObject();
            const auto id=row["index"].toInteger(-1);
            if(id>=0 && id<=0xffffffffLL) result.insert(quint32(id),row[label].toString());
        }
        return result;
    }
    static qint64 bytes(quint64 kib) {
        if(kib>quint64(std::numeric_limits<qint64>::max())/1024)
            throw std::runtime_error("监控样本超出可显示范围");
        return qint64(1024*kib);
    }
public:
    static void apply(QJsonObject& values,const studio::Sample& sample) {
        const auto mounts=names(values["mounts"].toArray(),"path");
        const auto ports=names(values["interfaces"].toArray(),"name");
        const auto reserved=qMax<qint64>(0,values["root_total_bytes"].toInteger()-
            values["root_used_bytes"].toInteger()-values["root_available_bytes"].toInteger());
        for(auto key:{"root_total_bytes","root_available_bytes","root_used_bytes"}) values.remove(key);
        QJsonArray disks,links;
        for(const auto& disk:sample.disks) {
            const auto total=bytes(disk.total),available=bytes(qMin(disk.total,disk.free));
            const auto path=mounts.value(disk.index,QString("挂载点 #%1").arg(disk.index));
            if(path=="/" || (mounts.isEmpty() && !disk.index)) {
                values["root_total_bytes"]=total;
                values["root_available_bytes"]=available;
                values["root_used_bytes"]=qMax<qint64>(0,total-available-reserved);
            }
            disks.append(QJsonObject{{"index",disk.index},{"path",path},{"total_bytes",total},
                                      {"available_bytes",available}});
        }
        for(const auto& net:sample.network) {
            const auto name=ports.value(net.index,QString("ifindex %1").arg(net.index));
            links.append(QJsonObject{{"name",name},{"rx",QString::number(net.rx)},{"tx",QString::number(net.tx)},
                {"rx_errors",qint64(net.rxErrors)},{"tx_errors",qint64(net.txErrors)},
                {"rx_dropped",qint64(net.rxDropped)},{"tx_dropped",qint64(net.txDropped)}});
        }
        values["mounts"]=disks;
        values["port_counters"]=links;
        values["truncated"]=bool(sample.flags&4);
        values["topology_changed"]=bool(sample.flags&8);
    }

    static void render(QTreeWidget& tree,const QJsonObject& data,const QSet<QString>& expanded) {
        const QLocale locale;
        auto group=[&](const QString& title,int size) {
            auto row=new QTreeWidgetItem(&tree,{title,QString::number(size)});
            row->setExpanded(expanded.contains(title));
            return row;
        };
        const auto mounts=data["mounts"].toArray(),temps=data["temperatures"].toArray(),links=data["port_counters"].toArray();
        if(!mounts.isEmpty()) {
            auto storage=group("挂载点 · 可用 / 总量",mounts.size());
            for(const auto& item:mounts) {
                const auto row=item.toObject();
                auto size=[&](const char* key){
                    const auto bytes=row[key].toInteger(-1);
                    return bytes<0?QString("—"):locale.formattedDataSize(bytes);
                };
                new QTreeWidgetItem(storage,{row["path"].toString(),size("available_bytes")+" / "+size("total_bytes")});
                if(storage->childCount()>=256) break;
            }
        }
        if(!temps.isEmpty()) {
            auto sensors=group("温度 · 最近快照",temps.size());
            for(const auto& item:temps) {
                const auto row=item.toObject();
                if(!row["celsius"].isDouble()) continue;
                new QTreeWidgetItem(sensors,{row["type"].toString(),locale.toString(row["celsius"].toDouble(),'f',1)+" °C"});
                if(sensors->childCount()>=64) break;
            }
        }
        if(!links.isEmpty()) {
            auto counters=group("网口 · 收 / 发累计字节",links.size());
            for(const auto& item:links) {
                const auto row=item.toObject();
                const auto pair=[&](const char* a,const char* b){
                    return row[a].toVariant().toString()+" / "+row[b].toVariant().toString();
                };
                auto entry=new QTreeWidgetItem(counters,{row["name"].toString(),pair("rx","tx")});
                entry->setToolTip(1,"收 / 发错误："+pair("rx_errors","tx_errors")+"\n收 / 发丢包："+pair("rx_dropped","tx_dropped"));
            }
        }
        if(data["truncated"].toBool()) new QTreeWidgetItem(&tree,{"进程采样","已截断，仅展示部分进程"});
        if(data["topology_changed"].toBool()) new QTreeWidgetItem(&tree,{"设备变化","将刷新挂载点及网口索引"});
    }
};
