#pragma once

#include "protocol.hpp"
#include <QtWidgets>
#include <QtNetwork>

// Discovery is only a hint. Never follow an address embedded in a UDP
// announcement, accept credentials from it, or change TLS trust based on it.
struct DiscoveryHint {
    QString name,identity,address,spki;
    int control=0,data=0;
    qint64 uptime=-1;
    bool needsAttention=false;
    bool valid() const { return control>0; }
    QJsonObject profile() const {
        if(!valid()) return {};
        return {{"name",name},{"address",address},{"control_port",control},
                {"data_port",data?data:19001},{"discovery_pin",spki}};
    }
    static DiscoveryHint parse(const QNetworkDatagram& packet,const QString& nonce,quint16 port) {
        const auto sender=packet.senderAddress();
        if(nonce.isEmpty() || packet.senderPort()!=port || packet.data().size()>1400 ||
           sender.protocol()!=QAbstractSocket::IPv4Protocol || !sender.toIPv4Address() ||
           sender.isMulticast() || sender==QHostAddress::Broadcast) return {};
        const auto body=QJsonDocument::fromJson(packet.data()).object();
        if(body["studio_announce"].toInt()!=1 || body["nonce"].toString()!=nonce ||
           body["proto"].toInt()!=studio::version) return {};
        DiscoveryHint hint;
        hint.control=body["control_port"].toInt(-1);
        hint.data=body["data_port"].toInt(-1);
        if(hint.control<1 || hint.control>65535 || hint.data<0 || hint.data>65535 ||
           hint.data==hint.control) return {};
        hint.spki=body["tls_fingerprint_sha256"].toString().toLower();
        static const QRegularExpression fingerprint(R"(\A(?:[0-9a-f]{64}|(?:[0-9a-f]{2}:){31}[0-9a-f]{2})\z)");
        if(!fingerprint.match(hint.spki).hasMatch()) return {};
        hint.spki.remove(':');
        hint.address=sender.toString();
        hint.identity=body["device_id"].toString().trimmed();
        hint.name=body["hostname"].toString().trimmed().left(128);
        if(hint.identity.isEmpty() || hint.identity.size()>128) return {};
        static const QRegularExpression controls(R"([\p{Cc}\p{Cf}])");
        if(controls.match(hint.identity).hasMatch() || controls.match(hint.name).hasMatch()) return {};
        if(hint.name.isEmpty()) hint.name=hint.identity;
        hint.uptime=body["uptime_s"].toInteger(-1);
        hint.needsAttention=body["needs_attention"].toBool();
        return hint;
    }
};

class DiscoveryDialog : public QDialog {
    QUdpSocket socket;
    QLineEdit broadcast{"255.255.255.255"};
    QSpinBox port;
    QTreeWidget entries;
    QLabel status;
    QString nonce;
    QElapsedTimer responseWindow;
    QTimer responseDeadline;
    quint16 requestedPort=0;
    QPushButton search{"发送发现请求"}, add{"添加选中设备"};
    QJsonObject selected;
public:
    explicit DiscoveryDialog(QWidget* parent=nullptr) : QDialog(parent) {
        setWindowTitle("发现设备");
        resize(860,400);
        auto layout=new QVBoxLayout(this);
        auto form=new QFormLayout;
        layout->addLayout(form);
        form->addRow("广播或目标 IPv4 地址",&broadcast);
        port.setRange(1,65535);
        port.setValue(19002);
        form->addRow("发现端口",&port);
        layout->addWidget(&search);
        entries.setHeaderLabels({"设备","地址","控制端口","数据端口","运行时间","提示","SPKI SHA-256"});
        entries.header()->setSectionResizeMode(QHeaderView::ResizeToContents);
        layout->addWidget(&entries);
        layout->addWidget(&add);
        layout->addWidget(&status);
        add.setEnabled(false);
        responseDeadline.setSingleShot(true);
        connect(&responseDeadline,&QTimer::timeout,this,[this]{
            responseWindow.invalidate();
            socket.close();
            search.setEnabled(true);
            const auto count=entries.topLevelItemCount();
            status.setText(count?QString("收到 %1 台设备应答，连接前请核对公钥指纹").arg(count)
                                :"未收到应答。请检查设备管理地址和发现端口。");
        });
        connect(&search,&QPushButton::clicked,this,[this]{
            QHostAddress target;
            if(!target.setAddress(broadcast.text().trimmed()) || target.protocol()!=QAbstractSocket::IPv4Protocol) {
                status.setText("请输入有效的 IPv4 地址");
                return;
            }
            if(socket.state()==QAbstractSocket::UnconnectedState && !socket.bind(QHostAddress::AnyIPv4,0)) {
                status.setText(socket.errorString());
                return;
            }
            nonce=QUuid::createUuid().toString(QUuid::WithoutBraces);
            entries.clear();
            const auto packet=QJsonDocument(QJsonObject{{"studio_discover",1},{"nonce",nonce},
                {"proto_min",studio::version},{"proto_max",studio::version}}).toJson(QJsonDocument::Compact);
            requestedPort=static_cast<quint16>(port.value());
            if(socket.writeDatagram(packet,target,requestedPort)!=packet.size()) {
                status.setText(socket.errorString());
                socket.close();
                return;
            }
            responseWindow.start();
            responseDeadline.start(3000);
            search.setEnabled(false);
            status.setText("等待设备应答（3 秒）");
        });
        connect(&socket,&QUdpSocket::readyRead,this,[this]{
            while(socket.hasPendingDatagrams()) {
                auto packet=socket.receiveDatagram(1401);
                if(!responseWindow.isValid() || responseWindow.elapsed()>3000 || packet.data().size()>1400 ||
                   entries.topLevelItemCount()>=32) continue;
                const auto hint=DiscoveryHint::parse(packet,nonce,requestedPort);
                if(!hint.valid()) continue;
                bool duplicate=false;
                for(int i=0;i<entries.topLevelItemCount();++i) {
                    auto row=entries.topLevelItem(i);
                    duplicate|=row->text(1)==hint.address && row->text(2)==QString::number(hint.control);
                }
                if(duplicate) continue;
                auto row=new QTreeWidgetItem(&entries,{hint.name,hint.address,QString::number(hint.control),
                    hint.data?QString::number(hint.data):QString("单通道"),
                    hint.uptime<0?QString("未知"):QString("%1 秒").arg(hint.uptime),
                    hint.needsAttention?QString("连接后核查网络回滚"):QString(),hint.spki.toUpper()});
                row->setData(0,Qt::UserRole,hint.profile());
                status.setText("发现结果需在 TLS 连接中确认");
            }
        });
        connect(&entries,&QTreeWidget::currentItemChanged,this,[this]{add.setEnabled(entries.currentItem()!=nullptr);});
        connect(&add,&QPushButton::clicked,this,[this]{
            auto row=entries.currentItem();
            if(!row) return;
            selected=row->data(0,Qt::UserRole).toJsonObject();
            selected["name"]=row->text(0);
            accept();
        });
    }
    QJsonObject result() const { return selected; }
};
