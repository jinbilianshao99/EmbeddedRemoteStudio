#pragma once

#include <QtWidgets>
#include <functional>
#include <utility>

class NetworkDiagnostics : public QWidget {
    struct Operation {
        const char* name;
        const char* label;
        const char* field;
        const char* prompt;
        bool optional;
    };
    static constexpr Operation operations[]{
        {"PING","Ping","host","主机名或 IP 地址",false},
        {"TRACEROUTE","路由跟踪","host","主机名或 IP 地址",false},
        {"DNS_LOOKUP","DNS 查询","name","主机名",false},
        {"NEIGHBORS","邻居表","iface","接口名称，留空查询全部",true},
        {"SOCKET_LIST","套接字列表","protocol","tcp 或 udp，留空查询全部",true},
        {"TCP_INFO","TCP 连接信息","local","本地 IP:端口",false},
        {"ROUTE_LOOKUP","查找路由","destination","目的 IP 地址",false},
    };
    QComboBox choice;
    QLineEdit target, remote;
    QPushButton run{"运行"};
    QPlainTextEdit output;
    QLabel status;
    QJsonObject catalog, queued;
    bool busy=false;

    const Operation& selected() const { return operations[choice.currentIndex()]; }
    void updateControls() {
        const auto& op=selected();
        const bool tcp=QLatin1String(op.name)=="TCP_INFO";
        remote.setVisible(tcp);
        target.setPlaceholderText(QString::fromUtf8(op.prompt));
        const auto capability=catalog[QString::fromLatin1(op.name).toLower()].toObject();
        const bool available=capability["available"].toBool();
        run.setEnabled(!busy && available && (op.optional || !target.text().trimmed().isEmpty()) &&
                       (!tcp || !remote.text().trimmed().isEmpty()));
        if(busy) status.setText("诊断运行中");
        else if(!available) status.setText(capability["reason"].toString("设备未提供此诊断"));
        else status.clear();
    }

public:
    std::function<void()> wake;
    NetworkDiagnostics() {
        setObjectName("networkDiagnostics");
        auto layout=new QVBoxLayout(this);
        auto row=new QHBoxLayout;
        layout->addLayout(row);
        for(const auto& op:operations) choice.addItem(QString::fromUtf8(op.label),QString::fromLatin1(op.name));
        choice.setObjectName("diagnosticKind");
        row->addWidget(&choice);
        target.setObjectName("diagnosticTarget");
        target.setMaxLength(253);
        row->addWidget(&target,1);
        remote.setPlaceholderText("对端 IP:端口");
        remote.setMaxLength(64);
        row->addWidget(&remote,1);
        run.setObjectName("runNetworkDiagnostic");
        row->addWidget(&run);
        status.setTextFormat(Qt::PlainText);
        status.setWordWrap(true);
        layout->addWidget(&status);
        output.setObjectName("networkDiagnosticOutput");
        output.setReadOnly(true);
        output.setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
        layout->addWidget(&output);
        connect(&choice,&QComboBox::currentIndexChanged,this,[this]{
            target.clear();
            remote.clear();
            output.clear();
            updateControls();
        });
        connect(&target,&QLineEdit::textChanged,this,[this]{updateControls();});
        connect(&remote,&QLineEdit::textChanged,this,[this]{updateControls();});
        connect(&target,&QLineEdit::returnPressed,&run,&QPushButton::click);
        connect(&remote,&QLineEdit::returnPressed,&run,&QPushButton::click);
        connect(&run,&QPushButton::clicked,this,[this]{
            const auto& op=selected();
            const auto name=QString::fromLatin1(op.name);
            QJsonObject params;
            const auto value=target.text().trimmed();
            if(!value.isEmpty()) params[QString::fromLatin1(op.field)]=value;
            if(name=="TCP_INFO") params["remote"]=remote.text().trimmed();
            if(name=="PING") params["count"]=3;
            if(name=="TRACEROUTE") params["timeout_s"]=2;
            queued={{"operation",name},{"params",params}};
            busy=true;
            choice.setEnabled(false);
            output.clear();
            updateControls();
            if(wake) wake();
        });
        updateControls();
    }
    void setCatalog(const QJsonObject& value) { catalog=value; updateControls(); }
    bool pending() const { return !queued.isEmpty(); }
    bool recognizes(const QString& operation) const { return choice.findData(operation)>=0; }
    QJsonObject request() { return std::exchange(queued,QJsonObject{}); }
    void showReply(const QJsonObject& reply) {
        busy=false;
        choice.setEnabled(true);
        updateControls();
        if(reply["status"]!="success") {
            status.setText(reply["error"].toString("诊断失败"));
            return;
        }
        const auto result=reply["data"].toObject();
        if(!result["available"].toBool()) status.setText(result["reason"].toString("设备未提供此诊断"));
        else {
            const auto data=result["data"];
            const auto document=data.isArray()?QJsonDocument(data.toArray()):QJsonDocument(data.toObject());
            output.setPlainText(QString::fromUtf8(document.toJson(QJsonDocument::Indented)));
        }
    }
    void reset() {
        catalog={};
        queued={};
        busy=false;
        choice.setEnabled(true);
        output.clear();
        updateControls();
    }
};
