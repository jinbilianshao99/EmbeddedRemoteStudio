#pragma once

#include <QtWidgets>
#include "terminal_console.hpp"
#include "pty_stream.hpp"
#include <functional>
#include <algorithm>
#include <memory>
#include <utility>
#include <vector>

class TerminalCenter : public QWidget {
    struct Session {
        TerminalConsole* view=nullptr;
        QString id, token, endpoint;
        QByteArray keys;
        qint64 cursor=0;
        PtyStream stream;
        bool attached=true, closed=false, binary=false, root=false, closing=false;
        bool legacyInFlight=false, uncertain=false;
        int cols=80, rows=24, credit=8192;
    };
    QTabWidget tabs;
    QPushButton open{"新建终端"}, close{"结束终端"}, resize{"同步终端尺寸"};
    QPushButton restore{"恢复当前终端"}, inventory{"查询会话"};
    QLabel status,mode;
    std::vector<std::unique_ptr<Session>> terminals;
    QJsonObject queued;
    QString currentEndpoint;
    unsigned roundRobin=0;
    bool available=false,binary=false,controlPending=false;
    unsigned inputTurn=0;

    Session* current() {
        for(auto& terminal:terminals) if(terminal->view==tabs.currentWidget()) return terminal.get();
        return nullptr;
    }
    Session* find(const QString& id) {
        for(auto& item:terminals) if(item->endpoint==currentEndpoint && item->id==id) return item.get();
        return nullptr;
    }
    Session* byStream(quint32 id) {
        for(auto& item:terminals)
            if(item->endpoint==currentEndpoint && item->attached && !item->closed &&
               item->binary && item->stream.id()==id) return item.get();
        return nullptr;
    }
    void activate(Session& item,const QJsonObject& data) {
        if(binary) {
            const auto stream=PtyStream::streamId(data);
            if(byStream(stream) || data["pty_id"].toString()!=item.id)
                throw std::runtime_error("设备返回了不匹配的终端身份");
            item.stream.open(data,item.cursor);
        }
        item.binary=binary;
        item.attached=true;
        item.closing=false;
        item.credit=8192;
        item.legacyInFlight=false;
        item.keys.clear();
    }
    void detach(Session& item) {
        item.uncertain|=item.legacyInFlight || item.stream.awaitingInputCredit();
        item.attached=item.closing=item.legacyInFlight=false;
        item.keys.clear();
        item.stream=PtyStream{};
    }
    void erase(Session* terminal) {
        tabs.removeTab(tabs.indexOf(terminal->view));
        terminal->view->input={};
        terminal->view->deleteLater();
        terminals.erase(std::remove_if(terminals.begin(),terminals.end(),
            [&](const auto& item){return item.get()==terminal;}),terminals.end());
        updateActions();
    }
    void updateActions() {
        const auto item=current();
        const bool ready=available && queued.isEmpty() && !controlPending;
        open.setEnabled(ready && terminals.size()<4);
        inventory.setEnabled(ready);
        restore.setEnabled(ready && item && !item->closed && !item->attached &&
                           (!item->binary || binary) && !item->token.isEmpty() && currentEndpoint==item->endpoint);
        close.setEnabled(item && queued.isEmpty() && !controlPending);
        close.setText(item && (!item->attached || item->closed)?"移除标签":"结束终端");
        resize.setEnabled(ready && item && item->attached && !item->closed && !item->closing);
        for(const auto& tab:terminals) {
            const auto index=tabs.indexOf(tab->view);
            if(index<0) continue;
            QString name=tab->root?"ROOT 终端":"设备终端";
            if(tab->closed) name+=" · 已退出";
            else if(!tab->attached) name+=tab->endpoint!=currentEndpoint?" · 其他设备":
                (tab->binary && !binary && available)?" · 无流支持":" · 待恢复";
            if(tab->uncertain) name+=" · 输入结果未知";
            tabs.setTabText(index,name);
        }
    }
    void queue(QJsonObject body) {
        if(!available || !queued.isEmpty() || controlPending) return;
        if(binary && (body["operation"]=="PTY_OPEN" || body["operation"]=="PTY_ATTACH"))
            body["binary"]=true;
        queued=std::move(body);
        updateActions();
        if(wake) wake();
    }
public:
    std::function<void()> wake;

    TerminalCenter() {
        open.setObjectName("openPty");
        close.setObjectName("closePty");
        resize.setObjectName("resizePty");
        tabs.setObjectName("ptyTabs");
        restore.setObjectName("restorePty");
        inventory.setObjectName("listPty");
        status.setObjectName("ptyStatus");
        status.setWordWrap(true);
        mode.setObjectName("ptyMode");
        mode.setTextFormat(Qt::PlainText);
        mode.setWordWrap(true);
        auto layout=new QVBoxLayout(this);
        auto bar=new QHBoxLayout;
        bar->addWidget(&open);
        bar->addWidget(&close);
        bar->addWidget(&resize);
        bar->addWidget(&restore);
        bar->addWidget(&inventory);
        layout->addLayout(bar);
        layout->addWidget(&mode);
        layout->addWidget(&tabs);
        status.setTextFormat(Qt::PlainText);
        layout->addWidget(&status);
        connect(&open,&QPushButton::clicked,this,[this]{queue({{"operation","PTY_OPEN"},{"cols",80},{"rows",24}});});
        connect(&inventory,&QPushButton::clicked,this,[this]{queue({{"operation","PTY_LIST"}});});
        connect(&restore,&QPushButton::clicked,this,[this]{
            const auto item=current();
            if(!available || !item || item->closed || item->attached || item->token.isEmpty() ||
               item->endpoint!=currentEndpoint || (item->binary && !binary)) return;
            // Explicit click, same verified endpoint and the in-memory token.
            queue({{"operation","PTY_ATTACH"},{"pty_id",item->id},{"reattach_token",item->token},
                   {"last_seq",item->cursor}});
        });
        connect(&close,&QPushButton::clicked,this,[this]{
            auto item=current();
            if(!item) return;
            if(item->closed || !available || !item->attached) {
                erase(item);
                return;
            }
            item->closing=true;
            item->keys.clear();
            queue({{"operation","PTY_CLOSE"},{"pty_id",item->id}});
        });
        connect(&resize,&QPushButton::clicked,this,[this]{
            auto item=current();
            if(!item) return;
            QFontMetrics font(item->view->font());
            const auto cols=qBound(20,item->view->width()/qMax(1,font.horizontalAdvance('M')),500);
            const auto rows=qBound(5,item->view->height()/qMax(1,font.lineSpacing()),250);
            queue({{"operation","PTY_RESIZE"},{"pty_id",item->id},{"cols",cols},{"rows",rows}});
        });
        connect(&tabs,&QTabWidget::currentChanged,this,[this]{updateActions();});
        updateActions();
    }

    void useEndpoint(bool enabled,const QString& endpoint,bool streams=false) {
        available=enabled && !endpoint.isEmpty();
        currentEndpoint=endpoint;
        binary=available && streams;
        mode.setText(!available?"终端不可用":binary?"二进制终端流 · 输入不会自动重发":
                     "兼容模式 · 此设备未提供终端流，使用轮询；输入不会自动重发");
        if(available && !terminals.empty()) status.setText("请选择原终端标签，点击“恢复当前终端”");
        updateActions();
    }
    bool hasSessions() const {
        return std::any_of(terminals.begin(),terminals.end(),[](const auto& item){return !item->closed;});
    }
    bool pending() const {
        if(!available) return false;
        if(!queued.isEmpty()) return true;
        return std::any_of(terminals.begin(),terminals.end(),[this](const auto& item){
            return item->endpoint==currentEndpoint && item->attached && !item->closed && !item->closing &&
                   ((item->binary && item->stream.needsAck()) ||
                    (!item->keys.isEmpty() && (item->binary?item->stream.canSend():item->credit>0)));
        });
    }
    bool needsPulse() const {
        return pending() || (available && !binary && std::any_of(terminals.begin(),terminals.end(),[this](const auto& item){
            return item->endpoint==currentEndpoint && item->attached && !item->closed;
        }));
    }
    PtyStream::Input takeInput() {
        if(!available || !binary || !queued.isEmpty() || controlPending) return {};
        for(std::size_t i=0;i<terminals.size();++i) {
            auto& item=*terminals[inputTurn++%terminals.size()];
            if(item.endpoint==currentEndpoint && item.attached && !item.closed && !item.closing &&
               item.binary && item.stream.canSend() && !item.keys.isEmpty())
                return item.stream.consume(item.keys);
        }
        return {};
    }
    QJsonObject nextRequest() {
        if(!available || controlPending) return {};
        if(!queued.isEmpty()) {
            controlPending=true;
            return std::exchange(queued,QJsonObject{});
        }
        for(std::size_t i=0;i<terminals.size();++i) {
            auto& terminal=*terminals[roundRobin++%terminals.size()];
            if(terminal.closed || terminal.closing || terminal.endpoint!=currentEndpoint || !terminal.attached) continue;
            if(terminal.binary) {
                if(terminal.stream.needsAck()) return terminal.stream.acknowledge();
                continue;
            }
            const auto input=terminal.keys.left(qMin(terminal.credit,1024));
            terminal.keys.remove(0,input.size());
            terminal.legacyInFlight=!input.isEmpty();
            return {{"operation","PTY_POLL"},{"pty_id",terminal.id},{"offset",terminal.cursor},
                {"input_base64",QString::fromLatin1(input.toBase64())}};
        }
        return {};
    }
    void output(quint32 stream,quint32 seq,quint32 flags,const QByteArray& payload) {
        auto item=byStream(stream);
        if(!available || !item) throw std::runtime_error("终端输出与活动会话不匹配");
        item->stream.validate(seq,flags,payload.size(),item->cursor);
        if(flags==studio::More) {
            item->view->appendBytes(payload);
            item->cursor+=payload.size();
            item->stream.rendered(int(payload.size()));
            if(wake) wake();
            return;
        }
        detach(*item);
        if(flags==studio::Fin) {
            item->closed=true;
            item->token.clear();
            status.setText("远端终端已退出");
        } else {
            bool numeric=false;
            const auto code=payload.left(8).split(' ').first().toUInt(&numeric);
            status.setText(QString("终端流中断%1，未重发按键；请核对后手动恢复")
                .arg(numeric?QString(" [%1]").arg(code):QString()));
        }
        updateActions();
    }
    void grant(const QJsonObject& event) {
        auto item=byStream(PtyStream::streamId(event));
        if(!available || !item || event["operation"]!="WINDOW_UPDATE")
            throw std::runtime_error("终端输入确认与活动会话不匹配");
        item->stream.grant(event);
        if(wake && !item->keys.isEmpty()) wake();
    }
    void disconnected() {
        queued={};
        available=controlPending=false;
        mode.clear();
        for(auto& item:terminals) detach(*item);
        if(!terminals.empty()) status.setText("连接已断开，重连后请手动恢复原终端；未发送的按键已丢弃，未确认的输入不会重发");
        updateActions();
    }

    void reply(const QJsonObject& request,const QJsonObject& response) {
        const auto op=request["operation"].toString();
        if(op=="WINDOW_UPDATE") {
            auto item=byStream(PtyStream::streamId(request));
            if(!item) return; // A terminal FIN may precede this response.
            if(response["status"]=="success") item->stream.acknowledged();
            else {
                detach(*item);
                status.setText("设备拒绝终端输出确认，已暂停。输入不会重发");
                updateActions();
            }
            return;
        }
        controlPending=false;
        auto terminal=find(request["pty_id"].toString());
        if(response["status"]!="success") {
            status.setText(response["error"].toString("终端请求失败"));
            if(terminal && op=="PTY_POLL") detach(*terminal);
            if(terminal && op=="PTY_CLOSE") terminal->closing=false;
            updateActions();
            return;
        }
        const auto data=response["data"].toObject();
        if(op=="PTY_LIST") {
            const auto rows=response["data"].toArray();
            int paused=0;
            for(const auto& row:rows) if(row.toObject()["read_paused"].toBool()) ++paused;
            status.setText(QString("当前连接有 %1 个终端，%2 个正在等待输出缓冲区释放").arg(rows.size()).arg(paused));
        } else if(op=="PTY_OPEN") {
            if(!available || terminals.size()>=4 || currentEndpoint.isEmpty() || data["pty_id"].toString().isEmpty() ||
               find(data["pty_id"].toString()) || data["reattach_token"].toString().isEmpty()) {
                status.setText("设备未返回有效的终端身份");
                updateActions();
                return;
            }
            auto created=std::make_unique<Session>();
            created->id=data["pty_id"].toString();
            created->token=data["reattach_token"].toString();
            created->endpoint=currentEndpoint;
            created->root=data["root"].toBool();
            activate(*created,data);
            created->view=new TerminalConsole;
            auto ptr=created.get();
            ptr->view->input=[this,ptr](QByteArray bytes){
                if(!available || !ptr->attached || ptr->closed || ptr->closing || ptr->endpoint!=currentEndpoint) return;
                constexpr int maxKeys=8192;
                if(bytes.size()>maxKeys-ptr->keys.size()) {
                    status.setText("终端输入缓冲区已满");
                    return;
                }
                ptr->keys+=bytes;
                if(wake) wake();
            };
            tabs.setCurrentIndex(tabs.addTab(ptr->view,data["root"].toBool()?"ROOT 终端":"设备终端"));
            terminals.push_back(std::move(created));
            ptr->view->setFocus();
            status.clear();
        } else if(terminal && op=="PTY_POLL") {
            const auto body=QByteArray::fromBase64Encoding(data["output_base64"].toString().toLatin1(),
                                                           QByteArray::AbortOnBase64DecodingErrors);
            const auto next=data["next_offset"].toInteger(-1);
            if(!body || body.decoded.size()>8192 || request["offset"].toInteger(-1)!=terminal->cursor ||
               next<terminal->cursor || next-terminal->cursor!=body.decoded.size()) {
                detach(*terminal);
                status.setText("终端输出位置不匹配，已暂停读取");
            } else {
                if(!body.decoded.isEmpty()) terminal->view->appendBytes(body.decoded);
                terminal->legacyInFlight=false;
                terminal->cursor=next;
                terminal->credit=qBound(0,data["input_credit"].toInt(8192),8192);
                terminal->closed=data["exited"].toBool();
                if(terminal->closed) {
                    terminal->token.clear();
                    terminal->keys.clear();
                    status.setText("远端终端已退出");
                }
            }
        } else if(terminal && op=="PTY_ATTACH") {
            if(available && terminal->endpoint==currentEndpoint && terminal->token==request["reattach_token"].toString() &&
               request["last_seq"].toInteger(-1)==terminal->cursor) {
                activate(*terminal,data);
                status.setText(terminal->uncertain?"终端已恢复。上次输入结果未知，请先核对，按键不会重发":"终端已重新连接");
            }
        } else if(terminal && op=="PTY_RESIZE") {
            terminal->view->resizeGrid(request["cols"].toInt(),request["rows"].toInt());
        } else if(terminal && op=="PTY_CLOSE") {
            erase(terminal);
        }
        updateActions();
    }
};
