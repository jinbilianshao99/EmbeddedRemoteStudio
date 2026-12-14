#pragma once
#include "protocol.hpp"
#include "mux.hpp"
#include "transport.hpp"
#include "identity.hpp"
#include <QtNetwork>
#include <functional>

// One object per device. This class owns the sockets, TLS trust decisions,
// request sequence space, channel decoders and retry timers. No widget owns a
// socket. The owner supplies UI callbacks; all callbacks run on this Qt thread.
class DeviceSession final : public QObject {
public:
    enum class State { Idle, Connecting, ControlTls, Authenticating, DataTls, Binding,
                       Capabilities, Online, Reconnecting };
    struct Channel {
        studio::Decoder decoder;
        quint64 pending=0;
        quint16 module=0;
        QString operation;
    };
    Channel channels[2];
    State phase=State::Idle;
    quint64 session=0, serial=0, generation=0;
    QString endpoint,previousPeer;
    int endpointControl=0, endpointData=0;
    QByteArray trust,discoveryPin,peerIdentity;
    bool reconnecting=false,takeoverRequested=false,singleChannel=false;
    QTimer timeout;

    std::function<void(const QString&)> stateChanged;
    std::function<void(const QString&,bool)> failed;
    std::function<bool(const QString&,const QByteArray&)> consent;
    std::function<void(bool)> loginNeeded;
    std::function<void(int)> inputReady;
    std::function<void()> writable,dataInterrupted;

private:
    DeviceIdentity& identity;
    QSslSocket control,data;
    QtTransport wires[2]{QtTransport(control),QtTransport(data)};
    QTimer retry,dataNegotiation;
    int retryDelay=1000;
    QString ticket;

    void requestCapabilities() {
        transition(State::Capabilities,"读取设备能力");
        send(0,studio::Auth,{{"operation","CAPABILITIES"}});
    }
    void fallbackToSingle() {
        if(phase!=State::DataTls && phase!=State::Binding) return;
        dataNegotiation.stop();
        singleChannel=true;
        requestCapabilities();
        data.abort();
        channels[1]=Channel{};
        ticket.clear();
    }
    bool dropDataChannel() {
        if(!online() || singleChannel || !control.isEncrypted() ||
           control.state()!=QAbstractSocket::ConnectedState) return false;
        singleChannel=true;
        data.abort();
        channels[1]=Channel{};
        dataNegotiation.stop();
        ticket.clear();
        if(!channels[0].pending) timeout.stop();
        transition(State::Online,"单通道已连接");
        if(dataInterrupted) dataInterrupted();
        return true;
    }
    void verifyPeer() {
        if(phase!=State::ControlTls) return;
        const auto attempt=generation;
        try {
            peerIdentity=DeviceIdentity::fingerprint(control.peerCertificate());
            const auto key=identityKey(endpoint,endpointControl);
            if(!discoveryPin.isEmpty() && peerIdentity!=discoveryPin)
                throw std::runtime_error("实际证书与发现应答中的公钥指纹不一致");
            discoveryPin.clear();
            const auto pin=identity.saved(key);
            if(!pin.isEmpty() && pin!=peerIdentity)
                throw std::runtime_error("设备公钥指纹已变更，请核对后使用“重新信任设备”");
            if(pin.isEmpty()) {
                timeout.stop();
                const bool accepted=consent && consent(endpoint,peerIdentity);
                if(phase!=State::ControlTls || attempt!=generation) return;
                if(!accepted) { failed("未信任设备公钥",false); return; }
                identity.pin(key,peerIdentity);
                timeout.start(10000);
            }
            transition(State::Authenticating,"验证设备 Token");
            loginNeeded(!pin.isEmpty());
        } catch(const std::exception& error) { failed(QString::fromUtf8(error.what()),false); }
    }

public:
    explicit DeviceSession(DeviceIdentity& store) : identity(store) {
        for(int i=0;i<2;++i) {
            auto* socket=i?&data:&control;
            socket->setReadBufferSize(studio::kStreamWindow);
            connect(socket,&QSslSocket::connected,this,[socket]{
                socket->setSocketOption(QAbstractSocket::LowDelayOption,1);
            });
            connect(socket,&QSslSocket::readyRead,this,[this,i]{inputReady(i);});
            connect(socket,&QSslSocket::encryptedBytesWritten,this,[this,i](qint64){
                if(i==fileChannel() && online() && writable) writable();
            },Qt::QueuedConnection);
            connect(socket,&QSslSocket::errorOccurred,this,[this,i](QAbstractSocket::SocketError error){
                if(phase==State::Idle || phase==State::Reconnecting) return;
                if(i && error!=QAbstractSocket::SslHandshakeFailedError &&
                   (phase==State::DataTls || phase==State::Binding)) {
                    fallbackToSingle();
                    return;
                }
                if(i && (singleChannel || ((error==QAbstractSocket::RemoteHostClosedError ||
                    error==QAbstractSocket::NetworkError || error==QAbstractSocket::SocketTimeoutError) && dropDataChannel()))) return;
                const auto text=(i?data:control).errorString();
                failed(text.isEmpty()?"设备连接中断":text,true);
            });
            connect(socket,&QSslSocket::disconnected,this,[this,i]{
                if(phase==State::Idle || phase==State::Reconnecting || (i && singleChannel)) return;
                if(i && (phase==State::DataTls || phase==State::Binding)) fallbackToSingle();
                else if(!i || !dropDataChannel()) failed("连接中断",true);
            });
        }
        connect(&control,&QSslSocket::connected,this,[this]{
            if(phase==State::Connecting) transition(State::ControlTls,"协商控制通道 TLS");
        });
        connect(&control,&QSslSocket::encrypted,this,&DeviceSession::verifyPeer);
        connect(&data,&QSslSocket::encrypted,this,[this]{
            if(phase!=State::DataTls) return;
            try {
                if(DeviceIdentity::fingerprint(data.peerCertificate())!=peerIdentity) {
                    failed("数据通道设备公钥与控制通道不一致",false);
                    return;
                }
            } catch(const std::exception& error) {
                failed(QString::fromUtf8(error.what()),false);
                return;
            }
            transition(State::Binding,"绑定数据通道");
            send(1,studio::Auth,{{"operation","BIND"},{"ticket",ticket}});
            ticket.clear();
        });
        for(auto* timer:{&retry,&dataNegotiation,&timeout}) timer->setSingleShot(true);
        connect(&dataNegotiation,&QTimer::timeout,this,&DeviceSession::fallbackToSingle);
        connect(&retry,&QTimer::timeout,this,[this]{if(phase==State::Reconnecting) start();});
        connect(&timeout,&QTimer::timeout,this,[this]{
            if(phase!=State::Idle) failed("设备响应超时",true);
        });
    }
#ifdef STUDIO_HOST_TEST
    void interruptDataForTest() { data.abort(); }
#endif
    ~DeviceSession() override {
        control.disconnect(this);
        data.disconnect(this);
        control.abort();
        data.abort();
    }
    static QString identityKey(const QString& host,int port) {
        return host.trimmed().toLower()+"|"+QString::number(port);
    }
    void transition(State next,const QString& label) {
        phase=next;
        if(stateChanged) stateChanged(label);
    }
    bool online() const { return phase==State::Online; }
    int fileChannel() const { return singleChannel?0:1; }
    void start() {
        ++generation;
        auto config=QSslConfiguration::defaultConfiguration();
        if(!trust.isEmpty()) {
            auto certs=QSslCertificate::fromData(trust);
            if(certs.isEmpty()) { failed("证书格式无效",false); return; }
            config.setCaCertificates(certs);
        }
        for(auto* socket:{&control,&data}) {
            socket->setSslConfiguration(config);
            socket->setPeerVerifyMode(QSslSocket::VerifyPeer);
        }
        transition(State::Connecting,"连接控制通道");
        timeout.start(10000);
        control.connectToHostEncrypted(endpoint,endpointControl);
    }
    void login(const QString& secret) {
        if(phase!=State::Authenticating || !control.isEncrypted() || channels[0].pending) return;
        QJsonObject login{{"operation","LOGIN"},{"token",secret}};
        if(takeoverRequested && !reconnecting) login["takeover"]=true;
        send(0,studio::Auth,login);
    }
    void authenticated(quint64 id,const QJsonObject& obj) {
        previousPeer=takeoverRequested?QHostAddress(obj["previous_peer"].toString()).toString():QString();
        takeoverRequested=false;
        session=id;
        if(obj["single_channel"].toBool()) {
            singleChannel=true;
            ticket.clear();
            requestCapabilities();
            return;
        }
        ticket=obj["ticket"].toString();
        if(ticket.isEmpty()) throw std::runtime_error("缺少数据通道凭证");
        transition(State::DataTls,"建立数据通道 TLS");
        dataNegotiation.start(1500);
        data.connectToHostEncrypted(endpoint,endpointData);
    }
    void bound() { dataNegotiation.stop(); requestCapabilities(); }
    void connected() {
        reconnecting=false;
        retryDelay=1000;
        timeout.stop();
        transition(State::Online,singleChannel?"单通道已连接":"双通道已连接");
    }
    void shutdown(const QString& reason) {
        ++generation;
        transition(State::Idle,reason);
        takeoverRequested=singleChannel=reconnecting=false;
        previousPeer.clear();
        ticket.clear();
        retry.stop();
        dataNegotiation.stop();
        timeout.stop();
        wires[0].close();
        wires[1].close();
        session=0;
        peerIdentity.clear();
        channels[0]=Channel{};
        channels[1]=Channel{};
    }
    void scheduleRetry() {
        reconnecting=true;
        transition(State::Reconnecting,QString("连接中断，%1 秒后重试").arg(retryDelay/1000));
        retry.start(retryDelay);
        retryDelay=qMin(retryDelay*2,30000);
    }
    QByteArray receive(int i) {
        QByteArray bytes((i?data:control).bytesAvailable(),Qt::Uninitialized);
        std::size_t received=0;
        if(wires[i].read(reinterpret_cast<std::uint8_t*>(bytes.data()),bytes.size(),received)!=studio::TransportResult::Ok)
            return {};
        bytes.resize(received);
        return bytes;
    }
    // A PTY burst and its JSON credit acknowledgement may be queued together.
    // One bounded page, at most six payload frames plus header/TLS slack.
    bool canQueueEditor() const { return wires[0].canQueueFrame(3*studio::maxEditorBytes+4096); }
    bool canQueueTerminal() const { return wires[0].canQueueFrame(8192+2048); }
    bool canQueue(std::size_t bytes) const { return wires[fileChannel()].canQueueUploadFrame(bytes); }
    void writeFrame(int i,studio::Header h,const QByteArray& bytes) {
        h.length=bytes.size();
        if(wires[i].writeFrame(h,bytes)==studio::TransportResult::Ok) return;
        QTimer::singleShot(0,this,[this,attempt=generation]{
            if(attempt==generation && phase!=State::Idle && phase!=State::Reconnecting)
                failed("设备连接无法发送数据",true);
        });
    }
    quint64 send(int i,int module,const QJsonObject& body,quint32 stream=0) {
        auto bytes=QJsonDocument(body).toJson(QJsonDocument::Compact);
        studio::Header h;
        h.module=channels[i].module=module;
        channels[i].operation=body["operation"].toString();
        h.request=channels[i].pending=++serial;
        h.session=session;
        h.stream=stream;
        if(module==studio::Auth && body["operation"]=="PING") { h.type=studio::Ping; bytes.clear(); }
        writeFrame(i,h,bytes);
        return h.request;
    }
};
