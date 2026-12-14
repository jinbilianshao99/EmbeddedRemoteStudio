#pragma once

#include "protocol.hpp"
#include <QtCore>
#include <limits>
#include <stdexcept>

// Per-tab byte credits. Only counters and lengths are retained, never a copy
// of keystrokes for replay. These sequence spaces restart at each PTY_ATTACH.
class PtyStream {
    quint32 id_=0, received_=0, sent_=0, accepted_=0;
    int outputCredit_=0, inputCredit_=8192, inFlight_=0;
    QQueue<quint16> lengths_;
public:
    static constexpr int inputLimit=8192, outputWindow=65536;
    struct Input {
        quint32 stream=0, sequence=0;
        QByteArray bytes;
    };
    quint32 id() const { return id_; }
    bool awaitingInputCredit() const { return inputCredit_!=inputLimit; }
    bool canSend() const { return inputCredit_>0; }
    bool needsAck() const { return outputCredit_ && !inFlight_; }
    static quint32 streamId(const QJsonObject& body) {
        const auto id=body["stream_id"].toInteger(-1);
        if(id<8 || id>std::numeric_limits<quint32>::max() || id%2)
            throw std::runtime_error("设备返回的终端流编号无效");
        return quint32(id);
    }
    void open(const QJsonObject& data,qint64 cursor) {
        const auto id=streamId(data);
        if(data["offset"].toInteger(-1)!=cursor || data["input_credit"].toInt(-1)!=inputLimit ||
           data["window_bytes"].toInt(-1)!=outputWindow)
            throw std::runtime_error("终端流位置或窗口无效，未切换至轮询");
        *this=PtyStream{};
        id_=id;
    }
    Input consume(QByteArray& buffer) {
        if(!id_ || buffer.isEmpty() || !canSend()) return {};
        if(sent_==std::numeric_limits<quint32>::max())
            throw std::runtime_error("终端输入序号已耗尽，请重新连接");
        const auto length=qMin(inputCredit_,int(buffer.size()));
        Input input{id_,sent_++,buffer.left(length)};
        buffer.remove(0,length);
        inputCredit_-=length;
        lengths_.enqueue(quint16(length));
        return input;
    }
    // One event can cover several writes, or part of a single write. Credit
    // must only refer to the prefix explicitly accepted by the peer.
    void grant(const QJsonObject& event) {
        const auto sequence=event["sequence"].toInteger(-1);
        auto amount=event["credit_bytes"].toInt(-1);
        if(sequence<accepted_ || sequence>sent_ || amount<1 || amount>inputLimit-inputCredit_)
            throw std::runtime_error("终端输入额度无效，按键不会重发");
        accepted_=quint32(sequence);
        while(amount) {
            if(lengths_.isEmpty() || sent_-quint32(lengths_.size())>=accepted_)
                throw std::runtime_error("终端输入确认位置无效，按键不会重发");
            auto& length=lengths_.head();
            const auto count=qMin(amount,int(length));
            amount-=count;
            inputCredit_+=count;
            length-=count;
            if(!length) lengths_.dequeue();
        }
    }
    // The caller renders synchronously on the Qt thread before dispatching
    // WINDOW_UPDATE. A reconnect uses the rendered byte cursor, not this seq.
    void validate(quint32 sequence,quint32 flags,qsizetype bytes,qint64 cursor) const {
        if(sequence!=received_) throw std::runtime_error("终端输出序号不连续");
        if((flags==studio::Fin && !bytes) || (flags==(studio::Fin|studio::Failed) && bytes<=8192)) return;
        if(flags!=studio::More || !bytes || bytes>8192 || bytes>outputWindow-outputCredit_-inFlight_ ||
           received_==std::numeric_limits<quint32>::max() ||
           cursor>std::numeric_limits<qint64>::max()-bytes)
            throw std::runtime_error("终端输出超出约定窗口");
    }
    void rendered(int bytes) { ++received_; outputCredit_+=bytes; }
    QJsonObject acknowledge() {
        inFlight_=outputCredit_;
        outputCredit_=0;
        return {{"operation","WINDOW_UPDATE"},{"stream_id",qint64(id_)},{"sequence",qint64(received_)},
                {"credit_bytes",inFlight_}};
    }
    void acknowledged() { inFlight_=0; }
};
