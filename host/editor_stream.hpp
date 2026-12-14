#pragma once

#include "protocol.hpp"
#include <QtCore>
#include <stdexcept>

// Exactly one bounded editor page per control request. No file bytes in the
// streamed JSON, and no retry or compatibility downgrade after negotiation.
class EditorStream {
    enum class State { Idle, Reading, Received, AwaitReady, AwaitReceipt };
    State state=State::Idle;
    bool textEnabled=false,hexEnabled=false,hex=false;
    QJsonArray blockDevices;
    quint32 seq=0;
    QByteArray bytes;
    static constexpr qsizetype limit=3*studio::maxEditorBytes;
    static constexpr quint32 id=5;
public:
    void configure(bool text,bool binary=false,const QJsonArray& blocks={}) {
        *this=EditorStream{};
        textEnabled=text;
        hexEnabled=binary;
        blockDevices=blocks;
    }
    bool active() const { return state!=State::Idle; }
    QJsonObject begin(QJsonObject data) {
        if(active()) throw std::runtime_error("编辑流尚未结束");
        data.remove("editor_request_id");
        data.remove("editor_restore_refresh");
        data.remove("editor_backup_size");
        const auto op=data["operation"].toString();
        hex=hexEnabled && (op=="READ_HEX" || op=="SAVE_HEX") &&
            !blockDevices.contains(data["path"]) && !data["danger_mode"].toBool();
        if(!hex && !(textEnabled && (op=="READ_TEXT" || op=="PREVIEW_TEXT_BACKUP" || op=="SAVE_TEXT")))
            return data;
        data["content_stream"]=true;
        bytes.clear();
        seq=0;
        if(op=="SAVE_TEXT" || op=="SAVE_HEX") {
            if(hex) {
                const auto payload=data.take("hex").toString().toLatin1();
                bytes=QByteArray::fromHex(payload);
                if(bytes.size()>qsizetype(studio::hexPageBytes) || bytes.toHex()!=payload.toLower())
                    throw std::runtime_error("HEX 提交数据无效");
            } else {
                bytes=data.take("text").toString().toUtf8();
                if(bytes.size()>limit) throw std::runtime_error("编辑内容超过提交上限");
            }
            data["content_bytes"]=qint64(bytes.size());
            state=State::AwaitReady;
        } else {
            if(op=="READ_TEXT") data["operation"]="OPEN_TEXT";
            state=State::Reading;
        }
        return data;
    }
    void receive(const studio::Header& h,const QByteArray& block) {
        if(state!=State::Reading || h.stream!=id || h.sequence!=seq ||
           (h.flags!=studio::More && h.flags!=studio::Fin) ||
           block.size()>qsizetype(studio::chunkSize) || (block.isEmpty() && (seq || h.flags!=studio::Fin)) ||
           block.size()>(hex?qsizetype(studio::chunkSize):limit)-bytes.size() ||
           seq>=64)
            throw std::runtime_error("编辑数据分片或顺序无效");
        bytes.append(block.constData(),block.size()); // decoder storage is borrowed
        ++seq;
        if(h.flags==studio::Fin) state=State::Received;
    }
    template<class Sender>
    void ready(studio::Header h,const QJsonObject& reply,Sender send) {
        const auto meta=reply["data"].toObject();
        if(state!=State::AwaitReady || h.stream || h.sequence || reply["status"]!="success" ||
           !meta["ready"].toBool() || meta["stream_id"].toInt()!=id ||
           meta["window_bytes"].toInteger()<bytes.size() || meta["window_bytes"].toInteger()>limit)
            throw std::runtime_error("设备未确认编辑流参数，未重发保存请求");
        h.type=studio::Chunk;
        h.stream=id;
        state=State::AwaitReceipt;
        qsizetype offset=0;
        do {
            const auto count=qMin(qsizetype(studio::chunkSize),bytes.size()-offset);
            h.flags=offset+count==bytes.size()?studio::Fin:studio::More;
            h.length=quint32(count);
            send(h,bytes.mid(offset,count));
            ++h.sequence;
            offset+=count;
        } while(offset<bytes.size());
        bytes.clear();
    }
    void finish(QJsonObject& reply) {
        if(!active()) return;
        if(reply["status"]=="success") {
            if(state==State::Received) {
                auto body=reply["data"].toObject();
                if(body["stream_id"].toInt()!=id || body["content_bytes"].toInteger(-1)!=bytes.size() ||
                   body.contains("text") || body.contains("hex"))
                    throw std::runtime_error("编辑数据长度或来源不符");
                if(hex) body["hex"]=QString::fromLatin1(bytes.toHex());
                else {
                    QStringDecoder utf8(QStringDecoder::Utf8,QStringConverter::Flag::ConvertInitialBom |
                                           QStringConverter::Flag::Stateless);
                    const QString text=utf8.decode(bytes);
                    if(utf8.hasError() || text.toUtf8()!=bytes)
                        throw std::runtime_error("文本流编码无效");
                    body["text"]=text;
                }
                reply["data"]=body;
            } else if(state!=State::AwaitReceipt)
                throw std::runtime_error("设备返回不完整的编辑流");
        }
        bytes.clear();
        state=State::Idle;
    }
};
