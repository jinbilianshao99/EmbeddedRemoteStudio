#pragma once

#include "../common/transport.hpp"
#include "../common/protocol.hpp"
#include <QtNetwork>
#include <cstring>

class QtTransport : public studio::ITransport {
    QSslSocket& socket_;

    qint64 pendingBytes() const {
        // Both plaintext waiting for TLS and ciphertext waiting for TCP consume space.
        const qint64 plain=socket_.bytesToWrite(),encrypted=socket_.encryptedBytesToWrite();
        if(plain<0 || encrypted<0 || plain>queueLimit || encrypted>queueLimit-plain) return queueLimit;
        return plain+encrypted;
    }
public:
    static constexpr qint64 queueLimit=1024*1024;
    // Keep protocol credit independent of transport backlog. Two 8-block
    // ACK intervals may be outstanding, but only 14 frames may queue at
    // once, leaving room for TLS, control and retry traffic.
    static constexpr qint64 uploadBurstLimit=14*(studio::chunkSize+studio::headerSize);
    explicit QtTransport(QSslSocket& socket) : socket_(socket) {}

    static bool fitsFrame(qint64 pending,std::size_t payload) {
        return pending>=0 && pending<=queueLimit-static_cast<qint64>(studio::headerSize) &&
            payload<=static_cast<std::size_t>(queueLimit-pending)-studio::headerSize;
    }
    static bool fitsUploadFrame(qint64 pending,std::size_t payload) {
        return fitsFrame(pending,payload) &&
            static_cast<std::size_t>(pending)+studio::headerSize+payload<=uploadBurstLimit;
    }
    bool canQueueUploadFrame(std::size_t payload) const { return fitsUploadFrame(pendingBytes(),payload); }
    bool canQueueFrame(std::size_t payload) const { return fitsFrame(pendingBytes(),payload); }
    studio::TransportResult writeFrame(studio::Header header,const QByteArray& body) {
        using Result=studio::TransportResult;
        if(socket_.state()!=QAbstractSocket::ConnectedState) return Result::Closed;
        if(!socket_.isEncrypted() || !fitsFrame(0,body.size())) return Result::Fatal;
        if(!canQueueFrame(body.size())) return Result::WouldBlock;
        header.length=static_cast<std::uint32_t>(body.size());
        const auto encoded=studio::encode(header,body.constData());
        QByteArray frame(static_cast<qsizetype>(encoded.size())+body.size(),Qt::Uninitialized);
        std::memcpy(frame.data(),encoded.data(),encoded.size());
        if(!body.isEmpty()) std::memcpy(frame.data()+encoded.size(),body.constData(),body.size());
        // One call, never accept just the header because the body hits the high-water mark.
        const auto count=socket_.write(frame);
        if(!count) return Result::WouldBlock;
        return count==frame.size()?Result::Ok:Result::Fatal;
    }
    studio::TransportResult write(const std::uint8_t* data,std::size_t size,std::size_t& written) override {
        written=0;
        if(socket_.state()!=QAbstractSocket::ConnectedState) return studio::TransportResult::Closed;
        if(!socket_.isEncrypted()) return studio::TransportResult::Fatal;
        if(size>static_cast<std::size_t>(queueLimit-pendingBytes()))
            return studio::TransportResult::WouldBlock;
        const auto count=socket_.write(reinterpret_cast<const char*>(data),size);
        if(count<0) return studio::TransportResult::Fatal;
        written=count;
        return written?studio::TransportResult::Ok:studio::TransportResult::WouldBlock;
    }
    studio::TransportResult read(std::uint8_t* data,std::size_t size,std::size_t& received) override {
        received=0;
        if(!socket_.bytesAvailable())
            return socket_.state()==QAbstractSocket::UnconnectedState
                ?studio::TransportResult::Closed:studio::TransportResult::WouldBlock;
        if(!socket_.isEncrypted()) return studio::TransportResult::Fatal;
        const auto count=socket_.read(reinterpret_cast<char*>(data),size);
        if(count<0) return studio::TransportResult::Fatal;
        received=count;
        return received?studio::TransportResult::Ok:studio::TransportResult::WouldBlock;
    }
    std::intptr_t nativeHandle() const override { return socket_.socketDescriptor(); }
    bool isSecure() const override { return socket_.isEncrypted(); }
    void close() override { socket_.abort(); }
};
