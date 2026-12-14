#pragma once

#include "../common/transport.hpp"
#include <openssl/ssl.h>
#include <memory>
#include <chrono>
#include <functional>
#include <stdexcept>

namespace studio {
class TransportError : public std::runtime_error {
public:
    TransportError() : std::runtime_error("Connection closed or timed out") {}
};

class SessionWake {};

class TcpTransport : public ITransport {
public:
    explicit TcpTransport(int fd) : fd_(fd) {}
    ~TcpTransport() override { close(); }
    TcpTransport(const TcpTransport&)=delete;
    TcpTransport& operator=(const TcpTransport&)=delete;
    TransportResult write(const std::uint8_t*,std::size_t,std::size_t&) override;
    TransportResult read(std::uint8_t*,std::size_t,std::size_t&) override;
    std::intptr_t nativeHandle() const override { return fd_; }
    bool isSecure() const override { return false; }
    void close() override;
private:
    int fd_;
};

class TlsTransport : public ITransport {
public:
    TlsTransport(int fd,SSL_CTX* context);
    bool acceptReady();
    TransportResult write(const std::uint8_t*,std::size_t,std::size_t&) override;
    TransportResult read(std::uint8_t*,std::size_t,std::size_t&) override;
    std::intptr_t nativeHandle() const override { return tcp_.nativeHandle(); }
    bool isSecure() const override { return secure_; }
    void close() override;
    void watch(int fd) { wake_=fd; }
    int wake() const { return wake_; }
    short waitEvents() const { return waitEvents_; }
private:
    TcpTransport tcp_;
    std::unique_ptr<SSL,decltype(&SSL_free)> ssl_;
    bool secure_=false;
    short waitEvents_=0;
    int wake_=-1;
    TransportResult result(int value,std::size_t& transferred);
};

struct ReadTimer {
    std::chrono::steady_clock::time_point deadline;
    std::function<void()> callback;
};
void readExact(TlsTransport& transport,void* data,std::size_t size,ReadTimer* timer=nullptr);
void writeExact(TlsTransport& transport,const void* data,std::size_t size);
void writeNotice(TlsTransport& transport,const void* data,std::size_t size);
}
