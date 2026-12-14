#pragma once
#include "../common/transport.hpp"
#include <string>

namespace studio {
class SerialTransport : public ITransport {
    int fd_=-1;
public:
    explicit SerialTransport(const std::string& device);
    ~SerialTransport() override { close(); }
    SerialTransport(const SerialTransport&)=delete;
    SerialTransport& operator=(const SerialTransport&)=delete;
    TransportResult write(const std::uint8_t*,std::size_t,std::size_t&) override;
    TransportResult read(std::uint8_t*,std::size_t,std::size_t&) override;
    std::intptr_t nativeHandle() const override { return fd_; }
    bool isSecure() const override { return false; }
    void close() override;
};
}

int serveSerialInfo(const std::string& device,const std::string& token);
