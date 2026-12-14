#pragma once

#include <cstddef>
#include <cstdint>

namespace studio {
enum class TransportResult : std::uint8_t { Ok, WouldBlock, Closed, Fatal };

class ITransport {
public:
    virtual ~ITransport() = default;
    virtual TransportResult write(const std::uint8_t* data,std::size_t size,std::size_t& written)=0;
    virtual TransportResult read(std::uint8_t* data,std::size_t size,std::size_t& received)=0;
    virtual std::intptr_t nativeHandle() const=0;
    virtual bool isSecure() const=0;
    virtual void close()=0;
};
}
