#pragma once
#include "protocol.hpp"
#include <chrono>
#include <deque>
#include <map>
#include <stdexcept>
#include <string>

namespace studio {
constexpr std::size_t kStreamWindow=1024*1024;
constexpr std::size_t kAckInterval=8;
constexpr std::size_t kNackBits=256;

struct WindowError : std::runtime_error {
    explicit WindowError(const char* message):std::runtime_error(message) {}
};

// The cumulative cursor is exclusive. Bit i names the missing sequence cursor+i.
struct StreamAck {
    std::uint32_t cursor=0,credit=0;
    std::array<std::uint8_t,kNackBits/8> missing{};
    std::string bitmap() const;
    void parseBitmap(const std::string& hex);
    std::string encode(std::uint32_t stream) const;
};

class SendWindow {
    std::size_t limit_,used_=0;
    std::uint32_t base_=0,next_=0;
    struct Block {
        Bytes payload;
        unsigned retries=0;
    };
    std::deque<Block> retained_;
public:
    explicit SendWindow(std::size_t limit=kStreamWindow);
    bool available(std::size_t bytes) const;
    std::uint32_t push(const void* payload,std::size_t bytes);
    std::vector<std::uint32_t> acknowledge(const StreamAck& ack);
    const Bytes& block(std::uint32_t sequence) const;
    // A sender may run out of credit *after* an interval ACK is already
    // in transit. Do not request a second checkpoint sync in this case.
    // Small windows and the final block still need an immediate reply.
    bool requestAck(std::size_t nextBytes) const {
        return !nextBytes || (retained_.size()<kAckInterval && !available(nextBytes));
    }
    std::size_t inFlight() const { return used_; }
    std::uint32_t next() const { return next_; }
};

class ReceiveWindow {
    using Clock=std::chrono::steady_clock;
    std::size_t limit_,buffered_=0;
    std::uint32_t next_=0,credit_=0;
    std::size_t accepted_=0;
    std::map<std::uint32_t,Bytes> reorder_;
    Clock::time_point deadline_=Clock::time_point::max();
public:
    explicit ReceiveWindow(std::size_t limit=kStreamWindow);
    // Returns only contiguous bytes, ordered and delivered once.
    std::vector<Bytes> accept(std::uint32_t sequence,Bytes payload);
    Clock::time_point deadline() const { return deadline_; }
    bool due() const;
    StreamAck acknowledge();
    std::uint32_t next() const { return next_; }
    std::size_t buffered() const { return buffered_; }
};
}
