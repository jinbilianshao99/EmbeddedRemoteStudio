#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

namespace studio {
constexpr std::size_t headerSize = 48;
constexpr std::size_t maxControl = 1024 * 1024;
constexpr std::size_t maxChunk = 256 * 1024;
constexpr std::size_t maxHeartbeat = 64;
constexpr std::size_t chunkSize = 64 * 1024;
constexpr std::size_t hexPageBytes = 4096;
constexpr std::size_t maxHexEditBytes = 16 * 1024 * 1024;
constexpr std::size_t maxEditorBytes = 128 * 1024;
constexpr std::size_t maxTransfer = 512 * 1024 * 1024;
constexpr std::uint32_t magic = 0x45525333;
constexpr std::uint16_t version = 3;

enum Type : std::uint16_t { Request=1, Response, Event, Chunk, Ping, Pong, Error };
enum Module : std::uint16_t { Auth=1, System, File, Network, Command, Process, Debug, Audit, Extension, Task, Mux, Xfer };
enum Flag : std::uint32_t { Fin=1, Failed=2, More=8, NoReply=16, AckRequested=0x80000000u };
enum class DecodeStatus { Ok, NeedMore, BadFrame };

struct Header {
    std::uint16_t type = Request;
    std::uint16_t module = Auth;
    std::uint32_t flags = 0;
    std::uint32_t length = 0;
    std::uint64_t session = 0;
    std::uint64_t request = 0;
    std::uint32_t stream = 0;
    std::uint32_t sequence = 0;
    std::uint32_t checksum = 0;
};

using Bytes = std::vector<std::uint8_t>;
struct Frame {
    Header header;
    Bytes payload;
};

std::array<std::uint8_t,headerSize> encode(const Header& header,const void* payload);
Header decodeHeader(const std::uint8_t* bytes,std::size_t size);
void verifyChecksum(const std::uint8_t* bytes,const Header& header,const void* payload);
const char* semanticError(const Header& header);

class Decoder {
public:
    // Completed frame views remain valid until the next call.
    DecodeStatus consume(const std::uint8_t* bytes,std::size_t size,std::size_t& consumed);
    const Header& header() const { return frame_; }
    const std::uint8_t* payload() const { return payload_.get(); }
    std::size_t payloadSize() const { return frame_.length; }
    const char* errorReason() const { return error_; }

private:
    std::array<std::uint8_t,headerSize> header_{};
    std::size_t headerUsed_ = 0;
    std::size_t payloadUsed_ = 0;
    Header frame_;
    std::unique_ptr<std::uint8_t[]> payload_;
    std::size_t capacity_=0;
    const char* error_ = nullptr;
    bool complete_ = false;
};
}
