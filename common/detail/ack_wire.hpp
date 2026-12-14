#pragma once

#include "../mux.hpp"

namespace studio {
namespace detail {
namespace ack_wire {

// ERS3 file-stream ACKs carry their credit in a nested WINDOW_UPDATE.
// The standalone stream control messages have a different wire contract.
// Bit zero of each byte is the earliest sequence represented by that byte.
static inline unsigned nibble(char c) {
    if(c>='0' && c<='9') return c-'0';
    if(c>='a' && c<='f') return c-'a'+10;
    throw WindowError("Invalid NACK bitmap digit");
}

static inline std::string bitmap(const StreamAck& ack) {
    static const char digits[]="0123456789abcdef";
    std::string hex;
    for(auto byte:ack.missing) {
        hex+=digits[byte>>4];
        hex+=digits[byte&15];
    }
    return hex;
}

static inline void parseBitmap(StreamAck& ack,const std::string& hex) {
    if(hex.size()!=2*ack.missing.size()) throw WindowError("Invalid NACK bitmap size");
    for(std::size_t i=0;i<ack.missing.size();++i)
        ack.missing[i]=(nibble(hex[i*2])<<4)|nibble(hex[i*2+1]);
}

static inline std::string encode(const StreamAck& ack,std::uint32_t stream) {
    return "{\"operation\":\"ACK\",\"stream_id\":"+std::to_string(stream)+
           ",\"cumulative_seq\":"+std::to_string(ack.cursor)+",\"nack_bitmap\":\""+bitmap(ack)+
           "\",\"window_update\":{\"operation\":\"WINDOW_UPDATE\",\"sequence\":"+std::to_string(ack.cursor)+
           ",\"credit_bytes\":"+std::to_string(ack.credit)+"}}";
}

} // namespace ack_wire
} // namespace detail
} // namespace studio
