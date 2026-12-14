#pragma once
#include "protocol.hpp"
#include <algorithm>
#include <array>
#include <cstring>
#include <stdexcept>
#include <string>

namespace studio {
// UART alone can contain line noise. TLS never tries to resynchronise after a bad frame.
// Keep a fixed scratch area and look for the next possible prefix *inside* a rejected
// candidate too, so a false start cannot eat the following real header.
class SerialFrames {
public:
    static constexpr std::size_t payloadLimit=1024;
    bool next(const std::uint8_t*& input,std::size_t& left,Header& header,std::string& payload) {
        for(;;) {
            if(!fill(input,left,headerSize)) return false;
            try {
                header=decodeHeader(bytes_.data(),headerSize);
                if(header.length>payloadLimit) { realign(); continue; }
                const auto total=headerSize+header.length;
                if(!fill(input,left,total)) return false;
                const auto body=bytes_.data()+headerSize;
                verifyChecksum(bytes_.data(),header,body);
                payload.assign(reinterpret_cast<const char*>(body),header.length);
                discard(total);
                return true;
            } catch(const std::runtime_error&) {
                realign();
            }
        }
    }
private:
    std::array<std::uint8_t,headerSize+payloadLimit> bytes_{};
    std::size_t used_=0;
    bool fill(const std::uint8_t*& input,std::size_t& left,std::size_t target) {
        if(used_>=target) return true;
        const auto n=std::min(left,target-used_);
        if(n) {
            std::copy_n(input,n,bytes_.data()+used_);
            input+=n;
            left-=n;
            used_+=n;
        }
        return used_==target;
    }
    void discard(std::size_t n) {
        used_-=n;
        if(used_) std::memmove(bytes_.data(),bytes_.data()+n,used_);
    }
    void realign() {
        auto start=bytes_.data();
        const auto candidate=std::find(start+1,start+used_,static_cast<std::uint8_t>(magic>>24));
        discard(static_cast<std::size_t>(candidate-start));
    }
};
}
