#include "protocol.hpp"
#include "detail/ers3_crc32c.hpp"

#include <algorithm>
#include <stdexcept>

namespace studio {
static_assert(headerSize==detail::crcOffset+4,"ERS3 CRC must end the 48-byte header");

namespace {
void put(std::uint8_t* p,unsigned size,std::uint64_t value) {
    while(size) {
        p[--size]=static_cast<std::uint8_t>(value);
        value>>=8;
    }
}

std::uint64_t get(const std::uint8_t* p,unsigned size) {
    std::uint64_t value=0;
    for(unsigned i=0;i<size;++i) value=(value<<8)|p[i];
    return value;
}

std::size_t limit(std::uint16_t type) {
    if(type==Chunk) return maxChunk;
    if(type==Ping || type==Pong) return maxHeartbeat;
    return maxControl;
}
}

const char* semanticError(const Header& header) {
    if(header.type<Request || header.type>Error || header.module<Auth || header.module>Xfer)
        return "Invalid message type or module";
    if((header.flags&~(Fin|Failed|More|NoReply|AckRequested)) ||
       ((header.flags&Fin) && (header.flags&More)))
        return "Unsupported frame flags";
    return nullptr;
}

std::array<std::uint8_t,headerSize> encode(const Header& h,const void* payload) {
    if(h.length>limit(h.type) || (h.length && !payload))
        throw std::runtime_error("Invalid frame payload");
    if(auto error=semanticError(h)) throw std::runtime_error(error);
    std::array<std::uint8_t,headerSize> bytes{};
    auto p=bytes.data();
    put(p,4,magic);
    put(p+4,2,version);
    put(p+6,2,headerSize);
    put(p+8,2,h.type);
    put(p+10,2,h.module);
    put(p+12,4,h.flags);
    put(p+16,4,h.length);
    put(p+20,8,h.session);
    put(p+28,8,h.request);
    put(p+36,4,h.stream);
    put(p+40,4,h.sequence);
    put(p+detail::crcOffset,4,detail::frameCrc32c(p,payload,h.length));
    return bytes;
}

Header decodeHeader(const std::uint8_t* p,std::size_t size) {
    if(size!=headerSize) throw std::runtime_error("header_len");
    if(get(p,4)!=magic) throw std::runtime_error("magic");
    if(get(p+4,2)!=version) throw std::runtime_error("version");
    if(get(p+6,2)!=headerSize) throw std::runtime_error("header_len");
    Header h;
    h.type=get(p+8,2);
    h.module=get(p+10,2);
    h.flags=get(p+12,4);
    h.length=get(p+16,4);
    if(h.length>limit(h.type)) throw std::runtime_error("length");
    h.session=get(p+20,8);
    h.request=get(p+28,8);
    h.stream=get(p+36,4);
    h.sequence=get(p+40,4);
    h.checksum=get(p+detail::crcOffset,4);
    return h;
}

void verifyChecksum(const std::uint8_t* bytes,const Header& h,const void* payload) {
    if((h.length && !payload) || detail::frameCrc32c(bytes,payload,h.length)!=h.checksum)
        throw std::runtime_error("checksum");
}

DecodeStatus Decoder::consume(const std::uint8_t* bytes,std::size_t size,std::size_t& consumed) {
    consumed=0;
    if(error_) return DecodeStatus::BadFrame;
    if(complete_) {
        headerUsed_=payloadUsed_=0;
        complete_=false;
    }
    const auto headerPart=std::min(size,headerSize-headerUsed_);
    if(headerPart) {
        std::copy_n(bytes,headerPart,header_.data()+headerUsed_);
        headerUsed_+=headerPart;
        consumed+=headerPart;
        if(headerUsed_==headerSize) {
            try {
                frame_=decodeHeader(header_.data(),headerSize);
            } catch(const std::runtime_error&) {
                if(get(header_.data(),4)!=magic) error_="magic";
                else if(get(header_.data()+4,2)!=version) error_="version";
                else if(get(header_.data()+6,2)!=headerSize) error_="header_len";
                else error_="length";
                return DecodeStatus::BadFrame;
            }
            // No geometric over-allocation beyond the validated per-frame limit;
            // also avoid zero-filling a buffer just before copying into it.
            if(frame_.length && (!payload_ || frame_.length>capacity_)) {
                payload_.reset();
                payload_.reset(new std::uint8_t[frame_.length]);
                capacity_=frame_.length;
            }
        }
    }
    if(headerUsed_<headerSize) return DecodeStatus::NeedMore;
    const auto part=std::min(size-consumed,frame_.length-payloadUsed_);
    if(part) {
        std::copy_n(bytes+consumed,part,payload_.get()+payloadUsed_);
        payloadUsed_+=part;
        consumed+=part;
    }
    if(payloadUsed_<frame_.length) return DecodeStatus::NeedMore;
    try {
        verifyChecksum(header_.data(),frame_,payload_.get());
    } catch(const std::runtime_error&) {
        error_="checksum";
        return DecodeStatus::BadFrame;
    }
    complete_=true;
    return DecodeStatus::Ok;
}
}
