#include "protocol.hpp"
#include "memory_transport.hpp"

#include <array>
#include <cstring>
#include <utility>

namespace {
// Independent bitwise reference: no table, alignment or platform intrinsics.
std::uint32_t reference(std::uint32_t value,const std::uint8_t* bytes,std::size_t count) {
    for(std::size_t i=0;i<count;++i) {
        value^=bytes[i];
        for(unsigned bit=0;bit<8;++bit) value=(value>>1)^((value&1)?0x82f63b78u:0);
    }
    return value;
}

// Independent network-order fixture: CRC32C over 44 header bytes plus
// the 11 payload bytes below, excluding the checksum field itself.
bool goldenFrame() {
    const std::uint8_t body[]={0x00,0x01,0x80,0xff,0x45,0x52,0x53,0x33,0xa0,0x12,0x34};
    const std::array<std::uint8_t,48> wire{{
        0x45,0x52,0x53,0x33,0x00,0x03,0x00,0x30,
        0x00,0x04,0x00,0x0c,0x80,0x00,0x00,0x08,
        0x00,0x00,0x00,0x0b,0x01,0x23,0x45,0x67,
        0x89,0xab,0xcd,0xef,0xfe,0xdc,0xba,0x98,
        0x76,0x54,0x32,0x10,0x00,0x00,0x00,0x03,
        0x00,0x01,0x02,0x03,0xa4,0x8a,0xe5,0x05
    }};
    studio::Header h;
    h.type=studio::Chunk;
    h.module=studio::Xfer;
    h.flags=studio::More|studio::AckRequested;
    h.length=sizeof body;
    h.session=0x0123456789abcdefULL;
    h.request=0xfedcba9876543210ULL;
    h.stream=3;
    h.sequence=0x00010203;
    if(studio::encode(h,body)!=wire) return false;
    const auto read=studio::decodeHeader(wire.data(),wire.size());
    if(read.type!=h.type || read.module!=h.module || read.flags!=h.flags || read.length!=h.length ||
       read.session!=h.session || read.request!=h.request || read.stream!=h.stream ||
       read.sequence!=h.sequence || read.checksum!=0xa48ae505u) return false;
    studio::verifyChecksum(wire.data(),read,body);
    return true;
}

bool checksumChecks() {
    const std::uint8_t golden[]={'1','2','3','4','5','6','7','8','9'};
    if((reference(0xffffffffu,golden,sizeof golden)^0xffffffffu)!=0xe3069283u) return false;
    studio::Bytes source(studio::maxControl+7);
    std::uint32_t seed=0xc0ffeeu;
    for(auto& byte:source) {
        seed=1664525u*seed+1013904223u;
        byte=static_cast<std::uint8_t>(seed>>24);
    }
    std::vector<std::size_t> sizes{255,4097,studio::chunkSize,studio::maxChunk,studio::maxControl};
    for(std::size_t n=0;n<33;++n) sizes.push_back(n);
    for(const auto size:sizes) {
        studio::Header frame;
        frame.request=0x1122334455667788ULL;
        frame.type=size<=studio::maxChunk?studio::Chunk:studio::Request;
        frame.module=studio::Xfer;
        frame.length=static_cast<std::uint32_t>(size);
        const auto body=size?source.data()+(size%7+1):nullptr;
        auto wire=studio::encode(frame,body);
        auto crc=reference(0xffffffffu,wire.data(),44);
        crc=reference(crc,body,size)^0xffffffffu;
        if(studio::decodeHeader(wire.data(),wire.size()).checksum!=crc) return false;
        for(std::size_t i=0;i<4;++i) wire[44+i]=static_cast<std::uint8_t>(crc>>(24-8*i));
        studio::Decoder rx;
        std::size_t used=0;
        auto result=rx.consume(wire.data(),wire.size(),used);
        if(used!=wire.size()) return false;
        if(size) {
            if(result!=studio::DecodeStatus::NeedMore) return false;
            result=rx.consume(body,size,used);
            if(used!=size || std::memcmp(rx.payload(),body,size)!=0) return false;
        }
        if(result!=studio::DecodeStatus::Ok) return false;
    }
    return true;
}

bool limitChecks(std::uint16_t type,std::uint32_t limit) {
    studio::Header header;
    header.type=type;
    for(const auto length:{std::uint32_t{0},limit}) {
        header.length=length;
        studio::Bytes payload(length,0x75);
        auto encoded=studio::encode(header,payload.data());
        studio::Decoder decoder;
        std::size_t consumed=0;
        auto state=decoder.consume(encoded.data(),encoded.size(),consumed);
        if(consumed!=encoded.size()) return false;
        if(length) {
            if(state!=studio::DecodeStatus::NeedMore) return false;
            state=decoder.consume(payload.data(),payload.size(),consumed);
            if(consumed!=length || decoder.payload()[0]!=0x75) return false;
        }
        if(state!=studio::DecodeStatus::Ok || decoder.payloadSize()!=length) return false;
    }
    header.length=0;
    auto encoded=studio::encode(header,nullptr);
    for(const auto length:{limit+1,0xffffffffu}) {
        for(unsigned i=0;i<4;++i) encoded[16+i]=static_cast<std::uint8_t>(length>>(24-8*i));
        studio::Decoder decoder;
        std::size_t consumed=0;
        if(decoder.consume(encoded.data(),encoded.size(),consumed)!=studio::DecodeStatus::BadFrame ||
           std::strcmp(decoder.errorReason(),"length")!=0) return false;
    }
    return true;
}
}

int main() {
    using studio::DecodeStatus;
    if(!goldenFrame() || !checksumChecks()) return 1;
    if(!limitChecks(studio::Request,studio::maxControl) || !limitChecks(studio::Chunk,studio::maxChunk) ||
       !limitChecks(studio::Ping,studio::maxHeartbeat)) return 1;
    studio::Header h;
    h.request=0x123456789abcdef0ULL;
    h.length=1;
    unsigned char value=12;
    auto bytes=studio::encode(h,&value);
    for(const auto& marker:{std::pair<std::size_t,const char*>{0,"magic"},{5,"version"},{7,"header_len"}}) {
        auto invalid=bytes;
        invalid[marker.first]^=1;
        studio::Decoder bad;
        std::size_t consumed=0;
        if(bad.consume(invalid.data(),invalid.size(),consumed)!=DecodeStatus::BadFrame ||
           std::strcmp(bad.errorReason(),marker.second)!=0) return 1;
    }
    auto invalidFlag=h;
    invalidFlag.flags=4;
    if(!studio::semanticError(invalidFlag)) return 1;
    studio::Decoder decoder;
    std::size_t consumed=0;
    for(auto b:bytes) {
        if(decoder.consume(&b,1,consumed)!=DecodeStatus::NeedMore || consumed!=1) return 1;
    }
    if(decoder.consume(&value,1,consumed)!=DecodeStatus::Ok || consumed!=1 ||
       decoder.header().request!=h.request || decoder.payloadSize()!=1 || decoder.payload()[0]!=value)
        return 1;
    std::array<std::uint8_t,2*(studio::headerSize+1)> coalesced{};
    for(auto offset:{std::size_t{0},studio::headerSize+1}) {
        std::memcpy(coalesced.data()+offset,bytes.data(),bytes.size());
        coalesced[offset+studio::headerSize]=value;
    }
    if(decoder.consume(coalesced.data(),coalesced.size(),consumed)!=DecodeStatus::Ok ||
       consumed!=studio::headerSize+1) return 1;
    if(decoder.consume(coalesced.data()+consumed,coalesced.size()-consumed,consumed)!=DecodeStatus::Ok ||
       consumed!=studio::headerSize+1) return 1;
    coalesced[studio::headerSize]^=1;
    if(decoder.consume(coalesced.data(),coalesced.size(),consumed)!=DecodeStatus::BadFrame ||
       std::strcmp(decoder.errorReason(),"checksum")!=0) return 1;
    studio::Decoder oversized;
    bytes[16]=0x7f;
    if(oversized.consume(bytes.data(),bytes.size(),consumed)!=DecodeStatus::BadFrame ||
       std::strcmp(oversized.errorReason(),"length")!=0) return 1;
    auto wires=MemoryTransport::pair(studio::headerSize);
    if(wires.first->write(bytes.data(),bytes.size(),consumed)!=studio::TransportResult::Ok ||
       wires.first->write(&value,1,consumed)!=studio::TransportResult::WouldBlock) return 1;
    std::array<std::uint8_t,studio::headerSize> out;
    if(wires.second->read(out.data(),out.size(),consumed)!=studio::TransportResult::Ok ||
       out!=bytes) return 1;
    wires.first->close();
    if(wires.second->read(out.data(),out.size(),consumed)!=studio::TransportResult::Closed) return 1;
    return 0;
}
