#include "protocol.hpp"
#include <algorithm>
#include <cstdint>
#include <stdexcept>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data,std::size_t size) {
    if(!size) return 0;
    const auto block=std::size_t{1}+data[0];
    studio::Decoder decoder;
    for(std::size_t pos=0;pos<size;) {
        std::size_t consumed=0;
        auto result=decoder.consume(data+pos,std::min(block,size-pos),consumed);
        if(result==studio::DecodeStatus::BadFrame || !consumed) break;
        pos+=consumed;
    }
    if(size-1>studio::maxChunk) return 0;
    studio::Header header;
    header.type=studio::Chunk;
    header.length=size-1;
    auto encoded=studio::encode(header,data+1);
    studio::Decoder valid;
    std::size_t consumed=0;
    auto result=valid.consume(encoded.data(),encoded.size(),consumed);
    if(size>1 && result==studio::DecodeStatus::NeedMore) result=valid.consume(data+1,size-1,consumed);
    if(result!=studio::DecodeStatus::Ok || valid.payloadSize()!=size-1)
        throw std::logic_error("Encoded frame failed to decode");
    return 0;
}
