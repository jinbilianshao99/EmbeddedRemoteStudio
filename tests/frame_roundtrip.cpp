// Pure, in-memory ERS3 valid-frame round trips. No listener or target program.
#include "protocol.hpp"
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <random>
#include <stdexcept>

namespace {
void require(bool value) { if(!value) throw std::runtime_error("ERS3 round-trip mismatch"); }
void check(const std::uint8_t* data,std::size_t length) {
    studio::Header h;
    h.type=studio::Chunk;
    h.module=studio::Xfer;
    h.stream=3;
    h.flags=studio::More;
    h.length=static_cast<std::uint32_t>(length);
    h.sequence=length?data[0]:0;
    const auto raw=studio::encode(h,data);
    studio::Decoder decoder;
    std::size_t used=0;
    const auto split=length?data[length-1]%raw.size():1;
    require(decoder.consume(raw.data(),split,used)==studio::DecodeStatus::NeedMore && used==split);
    const auto complete=decoder.consume(raw.data()+split,raw.size()-split,used);
    require(used==raw.size()-split);
    if(length) {
        require(complete==studio::DecodeStatus::NeedMore);
        for(std::size_t i=0;i<length;) {
            const auto count=std::min(length-i,std::size_t(1)+data[i]);
            const auto status=decoder.consume(data+i,count,used);
            require(used==count);
            i+=count;
            require(status==(i==length?studio::DecodeStatus::Ok:studio::DecodeStatus::NeedMore));
        }
        require(decoder.payloadSize()==length && !std::memcmp(decoder.payload(),data,length));
    } else require(complete==studio::DecodeStatus::Ok && decoder.payloadSize()==0);
}
}

#ifdef STUDIO_USE_LIBFUZZER
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* bytes,std::size_t count) {
    if(count<=studio::maxChunk) check(bytes,count);
    return 0;
}
#else
int main(int argc,char** argv) {
    const int seconds=argc==2?std::stoi(argv[1]):1;
    if(seconds<1 || seconds>3600) return 2;
    std::mt19937 generator(0xe253u);
    using Clock=std::chrono::steady_clock;
    const auto start=Clock::now();
    std::uint64_t iterations=0;
    check(nullptr,0);
    do {
        studio::Bytes bytes(generator()%2049);
        for(auto& byte:bytes) byte=static_cast<std::uint8_t>(generator());
        check(bytes.data(),bytes.size());
        ++iterations;
    } while(Clock::now()-start<std::chrono::seconds(seconds));
    std::cout<<"ERS3 valid-frame randomized round trips: "<<iterations<<" in "<<seconds<<" s\n";
}
#endif
