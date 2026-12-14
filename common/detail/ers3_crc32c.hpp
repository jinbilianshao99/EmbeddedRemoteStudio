#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#if defined(__x86_64__) && defined(__GNUC__) && !defined(_MSC_VER) && !defined(STUDIO_PORTABLE_CRC)
#include <cstring>
#include <nmmintrin.h>
#define STUDIO_DETAIL_X64_CRC32C
#endif

namespace studio {
namespace detail {

// The final four bytes store the CRC, not part of its input. The preceding
// bytes are the already serialized big-endian header, followed by the payload.
constexpr std::size_t crcOffset=44;

#ifdef STUDIO_DETAIL_X64_CRC32C
// SSE4.2 CRC32 implements reflected Castagnoli (not IEEE CRC-32).
// The CPU check and function-local target leave the ordinary binary portable.
__attribute__((target("sse4.2")))
static inline std::uint32_t extendCrc(std::uint32_t value,const std::uint8_t* bytes,std::size_t size) {
    while(size>=8) {
        std::uint64_t word;
        std::memcpy(&word,bytes,sizeof word);
        value=static_cast<std::uint32_t>(_mm_crc32_u64(value,word));
        bytes+=8;
        size-=8;
    }
    for(std::size_t i=0;i<size;++i) value=_mm_crc32_u8(value,bytes[i]);
    return value;
}
#endif

// Reflected Castagnoli polynomial, as in the original bytewise ERS3 codec.
// Eight slices cost 8 KiB once per process. Assemble words explicitly so the
// wire value is independent of alignment, strict aliasing and host endianness.
static inline std::uint32_t frameCrc32c(const std::uint8_t* header,const void* payload,std::size_t size) {
#ifdef STUDIO_DETAIL_X64_CRC32C
    if(__builtin_cpu_supports("sse4.2"))
        return extendCrc(extendCrc(0xffffffffu,header,crcOffset),static_cast<const std::uint8_t*>(payload),size)^0xffffffffu;
#endif
    static const auto table=[] {
        std::array<std::array<std::uint32_t,256>,8> slices{};
        for(std::uint32_t i=0;i<256;++i) {
            auto value=i;
            for(int bit=0;bit<8;++bit)
                value=(value>>1)^((value&1)?0x82f63b78u:0);
            slices[0][i]=value;
        }
        for(std::size_t n=1;n<slices.size();++n) {
            for(std::uint32_t i=0;i<256;++i) {
                const auto v=slices[n-1][i];
                slices[n][i]=slices[0][v&0xff]^(v>>8);
            }
        }
        return slices;
    }();
    auto checksum=0xffffffffu;
    for(std::size_t i=0;i<crcOffset;++i)
        checksum=table[0][(checksum^header[i])&0xff]^(checksum>>8);
    auto bytes=static_cast<const std::uint8_t*>(payload);
    while(size>=8) {
        const auto v=checksum^std::uint32_t(bytes[0])^(std::uint32_t(bytes[1])<<8)^
            (std::uint32_t(bytes[2])<<16)^(std::uint32_t(bytes[3])<<24);
        checksum=table[7][v&0xff]^table[6][(v>>8)&0xff]^table[5][(v>>16)&0xff]^table[4][v>>24]^
            table[3][bytes[4]]^table[2][bytes[5]]^table[1][bytes[6]]^table[0][bytes[7]];
        bytes+=8;
        size-=8;
    }
    for(std::size_t i=0;i<size;++i)
        checksum=table[0][(checksum^bytes[i])&0xff]^(checksum>>8);
    return checksum^0xffffffffu;
}

} // namespace detail
} // namespace studio

#ifdef STUDIO_DETAIL_X64_CRC32C
#undef STUDIO_DETAIL_X64_CRC32C
#endif
