#pragma once
#include "protocol.hpp"

#include <array>
#include <limits>
#include <vector>

namespace studio {
struct NetworkSample {
    std::uint32_t index=0;
    std::uint64_t rx=0,tx=0;
    std::uint32_t rxErrors=0,txErrors=0,rxDropped=0,txDropped=0;
};
struct DiskSample {
    std::uint16_t index=0;
    std::uint64_t total=0,free=0;
};
struct ProcessSample {
    std::uint32_t pid=0;
    std::uint16_t cpu=0;
    std::uint32_t rss=0;
};
struct Sample {
    static constexpr std::uint16_t missing=std::numeric_limits<std::uint16_t>::max();
    std::uint8_t flags=0;
    std::uint64_t stamp=0;
    std::uint32_t uptime=0;
    std::array<float,3> load{};
    std::array<std::uint64_t,6> memory{};
    std::uint16_t cpu=missing;
    std::vector<std::uint16_t> cores;
    std::vector<NetworkSample> network;
    std::vector<DiskSample> disks;
    std::vector<ProcessSample> processes;
};
Bytes encodeSample(const Sample& sample);
Sample decodeSample(const std::uint8_t* bytes,std::size_t size);
}
