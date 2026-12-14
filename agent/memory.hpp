#pragma once
#include <cstdint>
#include <istream>

struct MemoryStats {
    std::uint64_t total,free,cached,available;
    bool estimated;
};
MemoryStats parseMemory(std::istream& proc,std::uint64_t total,std::uint64_t freeBytes);
