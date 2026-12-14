#include "memory.hpp"
#include <algorithm>
#include <limits>
#include <map>
#include <sstream>
#include <string>

MemoryStats parseMemory(std::istream& proc,std::uint64_t total,std::uint64_t freeBytes) {
    using std::uint64_t;
    constexpr auto maximum=std::numeric_limits<uint64_t>::max();
    std::map<std::string,uint64_t> bytes;
    std::string line;
    while(std::getline(proc,line)) {
        std::istringstream row(line);
        std::string key,unit;
        uint64_t value;
        if(row>>key>>std::ws && row.peek()!='-' && row>>value>>unit && unit=="kB" &&
           key.back()==':' && value<=maximum/1024)
            bytes.emplace(key.substr(0,key.size()-1),value*1024);
    }
    if(bytes.count("MemTotal")) total=bytes.at("MemTotal");
    if(bytes.count("MemFree")) freeBytes=bytes.at("MemFree");
    const bool estimated=!bytes.count("MemAvailable");
    auto available=bytes["MemAvailable"];
    if(estimated) {
        available=freeBytes;
        for(auto key:{"Buffers","Cached","SReclaimable"})
            available+=std::min(maximum-available,bytes[key]);
        available-=std::min(available,bytes["Shmem"]);
    }
    return {total,std::min(total,freeBytes),bytes["Cached"],std::min(total,available),estimated};
}
