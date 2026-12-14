#pragma once

#include <array>
#include <cstdint>
#include <dirent.h>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <net/if.h>
#include <sstream>
#include <string>
#include <vector>

namespace networkFallback {
struct Interface {
    unsigned flags=0,index=0;
    bool flagsKnown=false,countersKnown=false;
    std::array<std::uint64_t,6> counters{};
    std::vector<std::string> addresses;
};
using Interfaces=std::map<std::string,Interface>;

inline bool validName(const std::string& name) {
    return !name.empty() && name!="." && name!=".." && name.size()<IFNAMSIZ &&
           name.find_first_of("/\r\n\t ")==std::string::npos && name.find('\0')==std::string::npos;
}
inline Interfaces enumerate(const std::string& root={}) {
    Interfaces result;
    const auto base=root+"/sys/class/net/";
    struct Close { void operator()(DIR* d) const {closedir(d);} };
    std::unique_ptr<DIR,Close> entries(opendir(base.c_str()));
    if(entries) while(result.size()<512) {
        const auto entry=readdir(entries.get());
        if(!entry) break;
        const std::string name=entry->d_name;
        if(!validName(name)) continue;
        auto& row=result[name];
        std::ifstream(base+name+"/ifindex")>>row.index;
        row.flagsKnown=bool(std::ifstream(base+name+"/flags")>>std::hex>>row.flags);
    }
    std::ifstream proc(root+"/proc/net/dev");
    std::string line;
    for(unsigned n=0;n<514 && std::getline(proc,line);++n) {
        const auto start=line.find_first_not_of(" \t");
        const auto colon=line.rfind(':');
        if(start==std::string::npos || colon==std::string::npos || start>=colon) continue;
        const auto name=line.substr(start,colon-start);
        if(!validName(name) || (result.size()>=512 && !result.count(name))) continue;
        std::istringstream values(line.substr(colon+1));
        std::array<std::uint64_t,16> raw{};
        bool complete=true;
        for(auto& field:raw) if(!(values>>field)) { complete=false; break; }
        if(!complete) continue;
        auto& row=result[name];
        row.countersKnown=true;
        row.counters={{raw[0],raw[8],raw[2],raw[10],raw[3],raw[11]}};
    }
    return result;
}

// Preserve the raw counter as a separate field when extending a plausible
// 32-bit wrap. Regressions elsewhere are device resets, not huge increments.
struct Counter {
    std::uint64_t last=0,offset=0;
    std::uint64_t sample(std::uint64_t raw) {
        if(raw>0xffffffffULL || last>0xffffffffULL) offset=0;
        else if(raw<last) {
            if(last>=0xf0000000ULL && raw<=0x0fffffffULL) offset+=0x100000000ULL;
            else offset=0;
        }
        last=raw;
        return offset+raw;
    }
};
class Counters {
    std::mutex mutex_;
    std::map<std::pair<std::string,unsigned>,std::array<Counter,2>> items_;
public:
    std::uint64_t sample(const std::string& name,unsigned index,unsigned direction,std::uint64_t raw) {
        if(!index || direction>1) return raw;
        std::lock_guard<std::mutex> lock(mutex_);
        const auto key=std::make_pair(name,index);
        if(items_.size()>=512 && !items_.count(key)) items_.erase(items_.begin());
        return items_[key][direction].sample(raw);
    }
};
}
