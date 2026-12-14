#pragma once

#include "control_json.hpp"
#include "sample.hpp"
#include <algorithm>
#include <array>
#include <fstream>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

// Parsers are independent of the live kernel so cut-down BSP fixtures can
// exercise the same fallback, bounds and missing-value rules.
namespace monitor_source {
inline bool displayable(const std::string& s) {
    for(std::size_t i=0;i<s.size();++i) {
        auto c=static_cast<unsigned char>(s[i]);
        if(c<32 || c==127) return false;
        if(c>=128) {
            char scratch[12];
            std::size_t used=0;
            if(!studio::packet_detail::escapeScalar(s.data(),s.size(),i,scratch,used)) return false;
        }
    }
    return true;
}

inline std::string decodeMountPath(const std::string& text) {
    if(text.empty() || text.front()!='/' || text.size()>4096) return {};
    std::string path;
    for(std::size_t i=0;i<text.size();++i) {
        char c=text[i];
        if(c=='\\') {
            if(text.compare(i+1,3,"040")==0) c=' ';
            else if(text.compare(i+1,3,"134")==0) c='\\';
            else return {};
            i+=3;
        }
        path+=c;
    }
    return path.size()<=1024 && displayable(path)?path:std::string{};
}

inline std::vector<std::string> mounts(std::istream& input) {
    // Never wake autofs or wait on a remote filesystem from the sampling loop.
    static const std::set<std::string> local={"ext2","ext3","ext4","xfs","btrfs","f2fs","vfat",
        "exfat","ntfs3","jffs2","ubifs","squashfs","erofs","overlay","ramfs","tmpfs","zfs","nilfs2"};
    std::set<std::string> result{"/"};
    char line[8192];
    for(unsigned i=0;i<4096 && result.size()<128 && input.getline(line,sizeof line);++i) {
        std::istringstream fields(line);
        std::string source,path,type;
        if(!(fields>>source>>path>>type) || !local.count(type)) continue;
        path=decodeMountPath(path);
        if(path.empty()) continue;
        const auto part=path.substr(0,path.find('/',1));
        if(part=="/proc" || part=="/dev" || part=="/sys") continue;
        result.insert(path);
    }
    return {result.begin(),result.end()};
}

inline bool celsius(long long raw,double& value) {
    value=(raw>1000 || raw< -1000)?raw/1000.0:double(raw);
    return value>=-273.15 && value<=350.0;
}

inline void temperatures(json_object* data) {
    json_object* rows=nullptr;
    for(unsigned i=0;i<64;++i) {
        const auto base="/sys/class/thermal/thermal_zone"+std::to_string(i)+"/";
        long long raw;
        double value=0;
        if(!(std::ifstream(base+"temp")>>raw) || !celsius(raw,value)) continue;
        std::ifstream source(base+"type");
        char name[128]={};
        if(!source.getline(name,sizeof name) || !name[0] || !displayable(name)) continue;
        if(!rows) {
            rows=json_object_new_array();
            json_object_object_add(data,"temperatures",rows);
        }
        auto row=json_object_new_object();
        json_object_object_add(row,"type",json_object_new_string(name));
        json_object_object_add(row,"celsius",json_object_new_double(value));
        json_object_array_add(rows,row);
    }
}

inline std::uint32_t fit32(std::uint64_t n) {
    return static_cast<std::uint32_t>(std::min<std::uint64_t>(n,0xffffffffu));
}

inline std::map<std::string,studio::NetworkSample> counters(std::istream& input) {
    std::map<std::string,studio::NetworkSample> rows;
    char line[1024];
    for(unsigned i=0;i<1024 && rows.size()<256 && input.getline(line,sizeof line);++i) {
        std::string text(line);
        auto split=text.rfind(':');
        auto first=text.find_first_not_of(" \t");
        if(split==std::string::npos || first>=split || split-first>=16) continue;
        auto name=text.substr(first,split-first);
        if(name.find('/')!=std::string::npos || name=="." || name==".." || !displayable(name)) continue;
        std::istringstream fields(text.substr(split+1));
        std::array<std::uint64_t,16> values{};
        bool complete=true;
        for(auto& value:values) {
            fields>>std::ws;
            if(fields.peek()=='-' || !(fields>>value)) { complete=false; break; }
        }
        if(!complete) continue;
        studio::NetworkSample item;
        item.rx=values[0]; item.tx=values[8];
        item.rxErrors=fit32(values[2]); item.txErrors=fit32(values[10]);
        item.rxDropped=fit32(values[3]); item.txDropped=fit32(values[11]);
        rows.emplace(name,item);
    }
    return rows;
}

inline std::uint64_t extendCounter(std::uint64_t previous,std::uint64_t raw) {
    if(raw>0xffffffffu) return raw;
    const auto last=previous&0xffffffffu;
    // A normal reset must not appear as a multi-GiB transfer. Only bridge
    // plausible 32-bit wraps on a continuous, same-name/same-index stream.
    if(last>=0xf0000000u && raw<=0x0fffffffu)
        return (previous-last)+(std::uint64_t(1)<<32)+raw;
    return raw>=last?(previous-last)+raw:raw;
}
}
