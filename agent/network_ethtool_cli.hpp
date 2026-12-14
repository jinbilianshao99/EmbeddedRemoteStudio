#pragma once

#include "network_ethtool.hpp"
#include <set>
#include <string>
#include <vector>

// Last-resort read-only reporting. No user-supplied command, option or path.
namespace networkCli {
using networkEth::Group;
using Fields=std::map<std::string,std::uint32_t>;
constexpr std::size_t maxBytes=16384;
inline bool validName(const std::string& name) {
    return !name.empty() && name.size()<=15 && name!="lo" && name.front()!='-' && name.front()!='.' &&
        name.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-")==std::string::npos;
}
inline const char* option(Group group) {
    switch(group) {
    case networkEth::Link: return "";
    case networkEth::Pause: return "-a";
    case networkEth::Eee: return "--show-eee";
    case networkEth::Ring: return "-g";
    case networkEth::Channels: return "-l";
    case networkEth::Coalesce: return "-c";
    }
    return nullptr;
}
inline std::string heading(Group group,const std::string& name) {
    static const char* const titles[]={"Settings","Pause parameters","EEE settings","Ring parameters",
                                        "Channel parameters","Coalesce parameters"};
    return option(group)?std::string(titles[group])+" for "+name+":":"";
}
inline std::string trim(const std::string& value) {
    const auto a=value.find_first_not_of(" \t");
    return a==std::string::npos?"":value.substr(a,value.find_last_not_of(" \t")-a+1);
}
inline bool number(const std::string& text,std::uint32_t& result) {
    if(text.empty() || text.size()>10 || text.find_first_not_of("0123456789")!=std::string::npos) return false;
    std::uint64_t value=0;
    for(char c:text) value=value*10+unsigned(c-'0');
    if(value>0xffffffffu) return false;
    result=std::uint32_t(value);
    return true;
}
inline bool toggle(const std::string& text,std::uint32_t& result) {
    if(text!="on" && text!="off") return false;
    result=text=="on";
    return true;
}
inline std::string column(Group g,const std::string& key,bool current) {
    static const std::map<std::string,std::string> rings{
        {"RX","rx"},{"TX","tx"},{"RX Mini","rx_mini"},{"RX Jumbo","rx_jumbo"}};
    static const std::map<std::string,std::string> channels{
        {"RX","rx"},{"TX","tx"},{"Other","other"},{"Combined","combined"}};
    const auto& names=g==networkEth::Ring?rings:channels;
    const auto found=names.find(key);
    if(found==names.end()) return {};
    if(g==networkEth::Ring) return found->second+(current?"_pending":"_max_pending");
    return current?found->second+"_count":"max_"+found->second;
}
inline std::string coalesce(const std::string& key) {
    static const std::map<std::string,std::string> keys{
        {"rx-usecs","rx_coalesce_usecs"},{"tx-usecs","tx_coalesce_usecs"},
        {"rx-frames","rx_max_coalesced_frames"},{"tx-frames","tx_max_coalesced_frames"},
        {"rx-usecs-irq","rx_coalesce_usecs_irq"},{"tx-usecs-irq","tx_coalesce_usecs_irq"},
        {"rx-frames-irq","rx_max_coalesced_frames_irq"},{"tx-frames-irq","tx_max_coalesced_frames_irq"},
        {"stats-block-usecs","stats_block_coalesce_usecs"},{"sample-interval","rate_sample_interval"},
        {"pkt-rate-low","pkt_rate_low"},{"pkt-rate-high","pkt_rate_high"},
        {"rx-usecs-low","rx_coalesce_usecs_low"},{"tx-usecs-low","tx_coalesce_usecs_low"},
        {"rx-frames-low","rx_max_coalesced_frames_low"},{"tx-frames-low","tx_max_coalesced_frames_low"},
        {"rx-usecs-high","rx_coalesce_usecs_high"},{"tx-usecs-high","tx_coalesce_usecs_high"},
        {"rx-frames-high","rx_max_coalesced_frames_high"},{"tx-frames-high","tx_max_coalesced_frames_high"}};
    const auto found=keys.find(key);
    return found==keys.end()?"":found->second;
}

// C-locale fields have evolved over time. Never infer missing values, parse
// localized output, accept warnings as data, or collapse duplicate columns.
inline Fields parse(Group g,const std::string& name,const std::string& body) {
    if(!validName(name) || !option(g) || body.empty() || body.size()>maxBytes || body.back()!='\n') return {};
    for(unsigned char ch:body) if((ch<32 && ch!='\n' && ch!='\t') || ch>126) return {};
    const auto header=heading(g,name);
    if(body.compare(0,header.size()+1,header+"\n")) return {};
    Fields fields;
    std::set<std::string> seen;
    unsigned section=0,lines=0;
    bool currentValue=false;
    for(std::size_t at=header.size()+1;at<body.size();) {
        const auto end=body.find('\n',at);
        if(end-at>512 || ++lines>192) return {};
        const auto line=trim(body.substr(at,end-at));
        at=end+1;
        if(line.empty()) continue;
        const auto colon=line.find(':');
        if(colon==std::string::npos) {
            // Wrapped supported-mode lists never supply a scalar.
            if((g==networkEth::Link || g==networkEth::Eee) && line.find("base")!=std::string::npos) continue;
            return {};
        }
        const auto key=trim(line.substr(0,colon)),value=trim(line.substr(colon+1));
        if(key.empty() || key.find(" for ")!=std::string::npos || key=="netlink error" || key=="Error") return {};
        std::string field;
        std::uint32_t n=0;
        if(g==networkEth::Link) {
            if(key!="Speed" && key!="Duplex" && key!="Auto-negotiation") continue;
            if(!seen.insert(key).second) return {};
            if(value=="Unknown!" || value=="Unknown" || value=="Unknown! (255)") continue;
            if(key=="Speed") {
                if(value.size()<=4 || value.compare(value.size()-4,4,"Mb/s") ||
                   !number(value.substr(0,value.size()-4),n) || !n || n>1000000) return {};
                field="speed";
            } else if(key=="Duplex") {
                if(value!="Full" && value!="Half") return {};
                field="duplex"; n=value=="Full";
            } else {
                if(!toggle(value,n)) return {};
                field="autoneg";
            }
        } else if(g==networkEth::Pause) {
            if(key=="Autonegotiate") field="autoneg";
            else if(key=="RX") field="rx_pause";
            else if(key=="TX") field="tx_pause";
            else continue;
            if(!toggle(value,n)) return {};
        } else if(g==networkEth::Eee) {
            if(key=="EEE status") {
                if(value!="enabled - active" && value!="enabled - inactive" && value!="disabled") return {};
                field="enabled"; n=value!="disabled";
                if(n) fields["active"]=value=="enabled - active";
            } else if(key=="Tx LPI") {
                field="tx_lpi_enabled";
                if(value=="disabled") n=0;
                else {
                    if(value.size()<=5 || value.compare(value.size()-5,5," (us)") ||
                       !number(value.substr(0,value.size()-5),n)) return {};
                    fields["tx_lpi_timer"]=n; n=1;
                }
            } else continue;
        } else if(g==networkEth::Channels || g==networkEth::Ring) {
            if(key=="Pre-set maximums" || key=="Current hardware settings") {
                if(!value.empty() || section!=(key=="Pre-set maximums"?0u:1u)) return {};
                ++section;
                continue;
            }
            field=column(g,key,section==2);
            if(field.empty()) continue;
            if(!section || !seen.insert(field).second) return {};
            if(value=="n/a") continue;
            if(!number(value,n)) return {};
            if(section==2) {
                const auto maximum=fields.find(column(g,key,false));
                if(maximum!=fields.end() && n>maximum->second) return {};
                currentValue=true;
            }
        } else {
            if(key=="Adaptive RX") {
                const auto tx=value.find("TX:");
                if(tx==std::string::npos || !tx || (value[tx-1]!=' ' && value[tx-1]!='\t') ||
                   !toggle(trim(value.substr(0,tx)),n)) return {};
                if(!fields.emplace("use_adaptive_rx_coalesce",n).second || !toggle(trim(value.substr(tx+3)),n)) return {};
                field="use_adaptive_tx_coalesce";
            } else {
                field=coalesce(key);
                if(field.empty()) continue;
                if(!seen.insert(field).second) return {};
                if(value=="n/a") continue;
                if(!number(value,n)) return {};
            }
        }
        if(!fields.emplace(field,n).second) return {};
    }
    if((g==networkEth::Ring || g==networkEth::Channels) && !currentValue) return {};
    if(g==networkEth::Eee && !fields.count("enabled")) return {};
    return fields;
}

inline bool unsupported(int error) {
    return error==EOPNOTSUPP || error==ENOTTY || error==ENOSYS;
}

template<class Query>
void completeGroups(json_object* root,Query query) {
    struct Item { Group group; const char* name; };
    const Item items[]={{networkEth::Pause,"pause"},{networkEth::Eee,"eee"},{networkEth::Ring,"ring"},
                        {networkEth::Channels,"channels"},{networkEth::Coalesce,"coalesce"}};
    for(const auto& item:items) {
        auto row=json_object_object_get(root,item.name);
        if(!row || json_object_get_boolean(json_object_object_get(row,"available"))) continue;
        auto reason=json_object_object_get(row,"reason");
        if(!json_object_is_type(reason,json_type_string) ||
           std::strcmp(json_object_get_string(reason),"not supported by driver")) continue;
        const auto fields=query(item.group);
        if(fields.empty()) continue;
        for(const auto& value:fields) networkEth::put(row,value.first.c_str(),value.second);
        json_object_object_del(row,"reason");
        json_object_object_add(row,"available",json_object_new_boolean(true));
        json_object_object_add(row,"source",json_object_new_string("ethtool_cmd"));
    }
}
inline void completeLink(json_object* row,long& speed,std::string& duplex,const Fields& values) {
    auto automatic=json_object_object_get(row,"autoneg");
    if((speed && values.count("speed") && speed!=long(values.at("speed"))) ||
       (!duplex.empty() && values.count("duplex") && duplex!=(values.at("duplex")?"full":"half")) ||
       (automatic && values.count("autoneg") && bool(json_object_get_boolean(automatic))!=bool(values.at("autoneg"))))
        return;
    auto source=[&](const char* key){json_object_object_add(row,key,json_object_new_string("ethtool_cmd"));};
    if(!speed && values.count("speed")) {speed=values.at("speed"); source("speed_source");}
    if(duplex.empty() && values.count("duplex")) {duplex=values.at("duplex")?"full":"half"; source("duplex_source");}
    if(!automatic && values.count("autoneg")) {
        json_object_object_add(row,"autoneg",json_object_new_boolean(values.at("autoneg")));
        source("autoneg_source");
    }
}
}
