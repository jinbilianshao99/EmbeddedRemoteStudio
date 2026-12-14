#pragma once

#include <json-c/json.h>
#include <cstdint>
#include <string>

// Pure view over already collected netlink rows. No manager or socket access:
// the same logic is used by the guard for IPv4/IPv6 route-loss detection.
namespace networkView {
inline std::string string(json_object* data,const char* key) {
    auto value=json_object_object_get(data,key);
    return json_object_is_type(value,json_type_string)?json_object_get_string(value):"";
}
inline void copy(json_object* to,const char* key,json_object* value) {
    json_object_object_add(to,key,json_object_get(value));
}
inline void defaults(json_object* row,unsigned index,bool up) {
    for(auto name:{"type","operstate","mac","mtu","gateway4","gateway6","driver","speed_mbps",
                   "speed","duplex","autoneg","unavailable_reason","rx_bytes","tx_bytes",
                   "rx_errors","tx_errors","rx_dropped","tx_dropped","ipv4","ipv6"})
        json_object_object_add(row,name,nullptr);
    json_object_object_add(row,"admin_state",json_object_new_string(up?"UP":"DOWN"));
    json_object_object_add(row,"ifindex",index?json_object_new_uint64(index):nullptr);
    json_object_object_add(row,"carrier",json_object_new_string("Unknown"));
}
struct Gateway {
    bool present=false, ambiguous=false;
    std::uint64_t metric=0;
    std::string address;
    void consider(json_object* row) {
        const auto candidate=json_object_get_uint64(json_object_object_get(row,"metric"));
        if(!present || candidate<metric) {
            present=true;
            metric=candidate;
            address=string(row,"gateway");
            ambiguous=false;
        } else if(candidate==metric && address!=string(row,"gateway")) ambiguous=true;
    }
    json_object* value() const {
        return !address.empty() && !ambiguous?json_object_new_string(address.c_str()):nullptr;
    }
};
// A route may be directly connected with no gateway. Its presence still
// matters to rollback, but must not be presented as a guessed next hop.
inline unsigned gateways(json_object* data,const std::string& iface,json_object* view=nullptr) {
    auto routes=json_object_object_get(data,"routes");
    if(!json_object_is_type(routes,json_type_array) || json_object_object_get(data,"routes_error") ||
       json_object_get_boolean(json_object_object_get(data,"routes_truncated"))) return 0;
    Gateway v4,v6;
    for(std::size_t i=0;i<json_object_array_length(routes);++i) {
        auto row=json_object_array_get_idx(routes,i);
        if(json_object_get_int(json_object_object_get(row,"table"))!=254 || string(row,"iface")!=iface) continue;
        const auto target=string(row,"destination");
        if(target=="0.0.0.0/0") v4.consider(row);
        if(target=="::/0") v6.consider(row);
    }
    if(view) {
        json_object_object_add(view,"gateway4",v4.value());
        json_object_object_add(view,"gateway6",v6.value());
    }
    return (v4.present?1u:0u)|(v6.present?2u:0u);
}
inline void addresses(json_object* data,const std::string& iface,json_object* view) {
    auto entries=json_object_object_get(data,"address_details");
    if(!json_object_is_type(entries,json_type_array) || json_object_object_get(data,"address_error")) return;
    auto v4=json_object_new_array(), v6=json_object_new_array();
    json_object_object_add(view,"ipv4",v4);
    json_object_object_add(view,"ipv6",v6);
    for(std::size_t i=0;i<json_object_array_length(entries);++i) {
        auto entry=json_object_array_get_idx(entries,i);
        if(string(entry,"iface")!=iface) continue;
        const auto family=json_object_get_int(json_object_object_get(entry,"family"));
        if(family!=4 && family!=6) continue;
        auto row=json_object_new_object();
        json_object_array_add(family==4?v4:v6,row);
        auto local=json_object_object_get(entry,"local");
        auto address=json_object_object_get(entry,"address");
        copy(row,"address",local?local:address);
        copy(row,"peer",local && address && !json_object_equal(local,address)?address:nullptr);
        copy(row,"prefixlen",json_object_object_get(entry,"prefix"));
        for(auto key:{"scope","broadcast","valid_lft","preferred_lft","flags"})
            copy(row,key,json_object_object_get(entry,key));
    }
}
}
