#pragma once

#include "network_view.hpp"
#include "state_file.hpp"
#include <dirent.h>
#include <sys/stat.h>
#include <cerrno>
#include <fstream>
#include <memory>
#include <stdexcept>

// A second, device-local opt-in for operations that can reset an Ethernet
// controller. It is never populated from a control request or written by ERS.
namespace networkLab {
using Json=std::unique_ptr<json_object,decltype(&json_object_put)>;
inline Json policy() {
    return Json(readState("/etc/embedded-remote-studio/network-lab.json",4096),json_object_put);
}
inline void require(bool value) {
    if(!value) throw std::runtime_error("Requires an explicitly authorized idle lab port and separate control interface");
}
inline bool exact(json_object* row,const char* key,const std::string& expected) {
    auto value=json_object_object_get(row,key);
    return !expected.empty() && json_object_is_type(value,json_type_string) &&
        expected.size()==std::size_t(json_object_get_string_len(value)) && expected==json_object_get_string(value);
}
inline bool enabled(json_object* policy,const char* key) {
    auto v=policy?json_object_object_get(policy,key):nullptr;
    return json_object_is_type(v,json_type_boolean) && json_object_get_boolean(v);
}
inline bool usableName(const std::string& s) {
    return !s.empty() && s.size()<=15 && s!="." && s!=".." && s!="Unknown" &&
        s.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-")==std::string::npos;
}
// Strictly typed, fixed-shape object. No arbitrary backend options, ports,
// addresses or profile names are ever taken from the client.
inline void validateTopology(json_object* row) {
    const auto target=networkView::string(row,"target");
    require(exact(row,"target",target) && target.size()>4 && target.size()<=15 && !target.compare(0,4,"ers-") &&
        target.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789",4)==std::string::npos);
    auto before=json_object_object_get(row,"old_present"), after=json_object_object_get(row,"new_present");
    require(json_object_is_type(before,json_type_boolean) && json_object_is_type(after,json_type_boolean) &&
        json_object_get_boolean(before)!=json_object_get_boolean(after));
    json_object* id=nullptr;
    const bool has=json_object_object_get_ex(row,"vlan_id",&id);
    if(exact(row,"link_type","vlan")) {
        require(has && json_object_is_type(id,json_type_int) &&
                json_object_get_int64(id)>=1 && json_object_get_int64(id)<=4094);
    } else require(!has && (exact(row,"link_type","bridge") || exact(row,"link_type","bond")));
}
inline void topology(json_object* request,json_object* row) {
    json_object_object_foreach(request,key,value) {
        (void)value;
        const std::string k(key);
        require(k=="operation" || k=="iface" || k=="link_type" || k=="target" || k=="action" ||
                k=="vlan_id" || k=="plan_id" || k=="dry_run" || k=="timeout_seconds");
    }
    const auto add=exact(request,"action","add");
    require(add || exact(request,"action","remove"));
    json_object_object_add(row,"kind",json_object_new_string("topology"));
    for(auto key:{"link_type","target","vlan_id"}) {
        json_object* value=nullptr;
        if(json_object_object_get_ex(request,key,&value)) networkView::copy(row,key,value);
    }
    json_object_object_add(row,"old_present",json_object_new_boolean(!add));
    json_object_object_add(row,"new_present",json_object_new_boolean(add));
    validateTopology(row);
}
inline void idle(json_object* snapshot,const std::string& iface,const std::string& target) {
    require(snapshot && !json_object_object_get(snapshot,"routes_error") && !json_object_object_get(snapshot,"routes_truncated")
        && !json_object_object_get(snapshot,"address_error"));
    for(auto key:{"address_details","routes"}) {
        auto values=json_object_object_get(snapshot,key);
        require(json_object_is_type(values,json_type_array));
        for(std::size_t i=0;i<json_object_array_length(values);++i) {
            auto row=json_object_array_get_idx(values,i);
            require(json_object_is_type(row,json_type_object));
            const auto name=networkView::string(row,"iface");
            require(!name.empty() && name!=iface && name!=target);
        }
    }
}
inline void check(json_object* row,json_object* policy,json_object* snapshot) {
    const auto iface=networkView::string(row,"iface"), control=networkView::string(row,"control_iface");
    const auto mac=networkView::string(row,"address"), target=networkView::string(row,"target");
    require(usableName(iface) && iface!="lo" && usableName(control) && iface!=control && target!=control &&
        !mac.compare(0,2,"1:") && mac.size()==14 && mac!="1:000000000000" &&
        policy && exact(policy,"iface",iface) && exact(policy,"control",control) && exact(policy,"address",mac));
    if(networkView::string(row,"kind")=="link_settings") {
        require(target.empty() && enabled(policy,"link_settings"));
    } else {
        validateTopology(row);
        require(exact(row,"kind","topology") && usableName(target) && target!=iface &&
            target.size()>4 && !target.compare(0,4,"ers-") && exact(policy,"target",target) &&
            exact(policy,"link_type",networkView::string(row,"link_type")) && enabled(policy,"topology"));
        auto id=json_object_object_get(row,"vlan_id"), allowed=json_object_object_get(policy,"vlan_id");
        require((!id && !allowed) || (id && allowed && json_object_equal(id,allowed)));
    }
    idle(snapshot,iface,target);
}
inline bool configured(const char* key) {
    try { auto p=policy(); return enabled(p.get(),key); }
    catch(const std::runtime_error&) { return false; }
}
inline void plainPort(const std::string& name,const std::string& child,const std::string& root="/sys/class/net") {
    require(usableName(name));
    const auto base=root+"/"+name+"/";
    std::string type,index,parent;
    require((std::ifstream(base+"type")>>type) && (std::ifstream(base+"ifindex")>>index) &&
        (std::ifstream(base+"iflink")>>parent) && index==parent && type==(name=="lo"?"772":"1"));
    struct stat info{};
    if(name!="lo") require(!stat((base+"device").c_str(),&info) && S_ISDIR(info.st_mode));
    struct Close { void operator()(DIR* d) const { closedir(d); } };
    std::unique_ptr<DIR,Close> dir(opendir(base.c_str()));
    require(bool(dir));
    for(;;) {
        errno=0;
        auto entry=readdir(dir.get());
        if(!entry) { require(!errno); break; }
        const std::string s=entry->d_name;
        require(s!="master" && s!="bridge" && s!="bonding" && s!="wireless" && s.compare(0,6,"lower_") &&
            (s.compare(0,6,"upper_") || (!child.empty() && s=="upper_"+child)));
    }
}
}
