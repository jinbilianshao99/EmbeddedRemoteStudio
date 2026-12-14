#pragma once

#include "network_lab.hpp"
#include "network_policy.hpp"
#include <set>
#include <string>
#include <vector>

// Planning model only. No setter, command execution, transaction ID, or
// remotely confirmable token. The offline harness supplies synthetic readback.
namespace networkMembers {
using networkLab::Json;
using networkLab::exact;
using networkLab::require;
inline void field(json_object* row,const char* key,const std::string& value) {
    json_object_object_add(row,key,json_object_new_string(value.c_str()));
}
inline std::string string(json_object* row,const char* key) {
    const auto value=networkView::string(row,key);
    require(exact(row,key,value));
    return value;
}
inline bool uuid(const std::string& s) {
    if(s.size()!=36) return false;
    for(unsigned i=0;i<36;++i) {
        if(i==8 || i==13 || i==18 || i==23) { if(s[i]!='-') return false; }
        else if(!((s[i]>='0' && s[i]<='9') || (s[i]>='a' && s[i]<='f'))) return false;
    }
    return s!="00000000-0000-0000-0000-000000000000";
}

// The general detector treats ifupdown as a fallback. A multi-port lab
// needs stronger evidence of exclusivity, including legacy manager residue.
inline void exclusive(const std::string& root={}) {
    for(auto path:{"/run/network/ifstate","/run/ifstate","/etc/network/interfaces","/etc/network/interfaces.d"}) {
        struct stat info{};
        if(!lstat((root+path).c_str(),&info) || errno!=ENOENT)
            throw NetworkBackendConflict("Cannot exclude a competing ifupdown configuration for this lab");
    }
}

struct Port {
    std::string name,mac,profile;
    int index,mtu;
};
struct Plan {
    std::string target,kind,control;
    std::vector<Port> ports;

    // Forward order is deterministic, so only a verified prefix can be
    // rolled back. Never guess how to undo an arbitrary subset or a foreign
    // controller membership.
    std::size_t steps() const { return ports.size()+1; }
    Json step(std::size_t i,bool reverse) const {
        require(i<steps());
        Json row(json_object_new_object(),json_object_put);
        field(row.get(),"action",i?(reverse?"detach":"attach"):(reverse?"remove":"create"));
        field(row.get(),"iface",i?ports.at(i-1).name:target);
        return row;
    }
    Json names() const {
        Json result(json_object_new_array(),json_object_put);
        for(const auto& port:ports) json_object_array_add(result.get(),json_object_new_string(port.name.c_str()));
        return result;
    }
    Json expected(std::size_t completed) const {
        require(completed<=steps());
        Json state(json_object_new_object(),json_object_put);
        field(state.get(),"target",target);
        field(state.get(),"link_type",kind);
        field(state.get(),"control_iface",control);
        field(state.get(),"backend","NetworkManager");
        json_object_object_add(state.get(),"present",json_object_new_boolean(completed!=0));
        if(completed && kind=="bond") field(state.get(),"mode","active-backup");
        auto list=json_object_new_array();
        json_object_object_add(state.get(),"ports",list);
        for(std::size_t i=0;i<ports.size();++i) {
            const auto& p=ports[i];
            auto port=json_object_new_object();
            json_object_array_add(list,port);
            field(port,"iface",p.name);
            field(port,"address",p.mac);
            field(port,"profile",p.profile);
            field(port,"controller",i+1<completed?target:"");
            json_object_object_add(port,"index",json_object_new_int(p.index));
            json_object_object_add(port,"mtu",json_object_new_int(p.mtu));
        }
        return state;
    }
    std::size_t position(json_object* state) const {
        for(std::size_t i=0;i<=steps();++i) {
            auto candidate=expected(i);
            if(json_object_equal(candidate.get(),state)) return i;
        }
        throw std::runtime_error("Membership or lab identity differs from every planned stage");
    }
    Json preview() const {
        Json result(json_object_new_object(),json_object_put);
        auto out=result.get();
        field(out,"state","PREVIEW_ONLY");
        field(out,"kind","member_preview");
        field(out,"iface",ports.at(0).name);
        field(out,"link_type",kind);
        field(out,"target",target);
        field(out,"backend","NetworkManager");
        field(out,"control_iface",control);
        json_object_object_add(out,"apply_allowed",json_object_new_boolean(false));
        json_object_object_add(out,"members",names().release());
        for(bool reverse:{false,true}) {
            auto stepsList=json_object_new_array();
            json_object_object_add(out,reverse?"rollback_steps":"steps",stepsList);
            for(std::size_t i=0;i<steps();++i)
                json_object_array_add(stepsList,step(reverse?steps()-i-1:i,reverse).release());
        }
        return result;
    }
};

template<class Inspect>
Plan validate(json_object* request,json_object* policy,const std::string& control,json_object* snapshot,Inspect inspect) {
    require(networkLab::enabled(policy,"member_preview") && networkLab::enabled(request,"dry_run") &&
        exact(request,"operation","PREVIEW_TOPOLOGY_MEMBERS") && networkLab::usableName(control) && control!="lo" &&
        exact(policy,"control",control));
    json_object_object_foreach(request,key,unused) {
        (void)unused;
        const std::string name(key);
        require(name=="operation" || name=="iface" || name=="members" || name=="target" ||
                name=="link_type" || name=="dry_run");
    }
    Plan plan{string(request,"target"),string(request,"link_type"),control,{}};
    require(plan.target.size()>=5 && plan.target.size()<=15 && !plan.target.compare(0,4,"ers-") &&
        plan.target.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789",4)==std::string::npos &&
        (plan.kind=="bond" || plan.kind=="bridge") && exact(policy,"target",plan.target) &&
        exact(policy,"link_type",plan.kind) && plan.target!=control);
    auto names=json_object_object_get(request,"members"), allowed=json_object_object_get(policy,"lab_members");
    require(json_object_is_type(names,json_type_array) && json_object_is_type(allowed,json_type_array));
    const auto count=json_object_array_length(names);
    require(count>=2 && count<=4 && count==json_object_array_length(allowed));
    std::set<std::string> seen{"lo",control,plan.target},profiles,macs;
    std::set<int> indices;
    for(std::size_t i=0;i<count;++i) {
        auto entry=json_object_array_get_idx(allowed,i), name=json_object_array_get_idx(names,i);
        require(json_object_is_type(entry,json_type_object) && json_object_is_type(name,json_type_string));
        const auto iface=string(entry,"iface"), mac=string(entry,"address"), profile=string(entry,"profile");
        require(networkLab::usableName(iface) && iface.size()==std::size_t(json_object_get_string_len(name)) &&
            iface==json_object_get_string(name) && seen.insert(iface).second &&
            mac.size()==14 && !mac.compare(0,2,"1:") && mac!="1:000000000000" &&
            mac.find_first_not_of("0123456789abcdef",2)==std::string::npos &&
            std::string("02468ace").find(mac[3])!=std::string::npos && macs.insert(mac).second &&
            uuid(profile) && profiles.insert(profile).second);
        if(!i) require(exact(request,"iface",iface) && exact(policy,"iface",iface) && exact(policy,"address",mac));
        networkLab::idle(snapshot,iface,plan.target);
        const auto live=inspect(iface);
        require(live.address==mac && live.index>0 && indices.insert(live.index).second &&
                live.mtu>=1280 && live.mtu<=65536 && (!i || plan.ports.front().mtu==live.mtu));
        plan.ports.push_back({iface,mac,profile,live.index,live.mtu});
    }
    return plan;
}
}
