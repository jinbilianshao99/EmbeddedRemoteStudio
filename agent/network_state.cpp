#include "network.hpp"
#include <cstdint>
#include <arpa/inet.h>
#include <linux/fib_rules.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <sys/socket.h>
#include <unistd.h>
#include <array>
#include <cerrno>
#include <cstring>
#include <fstream>
#include <memory>
#include <stdexcept>

namespace {
using Json=std::unique_ptr<json_object,decltype(&json_object_put)>;
void text(json_object* row,const char* key,const std::string& value) {
    json_object_object_add(row,key,json_object_new_string(value.c_str()));
}
void number(json_object* row,const char* key,unsigned value) {
    json_object_object_add(row,key,json_object_new_uint64(value));
}
void ip(json_object* row,const char* key,int family,rtattr* attr) {
    char address[INET6_ADDRSTRLEN];
    if(RTA_PAYLOAD(attr)==(family==AF_INET?4u:16u) && inet_ntop(family,RTA_DATA(attr),address,sizeof(address)))
        text(row,key,address);
}
void integer(json_object* row,const char* key,rtattr* attr) {
    std::uint32_t n;
    if(RTA_PAYLOAD(attr)==sizeof(n)) {
        std::memcpy(&n,RTA_DATA(attr),sizeof(n));
        number(row,key,n);
    }
}
template<typename T> rtattr* first(T* header) {
    return reinterpret_cast<rtattr*>(reinterpret_cast<char*>(header)+NLMSG_ALIGN(sizeof(T)));
}
void decode(json_object* row,ifaddrmsg* address,int bytes) {
    number(row,"prefix",address->ifa_prefixlen);
    number(row,"scope",address->ifa_scope);
    number(row,"flags",address->ifa_flags);
    const int family=address->ifa_family;
    for(auto attr=first(address);RTA_OK(attr,bytes);attr=RTA_NEXT(attr,bytes)) {
        switch(attr->rta_type) {
        case IFA_ADDRESS: ip(row,"address",family,attr); break;
        case IFA_LOCAL: ip(row,"local",family,attr); break;
        case IFA_BROADCAST: ip(row,"broadcast",family,attr); break;
        case IFA_FLAGS: integer(row,"flags",attr); break;
        case IFA_CACHEINFO:
            if(RTA_PAYLOAD(attr)>=sizeof(ifa_cacheinfo)) {
                ifa_cacheinfo info;
                std::memcpy(&info,RTA_DATA(attr),sizeof(info));
                number(row,"valid_lft",info.ifa_valid);
                number(row,"preferred_lft",info.ifa_prefered);
            }
            break;
        }
    }
}
void decode(json_object* row,fib_rule_hdr* rule,int bytes) {
    number(row,"table",rule->table);
    number(row,"action",rule->action);
    number(row,"flags",rule->flags);
    number(row,"src_len",rule->src_len);
    number(row,"dst_len",rule->dst_len);
    number(row,"priority",0);
    for(auto attr=first(rule);RTA_OK(attr,bytes);attr=RTA_NEXT(attr,bytes)) {
        switch(attr->rta_type) {
        case FRA_SRC: ip(row,"source",rule->family,attr); break;
        case FRA_DST: ip(row,"destination",rule->family,attr); break;
        case FRA_TABLE: integer(row,"table",attr); break;
        case FRA_PRIORITY: integer(row,"priority",attr); break;
        case FRA_FWMARK: integer(row,"fwmark",attr); break;
        case FRA_FWMASK: integer(row,"fwmask",attr); break;
        case FRA_IIFNAME: case FRA_OIFNAME: {
            auto name=static_cast<char*>(RTA_DATA(attr));
            text(row,attr->rta_type==FRA_IIFNAME?"input":"output",std::string(name,strnlen(name,RTA_PAYLOAD(attr))));
            break;
        }
        }
    }
}
void decode(json_object* row,ndmsg* neighbor,int bytes) {
    number(row,"state",neighbor->ndm_state);
    number(row,"flags",neighbor->ndm_flags);
    for(auto attr=first(neighbor);RTA_OK(attr,bytes);attr=RTA_NEXT(attr,bytes)) {
        if(attr->rta_type==NDA_DST) ip(row,"destination",neighbor->ndm_family,attr);
        if(attr->rta_type==NDA_LLADDR && RTA_PAYLOAD(attr)<=32) {
            std::string address;
            auto raw=static_cast<unsigned char*>(RTA_DATA(attr));
            for(std::size_t i=0;i<RTA_PAYLOAD(attr);++i) {
                if(i) address+=':';
                const char digits[]="0123456789abcdef";
                address+=digits[raw[i]>>4];
                address+=digits[raw[i]&15];
            }
            text(row,"lladdr",address);
        }
    }
}
unsigned indexOf(ifaddrmsg* item) { return item->ifa_index; }
unsigned indexOf(ndmsg* item) { return item->ndm_ifindex; }
unsigned indexOf(fib_rule_hdr*) { return 0; }

template<typename T>
bool dump(json_object* rows,int requestType,int responseType,unsigned selected) {
    struct Descriptor { int fd; ~Descriptor(){ if(fd>=0) close(fd); } };
    Descriptor sock{socket(AF_NETLINK,SOCK_RAW|SOCK_CLOEXEC,NETLINK_ROUTE)};
    timeval timeout{0,300000};
    if(sock.fd<0 || setsockopt(sock.fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))) return false;
    struct { nlmsghdr header; T body; } request{};
    request.header.nlmsg_len=NLMSG_LENGTH(sizeof(T));
    request.header.nlmsg_type=requestType;
    request.header.nlmsg_flags=NLM_F_REQUEST|NLM_F_DUMP;
    request.header.nlmsg_seq=1;
    sockaddr_nl kernel{};
    kernel.nl_family=AF_NETLINK;
    if(sendto(sock.fd,&request,sizeof(request),0,reinterpret_cast<sockaddr*>(&kernel),sizeof(kernel))<0)
        return false;
    alignas(nlmsghdr) std::array<char,32768> buffer;
    for(unsigned batch=0;batch<128;++batch) {
        sockaddr_nl sender{};
        socklen_t size=sizeof(sender);
        auto n=recvfrom(sock.fd,buffer.data(),buffer.size(),MSG_TRUNC,reinterpret_cast<sockaddr*>(&sender),&size);
        if(n<0 && errno==EINTR) continue;
        if(n<=0 || std::size_t(n)>buffer.size() || sender.nl_pid) return false;
        int left=n;
        for(auto h=reinterpret_cast<nlmsghdr*>(buffer.data());NLMSG_OK(h,left);h=NLMSG_NEXT(h,left)) {
            if(h->nlmsg_seq!=1 || (h->nlmsg_flags&NLM_F_DUMP_INTR) || h->nlmsg_type==NLMSG_ERROR) return false;
            if(h->nlmsg_type==NLMSG_DONE) return true;
            if(h->nlmsg_type!=responseType || h->nlmsg_len<NLMSG_LENGTH(sizeof(T))) continue;
            auto item=static_cast<T*>(NLMSG_DATA(h));
            const int family=*reinterpret_cast<unsigned char*>(item);
            if(family!=AF_INET && family!=AF_INET6) continue;
            const auto index=indexOf(item);
            if(selected && index && index!=selected) continue;
            if(json_object_array_length(rows)>=512) return false;
            auto row=json_object_new_object();
            json_object_array_add(rows,row);
            number(row,"family",family==AF_INET?4:6);
            if(index) {
                char name[IFNAMSIZ];
                if(if_indextoname(index,name)) text(row,"iface",name);
                number(row,"index",index);
            }
            decode(row,item,NLMSG_PAYLOAD(h,sizeof(T)));
        }
    }
    return false;
}
}

void appendNetworkState(json_object* data,unsigned index) {
    auto addresses=json_object_new_array();
    auto neighbors=json_object_new_array();
    auto rules=json_object_new_array();
    json_object_object_add(data,"address_details",addresses);
    json_object_object_add(data,"neighbors",neighbors);
    json_object_object_add(data,"rules",rules);
    if(!dump<ifaddrmsg>(addresses,RTM_GETADDR,RTM_NEWADDR,index)) text(data,"address_error","Incomplete address dump");
    if(!dump<ndmsg>(neighbors,RTM_GETNEIGH,RTM_NEWNEIGH,index)) text(data,"neighbor_error","Incomplete neighbor dump");
    if(!dump<fib_rule_hdr>(rules,RTM_GETRULE,RTM_NEWRULE,index)) text(data,"rule_error","Incomplete policy rule dump");
}

json_object* networkSnapshot(const std::string& iface,unsigned index) {
    Json data(networkRoutes(),json_object_put);
    appendNetworkState(data.get(),index);
    for(auto key:{"routes_error","routes_truncated","address_error","neighbor_error","rule_error"})
        if(json_object_object_get(data.get(),key)) throw std::runtime_error("Incomplete network snapshot");
    const auto base="/sys/class/net/"+iface+"/";
    std::string value;
    for(auto key:{"operstate","flags","carrier","mtu","address","iflink","bonding/slaves"})
        if(std::getline(std::ifstream(base+key),value)) text(data.get(),key,value);
    char path[512];
    auto n=readlink((base+"master").c_str(),path,sizeof(path));
    if(n>0) text(data.get(),"master",std::string(path,n));
    for(auto key:{"rp_filter","accept_ra","forwarding","arp_ignore"}) {
        for(auto family:{"ipv4","ipv6"}) {
            auto file=std::string("/proc/sys/net/")+family+"/conf/"+iface+"/"+key;
            if(std::ifstream(file)>>value) text(data.get(),(std::string(family)+"_"+key).c_str(),value);
        }
    }
    return data.release();
}
