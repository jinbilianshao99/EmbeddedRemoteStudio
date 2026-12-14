#include "network.hpp"
#include "network_view.hpp"
#include "network_ethtool.hpp"
#include "network_eth_runner.hpp"
#include "network_fallback.hpp"
#include "network_probe.hpp"
#include <net/if_arp.h>
// Older glibc net/if_arp.h omits the Linux CAN hardware type.
#ifndef ARPHRD_CAN
#define ARPHRD_CAN 280
#endif
#include <linux/rtnetlink.h>
#include <linux/ethtool.h>
#include <linux/sockios.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <array>
#include <cstring>
#include <sstream>
#include <cerrno>

#include <cstdint>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <sys/socket.h>
#include <fstream>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
const char* interfaceKind(const std::string& base,const std::string& name) {
    if(!access((base+"bridge").c_str(),F_OK)) return "Bridge";
    if(!access((base+"bonding").c_str(),F_OK)) return "Bond";
    if(!access((base+"wireless").c_str(),F_OK)) return "WiFi";
    if(!access((base+"tun_flags").c_str(),F_OK)) return "Tunnel";
    if(!access(("/proc/net/vlan/"+name).c_str(),F_OK)) return "VLAN";
    int type;
    if(!(std::ifstream(base+"type")>>type)) return nullptr;
    switch(type) {
        case ARPHRD_ETHER: return "Ethernet";
        case ARPHRD_CAN: return "CAN";
        case ARPHRD_LOOPBACK: return "Loopback";
        case ARPHRD_TUNNEL: case ARPHRD_TUNNEL6: case ARPHRD_SIT: return "Tunnel";
        default: return "Other";
    }
}
}

json_object* networkInterfaces() {
    ifaddrs* head = nullptr;
    const bool fallback=getifaddrs(&head)!=0;
    if(fallback) head=nullptr;
    std::unique_ptr<ifaddrs, decltype(&freeifaddrs)> list(head, freeifaddrs);
    networkFallback::Interfaces interfaces;
    if(fallback) {
        interfaces=networkFallback::enumerate();
        if(interfaces.empty()) throw std::runtime_error("Interface, sysfs and proc network views unavailable");
    }
    static networkFallback::Counters extended;
    for (auto item = head; item; item = item->ifa_next) {
        auto& interface = interfaces[item->ifa_name];
        interface.flags = item->ifa_flags;
        interface.flagsKnown=true;
        if (!item->ifa_addr) continue;
        int family = item->ifa_addr->sa_family;
        const void* address;
        if (family == AF_INET)
            address = &reinterpret_cast<sockaddr_in*>(item->ifa_addr)->sin_addr;
        else if (family == AF_INET6)
            address = &reinterpret_cast<sockaddr_in6*>(item->ifa_addr)->sin6_addr;
        else continue;
        char buffer[INET6_ADDRSTRLEN];
        if (inet_ntop(family, address, buffer, sizeof(buffer)))
            interface.addresses.emplace_back(buffer);
    }
    auto result = json_object_new_array();
    for (const auto& entry : interfaces) {
        auto row = json_object_new_object();
        json_object_array_add(result, row);
        json_object_object_add(row, "name", json_object_new_string(entry.first.c_str()));
        json_object_object_add(row, "up", json_object_new_boolean(entry.second.flags & IFF_UP));
        auto addresses = json_object_new_array();
        json_object_object_add(row, "addresses", addresses);
        for (const auto& address : entry.second.addresses)
            json_object_array_add(addresses, json_object_new_string(address.c_str()));
        auto base = "/sys/class/net/" + entry.first + "/";
        const auto index=entry.second.index?entry.second.index:if_nametoindex(entry.first.c_str());
        networkView::defaults(row,index,entry.second.flags&IFF_UP);
        if(fallback) {
            json_object_object_add(row,"address_unavailable",json_object_new_boolean(true));
            if(!entry.second.flagsKnown) {
                json_object_object_add(row,"up",nullptr);
                json_object_object_add(row,"admin_state",nullptr);
            }
        }
        const auto kind=interfaceKind(base,entry.first);
        if(kind) json_object_object_add(row,"type",json_object_new_string(kind));
        for(auto key:{"address","mtu","carrier"}) {
            std::string value;
            if(!(std::ifstream(base+key)>>value)) continue;
            if(!std::strcmp(key,"carrier")) {
                if(value=="0" || value=="1")
                    json_object_object_add(row,"carrier",json_object_new_string(value=="1"?"UP":"DOWN"));
            } else {
                json_object_object_add(row,key,json_object_new_string(value.c_str()));
                if(!std::strcmp(key,"address"))
                    json_object_object_add(row,"mac",json_object_new_string(value.c_str()));
            }
        }
        std::string state;
        if (std::ifstream(base + "operstate") >> state)
            json_object_object_add(row, "operstate", json_object_new_string(state.c_str()));
        unsigned column=0;
        for (auto key : {"rx_bytes", "tx_bytes", "rx_errors", "tx_errors", "rx_dropped", "tx_dropped"}) {
            std::uint64_t count=0;
            const bool ok=bool(std::ifstream(base + "statistics/" + key) >> count);
            if(!ok && entry.second.countersKnown) count=entry.second.counters[column];
            if(ok || entry.second.countersKnown) {
                const auto value=column<2?extended.sample(entry.first,index,column,count):count;
                if(value!=count) json_object_object_add(row,column?"tx_bytes_raw":"rx_bytes_raw",json_object_new_uint64(count));
                json_object_object_add(row,key,json_object_new_uint64(value));
            }
            ++column;
        }
    }
    return result;
}


namespace {
struct Socket {
    int fd;
    ~Socket() { if(fd>=0) close(fd); }
};

void addString(json_object* row,const char* key,const std::string& value) {
    json_object_object_add(row,key,json_object_new_string(value.c_str()));
}

std::string parseAddress(int family,const void* pointer) {
    char address[INET6_ADDRSTRLEN];
    return inet_ntop(family,pointer,address,sizeof(address))?address:"";
}

std::string socketAddress(int socket) {
    sockaddr_in local{};
    socklen_t size=sizeof(local);
    if(getsockname(socket,reinterpret_cast<sockaddr*>(&local),&size)!=0) return {};
    return parseAddress(AF_INET,&local.sin_addr);
}

// Ask the local kernel for the logical output interface of this live control
// connection. Matching a local IP alone is ambiguous on bridges and tunnels.
std::string controlPath(int control) {
    sockaddr_in local{}, peer{};
    socklen_t length=sizeof(local);
    if(getsockname(control,reinterpret_cast<sockaddr*>(&local),&length) || local.sin_family!=AF_INET) return {};
    length=sizeof(peer);
    if(getpeername(control,reinterpret_cast<sockaddr*>(&peer),&length) || peer.sin_family!=AF_INET) return {};
    Socket sock{socket(AF_NETLINK,SOCK_RAW|SOCK_CLOEXEC,NETLINK_ROUTE)};
    timeval timeout{0,200000};
    if(sock.fd<0 || setsockopt(sock.fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))) return {};
    struct Request {
        nlmsghdr header; rtmsg route;
        rtattr dst; in_addr destination;
        rtattr src; in_addr source;
    } req{};
    req.header.nlmsg_len=sizeof(req);
    req.header.nlmsg_type=RTM_GETROUTE;
    req.header.nlmsg_flags=NLM_F_REQUEST;
    req.header.nlmsg_seq=1;
    req.route.rtm_family=AF_INET;
    req.route.rtm_src_len=req.route.rtm_dst_len=32;
    req.dst.rta_type=RTA_DST;
    req.src.rta_type=RTA_SRC;
    req.src.rta_len=req.dst.rta_len=RTA_LENGTH(sizeof(in_addr));
    req.destination=peer.sin_addr;
    req.source=local.sin_addr;
    sockaddr_nl kernel{};
    kernel.nl_family=AF_NETLINK;
    if(sendto(sock.fd,&req,sizeof(req),0,reinterpret_cast<sockaddr*>(&kernel),sizeof(kernel))!=sizeof(req)) return {};
    alignas(nlmsghdr) char buffer[8192];
    length=sizeof(kernel);
    const auto count=recvfrom(sock.fd,buffer,sizeof(buffer),MSG_TRUNC,reinterpret_cast<sockaddr*>(&kernel),&length);
    if(count<=0 || std::size_t(count)>sizeof(buffer) || kernel.nl_pid) return {};
    auto h=reinterpret_cast<nlmsghdr*>(buffer);
    if(!NLMSG_OK(h,count) || h->nlmsg_seq!=1 || h->nlmsg_type!=RTM_NEWROUTE ||
       h->nlmsg_len<NLMSG_LENGTH(sizeof(rtmsg))) return {};
    auto route=static_cast<rtmsg*>(NLMSG_DATA(h));
    int remaining=RTM_PAYLOAD(h);
    unsigned index=0;
    for(auto attr=RTM_RTA(route);RTA_OK(attr,remaining);attr=RTA_NEXT(attr,remaining)) {
        if(attr->rta_type==RTA_MULTIPATH) return {};
        if(attr->rta_type==RTA_OIF && RTA_PAYLOAD(attr)==sizeof(index))
            std::memcpy(&index,RTA_DATA(attr),sizeof(index));
    }
    char name[IFNAMSIZ];
    return index && if_indextoname(index,name)?std::string(name):std::string();
}

json_object* dnsServers() {
    auto result=json_object_new_array();
    std::ifstream configuration("/etc/resolv.conf");
    for(std::string line; json_object_array_length(result)<16 && std::getline(configuration,line);) {
        std::istringstream row(line);
        std::string key, address;
        if(!(row>>key>>address) || key!="nameserver") continue;
        auto zone=address.find('%');
        auto plain=address.substr(0,zone);
        in6_addr bytes{};
        if(inet_pton(AF_INET,plain.c_str(),&bytes)==1 || inet_pton(AF_INET6,plain.c_str(),&bytes)==1)
            json_object_array_add(result,json_object_new_string(address.c_str()));
    }
    return result;
}

void ethtool(json_object* row,const std::string& name,int fd,networkEth::Family& family,networkCli::Reader& cli) {
    const auto index=json_object_get_int(json_object_object_get(row,"ifindex"));
    const auto probe=[&](networkEth::Group group){return family.query(group,index);};
    const auto ioctlGet=[&](void* data) {
        if(fd<0 || name.size()>=IFNAMSIZ) return ENODEV;
        ifreq request{};
        std::memcpy(request.ifr_name,name.data(),name.size());
        request.ifr_data=static_cast<char*>(data);
        return ioctl(fd,SIOCETHTOOL,&request)==0?0:errno;
    };
    auto groups=networkEth::advanced(probe,ioctlGet);
    json_object_object_add(row,"ethtool",groups);
    const auto fallback=[&](networkEth::Group group){return cli.query(group,name,index);};
    const auto base="/sys/class/net/"+name+"/";
    long speed=0;
    std::string duplex;
    const auto link=probe(networkEth::Link);
    if(link.count(5) && link.at(5)>0 && link.at(5)<=1000000) speed=link.at(5);
    if(link.count(6) && link.at(6)<=1) duplex=link.at(6)==DUPLEX_FULL?"full":"half";
    if(link.count(2) && link.at(2)<=1) json_object_object_add(row,"autoneg",json_object_new_boolean(link.at(2)));
    if(fd>=0 && name.size()<IFNAMSIZ) {
        ifreq request{};
        std::memcpy(request.ifr_name,name.data(),name.size());
        ethtool_drvinfo driver{};
        driver.cmd=ETHTOOL_GDRVINFO;
        request.ifr_data=reinterpret_cast<char*>(&driver);
        if(ioctl(fd,SIOCETHTOOL,&request)==0)
            addString(row,"driver",std::string(driver.driver,strnlen(driver.driver,sizeof(driver.driver))));
        ethtool_cmd settings{};
        settings.cmd=ETHTOOL_GSET;
        const bool missing=!speed || duplex.empty() || !json_object_object_get(row,"autoneg");
        const int error=missing?ioctlGet(&settings):0;
        if(missing && !error) {
            const auto mbps=ethtool_cmd_speed(&settings);
            if(!speed && mbps>0 && mbps<=1000000) speed=mbps;
            if(duplex.empty() && settings.duplex==DUPLEX_FULL) duplex="full";
            if(duplex.empty() && settings.duplex==DUPLEX_HALF) duplex="half";
            if(!json_object_object_get(row,"autoneg") && (settings.autoneg==AUTONEG_ENABLE || settings.autoneg==AUTONEG_DISABLE))
                json_object_object_add(row,"autoneg",json_object_new_boolean(settings.autoneg==AUTONEG_ENABLE));
        } else if(missing && networkCli::unsupported(error)) {
            networkCli::completeLink(row,speed,duplex,fallback(networkEth::Link));
        }
    }
    networkCli::completeGroups(groups,fallback);
    if(!speed) std::ifstream(base+"speed")>>speed;
    if(duplex.empty()) std::ifstream(base+"duplex")>>duplex;
    if(speed>0 && speed<=1000000) {
        json_object_object_add(row,"speed_mbps",json_object_new_int64(speed));
        json_object_object_add(row,"speed",json_object_new_int64(speed));
    }
    if(duplex=="full" || duplex=="half") addString(row,"duplex",duplex);
    if(!json_object_object_get(row,"speed") || !json_object_object_get(row,"duplex"))
        addString(row,"unavailable_reason","Driver or current link does not report speed and duplex");
}

void appendRoute(json_object* result,nlmsghdr* message) {
    auto route=reinterpret_cast<rtmsg*>(NLMSG_DATA(message));
    if((route->rtm_family!=AF_INET && route->rtm_family!=AF_INET6) || route->rtm_type!=RTN_UNICAST)
        return;
    const auto family=route->rtm_family;
    const std::size_t addressSize=family==AF_INET?4:16;
    std::string destination=family==AF_INET?"0.0.0.0":"::", gateway;
    std::uint32_t table=route->rtm_table, metric=0, index=0;
    int bytes=RTM_PAYLOAD(message);
    for(auto attr=RTM_RTA(route);RTA_OK(attr,bytes);attr=RTA_NEXT(attr,bytes)) {
        auto size=RTA_PAYLOAD(attr);
        void* payload=RTA_DATA(attr);
        switch(attr->rta_type) {
        case RTA_DST:
            if(size==addressSize) destination=parseAddress(family,payload);
            break;
        case RTA_GATEWAY:
            if(size==addressSize) gateway=parseAddress(family,payload);
            break;
        case RTA_TABLE:
            if(size==sizeof(table)) std::memcpy(&table,payload,sizeof(table));
            break;
        case RTA_OIF:
            if(size==sizeof(index)) std::memcpy(&index,payload,sizeof(index));
            break;
        case RTA_PRIORITY:
            if(size==sizeof(metric)) std::memcpy(&metric,payload,sizeof(metric));
            break;
        default: break;
        }
    }
    auto row=json_object_new_object();
    json_object_array_add(result,row);
    addString(row,"destination",destination+"/"+std::to_string(route->rtm_dst_len));
    if(!gateway.empty()) addString(row,"gateway",gateway);
    char name[IFNAMSIZ];
    if(index && if_indextoname(index,name)) addString(row,"iface",name);
    json_object_object_add(row,"table",json_object_new_uint64(table));
    json_object_object_add(row,"protocol",json_object_new_int(route->rtm_protocol));
    json_object_object_add(row,"metric",json_object_new_uint64(metric));
}

void fillRoutes(json_object* data) {
    Socket sock{socket(AF_NETLINK,SOCK_RAW|SOCK_CLOEXEC,NETLINK_ROUTE)};
    auto fail=[&]{addString(data,"routes_error","Route lookup unavailable on this system");};
    if(sock.fd<0) { fail(); return; }
    timeval timeout{1,0};
    if(setsockopt(sock.fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))!=0) { fail(); return; }
    struct { nlmsghdr header; rtmsg route; } request{};
    request.header.nlmsg_len=NLMSG_LENGTH(sizeof(rtmsg));
    request.header.nlmsg_type=RTM_GETROUTE;
    request.header.nlmsg_flags=NLM_F_REQUEST|NLM_F_DUMP;
    request.header.nlmsg_seq=1;
    request.route.rtm_family=AF_UNSPEC;
    sockaddr_nl kernel{};
    kernel.nl_family=AF_NETLINK;
    if(sendto(sock.fd,&request,sizeof(request),0,reinterpret_cast<sockaddr*>(&kernel),sizeof(kernel))<0) {
        fail();
        return;
    }
    auto routes=json_object_new_array();
    json_object_object_add(data,"routes",routes);
    alignas(nlmsghdr) std::array<char,32768> buffer;
    for(unsigned batch=0;batch<128;++batch) {
        sockaddr_nl sender{};
        iovec bytes{buffer.data(),buffer.size()};
        msghdr packet{};
        packet.msg_name=&sender;
        packet.msg_namelen=sizeof(sender);
        packet.msg_iov=&bytes;
        packet.msg_iovlen=1;
        auto count=recvmsg(sock.fd,&packet,0);
        if(count<0 && errno==EINTR) continue;
        if(count<=0 || (packet.msg_flags&MSG_TRUNC)) { fail(); return; }
        if(sender.nl_pid!=0) continue;
        auto remaining=static_cast<int>(count);
        for(auto message=reinterpret_cast<nlmsghdr*>(buffer.data());NLMSG_OK(message,remaining);
            message=NLMSG_NEXT(message,remaining)) {
            if(message->nlmsg_seq!=1) continue;
            if(message->nlmsg_flags&NLM_F_DUMP_INTR) { fail(); return; }
            if(message->nlmsg_type==NLMSG_DONE) return;
            if(message->nlmsg_type==NLMSG_ERROR) { fail(); return; }
            if(message->nlmsg_type==RTM_NEWROUTE && message->nlmsg_len>=NLMSG_LENGTH(sizeof(rtmsg)))
                appendRoute(routes,message);
            if(json_object_array_length(routes)>=512) {
                json_object_object_add(data,"routes_truncated",json_object_new_boolean(true));
                return;
            }
        }
    }
    json_object_object_add(data,"routes_truncated",json_object_new_boolean(true));
}
}

std::string networkControlPath(int controlSocket) { return controlPath(controlSocket); }

json_object* networkDetails(int controlSocket) {
    auto interfaces=networkInterfaces();
    auto data=json_object_new_object();
    json_object_object_add(data,"interfaces",interfaces);
    auto ip=socketAddress(controlSocket);
    const auto path=controlPath(controlSocket);
    addString(data,"control_interface",path.empty()?"Unknown":path);
    addString(data,"control_address",ip);
    json_object_object_add(data,"nameservers",dnsServers());
    fillRoutes(data);
    appendNetworkState(data,0);
    try {
        const auto found=probeNetworkManagers();
        auto managers=json_object_new_array();
        json_object_object_add(data,"manager_candidates",managers);
        for(const auto& manager:found) json_object_array_add(managers,json_object_new_string(manager.c_str()));
        json_object_object_add(data,"backend_conflict",json_object_new_boolean(found.size()>1));
    } catch(const NetworkBackendConflict& error) {
        addString(data,"backend_probe_error",error.what());
    }
    networkEth::Family family;
    networkCli::Reader cli;
    Socket socketFd{socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0)};
    for(std::size_t i=0;i<json_object_array_length(interfaces);++i) {
        auto row=json_object_array_get_idx(interfaces,i);
        auto name=json_object_get_string(json_object_object_get(row,"name"));
        ethtool(row,name,socketFd.fd,family,cli);
        networkView::addresses(data,name,row);
        networkView::gateways(data,name,row);
    }
    return data;
}


json_object* networkRoutes() {
    auto result=json_object_new_object();
    fillRoutes(result);
    return result;
}
