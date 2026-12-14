#include "network_txn.hpp"
#include "network_probe.hpp"
#include "network_link.hpp"
#include "network_lab.hpp"
#include "network_members.hpp"
#include "network_view.hpp"
#include "txn.hpp"
#include "vendor_backend.hpp"
#include "network.hpp"
#include "editor.hpp"
#include "children.hpp"

#include <openssl/rand.h>
#include <linux/rtnetlink.h>
#include <linux/ethtool.h>
#include <linux/sockios.h>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <array>
#include <algorithm>
#include <net/if.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <dirent.h>
#include <poll.h>
#include <spawn.h>
#include <unistd.h>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fstream>
#include <sstream>
#include <memory>
#include <vector>

extern char** environ;

namespace {
using Json=std::unique_ptr<json_object,decltype(&json_object_put)>;
using Clock=std::chrono::steady_clock;
std::int64_t steadyMillis(Clock::time_point time) {
    return std::chrono::duration_cast<std::chrono::milliseconds>(time.time_since_epoch()).count();
}

struct Fd {
    int fd=-1;
    ~Fd() { if(fd>=0) close(fd); }
};

void require(bool ok,const char* error) {
    if(!ok) throw std::runtime_error(error);
}

class DecisionLock {
    Fd file_;
public:
    explicit DecisionLock(const std::string& path) {
        file_.fd=open((path+".lock").c_str(),O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC,0600);
        require(file_.fd>=0,"Network journal lock unavailable");
        if(flock(file_.fd,LOCK_EX|LOCK_NB)) {
            if(errno==EWOULDBLOCK || errno==EAGAIN) throw NetworkBusy{};
            throw std::runtime_error("Network journal lock unavailable");
        }
    }
};

void text(json_object* obj,const char* key,const std::string& value) {
    json_object_object_add(obj,key,json_object_new_string(value.c_str()));
}
std::string text(json_object* obj,const char* key) {
    auto value=obj?json_object_object_get(obj,key):nullptr;
    if(!value) return {};
    require(json_object_is_type(value,json_type_string) &&
            std::strlen(json_object_get_string(value))==std::size_t(json_object_get_string_len(value)),
            "Invalid network record string");
    return json_object_get_string(value);
}
int number(json_object* obj,const char* key) {
    return obj?json_object_get_int(json_object_object_get(obj,key)):0;
}

Json journal(const std::string& path) {
    auto value=TransactionStore(path).current();
    return Json(value?value:json_object_new_object(),json_object_put);
}

bool pending(json_object* row) {
    const auto state=text(row,"state");
    return state=="INTENT" || state=="AWAIT_CONFIRM" || state=="ROLLBACK_INTENT" || state=="ROLLBACK_STARTED";
}

std::string enforceBackend(const std::string& manager,const std::string& script) {
    return selectNetworkBackend(probeNetworkManagers(),manager,!script.empty());
}

ifreq interfaceRequest(const std::string& iface) {
    require(!iface.empty() && iface.size()<IFNAMSIZ &&
        iface.find_first_not_of("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-_.:")==std::string::npos,
        "Invalid interface name");
    ifreq request{};
    std::memcpy(request.ifr_name,iface.data(),iface.size());
    return request;
}

struct Link { int mtu, index; std::string address; bool running; };

Link inspect(const std::string& iface) {
    Fd sock;
    sock.fd=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0);
    auto request=interfaceRequest(iface);
    require(sock.fd>=0 && ioctl(sock.fd,SIOCGIFMTU,&request)==0,"Interface MTU unavailable");
    const auto mtu=request.ifr_mtu;
    require(ioctl(sock.fd,SIOCGIFINDEX,&request)==0,"Interface index unavailable");
    const auto index=request.ifr_ifindex;
    require(ioctl(sock.fd,SIOCGIFHWADDR,&request)==0,"Interface link identity unavailable");
    std::string address=std::to_string(request.ifr_hwaddr.sa_family)+":";
    const char digits[]="0123456789abcdef";
    for(unsigned i=0;i<6;++i) {
        const auto byte=static_cast<unsigned char>(request.ifr_hwaddr.sa_data[i]);
        address+=digits[byte>>4];
        address+=digits[byte&15];
    }
    const bool running=ioctl(sock.fd,SIOCGIFFLAGS,&request)==0 && (request.ifr_flags&IFF_RUNNING);
    return {mtu,index,address,running};
}

ethtool_cmd readLinkSettings(const std::string& iface) {
    Fd sock;
    sock.fd=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0);
    auto request=interfaceRequest(iface);
    ethtool_cmd settings{};
    settings.cmd=ETHTOOL_GSET;
    request.ifr_data=reinterpret_cast<char*>(&settings);
    require(sock.fd>=0 && ioctl(sock.fd,SIOCETHTOOL,&request)==0,"Driver does not support legacy link settings");
    return settings;
}

void setLinkSettings(const std::string& iface,ethtool_cmd settings) {
    Fd sock;
    sock.fd=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0);
    auto request=interfaceRequest(iface);
    settings.cmd=ETHTOOL_SSET;
    request.ifr_data=reinterpret_cast<char*>(&settings);
    require(sock.fd>=0 && ioctl(sock.fd,SIOCETHTOOL,&request)==0,"Driver refused link settings");
}
void applyNetlink(const void* request,std::size_t length) {
    Fd sock;
    sock.fd=socket(AF_NETLINK,SOCK_RAW|SOCK_CLOEXEC,NETLINK_ROUTE);
    timeval timeout{1,0};
    require(sock.fd>=0 && setsockopt(sock.fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))==0,
            "Netlink unavailable");
    sockaddr_nl kernel{};
    kernel.nl_family=AF_NETLINK;
    require(sendto(sock.fd,request,length,0,reinterpret_cast<sockaddr*>(&kernel),sizeof(kernel))==ssize_t(length),
            "Cannot send Netlink configuration");
    alignas(nlmsghdr) char bytes[4096];
    socklen_t size=sizeof(kernel);
    const auto count=recvfrom(sock.fd,bytes,sizeof(bytes),0,reinterpret_cast<sockaddr*>(&kernel),&size);
    require(count>=static_cast<ssize_t>(NLMSG_LENGTH(sizeof(nlmsgerr))) && kernel.nl_pid==0,
            "Missing Netlink acknowledgment");
    auto header=reinterpret_cast<nlmsghdr*>(bytes);
    require(header->nlmsg_type==NLMSG_ERROR && header->nlmsg_seq==1 &&
        reinterpret_cast<nlmsgerr*>(NLMSG_DATA(header))->error==0,
        "Kernel refused the network change");
}

void setMtu(int index,int mtu) {
    struct Request { nlmsghdr header; ifinfomsg link; rtattr attribute; std::uint32_t value; } request{};
    request.header.nlmsg_len=sizeof(request);
    request.header.nlmsg_type=RTM_NEWLINK;
    request.header.nlmsg_flags=NLM_F_REQUEST|NLM_F_ACK;
    request.header.nlmsg_seq=1;
    request.link.ifi_family=AF_UNSPEC;
    request.link.ifi_index=index;
    request.attribute.rta_len=RTA_LENGTH(sizeof(request.value));
    request.attribute.rta_type=IFLA_MTU;
    request.value=mtu;
    applyNetlink(&request,sizeof(request));
}

struct Address {
    int family=AF_UNSPEC;
    std::array<unsigned char,16> raw{};
    unsigned bytes=0, prefix=0;
};

Address parseAddress(const std::string& value,int prefix) {
    Address address;
    require(value.find('\0')==std::string::npos,"Invalid address text");
    if(inet_pton(AF_INET,value.c_str(),address.raw.data())==1) {
        address.family=AF_INET;
        address.bytes=4;
        require(address.raw.front()!=0 && address.raw.front()<224,"Invalid IPv4 unicast address");
    } else if(inet_pton(AF_INET6,value.c_str(),address.raw.data())==1) {
        address.family=AF_INET6;
        address.bytes=16;
        require(address.raw[0]!=0xff && !(address.raw[0]==0xfe && (address.raw[1]&0xc0)==0x80),
                "IPv6 multicast and link-local changes are unavailable");
    }
    require(address.bytes>0 && prefix>=1 && prefix<=int(address.bytes*8),"Invalid IP address or prefix");
    address.prefix=prefix;
    return address;
}

const void* socketAddress(const sockaddr* addr,int family) {
    if(!addr || addr->sa_family!=family) return nullptr;
    if(family==AF_INET) return &reinterpret_cast<const sockaddr_in*>(addr)->sin_addr;
    return &reinterpret_cast<const sockaddr_in6*>(addr)->sin6_addr;
}

struct AddressState { bool present=false; std::string broadcast; };

AddressState findAddress(const std::string& iface,const Address& address) {
    ifaddrs* head=nullptr;
    require(getifaddrs(&head)==0,"Cannot verify IP configuration");
    std::unique_ptr<ifaddrs,decltype(&freeifaddrs)> list(head,freeifaddrs);
    for(auto entry=head;entry;entry=entry->ifa_next) {
        if(iface!=entry->ifa_name) continue;
        const auto raw=socketAddress(entry->ifa_addr,address.family);
        if(!raw || std::memcmp(raw,address.raw.data(),address.bytes)!=0) continue;
        const auto mask=static_cast<const unsigned char*>(socketAddress(entry->ifa_netmask,address.family));
        require(mask!=nullptr && !(entry->ifa_flags&IFF_POINTOPOINT),"Cannot change point-to-point address");
        unsigned prefix=0;
        for(unsigned byte=0;byte<address.bytes;++byte)
            for(unsigned bit=0;bit<8;++bit) if(mask[byte]&(1u<<bit)) ++prefix;
        require(prefix==address.prefix,"IP exists with a different prefix");
        AddressState state;
        state.present=true;
        if(address.family==AF_INET && entry->ifa_flags&IFF_BROADCAST) {
            const auto broadcast=socketAddress(entry->ifa_broadaddr,AF_INET);
            char value[INET_ADDRSTRLEN]{};
            if(broadcast && inet_ntop(AF_INET,broadcast,value,sizeof(value))) state.broadcast=value;
        }
        return state;
    }
    return AddressState{};
}

template<typename Message>
void attribute(Message& request,unsigned type,const void* data,std::size_t size) {
    auto position=NLMSG_ALIGN(request.header.nlmsg_len);
    require(position+RTA_SPACE(size)<=sizeof(request),"Netlink message is too large");
    auto attr=reinterpret_cast<rtattr*>(reinterpret_cast<char*>(&request)+position);
    attr->rta_type=type;
    attr->rta_len=RTA_LENGTH(size);
    std::memcpy(RTA_DATA(attr),data,size);
    request.header.nlmsg_len=position+RTA_SPACE(size);
}

void setAddress(int index,const Address& address,const std::string& broadcast,bool add) {
    struct Request { nlmsghdr header; ifaddrmsg msg; char config[96]; } request{};
    request.header.nlmsg_len=NLMSG_LENGTH(sizeof(ifaddrmsg));
    request.header.nlmsg_type=add?RTM_NEWADDR:RTM_DELADDR;
    request.header.nlmsg_flags=NLM_F_REQUEST|NLM_F_ACK|(add?(NLM_F_CREATE|NLM_F_EXCL):0);
    request.header.nlmsg_seq=1;
    request.msg.ifa_family=address.family;
    request.msg.ifa_prefixlen=address.prefix;
    request.msg.ifa_index=index;
    request.msg.ifa_scope=address.family==AF_INET && address.raw.front()==127?RT_SCOPE_HOST:RT_SCOPE_UNIVERSE;
    attribute(request,IFA_LOCAL,address.raw.data(),address.bytes);
    attribute(request,IFA_ADDRESS,address.raw.data(),address.bytes);
    if(add && !broadcast.empty()) {
        in_addr raw{};
        require(inet_pton(AF_INET,broadcast.c_str(),&raw)==1,"Invalid IPv4 broadcast snapshot");
        attribute(request,IFA_BROADCAST,&raw,sizeof(raw));
    }
    applyNetlink(&request,request.header.nlmsg_len);
}

struct Route {
    Address target, gateway;
    std::string destination, nextHop;
    int metric=0;
};

std::string canonical(const Address& parsed) {
    char output[INET6_ADDRSTRLEN]{};
    require(inet_ntop(parsed.family,parsed.raw.data(),output,sizeof(output))!=nullptr,"Cannot normalize address");
    return output;
}

Address networkAddress(const std::string& text) {
    Address parsed;
    require(text.find('\0')==std::string::npos,"Invalid IP address text");
    if(inet_pton(AF_INET,text.c_str(),parsed.raw.data())==1) {
        parsed.family=AF_INET;
        parsed.bytes=4;
    } else if(inet_pton(AF_INET6,text.c_str(),parsed.raw.data())==1) {
        parsed.family=AF_INET6;
        parsed.bytes=16;
    }
    require(parsed.bytes!=0,"Invalid route address");
    return parsed;
}

Route routeTo(const std::string& destination,int prefix,const std::string& gateway,int metric) {
    Route route;
    route.target=networkAddress(destination);
    route.gateway=networkAddress(gateway);
    require(route.target.family==route.gateway.family && prefix>=0 && prefix<=int(route.target.bytes*8) &&
            metric>=0,"Invalid route parameters");
    route.target.prefix=prefix;
    for(unsigned bit=prefix;bit<route.target.bytes*8;++bit)
        route.target.raw[bit/8]&=~(0x80u>>(bit%8));
    route.destination=canonical(route.target)+"/"+std::to_string(prefix);
    route.nextHop=canonical(route.gateway);
    route.metric=metric;
    return route;
}

bool findRoute(const std::string& iface,const Route& route) {
    Json data(networkRoutes(),json_object_put);
    require(text(data.get(),"routes_error").empty() &&
        !json_object_get_boolean(json_object_object_get(data.get(),"routes_truncated")),
        "Cannot inspect the complete route table");
    auto rows=json_object_object_get(data.get(),"routes");
    for(std::size_t i=0; i<json_object_array_length(rows);++i) {
        auto entry=json_object_array_get_idx(rows,i);
        if(text(entry,"iface")==iface && text(entry,"destination")==route.destination &&
           text(entry,"gateway")==route.nextHop && number(entry,"table")==RT_TABLE_MAIN &&
           number(entry,"metric")==route.metric) {
            require(number(entry,"protocol")==RTPROT_STATIC,"Route belongs to a dynamic or kernel configuration");
            return true;
        }
    }
    return false;
}
void setRoute(int index,const Route& route,bool add) {
    struct Request { nlmsghdr header; rtmsg msg; char config[128]; } request{};
    request.header.nlmsg_len=NLMSG_LENGTH(sizeof(rtmsg));
    request.header.nlmsg_type=add?RTM_NEWROUTE:RTM_DELROUTE;
    request.header.nlmsg_flags=NLM_F_REQUEST|NLM_F_ACK|(add?(NLM_F_CREATE|NLM_F_EXCL):0);
    request.header.nlmsg_seq=1;
    request.msg.rtm_family=route.target.family;
    request.msg.rtm_dst_len=route.target.prefix;
    request.msg.rtm_table=RT_TABLE_MAIN;
    request.msg.rtm_protocol=RTPROT_STATIC;
    request.msg.rtm_scope=RT_SCOPE_UNIVERSE;
    request.msg.rtm_type=RTN_UNICAST;
    if(route.target.prefix) attribute(request,RTA_DST,route.target.raw.data(),route.target.bytes);
    attribute(request,RTA_GATEWAY,route.gateway.raw.data(),route.gateway.bytes);
    attribute(request,RTA_OIF,&index,sizeof(index));
    const std::uint32_t metric=route.metric;
    attribute(request,RTA_PRIORITY,&metric,sizeof(metric));
    applyNetlink(&request,request.header.nlmsg_len);
}

std::string resolverSnapshot(const std::string& file, std::string* currentVersion=nullptr) {
    Json data(readTextFile(file),json_object_put);
    if(currentVersion) *currentVersion=text(data.get(),"version");
    const auto content=text(data.get(),"text");
    require(content.size()<=4096,"Resolver file exceeds the journal limit");
    return content;
}

std::string makeId() {
    unsigned char data[16];
    require(RAND_bytes(data,sizeof(data))==1,"Cannot generate network transaction ID");
    std::string id;
    const char hex[]="0123456789abcdef";
    for(auto byte:data) { id+=hex[byte>>4]; id+=hex[byte&15]; }
    return id;
}

bool matches(const Link& current,json_object* row) {
    return current.index==number(row,"index") && current.address==text(row,"address");
}

bool presence(json_object* row,const char* key) {
    return json_object_get_boolean(json_object_object_get(row,key));
}

bool lostDefault(json_object* row) {
    auto expected=unsigned(number(row,"default_families"));
    if(!expected && presence(row,"old_default")) expected=1; // legacy IPv4 journals
    if(!expected) return false;
    Json routes(networkRoutes(),json_object_put);
    return (networkView::gateways(routes.get(),text(row,"iface"))&expected)!=expected;
}

// Probe only a previously reachable direct IPv4 peer. Routed clients and
// loopback normally have no neighbour entry for the peer itself.
bool reachable(int index,std::uint32_t peer) {
    Fd sock;
    sock.fd=socket(AF_NETLINK,SOCK_RAW|SOCK_CLOEXEC,NETLINK_ROUTE);
    if(sock.fd<0) return false;
    struct Request { nlmsghdr h; ndmsg neighbor; rtattr destination; std::uint32_t ip; } request{};
    request.h.nlmsg_len=sizeof(request);
    request.h.nlmsg_type=RTM_GETNEIGH;
    request.h.nlmsg_flags=NLM_F_REQUEST;
    request.h.nlmsg_seq=1;
    request.neighbor.ndm_ifindex=index;
    request.neighbor.ndm_family=AF_INET;
    request.destination.rta_type=NDA_DST;
    request.destination.rta_len=RTA_LENGTH(sizeof(peer));
    request.ip=peer;
    sockaddr_nl kernel{};
    kernel.nl_family=AF_NETLINK;
    if(sendto(sock.fd,&request,sizeof(request),0,reinterpret_cast<sockaddr*>(&kernel),sizeof(kernel))<0)
        return false;
    pollfd ready{sock.fd,POLLIN,0};
    if(poll(&ready,1,200)<=0) return false;
    alignas(nlmsghdr) char response[4096];
    socklen_t size=sizeof(kernel);
    const auto count=recvfrom(sock.fd,response,sizeof(response),0,reinterpret_cast<sockaddr*>(&kernel),&size);
    if(count<static_cast<ssize_t>(NLMSG_LENGTH(sizeof(ndmsg))) || kernel.nl_pid) return false;
    auto header=reinterpret_cast<nlmsghdr*>(response);
    if(header->nlmsg_type!=RTM_NEWNEIGH || header->nlmsg_seq!=1) return false;
    auto result=static_cast<ndmsg*>(NLMSG_DATA(header));
    return result->ndm_ifindex==index && (result->ndm_state &
        (NUD_REACHABLE|NUD_STALE|NUD_DELAY|NUD_PROBE|NUD_PERMANENT|NUD_NOARP));
}

std::string primaryIPv4(json_object* snapshot,const std::string& iface) {
    auto rows=json_object_object_get(snapshot,"address_details");
    require(json_object_is_type(rows,json_type_array) && !json_object_object_get(snapshot,"address_error"),
            "Missing address details");
    std::string result;
    for(std::size_t i=0;i<json_object_array_length(rows);++i) {
        auto entry=json_object_array_get_idx(rows,i);
        if(text(entry,"iface")!=iface || number(entry,"family")!=4 || number(entry,"scope")!=0) continue;
        const auto address=text(entry,"local").empty()?text(entry,"address"):text(entry,"local");
        require(result.empty() && !address.empty(),"Ambiguous IPv4 profile");
        result=address+"/"+std::to_string(number(entry,"prefix"));
    }
    return result;
}

void verifyLab(json_object* row) {
    const auto iface=text(row,"iface"), control=text(row,"control_iface");
    auto local=networkLab::policy();
    // Full address and route dump includes the requested virtual device, not
    // just the anchor. Recheck after the plan and again inside the guard.
    Json state(networkRoutes(),json_object_put);
    appendNetworkState(state.get(),0);
    networkLab::check(row,local.get(),state.get());
    networkLab::plainPort(iface,text(row,"link_type")=="vlan"?text(row,"target"):"");
    networkLab::plainPort(control,"");
}

void applyWanted(json_object* row,bool recovery,const std::string& vendor,const std::string& manager) {
    const auto selected=enforceBackend(manager,vendor);
    const auto kind=text(row,"kind");
    require(kind=="mtu" || kind=="address" || kind=="route" || kind=="link_settings" || kind=="dns" || kind=="dhcp" || kind=="topology",
            "Unknown network journal operation");
    require(text(row,"backend")==selected,"Network backend changed since transaction");
    const auto iface=text(row,"iface");
    const auto current=inspect(iface);
    require(matches(current,row),"Interface identity changed before transaction");
    Json verified(json_object_new_object(),json_object_put);
    text(verified.get(),"kind",kind);
    text(verified.get(),"backend",selected);
    const bool managed=!vendor.empty();
    const auto applyAdapter=[&] {
        if(!managed) return;
        require(vendor==text(row,"vendor_script") &&
                json_object_is_type(json_object_object_get(row,"native_config"),json_type_object),
                "Vendor configuration changed since snapshot");
        invokeVendor(vendor,recovery?"restore":"apply",row);
    };
    // An invalid or incomplete operation is never forwarded to a manager.
    if(kind=="address" || kind=="route") {
        require(json_object_is_type(json_object_object_get(row,"prefix"),json_type_int) &&
                json_object_is_type(json_object_object_get(row,"old_present"),json_type_boolean) &&
                json_object_is_type(json_object_object_get(row,"new_present"),json_type_boolean),
                "Incomplete address or route snapshot");
    }
    if(kind=="address") {
        const auto address=parseAddress(text(row,"ip"),number(row,"prefix"));
        const auto before=presence(row,"old_present"), after=presence(row,"new_present");
        require(before!=after,"Invalid address transaction snapshot");
        const auto wanted=recovery?before:after;
        applyAdapter();
        const auto actual=findAddress(iface,address);
        if(!managed && !recovery) require(actual.present==before,"Address changed before applying transaction");
        if(!managed && actual.present!=wanted) setAddress(current.index,address,text(row,"broadcast"),wanted);
        const auto actualPresence=findAddress(iface,address).present;
        require(actualPresence==wanted,"Address readback differs from journal");
        json_object_object_add(verified.get(),"present",json_object_new_boolean(actualPresence));
    } else if(kind=="route") {
        require(json_object_is_type(json_object_object_get(row,"metric"),json_type_int) &&
                number(row,"metric")<=1000000,"Invalid route metric");
        const auto route=routeTo(text(row,"destination"),number(row,"prefix"),text(row,"gateway"),number(row,"metric"));
        const auto before=presence(row,"old_present"), after=presence(row,"new_present");
        require(before!=after,"Invalid route transaction snapshot");
        const auto wanted=recovery?before:after;
        applyAdapter();
        const auto actual=findRoute(iface,route);
        if(!managed && !recovery) require(actual==before,"Route changed before applying transaction");
        if(!managed && actual!=wanted) setRoute(current.index,route,wanted);
        const auto actualPresence=findRoute(iface,route);
        require(actualPresence==wanted,"Route readback differs from journal");
        json_object_object_add(verified.get(),"present",json_object_new_boolean(actualPresence));
    } else if(kind=="topology") {
        require(managed && selected=="NetworkManager","Topology requires the managed lab adapter");
        verifyLab(row);
        const auto target=text(row,"target");
        const bool wanted=presence(row,recovery?"old_present":"new_present");
        applyAdapter();
        verifyLab(row);
        errno=0;
        const auto index=if_nametoindex(target.c_str());
        require(wanted?index!=0:(index==0 && (errno==ENODEV || errno==ENXIO)),
                "Topology readback differs from journal");
        text(verified.get(),"target",target);
        text(verified.get(),"link_type",text(row,"link_type"));
        json_object_object_add(verified.get(),"present",json_object_new_boolean(wanted));
        if(index) json_object_object_add(verified.get(),"ifindex",json_object_new_uint64(index));
        if(json_object_object_get(row,"vlan_id")) networkView::copy(verified.get(),"vlan_id",json_object_object_get(row,"vlan_id"));
    } else if(kind=="link_settings") {
        for(auto key:{"old_autoneg","new_autoneg","old_full","new_full"})
            require(json_object_is_type(json_object_object_get(row,key),json_type_boolean),"Invalid link settings");
        for(auto key:{"old_speed","new_speed","advertising"})
            require(json_object_is_type(json_object_object_get(row,key),json_type_int) &&
                    json_object_get_int64(json_object_object_get(row,key))>=0,"Invalid link settings");
        const auto beforeAuto=presence(row,"old_autoneg"), afterAuto=presence(row,"new_autoneg");
        const auto beforeSpeed=number(row,"old_speed"), afterSpeed=number(row,"new_speed");
        const auto beforeFull=presence(row,"old_full"), afterFull=presence(row,"new_full");
        const auto beforeAdvertising=json_object_get_uint64(json_object_object_get(row,"advertising"));
        require(beforeAdvertising<=0xffffffffu && beforeSpeed<=1000000 && afterSpeed<=10000 &&
                (beforeAuto || beforeSpeed>0) && (afterAuto || afterSpeed>0),"Invalid driver settings snapshot");
        const bool legacy=recovery && !json_object_object_get(row,"control_iface");
        if(!legacy) verifyLab(row);
        const networkLink::Mode before{beforeAuto,beforeSpeed,beforeFull,std::uint32_t(beforeAdvertising)};
        const networkLink::Mode after{afterAuto,afterSpeed,afterFull,std::uint32_t(beforeAdvertising)};
        const auto observed=networkLink::apply(before,after,recovery,managed,
            [&]{
                require(matches(inspect(iface),row),"Interface identity changed during link update");
                const auto actual=readLinkSettings(iface);
                if(!recovery) require(actual.supported==json_object_get_uint64(json_object_object_get(row,"link_supported")),
                    "Link capabilities changed before applying transaction");
                return actual;
            },[&](ethtool_cmd value){setLinkSettings(iface,value);},applyAdapter);
        json_object_object_add(verified.get(),"autoneg",json_object_new_boolean(observed.autoneg));
        json_object_object_add(verified.get(),"advertising",json_object_new_uint64(observed.advertising));
        const auto actualSpeed=ethtool_cmd_speed(&observed);
        json_object_object_add(verified.get(),"speed",actualSpeed && actualSpeed<=1000000?json_object_new_uint64(actualSpeed):nullptr);
        json_object_object_add(verified.get(),"full",observed.duplex==DUPLEX_FULL || observed.duplex==DUPLEX_HALF?
                               json_object_new_boolean(observed.duplex==DUPLEX_FULL):nullptr);
    } else if(kind=="dhcp") {
        require(managed && !manager.empty() && !text(row,"old_ipv4").empty(),"Missing native DHCP profile");
        applyAdapter();
        std::string address;
        const auto until=Clock::now()+std::chrono::seconds(8);
        do {
            Json snapshot(json_object_new_object(),json_object_put);
            appendNetworkState(snapshot.get(),current.index);
            address=primaryIPv4(snapshot.get(),iface);
            if(!address.empty() && (!recovery || address==text(row,"old_ipv4"))) break;
            poll(nullptr,0,150);
        } while(Clock::now()<until);
        require(!address.empty() && (!recovery || address==text(row,"old_ipv4")),
                "IPv4 address not restored or lease unavailable");
        text(verified.get(),"ipv4",address);
        text(verified.get(),"method",recovery?"static":"dhcp");
    } else if(kind=="dns" && presence(row,"native_dns")) {
        auto servers=json_object_object_get(row,"servers");
        require(managed && !manager.empty() && json_object_is_type(servers,json_type_array) &&
                json_object_array_length(servers)>0 && json_object_array_length(servers)<=3,
                "Invalid native DNS snapshot");
        applyAdapter();
        json_object_object_add(verified.get(),"native_dns",json_object_new_boolean(true));
    } else if(kind=="dns") {
        const auto resolver=text(row,"resolver");
        const auto before=text(row,"old_dns"), after=text(row,"new_dns");
        require(!resolver.empty() && resolver.front()=='/' &&
                json_object_is_type(json_object_object_get(row,"old_dns"),json_type_string) &&
                before.size()<=4096 && !after.empty() && after.size()<=4096 && before!=after,
                "Invalid resolver snapshot");
        applyAdapter();
        const auto& wanted=recovery?before:after;
        std::string currentVersion;
        const auto actual=resolverSnapshot(resolver,&currentVersion);
        require(managed || actual==before || (recovery && actual==after),"Resolver changed outside the transaction");
        if(!managed && actual!=wanted) {
            Json result(saveTextFile(resolver,currentVersion,wanted),json_object_put);
        }
        const auto observed=resolverSnapshot(resolver);
        require(observed==wanted,"DNS readback differs from journal");
        json_object_object_add(verified.get(),"resolver_bytes",json_object_new_uint64(observed.size()));
    } else {
        const auto before=number(row,"old_mtu"), after=number(row,"new_mtu");
        require(json_object_is_type(json_object_object_get(row,"old_mtu"),json_type_int) &&
                json_object_is_type(json_object_object_get(row,"new_mtu"),json_type_int) &&
                before>0 && before<=65536 && after>=1280 && after<=65536,"Invalid journal MTU");
        applyAdapter();
        require(managed || current.mtu==before || (recovery && current.mtu==after),"MTU changed outside the transaction");
        const auto wanted=recovery?before:after;
        if(!managed && current.mtu!=wanted) setMtu(current.index,wanted);
        const auto observed=inspect(iface).mtu;
        require(observed==wanted,"MTU readback differs from journal");
        json_object_object_add(verified.get(),"mtu",json_object_new_int(observed));
    }
    json_object_object_add(verified.get(),"verified",json_object_new_boolean(true));
    json_object_object_add(row,recovery?"rollback_readback":"applied_readback",verified.release());
}

void rollback(const std::string& path,json_object* row,const std::string& vendor,const std::string& manager) {
    TransactionStore(path).rollback(row,[&]{applyWanted(row,true,vendor,manager);});
}
}

NetworkTransactions::NetworkTransactions(std::string path,std::string resolver,std::string vendor,std::string manager,NetworkWindow window,bool requirePreflight)
    : path_(std::move(path)),resolver_(std::move(resolver)),vendor_(std::move(vendor)),manager_(std::move(manager)),window_(window),
      requirePreflight_(requirePreflight || vendor_.substr(vendor_.find_last_of('/')+1)=="managed-backend.py") {}
NetworkTransactions::~NetworkTransactions() { if(guardPipe_>=0) close(guardPipe_); }

void NetworkTransactions::reap() {
    if(guard_<=0) return;
    if(waitpid(guard_,nullptr,WNOHANG)==guard_) {
        forgetChild(guard_);
        guard_=-1;
        checkRecovery_=true;
        if(guardPipe_>=0) close(guardPipe_);
        guardPipe_=-1;
    }
}

void NetworkTransactions::spawn(bool recover) {
    int endpoints[2];
    require(pipe2(endpoints,O_CLOEXEC)==0,"Cannot create network guard control pipe");
    Fd reader, writer;
    reader.fd=endpoints[0];
    writer.fd=endpoints[1];
    static constexpr int guardFd=3;
    if(reader.fd==guardFd) {
        const auto relocated=fcntl(reader.fd,F_DUPFD_CLOEXEC,4);
        require(relocated>=0,"Cannot prepare network guard pipe");
        close(reader.fd);
        reader.fd=relocated;
    }
    posix_spawn_file_actions_t actions;
    require(posix_spawn_file_actions_init(&actions)==0,"Cannot initialize network guard process");
    auto code=posix_spawn_file_actions_adddup2(&actions,reader.fd,guardFd);
    char app[]="/proc/self/exe", command[]="network-guard", descriptor[]="3";
    char recovery[]="recover", apply[]="apply";
    char* argv[]{app,command,const_cast<char*>(path_.c_str()),descriptor,recover?recovery:apply,const_cast<char*>(vendor_.c_str()),const_cast<char*>(manager_.c_str()),nullptr};
    if(!code) {
        ChildRegistration child;
        code=posix_spawn(&guard_,app,&actions,nullptr,argv,environ);
        if(!code) child.track(guard_);
    }
    posix_spawn_file_actions_destroy(&actions);
    require(!code,"Cannot start independent network guard");
    checkRecovery_=false;
    guardPipe_=writer.fd;
    writer.fd=-1;
}

void NetworkTransactions::socketReset(const std::string& id) {
    std::lock_guard<std::mutex> lock(mutex_);
    if(guardPipe_>=0 && id==activeId_) {
        close(guardPipe_);
        guardPipe_=-1;
    }
}

void NetworkTransactions::maintenance() {
    if(!enabled()) return;
    std::lock_guard<std::mutex> lock(mutex_);
    reap();
    if(!checkRecovery_) return;
    // status() may have already reaped the child. Retry on the next maintenance
    // tick if the previous decision lock is busy or spawning temporarily fails.
    try {
        DecisionLock journalLock(path_);
        TransactionStore(path_).reconcilePreparation();
        auto row=journal(path_);
        attention_.store(text(row.get(),"state")=="ROLLBACK_FAILED",std::memory_order_relaxed);
        if(pending(row.get())) spawn(true);
        else checkRecovery_=false;
    } catch(const NetworkBusy&) {
        checkRecovery_=true;
    } catch(const std::runtime_error&) {
        attention_.store(true,std::memory_order_relaxed);
        checkRecovery_=true;
    }
}

void NetworkTransactions::recover() {
    if(!enabled()) return;
    std::lock_guard<std::mutex> lock(mutex_);
    DecisionLock journalLock(path_);
    TransactionStore(path_).reconcilePreparation();
    TransactionStore(path_).recoverIndex();
    auto row=journal(path_);
    attention_.store(text(row.get(),"state")=="ROLLBACK_FAILED",std::memory_order_relaxed);
    if(pending(row.get())) spawn(true);
}

void NetworkTransactions::prepare(json_object* row,const std::string& iface,int seconds,std::uint32_t peer) {
    window_.validate(seconds);
    TransactionStore(path_).reconcilePreparation();
    auto old=journal(path_);
    if(guard_>0 || pending(old.get())) throw NetworkBusy{};
    if(text(old.get(),"state")=="ROLLBACK_FAILED") throw NetworkRollbackFailed{};
    const auto backend=enforceBackend(manager_,vendor_);
    const auto link=inspect(iface);
    text(row,"id",makeId());
    const auto timestamp=std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    json_object_object_add(row,"created_ms",json_object_new_int64(timestamp));
    text(row,"state","INTENT");
    text(row,"backend",backend);
    json_object_object_add(row,"persist",json_object_new_boolean(false));
    text(row,"iface",iface);
    text(row,"address",link.address);
    auto snapshot=networkSnapshot(iface,link.index);
    json_object_object_add(row,"network_snapshot",snapshot);
    const auto families=networkView::gateways(snapshot,iface);
    json_object_object_add(row,"default_families",json_object_new_int(families));
    if(families&1) json_object_object_add(row,"old_default",json_object_new_boolean(true));
    if(networkView::string(snapshot,"carrier")=="1")
        json_object_object_add(row,"old_carrier",json_object_new_boolean(true));
    if(reachable(link.index,peer)) json_object_object_add(row,"neighbor",json_object_new_uint64(ntohl(peer)));
    json_object_object_add(row,"index",json_object_new_int(link.index));
    json_object_object_add(row,"old_mtu",json_object_new_int(link.mtu));
    json_object_object_add(row,"seconds",json_object_new_int(seconds));
    json_object_object_add(row,"old_running",json_object_new_boolean(link.running));
}

void NetworkTransactions::accept(json_object* row,const NetworkPlanOptions& plan) {
    if(!plan.preview && plan.id.empty() && (requirePreflight_ || text(row,"kind")=="dhcp" ||
                                           presence(row,"native_dns")))
        throw std::runtime_error("Preview and explicitly confirm this network change first");
    if(!vendor_.empty()) {
        text(row,"vendor_script",vendor_);
        invokeVendor(vendor_,"snapshot",row);
        json_object_object_add(row,"persist",json_object_new_boolean(true));
    }
    if(!plans_.check(row,plan)) return;
    try { TransactionStore(path_).start(row); }
    catch(...) { checkRecovery_=true; throw; }
    try {
        activeId_=text(row,"id");
        spawn(false);
    } catch(...) {
        text(row,"state","ABORTED");
        TransactionStore(path_).transition(row);
        throw;
    }
}

json_object* NetworkTransactions::begin(const std::string& iface,int mtu,int seconds,std::uint32_t peer,const NetworkPlanOptions& plan) {
    require(enabled(),"Network changes are disabled");
    require(mtu>=1280 && mtu<=65536,"Invalid MTU");
    std::unique_lock<std::mutex> lock(mutex_,std::try_to_lock);
    if(!lock) throw NetworkBusy{};
    reap();
    DecisionLock journalLock(path_);
    Json row(json_object_new_object(),json_object_put);
    prepare(row.get(),iface,seconds,peer);
    require(number(row.get(),"old_mtu")!=mtu,"Interface already has the requested MTU");
    text(row.get(),"kind","mtu");
    json_object_object_add(row.get(),"new_mtu",json_object_new_int(mtu));
    accept(row.get(),plan);
    return row.release();
}

json_object* NetworkTransactions::beginAddress(const std::string& iface,const std::string& address,int prefix,
                                                bool add,int seconds,std::uint32_t peer,const NetworkPlanOptions& plan) {
    require(enabled(),"Network changes are disabled");
    const auto parsed=parseAddress(address,prefix);
    std::unique_lock<std::mutex> lock(mutex_,std::try_to_lock);
    if(!lock) throw NetworkBusy{};
    reap();
    DecisionLock journalLock(path_);
    Json row(json_object_new_object(),json_object_put);
    prepare(row.get(),iface,seconds,peer);
    const auto before=findAddress(iface,parsed);
    if(!add && parsed.family==AF_INET) {
        ifaddrs* head=nullptr;
        require(getifaddrs(&head)==0,"Cannot verify other IPv4 addresses");
        std::unique_ptr<ifaddrs,decltype(&freeifaddrs)> list(head,freeifaddrs);
        for(auto item=head;item;item=item->ifa_next) {
            auto raw=socketAddress(item->ifa_addr,AF_INET);
            if(iface==item->ifa_name && raw && std::memcmp(raw,parsed.raw.data(),parsed.bytes)!=0)
                throw std::runtime_error("IPv4 removal with secondary addresses requires its network manager");
        }
    }
    require(before.present!=add,"Interface already has the requested address state");
    text(row.get(),"kind","address");
    text(row.get(),"ip",address);
    text(row.get(),"broadcast",before.broadcast);
    json_object_object_add(row.get(),"prefix",json_object_new_int(prefix));
    json_object_object_add(row.get(),"old_present",json_object_new_boolean(before.present));
    json_object_object_add(row.get(),"new_present",json_object_new_boolean(add));
    accept(row.get(),plan);
    return row.release();
}

json_object* NetworkTransactions::beginRoute(const std::string& iface,const std::string& destination,
                                              const std::string& gateway,int prefix,int metric,bool add,int seconds,std::uint32_t peer,const NetworkPlanOptions& plan) {
    require(enabled(),"Network changes are disabled");
    const auto route=routeTo(destination,prefix,gateway,metric);
    std::unique_lock<std::mutex> lock(mutex_,std::try_to_lock);
    if(!lock) throw NetworkBusy{};
    reap();
    DecisionLock journalLock(path_);
    Json row(json_object_new_object(),json_object_put);
    prepare(row.get(),iface,seconds,peer);
    const auto before=findRoute(iface,route);
    require(before!=add,"Interface already has the requested route state");
    text(row.get(),"kind","route");
    text(row.get(),"destination",canonical(route.target));
    text(row.get(),"gateway",route.nextHop);
    json_object_object_add(row.get(),"prefix",json_object_new_int(prefix));
    json_object_object_add(row.get(),"metric",json_object_new_int(metric));
    json_object_object_add(row.get(),"old_present",json_object_new_boolean(before));
    json_object_object_add(row.get(),"new_present",json_object_new_boolean(add));
    accept(row.get(),plan);
    return row.release();
}

bool NetworkTransactions::memberPreviewEnabled() const {
    return enabled() && manager_=="NetworkManager" && !vendor_.empty() && networkLab::configured("member_preview");
}

json_object* NetworkTransactions::previewMembers(json_object* request,int controlSocket) {
    require(memberPreviewEnabled(),"Multi-port previews need a dedicated NetworkManager lab policy");
    std::unique_lock<std::mutex> lock(mutex_,std::try_to_lock);
    if(!lock || guard_>0 || checkRecovery_) throw NetworkBusy{};
    auto old=journal(path_);
    if(pending(old.get())) throw NetworkBusy{};
    if(needsAttention() || text(old.get(),"state")=="ROLLBACK_FAILED") throw NetworkRollbackFailed{};
    const auto acquire=[&] {
        require(enforceBackend(manager_,vendor_)=="NetworkManager","Ambiguous network backend");
        networkMembers::exclusive();
        auto local=networkLab::policy();
        const auto control=networkControlPath(controlSocket);
        networkLab::plainPort(control,"");
        const auto management=inspect(control);
        Json state(networkRoutes(),json_object_put);
        appendNetworkState(state.get(),0);
        const auto result=networkMembers::validate(request,local.get(),control,state.get(),
            [&](const std::string& name) {
                networkLab::plainPort(name,"");
                const auto live=inspect(name);
                require(live.index!=management.index && live.address!=management.address,
                        "Lab port aliases the current control interface");
                return live;
            });
        errno=0;
        require(!if_nametoindex(result.target.c_str()) && (errno==ENODEV || errno==ENXIO),
                "Cannot verify the absence of a matching virtual interface");
        return result;
    };
    const auto plan=acquire();
    auto message=plan.preview();
    auto expected=plan.expected(0);
    networkView::copy(message.get(),"inventory",expected.get());
    // Snapshot is the sole vendor operation for this request. Deliberately
    // bypass accept(), plan issuance, WAL creation and all guard actions.
    invokeVendor(vendor_,"snapshot",message.get());
    require(json_object_equal(expected.get(),json_object_object_get(message.get(),"native_config")),
            "Active NetworkManager inventory differs from the authorized lab snapshot");
    const auto observed=acquire();
    require(json_object_equal(expected.get(),observed.expected(0).get()),"Lab topology changed during preview");
    return observed.preview().release();
}

bool NetworkTransactions::topologyEnabled() const {
    return enabled() && !vendor_.empty() && manager_=="NetworkManager" && networkLab::configured("topology");
}

json_object* NetworkTransactions::beginTopology(const std::string& iface,json_object* request,int seconds,
        std::uint32_t peer,const std::string& control,const NetworkPlanOptions& plan) {
    require(topologyEnabled(),"Topology requires the managed lab adapter and explicit device policy");
    require(plan.preview || !plan.id.empty(),"Preview topology changes before submitting");
    Json row(json_object_new_object(),json_object_put);
    networkLab::topology(request,row.get());
    require(networkLab::exact(request,"iface",iface),"Ambiguous topology anchor");
    text(row.get(),"control_iface",control);
    std::unique_lock<std::mutex> lock(mutex_,std::try_to_lock);
    if(!lock) throw NetworkBusy{};
    reap();
    DecisionLock journalLock(path_);
    prepare(row.get(),iface,seconds,peer);
    verifyLab(row.get());
    accept(row.get(),plan);
    return row.release();
}

bool NetworkTransactions::linkSettingsEnabled() const {
    return enabled() && (vendor_.empty() || manager_=="NetworkManager") && networkLab::configured("link_settings");
}

json_object* NetworkTransactions::beginLinkSettings(const std::string& iface,int speed,bool full,bool autoneg,int seconds,
        std::uint32_t peer,const std::string& control,const NetworkPlanOptions& plan) {
    require(linkSettingsEnabled(),"Link writes require an explicitly authorized lab port");
    require(plan.preview || !plan.id.empty(),"Preview link settings before submitting");
    std::unique_lock<std::mutex> lock(mutex_,std::try_to_lock);
    if(!lock) throw NetworkBusy{};
    reap();
    DecisionLock journalLock(path_);
    Json row(json_object_new_object(),json_object_put);
    prepare(row.get(),iface,seconds,peer);
    text(row.get(),"kind","link_settings");
    text(row.get(),"control_iface",control);
    verifyLab(row.get());
    const auto current=readLinkSettings(iface);
    const auto previous=networkLink::snapshot(current);
    const networkLink::Mode wanted{autoneg,speed,full,current.advertising};
    wanted.supportedBy(current);
    require(!wanted.matches(current),"Interface already has the requested link mode");
    json_object_object_add(row.get(),"old_autoneg",json_object_new_boolean(previous.automatic));
    json_object_object_add(row.get(),"old_full",json_object_new_boolean(previous.full));
    json_object_object_add(row.get(),"old_speed",json_object_new_int(previous.speed));
    json_object_object_add(row.get(),"link_supported",json_object_new_uint64(current.supported));
    json_object_object_add(row.get(),"new_autoneg",json_object_new_boolean(autoneg));
    json_object_object_add(row.get(),"new_full",json_object_new_boolean(full));
    json_object_object_add(row.get(),"new_speed",json_object_new_int(speed));
    json_object_object_add(row.get(),"advertising",json_object_new_uint64(current.advertising));
    accept(row.get(),plan);
    return row.release();
}

json_object* NetworkTransactions::beginDns(const std::string& iface,const std::vector<std::string>& servers,int seconds,std::uint32_t peer,const NetworkPlanOptions& plan) {
    require(enabled() && dnsEnabled(),"DNS changes are disabled");
    require(!servers.empty() && servers.size()<=3,"Expected one to three DNS server addresses");
    std::string updated;
    for(const auto& server:servers) updated+="nameserver "+canonical(networkAddress(server))+"\n";
    std::unique_lock<std::mutex> lock(mutex_,std::try_to_lock);
    if(!lock) throw NetworkBusy{};
    reap();
    DecisionLock journalLock(path_);
    Json row(json_object_new_object(),json_object_put);
    prepare(row.get(),iface,seconds,peer);
    text(row.get(),"kind","dns");
    auto requested=json_object_new_array();
    json_object_object_add(row.get(),"servers",requested);
    for(const auto& server:servers) json_object_array_add(requested,json_object_new_string(canonical(networkAddress(server)).c_str()));
    if(!manager_.empty() && !vendor_.empty() && resolver_.empty()) {
        json_object_object_add(row.get(),"native_dns",json_object_new_boolean(true));
        accept(row.get(),plan);
        return row.release();
    }
    const auto old=resolverSnapshot(resolver_);
    auto previous=json_object_new_array();
    json_object_object_add(row.get(),"old_servers",previous);
    std::istringstream original(old);
    for(std::string line;std::getline(original,line);) {
        std::istringstream parsed(line);
        std::string key;
        parsed>>key;
        if(key!="nameserver") updated+=line+"\n";
        else {
            std::string address;
            if(parsed>>address) {
                try {
                    const auto normalized=canonical(networkAddress(address));
                    json_object_array_add(previous,json_object_new_string(normalized.c_str()));
                } catch(const std::runtime_error&) { /* never copy resolver comments into a preview */ }
            }
        }
    }
    require(updated!=old && updated.size()<=4096,"Invalid or unchanged DNS settings");
    text(row.get(),"resolver",resolver_);
    text(row.get(),"old_dns",old);
    text(row.get(),"new_dns",updated);
    accept(row.get(),plan);
    return row.release();
}


json_object* NetworkTransactions::beginDhcp(const std::string& iface,int seconds,std::uint32_t peer,
                                            const NetworkPlanOptions& plan) {
    require(dhcpEnabled(),"DHCP requires a managed network backend");
    std::unique_lock<std::mutex> lock(mutex_,std::try_to_lock);
    if(!lock) throw NetworkBusy{};
    reap();
    DecisionLock journalLock(path_);
    Json row(json_object_new_object(),json_object_put);
    prepare(row.get(),iface,seconds,peer);
    const auto address=primaryIPv4(json_object_object_get(row.get(),"network_snapshot"),iface);
    require(!address.empty(),"DHCP requires one restorable static IPv4 address");
    text(row.get(),"kind","dhcp");
    text(row.get(),"old_ipv4",address);
    accept(row.get(),plan);
    return row.release();
}

std::string NetworkTransactions::pendingId() {
    if(!enabled()) return {};
    std::lock_guard<std::mutex> lock(mutex_);
    auto row=journal(path_);
    return pending(row.get())?text(row.get(),"id"):std::string();
}

json_object* NetworkTransactions::status() {
    require(enabled(),"Network changes are disabled");
    std::lock_guard<std::mutex> lock(mutex_);
    reap();
    auto row=journal(path_);
    if(!text(row.get(),"state").empty()) {
        const auto deadline=json_object_get_int64(json_object_object_get(row.get(),"deadline_monotonic_ms"));
        const auto remaining=text(row.get(),"state")=="AWAIT_CONFIRM"?
            remainingNetworkLease(deadline,steadyMillis(Clock::now()),number(row.get(),"seconds")):0;
        json_object_object_del(row.get(),"deadline_monotonic_ms");
        json_object_object_add(row.get(),"remaining_ms",json_object_new_int64(remaining));
    }
    return row.release();
}

json_object* NetworkTransactions::decide(const std::string& id,bool commit) {
    require(enabled(),"Network changes are disabled");
    std::lock_guard<std::mutex> lock(mutex_);
    DecisionLock journalLock(path_);
    auto row=journal(path_);
    const auto state=text(row.get(),"state");
    const bool late=commit && state=="ROLLBACK_INTENT" && text(row.get(),"reason")=="timeout";
    require(!id.empty() && text(row.get(),"id")==id && (state=="AWAIT_CONFIRM" || late),
            "Network transaction is not awaiting confirmation");
    text(row.get(),"state",commit?"COMMITTED":"ROLLBACK_INTENT");
    TransactionStore(path_).transition(row.get());
    json_object_object_del(row.get(),"deadline_monotonic_ms");
    return row.release();
}

int runNetworkGuard(const std::string& path,int parentPipe,bool recover,const std::string& vendor,const std::string& manager) {
    setsid();
    Fd ownership;
    ownership.fd=open((path+".guard").c_str(),O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC,0600);
    if(ownership.fd<0 || flock(ownership.fd,LOCK_EX|LOCK_NB)!=0) return 0;
    auto deadline=Clock::now();
    pollfd parent{parentPipe,POLLIN,0};
    bool parentGone=poll(&parent,1,0)>0 && (parent.revents&(POLLHUP|POLLERR|POLLNVAL));
    bool applied=false;
    auto nextProbe=Clock::now();
    for(;;) {
        {
            Fd decision;
            decision.fd=open((path+".lock").c_str(),O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC,0600);
            require(decision.fd>=0 && flock(decision.fd,LOCK_EX)==0,"Cannot lock network journal");
            auto row=journal(path);
            if(!pending(row.get())) return 0;
            const auto state=text(row.get(),"state");
            if(recover || parentGone || (!applied && state!="INTENT") ||
               state=="ROLLBACK_INTENT" || state=="ROLLBACK_STARTED") {
                rollback(path,row.get(),vendor,manager);
                return 0;
            }
            if(applied && (presence(row.get(),"old_running") || presence(row.get(),"old_carrier"))) {
                bool linkLost=false;
                try {
                    const auto iface=text(row.get(),"iface");
                    const auto current=inspect(iface);
                    linkLost=!matches(current,row.get()) || (presence(row.get(),"old_running") && !current.running);
                    if(presence(row.get(),"old_carrier")) {
                        std::string carrier;
                        if(!(std::ifstream("/sys/class/net/"+iface+"/carrier")>>carrier) || carrier!="1") linkLost=true;
                    }
                } catch(const std::runtime_error&) { linkLost=true; }
                if(linkLost) {
                    text(row.get(),"error","Interface carrier was lost");
                    rollback(path,row.get(),vendor,manager);
                    return 0;
                }
            }
            if(applied && Clock::now()>=nextProbe) {
                nextProbe=Clock::now()+std::chrono::seconds(1);
                auto address=json_object_object_get(row.get(),"neighbor");
                const bool routeLost=lostDefault(row.get());
                if(routeLost || (address && !reachable(number(row.get(),"index"),htonl(json_object_get_uint64(address))))) {
                    text(row.get(),"error",routeLost?"Default route lost":"Host neighbor lost");
                    rollback(path,row.get(),vendor,manager);
                    return 0;
                }
            }
            if(applied && Clock::now()>=deadline) {
                // Release the decision lock for one poll interval. A matching late
                // confirmation can win until the irreversible rollback starts.
                text(row.get(),"reason","timeout");
                text(row.get(),"state","ROLLBACK_INTENT");
                TransactionStore(path).transition(row.get());
            } else if(!applied) {
                try {
                    const auto seconds=number(row.get(),"seconds");
                    NetworkWindow{}.validate(seconds);
                    applyWanted(row.get(),false,vendor,manager);
                    // Start a single monotonic lease after verified apply. Status
                    // reflects this same deadline, not the host's wall clock.
                    deadline=Clock::now()+std::chrono::seconds(seconds);
                    json_object_object_add(row.get(),"deadline_monotonic_ms",
                                           json_object_new_int64(steadyMillis(deadline)));
                    text(row.get(),"state","AWAIT_CONFIRM");
                    TransactionStore(path).transition(row.get());
                    applied=true;
                } catch(const std::exception& error) {
                    text(row.get(),"error",error.what());
                    rollback(path,row.get(),vendor,manager);
                    return 0;
                }
            }
        }
        if(poll(&parent,1,200)>0 && (parent.revents&(POLLHUP|POLLERR|POLLNVAL)))
            parentGone=true;
    }
}
