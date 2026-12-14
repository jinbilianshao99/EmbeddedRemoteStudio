#pragma once

#include <json-c/json.h>
#include <linux/ethtool.h>
#include <linux/genetlink.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <map>
#if defined(__has_include)
# if __has_include(<linux/ethtool_netlink.h>) && __has_include(<linux/version.h>)
#  include <linux/version.h>
// Older UAPI packages only define a subset of these request constants.
// The running kernel still has to answer CTRL_CMD_GETFAMILY and each GET.
#  if LINUX_VERSION_CODE >= KERNEL_VERSION(5,12,0)
#   include <linux/ethtool_netlink.h>
#   define STUDIO_HAVE_ETHTOOL_GENL 1
#  endif
# endif
#endif

namespace networkEth {
using Values=std::map<unsigned,std::uint32_t>;
enum Group { Link, Pause, Eee, Ring, Channels, Coalesce };

// Resolve ethtool by name, never by kernel version. Only GET requests are
// representable here. A missing uAPI header or family falls back to SIOCETHTOOL.
class Family {
    int fd_=-1;
    unsigned family_=0, sequence_=0;
    std::chrono::steady_clock::time_point end_;
#ifdef STUDIO_HAVE_ETHTOOL_GENL
    Values exchange(unsigned type,unsigned command,unsigned reply,unsigned index) {
        if(fd_<0 || std::chrono::steady_clock::now()>=end_) return {};
        struct Packet { nlmsghdr h; genlmsghdr g; unsigned char body[64]; } request{};
        request.h.nlmsg_flags=NLM_F_REQUEST;
        request.h.nlmsg_type=type;
        request.h.nlmsg_seq=++sequence_;
        request.g.version=1;
        request.g.cmd=command;
        const auto append=[](unsigned char* dest,unsigned key,const void* data,unsigned length) {
            nlattr entry{};
            entry.nla_type=key;
            entry.nla_len=NLA_HDRLEN+length;
            std::memcpy(dest,&entry,sizeof(entry));
            std::memcpy(dest+NLA_HDRLEN,data,length);
            return NLA_ALIGN(entry.nla_len);
        };
        if(type==GENL_ID_CTRL) {
            const char name[]="ethtool";
            request.h.nlmsg_len=NLMSG_LENGTH(GENL_HDRLEN+append(request.body,CTRL_ATTR_FAMILY_NAME,name,sizeof(name)));
        } else {
            unsigned char nested[32]{};
            const unsigned flags=ETHTOOL_FLAG_COMPACT_BITSETS;
            auto len=append(nested,ETHTOOL_A_HEADER_DEV_INDEX,&index,sizeof(index));
            len+=append(nested+len,ETHTOOL_A_HEADER_FLAGS,&flags,sizeof(flags));
            request.h.nlmsg_len=NLMSG_LENGTH(GENL_HDRLEN+append(request.body,1|NLA_F_NESTED,nested,len));
        }
        sockaddr_nl kernel{};
        kernel.nl_family=AF_NETLINK;
        if(sendto(fd_,&request,request.h.nlmsg_len,0,reinterpret_cast<sockaddr*>(&kernel),sizeof(kernel))<0) return {};
        alignas(nlmsghdr) unsigned char response[8192];
        socklen_t length=sizeof(kernel);
        const auto n=recvfrom(fd_,response,sizeof(response),MSG_TRUNC,reinterpret_cast<sockaddr*>(&kernel),&length);
        if(n<static_cast<ssize_t>(NLMSG_LENGTH(GENL_HDRLEN)) || std::size_t(n)>sizeof(response) || kernel.nl_pid) return {};
        const auto header=reinterpret_cast<const nlmsghdr*>(response);
        if(!NLMSG_OK(header,n) || header->nlmsg_seq!=sequence_ || header->nlmsg_type!=type ||
           header->nlmsg_len<NLMSG_LENGTH(GENL_HDRLEN) ||
           static_cast<const genlmsghdr*>(NLMSG_DATA(header))->cmd!=reply) return {};
        return decode(response+NLMSG_LENGTH(GENL_HDRLEN),header->nlmsg_len-NLMSG_LENGTH(GENL_HDRLEN));
    }
#endif
public:
    static Values decode(const unsigned char* data,std::size_t length) {
        Values values;
        while(length) {
            if(length<NLA_HDRLEN) return {};
            nlattr attr{};
            std::memcpy(&attr,data,sizeof(attr));
            const auto space=std::size_t(NLA_ALIGN(attr.nla_len));
            if(attr.nla_len<NLA_HDRLEN || space>length) return {};
            const auto key=attr.nla_type&NLA_TYPE_MASK;
            if(!(attr.nla_type&(NLA_F_NESTED|NLA_F_NET_BYTEORDER))) {
                const auto size=attr.nla_len-NLA_HDRLEN;
                const auto value=data+NLA_HDRLEN;
                if(size==1) values[key]=*value;
                if(size==2) { std::uint16_t v; std::memcpy(&v,value,2); values[key]=v; }
                if(size==4) { std::uint32_t v; std::memcpy(&v,value,4); values[key]=v; }
            }
            data+=space;
            length-=space;
        }
        return values;
    }
    Family() {
#ifdef STUDIO_HAVE_ETHTOOL_GENL
        end_=std::chrono::steady_clock::now()+std::chrono::milliseconds(200);
        fd_=socket(AF_NETLINK,SOCK_RAW|SOCK_CLOEXEC,NETLINK_GENERIC);
        timeval timeout{0,40000};
        if(fd_>=0 && !setsockopt(fd_,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))) {
            const auto fields=exchange(GENL_ID_CTRL,CTRL_CMD_GETFAMILY,CTRL_CMD_NEWFAMILY,0);
            const auto id=fields.find(CTRL_ATTR_FAMILY_ID);
            if(id!=fields.end() && id->second>GENL_ID_CTRL && id->second<=65535) family_=id->second;
        }
#endif
    }
    Family(const Family&)=delete;
    Family& operator=(const Family&)=delete;
    ~Family() { if(fd_>=0) close(fd_); }
    Values query(Group group,unsigned index) {
#ifdef STUDIO_HAVE_ETHTOOL_GENL
        if(!index || !family_) return {};
        static const unsigned request[]={ETHTOOL_MSG_LINKMODES_GET,ETHTOOL_MSG_PAUSE_GET,ETHTOOL_MSG_EEE_GET,
            ETHTOOL_MSG_RINGS_GET,ETHTOOL_MSG_CHANNELS_GET,ETHTOOL_MSG_COALESCE_GET};
        static const unsigned response[]={ETHTOOL_MSG_LINKMODES_GET_REPLY,ETHTOOL_MSG_PAUSE_GET_REPLY,
            ETHTOOL_MSG_EEE_GET_REPLY,ETHTOOL_MSG_RINGS_GET_REPLY,ETHTOOL_MSG_CHANNELS_GET_REPLY,ETHTOOL_MSG_COALESCE_GET_REPLY};
        return exchange(family_,request[group],response[group],index);
#else
        (void)group; (void)index;
        return {};
#endif
    }
};

// Field positions follow the stable get-reply uAPI (0 unspecified, 1 header).
// Only actual reported fields are shown; absence is not a numeric zero.
inline void put(json_object* row,const char* key,unsigned value) {
    json_object_object_add(row,key,json_object_new_uint64(value));
}
template<class ReadNetlink,class ReadIoctl>
json_object* advanced(ReadNetlink netlink,ReadIoctl request) {
    auto root=json_object_new_object();
    const auto group=[&](Group groupId,const char* name,std::initializer_list<const char*> names) {
        auto entry=json_object_new_object();
        json_object_object_add(root,name,entry);
        const auto values=netlink(groupId);
        bool any=false;
        unsigned key=2;
        for(auto field:names) {
            auto v=values.find(key++);
            if(field && v!=values.end()) {put(entry,field,v->second); any=true;}
        }
        if(any) {
            json_object_object_add(entry,"available",json_object_new_boolean(true));
            json_object_object_add(entry,"source",json_object_new_string("netlink"));
            return static_cast<json_object*>(nullptr);
        }
        return entry;
    };
    const auto read=[&](json_object* entry,void* body) {
        const int error=request(body);
        json_object_object_add(entry,"available",json_object_new_boolean(error==0));
        if(!error) json_object_object_add(entry,"source",json_object_new_string("ioctl"));
        else json_object_object_add(entry,"reason",json_object_new_string(
            error==EPERM || error==EACCES?"permission denied":error==ENODEV?"interface unavailable":
            error==EOPNOTSUPP || error==ENOTTY || error==ENOSYS?"not supported by driver":"query unavailable"));
        return error==0;
    };
    if(auto item=group(Pause,"pause",{"autoneg","rx_pause","tx_pause"})) {
        ethtool_pauseparam data{};
        data.cmd=ETHTOOL_GPAUSEPARAM;
        if(read(item,&data)) {
            put(item,"autoneg",data.autoneg); put(item,"rx_pause",data.rx_pause); put(item,"tx_pause",data.tx_pause);
        }
    }
    if(auto item=group(Eee,"eee",{nullptr,nullptr,"active","enabled","tx_lpi_enabled","tx_lpi_timer"})) {
        ethtool_eee data{};
        data.cmd=ETHTOOL_GEEE;
        if(read(item,&data)) {
            put(item,"active",data.eee_active); put(item,"enabled",data.eee_enabled);
            put(item,"tx_lpi_enabled",data.tx_lpi_enabled); put(item,"tx_lpi_timer",data.tx_lpi_timer);
            put(item,"supported",data.supported); put(item,"advertised",data.advertised); put(item,"lp_advertised",data.lp_advertised);
        }
    }
    if(auto item=group(Ring,"ring",{"rx_max_pending","rx_mini_max_pending","rx_jumbo_max_pending","tx_max_pending",
                                     "rx_pending","rx_mini_pending","rx_jumbo_pending","tx_pending","rx_buf_len"})) {
        ethtool_ringparam data{};
        data.cmd=ETHTOOL_GRINGPARAM;
        if(read(item,&data)) {
            put(item,"rx_max_pending",data.rx_max_pending); put(item,"tx_max_pending",data.tx_max_pending);
            put(item,"rx_pending",data.rx_pending); put(item,"tx_pending",data.tx_pending);
            put(item,"rx_mini_max_pending",data.rx_mini_max_pending); put(item,"rx_jumbo_max_pending",data.rx_jumbo_max_pending);
            put(item,"rx_mini_pending",data.rx_mini_pending); put(item,"rx_jumbo_pending",data.rx_jumbo_pending);
        }
    }
    if(auto item=group(Channels,"channels",{"max_rx","max_tx","max_other","max_combined","rx_count","tx_count",
                                            "other_count","combined_count"})) {
        ethtool_channels data{};
        data.cmd=ETHTOOL_GCHANNELS;
        if(read(item,&data)) {
            put(item,"max_rx",data.max_rx); put(item,"max_tx",data.max_tx);
            put(item,"max_other",data.max_other); put(item,"max_combined",data.max_combined);
            put(item,"rx_count",data.rx_count); put(item,"tx_count",data.tx_count);
            put(item,"other_count",data.other_count); put(item,"combined_count",data.combined_count);
        }
    }
    if(auto item=group(Coalesce,"coalesce",{"rx_coalesce_usecs","rx_max_coalesced_frames","rx_coalesce_usecs_irq",
        "rx_max_coalesced_frames_irq","tx_coalesce_usecs","tx_max_coalesced_frames","tx_coalesce_usecs_irq",
        "tx_max_coalesced_frames_irq","stats_block_coalesce_usecs","use_adaptive_rx_coalesce","use_adaptive_tx_coalesce",
        "pkt_rate_low","rx_coalesce_usecs_low","rx_max_coalesced_frames_low","tx_coalesce_usecs_low","tx_max_coalesced_frames_low",
        "pkt_rate_high","rx_coalesce_usecs_high","rx_max_coalesced_frames_high","tx_coalesce_usecs_high","tx_max_coalesced_frames_high",
        "rate_sample_interval"})) {
        ethtool_coalesce data{};
        data.cmd=ETHTOOL_GCOALESCE;
        if(read(item,&data)) {
#define STUDIO_REPORT_COALESCE(field) put(item,#field,data.field)
            STUDIO_REPORT_COALESCE(rx_coalesce_usecs); STUDIO_REPORT_COALESCE(rx_max_coalesced_frames);
            STUDIO_REPORT_COALESCE(rx_coalesce_usecs_irq); STUDIO_REPORT_COALESCE(rx_max_coalesced_frames_irq);
            STUDIO_REPORT_COALESCE(tx_coalesce_usecs); STUDIO_REPORT_COALESCE(tx_max_coalesced_frames);
            STUDIO_REPORT_COALESCE(tx_coalesce_usecs_irq); STUDIO_REPORT_COALESCE(tx_max_coalesced_frames_irq);
            STUDIO_REPORT_COALESCE(stats_block_coalesce_usecs); STUDIO_REPORT_COALESCE(use_adaptive_rx_coalesce);
            STUDIO_REPORT_COALESCE(use_adaptive_tx_coalesce); STUDIO_REPORT_COALESCE(pkt_rate_low);
            STUDIO_REPORT_COALESCE(rx_coalesce_usecs_low); STUDIO_REPORT_COALESCE(rx_max_coalesced_frames_low);
            STUDIO_REPORT_COALESCE(tx_coalesce_usecs_low); STUDIO_REPORT_COALESCE(tx_max_coalesced_frames_low);
            STUDIO_REPORT_COALESCE(pkt_rate_high); STUDIO_REPORT_COALESCE(rx_coalesce_usecs_high);
            STUDIO_REPORT_COALESCE(rx_max_coalesced_frames_high); STUDIO_REPORT_COALESCE(tx_coalesce_usecs_high);
            STUDIO_REPORT_COALESCE(tx_max_coalesced_frames_high); STUDIO_REPORT_COALESCE(rate_sample_interval);
#undef STUDIO_REPORT_COALESCE
        }
    }
    return root;
}
}
