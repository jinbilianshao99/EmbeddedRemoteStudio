#include "discovery.hpp"
#include "control_json.hpp"
#include <time.h>

#include <json-c/json.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <unistd.h>
#include <openssl/evp.h>
#include <array>
#include <memory>
#include <stdexcept>

namespace {
void require(bool ok,const char* reason) {
    if(!ok) throw std::runtime_error(reason);
}
std::string fingerprint(SSL_CTX* context) {
    auto cert=SSL_CTX_get0_certificate(context);
    require(cert!=nullptr,"Cannot identify discovery TLS certificate");
    auto key=X509_get0_pubkey(cert);
    require(key!=nullptr,"Cannot read discovery public key");
    const auto length=i2d_PUBKEY(key,nullptr);
    require(length>0 && length<=16384,"Invalid discovery public key");
    std::vector<unsigned char> bytes(length);
    auto output=bytes.data();
    require(i2d_PUBKEY(key,&output)==length,"Cannot serialize discovery public key");
    unsigned char digest[32];
    unsigned size=0;
    require(EVP_Digest(bytes.data(),bytes.size(),digest,&size,EVP_sha256(),nullptr)==1 && size==sizeof(digest),
        "Cannot hash discovery public key");
    std::string hex;
    const char chars[]="0123456789abcdef";
    for(auto byte:digest) { hex+=chars[byte>>4]; hex+=chars[byte&15]; }
    return hex;
}
}

Discovery::Discovery(const AgentConfig& config) {
    if(!config.discoveryPort) return;
    advertisement_.address=config.address;
    advertisement_.control=config.controlPort;
    advertisement_.data=config.single?0:config.dataPort;
    advertisement_.identity=config.deviceId;
    advertisement_.networkManager=!config.networkJournal.empty();
    advertisement_.processManager=!config.programs.empty();
    char hostname[256]{};
    if(gethostname(hostname,sizeof(hostname)-1)==0) advertisement_.name=hostname;
    advertisement_.fingerprint=fingerprint(config.tls.get());
    in_addr local{};
    require(inet_pton(AF_INET,advertisement_.address.c_str(),&local)==1,"Invalid discovery management address");
    local_=local.s_addr;
    ifaddrs* raw=nullptr;
    require(getifaddrs(&raw)==0,"Cannot list discovery interfaces");
    std::unique_ptr<ifaddrs,decltype(&freeifaddrs)> interfaces(raw,freeifaddrs);
    for(auto item=raw;item;item=item->ifa_next) {
        if(item->ifa_addr && item->ifa_addr->sa_family==AF_INET &&
           reinterpret_cast<sockaddr_in*>(item->ifa_addr)->sin_addr.s_addr==local_) {
            interface_=if_nametoindex(item->ifa_name);
            advertisement_.interfaceName=item->ifa_name;
            break;
        }
    }
    require(interface_!=0,"Discovery management interface is unavailable");
    fd_=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    require(fd_>=0,"Cannot open discovery socket");
    int enabled=1;
    sockaddr_in socketAddress{};
    socketAddress.sin_family=AF_INET;
    socketAddress.sin_port=htons(config.discoveryPort);
    if(setsockopt(fd_,IPPROTO_IP,IP_PKTINFO,&enabled,sizeof(enabled))!=0 ||
       bind(fd_,reinterpret_cast<sockaddr*>(&socketAddress),sizeof(socketAddress))!=0) {
        close(fd_);
        fd_=-1;
        throw std::runtime_error("Cannot listen for discovery");
    }
}
Discovery::~Discovery() { if(fd_>=0) close(fd_); }

void Discovery::receive() {
    sockaddr_in peer{};
    std::array<char,512> incoming;
    alignas(cmsghdr) std::array<char,CMSG_SPACE(sizeof(in_pktinfo))> metadata;
    iovec input{incoming.data(),incoming.size()};
    msghdr packet{};
    packet.msg_name=&peer;
    packet.msg_namelen=sizeof(peer);
    packet.msg_iov=&input;
    packet.msg_iovlen=1;
    packet.msg_control=metadata.data();
    packet.msg_controllen=metadata.size();
    auto bytes=recvmsg(fd_,&packet,0);
    if(bytes<=0 || bytes>=ssize_t(incoming.size()) || (packet.msg_flags&(MSG_TRUNC|MSG_CTRUNC))) return;
    bool onInterface=false;
    for(auto ancillary=CMSG_FIRSTHDR(&packet);ancillary;ancillary=CMSG_NXTHDR(&packet,ancillary)) {
        if(ancillary->cmsg_level!=IPPROTO_IP || ancillary->cmsg_type!=IP_PKTINFO ||
           ancillary->cmsg_len<CMSG_LEN(sizeof(in_pktinfo))) continue;
        auto details=reinterpret_cast<in_pktinfo*>(CMSG_DATA(ancillary));
        onInterface=details->ipi_ifindex==int(interface_);
    }
    if(!onInterface) return;

    const auto now=Clock::now();
    if(now-currentWindow_>=std::chrono::seconds(1)) {
        responses_=0;
        currentWindow_=now;
        for(auto item=sources_.begin();item!=sources_.end();) {
            if(now-item->second>=std::chrono::seconds(1)) item=sources_.erase(item);
            else ++item;
        }
    }
    const auto source=peer.sin_addr.s_addr;
    const auto previous=sources_.find(source);
    if(responses_>=30 || (previous!=sources_.end() && now-previous->second<std::chrono::seconds(1))) return;
    timespec uptime{};
    if(clock_gettime(CLOCK_BOOTTIME,&uptime)!=0) return;
    const auto text=advertisement_.reply(incoming.data(),static_cast<std::size_t>(bytes),uptime.tv_sec);
    if(text.empty()) return;
    sources_[source]=now;
    ++responses_;
    packet.msg_flags=0;
    packet.msg_controllen=metadata.size();
    iovec response{const_cast<char*>(text.data()),text.size()};
    packet.msg_iov=&response;
    auto ancillary=CMSG_FIRSTHDR(&packet);
    ancillary->cmsg_len=CMSG_LEN(sizeof(in_pktinfo));
    ancillary->cmsg_level=IPPROTO_IP;
    ancillary->cmsg_type=IP_PKTINFO;
    auto details=reinterpret_cast<in_pktinfo*>(CMSG_DATA(ancillary));
    *details=in_pktinfo{};
    details->ipi_ifindex=interface_;
    details->ipi_spec_dst.s_addr=local_;
    sendmsg(fd_,&packet,MSG_NOSIGNAL);
}

std::string DiscoveryAdvertisement::reply(const char* input,std::size_t length,std::uint64_t uptime) const {
    auto request=studio::parseObject(input,length,511);
    if(!request) return {};
    auto version=json_object_object_get(request.get(),"studio_discover");
    auto minimum=json_object_object_get(request.get(),"proto_min");
    auto maximum=json_object_object_get(request.get(),"proto_max");
    if(!json_object_is_type(version,json_type_int) || json_object_get_int64(version)!=1 ||
       !json_object_is_type(minimum,json_type_int) || json_object_get_int64(minimum)<1 ||
       json_object_get_int64(minimum)>studio::version || !json_object_is_type(maximum,json_type_int) ||
       json_object_get_int64(maximum)<studio::version) return {};
    auto nonce=json_object_object_get(request.get(),"nonce");
    if(!json_object_is_type(nonce,json_type_string) || json_object_get_string_len(nonce)>64 ||
       json_object_get_string_len(nonce)<8) return {};
    studio::JsonPacket result(json_object_new_object(),json_object_put);
    json_object_object_add(result.get(),"studio_announce",json_object_new_int(1));
    json_object_object_add(result.get(),"nonce",json_object_get(nonce));
    json_object_object_add(result.get(),"proto",json_object_new_int(studio::version));
    json_object_object_add(result.get(),"device_id",json_object_new_string(identity.c_str()));
    json_object_object_add(result.get(),"hostname",json_object_new_string(name.c_str()));
    json_object_object_add(result.get(),"agent_version",json_object_new_string("2.0.0"));
    // Preserve the original field, reporting only the configured management endpoint.
    json_object_object_add(result.get(),"address",json_object_new_string(address.c_str()));
    auto addresses=json_object_new_array();
    auto endpoint=json_object_new_object();
    json_object_object_add(endpoint,"iface",json_object_new_string(interfaceName.c_str()));
    json_object_object_add(endpoint,"family",json_object_new_string("ipv4"));
    json_object_object_add(endpoint,"addr",json_object_new_string(address.c_str()));
    json_object_array_add(addresses,endpoint);
    json_object_object_add(result.get(),"addresses",addresses);
    auto capabilities=json_object_new_object();
    json_object_object_add(capabilities,"network_manager",json_object_new_boolean(networkManager));
    json_object_object_add(capabilities,"process_manager",json_object_new_boolean(processManager));
    json_object_object_add(result.get(),"capabilities",capabilities);
    json_object_object_add(result.get(),"uptime_s",json_object_new_uint64(uptime));
    if(needsAttention) json_object_object_add(result.get(),"needs_attention",json_object_new_boolean(true));
    json_object_object_add(result.get(),"control_port",json_object_new_int(control));
    json_object_object_add(result.get(),"data_port",json_object_new_int(data));
    json_object_object_add(result.get(),"tls_fingerprint_sha256",json_object_new_string(fingerprint.c_str()));
    const std::string text=json_object_to_json_string_ext(result.get(),JSON_C_TO_STRING_PLAIN);
    return text.size()<=1400?text:std::string{};
}
