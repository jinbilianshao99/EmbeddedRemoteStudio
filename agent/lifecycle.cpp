#include "lifecycle.hpp"
#include <openssl/sha.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <limits.h>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <system_error>
#include <cerrno>

namespace {
struct Endpoint {
    sockaddr_un addr{};
    socklen_t length=offsetof(sockaddr_un,sun_path)+1+SHA256_DIGEST_LENGTH;
    explicit Endpoint(const char* path) {
        char resolved[PATH_MAX];
        if(!realpath(path,resolved)) throw std::runtime_error("Cannot resolve configuration path");
        addr.sun_family=AF_UNIX;
        auto name="device-agent/"+std::to_string(geteuid())+"/"+resolved;
        SHA256(reinterpret_cast<const unsigned char*>(name.data()),name.size(),
               reinterpret_cast<unsigned char*>(addr.sun_path+1));
    }
    sockaddr* address() { return reinterpret_cast<sockaddr*>(&addr); }
};
struct Socket {
    int fd;
    explicit Socket(int value):fd(value) {}
    ~Socket() { if(fd>=0) close(fd); }
};
}

Lifecycle::Lifecycle(const char* path):path_(path) {
    Endpoint endpoint(path);
    Socket local(socket(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0));
    const int yes=1;
    if(local.fd<0)
        throw std::system_error(errno,std::generic_category(),"Cannot create AF_UNIX control socket");
    if(setsockopt(local.fd,SOL_SOCKET,SO_PASSCRED,&yes,sizeof(yes)))
        throw std::system_error(errno,std::generic_category(),"Cannot require credentials on AF_UNIX control socket");
    if(bind(local.fd,endpoint.address(),endpoint.length)) {
        const auto err=errno;
        throw std::system_error(err,std::generic_category(),err==EADDRINUSE?
            "Local control socket in use; check for an existing Agent":"Cannot bind AF_UNIX control socket");
    }
    installSignals();
    local_=local.fd;
    local.fd=-1;
}

// Production uses the regular configuration policy. This is a link-time
// hook for restricting the non-installed fixture, not a runtime option.
void Lifecycle::validateStartup(const AgentConfig&) const {}

bool Lifecycle::requested(int fd) {
    if(fd==signals_) return signalRequested();
    if(fd!=local_) return false;
    char action=0;
    iovec buffer{&action,1};
    sockaddr_un client{};
    alignas(cmsghdr) char ancillary[CMSG_SPACE(sizeof(ucred))]{};
    msghdr message{};
    message.msg_name=&client;
    message.msg_namelen=sizeof(client);
    message.msg_iov=&buffer;
    message.msg_iovlen=1;
    message.msg_control=ancillary;
    message.msg_controllen=sizeof(ancillary);
    if(recvmsg(fd,&message,0)!=1 || (message.msg_flags&(MSG_TRUNC|MSG_CTRUNC))) return false;
    const auto header=CMSG_FIRSTHDR(&message);
    if(!header || header->cmsg_level!=SOL_SOCKET || header->cmsg_type!=SCM_CREDENTIALS ||
       header->cmsg_len!=CMSG_LEN(sizeof(ucred))) return false;
    ucred credentials{};
    std::memcpy(&credentials,CMSG_DATA(header),sizeof(credentials));
    if(credentials.uid!=geteuid() || (action!='?' && action!='!')) return false;
    const auto pid=getpid();
    sendto(fd,&pid,sizeof(pid),MSG_NOSIGNAL,reinterpret_cast<sockaddr*>(&client),message.msg_namelen);
    return action=='!';
}

int Lifecycle::command(const char* config,const std::string& operation) {
    Endpoint endpoint(config);
    Socket client(socket(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC,0));
    sockaddr_un automatic{};
    automatic.sun_family=AF_UNIX;
    timeval timeout{2,0};
    if(client.fd<0)
        throw std::system_error(errno,std::generic_category(),"Cannot create AF_UNIX local client socket");
    if(bind(client.fd,reinterpret_cast<sockaddr*>(&automatic),offsetof(sockaddr_un,sun_path)))
        throw std::system_error(errno,std::generic_category(),"Cannot bind AF_UNIX local client socket");
    if(setsockopt(client.fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout)))
        throw std::system_error(errno,std::generic_category(),"Cannot set local client socket timeout");
    if(connect(client.fd,endpoint.address(),endpoint.length)) {
        if(errno!=ECONNREFUSED && errno!=ENOENT) throw std::runtime_error("Cannot contact local Agent");
        std::cout<<"Device Agent not running\n";
        return 3;
    }
    pid_t pid=0;
    const bool stop=operation=="stop";
    if(send(client.fd,stop?"!":"?",1,MSG_NOSIGNAL|MSG_DONTWAIT)!=1 ||
       recv(client.fd,&pid,sizeof(pid),0)!=sizeof(pid))
        throw std::runtime_error("Agent did not acknowledge request");
    std::cout<<"Device Agent "<<pid<<(stop?" stopping\n":" running\n");
    return 0;
}
