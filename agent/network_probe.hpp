#pragma once
#include "network_policy.hpp"
#include <cerrno>
#include <cstdio>
#include <dirent.h>
#include <fcntl.h>
#include <memory>
#include <sys/stat.h>
#include <unistd.h>

// Conservative file evidence for minimal images where the manager's CLI is
// missing. Missing is distinct from unreadable: the latter blocks mutations.
// Only tests supply an alternate root. Never use a client-provided path here.
inline std::vector<std::string> probeNetworkManagers(const std::string& root={}) {
    const auto exists=[&](const std::string& path) {
        struct stat info{};
        if(stat((root+path).c_str(),&info)==0) return true;
        if(errno!=ENOENT) throw NetworkBackendConflict("Cannot verify manager state: "+path);
        return false;
    };
    std::vector<std::string> found;
    const bool nm=exists("/run/NetworkManager/NetworkManager.pid") ||
                  exists("/run/NetworkManager/devices");
    if(nm) found.emplace_back("NetworkManager");
    bool networkd=exists("/run/systemd/netif/state");
    const auto links=root+"/run/systemd/netif/links";
    if(!networkd && exists("/run/systemd/netif/links")) {
        struct CloseDir { void operator()(DIR* dir) const {closedir(dir);} };
        std::unique_ptr<DIR,CloseDir> directory(opendir(links.c_str()));
        if(!directory) throw NetworkBackendConflict("Cannot inspect systemd-networkd links");
        unsigned count=0;
        while(!networkd) {
            errno=0;
            auto file=readdir(directory.get());
            if(!file) {
                if(errno) throw NetworkBackendConflict("Incomplete systemd-networkd link list");
                break;
            }
            if(file->d_name[0]=='.') continue;
            if(++count>1024) throw NetworkBackendConflict("Too many network manager records");
            const auto path=links+"/"+file->d_name;
            const int fd=open(path.c_str(),O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC);
            struct File { int fd; ~File(){if(fd>=0) close(fd);} } handle{fd};
            struct stat info{};
            if(fd<0 || fstat(fd,&info) || !S_ISREG(info.st_mode) || info.st_size<1 || info.st_size>65536)
                throw NetworkBackendConflict("Cannot verify systemd-networkd link ownership");
            std::string data(static_cast<std::size_t>(info.st_size),'\0');
            std::size_t offset=0;
            while(offset<data.size()) {
                const auto n=read(fd,&data[offset],data.size()-offset);
                if(n<0 && errno==EINTR) continue;
                if(n<=0) throw NetworkBackendConflict("Incomplete network manager record");
                offset+=n;
            }
            // Inspect complete lines, not arbitrary substrings of device names.
            for(std::size_t pos=0;pos<data.size();) {
                const auto end=data.find('\n',pos);
                if(data.compare(pos,13,"NETWORK_FILE=")==0 && pos+13<data.size() &&
                   data[pos+13]!='\n' && data[pos+13]!='\r') { networkd=true; break; }
                if(end==std::string::npos) break;
                pos=end+1;
            }
        }
    }
    if(networkd) found.emplace_back("systemd-networkd");
    if(exists("/run/connman")) found.emplace_back("ConnMan");
    if(!nm && !networkd && exists("/etc/network/interfaces") && exists("/sbin/ifup")) {
        if(access((root+"/sbin/ifup").c_str(),X_OK))
            throw NetworkBackendConflict("Cannot verify ifupdown availability");
        found.emplace_back("ifupdown");
    }
    return found;
}
