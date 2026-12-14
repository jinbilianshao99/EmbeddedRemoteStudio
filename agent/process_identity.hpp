#pragma once

#include <sys/syscall.h>
#include <unistd.h>
#include <poll.h>
#include <cerrno>
#include <cstdint>
#include <fstream>
#include <memory>
#include <sstream>
#include <string>

// A pidfd confirms liveness, never ownership. Bind it only after checking
// the journal's boot identity, leader, and /proc start ticks. No signals here.
namespace process_identity {
inline std::uint64_t born(pid_t pid) {
    if(pid<=1) return 0;
    std::string line;
    if(!std::getline(std::ifstream("/proc/"+std::to_string(pid)+"/stat"),line)) return 0;
    const auto end=line.rfind(')');
    if(end==std::string::npos || end+2>=line.size()) return 0;
    std::istringstream fields(line.substr(end+2));
    std::string value;
    for(unsigned n=3;n<22;++n) {
        if(!(fields>>value) || (n==3 && (value=="Z" || value=="X"))) return 0;
    }
    std::uint64_t start=0;
    fields>>start;
    return start;
}

class Watch {
    int fd_=-1;
public:
    explicit Watch(pid_t pid) {
#ifdef SYS_pidfd_open
        if(pid>1) fd_=static_cast<int>(syscall(SYS_pidfd_open,pid,0));
#else
        (void)pid;
#endif
    }
    ~Watch() { if(fd_>=0) ::close(fd_); }
    Watch(const Watch&)=delete;
    Watch& operator=(const Watch&)=delete;
    bool pidfd() const { return fd_>=0; }
    bool same(pid_t pid,std::uint64_t ticks) const {
        if(pid<=1 || !ticks || born(pid)!=ticks || getpgid(pid)!=pid) return false;
        if(fd_<0) return true;
        pollfd descriptor{fd_,POLLIN,0};
        int ready;
        do { ready=poll(&descriptor,1,0); } while(ready<0 && errno==EINTR);
        return ready==0;
    }
};
}
