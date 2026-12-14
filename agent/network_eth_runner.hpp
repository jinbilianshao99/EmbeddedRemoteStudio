#pragma once
#include "children.hpp"
#include "network_eth_program.hpp"
#include <grp.h>
#include <poll.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <net/if.h>
#include <algorithm>

namespace networkCli {
using Clock=std::chrono::steady_clock;
struct Capture {
    Handle output,writer;
    bool eof=false;
    bool init() {
        int pair[2];
        if(pipe2(pair,O_CLOEXEC)) return false;
        output.reset(pair[0]); writer.reset(pair[1]);
        return output.fd>2 && writer.fd>2 && !fcntl(output.fd,F_SETFL,O_NONBLOCK);
    }
    bool receive(std::string* text) {
        if(eof) return true;
        char bytes[2048];
        const auto n=read(output.fd,bytes,sizeof(bytes));
        if(n<0) return errno==EAGAIN || errno==EINTR;
        if(!n) eof=true;
        else {
            if(!text || text->size()+std::size_t(n)>maxBytes) return false;
            text->append(bytes,std::size_t(n));
        }
        return true;
    }
};
struct Job {
    pid_t pid=-1;
    bool waited=false;
    ~Job() {
        if(pid<=0) return;
        if(!waited) {
            // A driver blocked in the kernel must not stall the client worker.
            // The Agent's subreaper collects any child not yet waitable here.
            kill(-pid,SIGKILL);
            kill(pid,SIGKILL);
            waitpid(pid,nullptr,WNOHANG);
        }
        forgetChild(pid);
    }
};
inline bool closeUnused(int keep,rlim_t upper) {
#ifdef SYS_close_range
    if((keep==3 || syscall(SYS_close_range,3u,unsigned(keep-1),0u)==0) &&
        syscall(SYS_close_range,unsigned(keep+1),~0u,0u)==0) return true;
#endif
    if(upper>65536) return false;
    for(int fd=3;fd<int(upper);++fd) if(fd!=keep) close(fd);
    return true;
}

// Policy, path and query selection are local. Never route a denied native
// operation through a privileged CLI; the root service drops to 65534:65534.
inline std::string run(int executable,Group group,const std::string& name,Clock::time_point deadline) {
    const auto flag=option(group);
    if(!flag || !validName(name) || executable<3 || Clock::now()>=deadline) return {};
    Capture output,error;
    Handle input(open("/dev/null",O_RDONLY|O_NOFOLLOW|O_CLOEXEC));
    struct rlimit limit{};
    if(input.fd<3 || !output.init() || !error.init() || getrlimit(RLIMIT_NOFILE,&limit)) return {};
    char tool[]="ethtool",locale[]="LC_ALL=C",language[]="LANG=C";
    char* environment[]{locale,language,nullptr};
    char* arguments[]{tool,const_cast<char*>(flag),const_cast<char*>(name.c_str()),nullptr};
    if(!*flag) { arguments[1]=arguments[2]; arguments[2]=nullptr; }
    const auto parent=getpid();
    Job child;
    {
        ChildRegistration registration;
        child.pid=fork();
        if(child.pid==0) {
            if(setpgid(0,0) || prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0) || getuid()!=geteuid() || getgid()!=getegid())
                _exit(126);
            if(geteuid()==0 && (setgroups(0,nullptr) || setgid(65534) || setuid(65534))) _exit(126);
            if(geteuid()==0 || getegid()==0 || prctl(PR_SET_PDEATHSIG,SIGKILL) || getppid()!=parent ||
               dup2(input.fd,0)<0 || dup2(output.writer.fd,1)<0 || dup2(error.writer.fd,2)<0 ||
               !closeUnused(executable,limit.rlim_max)) _exit(126);
            fexecve(executable,arguments,environment);
            _exit(127);
        }
        if(child.pid<0) return {};
        registration.track(child.pid);
    }
    output.writer.reset(); error.writer.reset();
    std::string text;
    while(Clock::now()<deadline) {
        if(!output.receive(&text) || !error.receive(nullptr)) return {};
        if(output.eof && error.eof) {
            int status=0;
            const auto done=waitpid(child.pid,&status,WNOHANG);
            if(done==child.pid) {
                child.waited=true;
                return WIFEXITED(status) && !WEXITSTATUS(status)?text:std::string();
            }
            if(done<0 && errno!=EINTR) {child.waited=errno==ECHILD; return {};}
        }
        pollfd wait[]={{output.eof?-1:output.output.fd,POLLIN,0},{error.eof?-1:error.output.fd,POLLIN,0}};
        if(poll(wait,2,output.eof && error.eof?1:5)<0 && errno!=EINTR) return {};
    }
    return {};
}

struct Budget {
    unsigned requests=0;
    Clock::time_point until;
    Clock::time_point reserve(Clock::time_point now) {
        if(!requests) until=now+std::chrono::milliseconds(300);
        if(requests>=6 || now>=until) return now;
        ++requests;
        return std::min(until,now+std::chrono::milliseconds(100));
    }
};
struct Reader {
    Program program;
    Budget budget;
    Fields query(Group group,const std::string& name,unsigned index) {
        if(program.executable.fd<0 || !index || budget.requests>=6 ||
           !networkLab::exact(program.policy.get(),"iface",name)) return {};
        const auto same=[&] {
            std::string mac;
            return if_nametoindex(name.c_str())==index &&
                (std::ifstream("/sys/class/net/"+name+"/address")>>mac) &&
                matchesPolicy(program.policy.get(),name,mac);
        };
        if(!same()) return {};
        const auto now=Clock::now();
        const auto deadline=budget.reserve(now);
        if(Clock::now()>=deadline) return {};
        const auto output=run(program.executable.fd,group,name,deadline);
        if(output.empty() || Clock::now()>=deadline || !same()) return {};
        return parse(group,name,output);
    }
};
}
