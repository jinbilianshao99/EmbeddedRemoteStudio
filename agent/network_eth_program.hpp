#pragma once
#include "network_lab.hpp"
#include "network_ethtool_cli.hpp"
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <elf.h>
#include <type_traits>

namespace networkCli {
struct Handle {
    int fd;
    explicit Handle(int value=-1):fd(value) {}
    Handle(const Handle&)=delete;
    Handle& operator=(const Handle&)=delete;
    ~Handle() { reset(); }
    void reset(int value=-1) { if(fd>=0) close(fd); fd=value; }
};

inline bool trusted(const struct stat& st,bool directory) {
    if(st.st_uid!=0 || (st.st_mode&0022)) return false;
    if(directory) return S_ISDIR(st.st_mode);
    return S_ISREG(st.st_mode) && !(st.st_mode&(S_ISUID|S_ISGID)) && (st.st_mode&0001) && st.st_size>0;
}
inline bool program(int fd) {
    struct stat st{};
    if(fstat(fd,&st) || !trusted(st,false)) return false;
    using Header=typename std::conditional<sizeof(void*)==8,Elf64_Ehdr,Elf32_Ehdr>::type;
    Header h{};
    const unsigned short one=1;
    if(pread(fd,&h,sizeof(h),0)!=ssize_t(sizeof(h)) || std::memcmp(h.e_ident,ELFMAG,SELFMAG) ||
       h.e_ident[EI_CLASS]!=(sizeof(void*)==8?ELFCLASS64:ELFCLASS32) ||
       h.e_ident[EI_DATA]!=(*reinterpret_cast<const unsigned char*>(&one)?ELFDATA2LSB:ELFDATA2MSB) ||
       h.e_ehsize!=sizeof(h) || !h.e_phnum || (h.e_type!=ET_EXEC && h.e_type!=ET_DYN)) return false;
#if defined(__x86_64__)
    return h.e_machine==EM_X86_64;
#elif defined(__i386__)
    return h.e_machine==EM_386;
#elif defined(__arm__)
    return h.e_machine==EM_ARM;
#elif defined(__aarch64__) && defined(EM_AARCH64)
    return h.e_machine==EM_AARCH64;
#elif defined(__riscv) && defined(EM_RISCV)
    return h.e_machine==EM_RISCV;
#else
    return false;
#endif
}
inline bool eligible(json_object* policy) {
    if(!networkLab::enabled(policy,"ethtool_queries")) return false;
    const auto iface=networkView::string(policy,"iface"),mac=networkView::string(policy,"address");
    return validName(iface) && networkLab::exact(policy,"iface",iface) && networkLab::exact(policy,"address",mac) &&
        mac.size()==14 && !mac.compare(0,2,"1:") && mac!="1:000000000000" &&
        mac.find_first_not_of("0123456789abcdef",2)==std::string::npos && std::string("02468ace").find(mac[3])!=std::string::npos;
}
inline bool matchesPolicy(json_object* policy,const std::string& name,const std::string& mac) {
    if(!eligible(policy) || !networkLab::exact(policy,"iface",name) || mac.size()!=17) return false;
    std::string address="1:";
    for(std::size_t i=0;i<mac.size();++i) {
        if(i%3==2) { if(mac[i]!=':') return false; }
        else address+=mac[i];
    }
    return networkLab::exact(policy,"address",address);
}

// Only fixed, root-owned system directories, with no PATH, symlink, script,
// set-ID binary or client-controlled search root. Pin the final file descriptor.
struct Program {
    Handle executable;
    std::string path;
    networkLab::Json policy{nullptr,json_object_put};
    Program() {
        try { policy=networkLab::policy(); } catch(const std::runtime_error&) { return; }
        if(!eligible(policy.get())) return;
        const int flags=O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK;
        for(auto dir:{"/usr/sbin","/usr/bin","/sbin","/bin"}) {
            Handle base(open("/",flags|O_DIRECTORY));
            struct stat info{};
            if(base.fd<0 || fstat(base.fd,&info) || !trusted(info,true)) continue;
            std::string part(dir+1);
            if(!part.compare(0,4,"usr/")) {
                base.reset(openat(base.fd,"usr",flags|O_DIRECTORY));
                if(base.fd<0 || fstat(base.fd,&info) || !trusted(info,true)) continue;
                part.erase(0,4);
            }
            base.reset(openat(base.fd,part.c_str(),flags|O_DIRECTORY));
            if(base.fd<0 || fstat(base.fd,&info) || !trusted(info,true)) continue;
            executable.reset(openat(base.fd,"ethtool",flags));
            if(executable.fd>2 && program(executable.fd) && !faccessat(base.fd,"ethtool",X_OK,0)) {
                path=std::string(dir)+"/ethtool";
                return;
            }
            executable.reset();
        }
    }
};
}
