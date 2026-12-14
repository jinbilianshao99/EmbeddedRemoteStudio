#pragma once

#include <fcntl.h>
#include <unistd.h>
#include <sys/vfs.h>
#include <linux/magic.h>
#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <memory>
#include <string>
#include <system_error>
#include <vector>

class FilePolicyError : public std::runtime_error {
public:
    FilePolicyError() : std::runtime_error("Path is outside the permitted file service scope") {}
};
class FileLinkRejected : public std::runtime_error {
public:
    FileLinkRejected() : std::runtime_error("File service refuses symbolic links for this operation") {}
};

namespace file_policy {
inline bool within(const std::string& path,const std::string& root) {
    return root=="/" || path==root ||
        (path.size()>root.size() && path[root.size()]=='/' && path.compare(0,root.size(),root)==0);
}

inline std::string normalize(const std::string& path) {
    if(path.empty() || path.front()!='/' || path.find('\0')!=std::string::npos) throw FilePolicyError{};
    std::string result;
    for(std::size_t i=1;i<path.size();) {
        const auto slash=path.find('/',i);
        const auto name=path.substr(i,slash-i);
        if(name=="..") throw FilePolicyError{};
        if(!name.empty() && name!=".") result+="/"+name;
        if(slash==std::string::npos) break;
        i=slash+1;
    }
    return result.empty()?"/":result;
}

struct Policy {
    std::vector<std::string> roots{"/"};
    std::vector<std::string> denied{"/proc/sysrq-trigger","/proc/kcore"};

    bool permits(const std::string& path) const {
        for(const auto& excluded:denied) if(within(path,excluded)) return false;
        for(const auto& root:roots) if(within(path,root)) return true;
        return false;
    }
    void check(const std::string& path,bool mutation=false) const {
        if(!permits(path)) throw FilePolicyError{};
        if(mutation) {
            // A directory move must not relocate an excluded tree or a configured root.
            if(within(path,"/proc") || within(path,"/sys")) throw FilePolicyError{};
            for(const auto& deniedPath:denied) if(within(deniedPath,path)) throw FilePolicyError{};
            for(const auto& root:roots) if(within(root,path)) throw FilePolicyError{};
        }
    }
};

// Configured exactly once on the main thread before any connection is accepted.
inline Policy& policy() {
    static Policy value;
    return value;
}

inline std::string child(const std::string& parent,const std::string& name) {
    return parent=="/"?"/"+name:parent+"/"+name;
}
inline std::string canonical(const std::string& path) {
    std::unique_ptr<char,decltype(&std::free)> resolved(realpath(path.c_str(),nullptr),std::free);
    if(!resolved) throw std::system_error(errno,std::generic_category());
    return resolved.get();
}

inline std::string resolve(const std::string& path,bool follow=true) {
    const auto requested=normalize(path);
    policy().check(requested);
    if(!follow) return requested;
    const auto resolved=canonical(requested);
    policy().check(resolved);
    return resolved;
}

inline bool virtualFs(int fd,bool& sysfs) {
    struct statfs info{};
    if(fstatfs(fd,&info)!=0) throw std::system_error(errno,std::generic_category());
    sysfs=info.f_type==SYSFS_MAGIC;
    return sysfs || info.f_type==PROC_SUPER_MAGIC;
}

// Walk the already-authorized, canonical directory one component at a time.
// The pinned descriptor, not a second path lookup, is used by all *at operations.
inline int openDirectory(const std::string& resolved,int flags=O_RDONLY) {
    struct ScopedDirectory {
        int value;
        ~ScopedDirectory() { if(value>=0) close(value); }
    } holder{-1};
    auto& fd=holder.value;
    const int base=O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC;
    fd=open("/",base|(resolved=="/"?flags:O_PATH));
    if(fd<0) throw std::system_error(errno,std::generic_category());
    for(std::size_t i=1;i<resolved.size();) {
        const auto slash=resolved.find('/',i);
        const auto name=resolved.substr(i,slash-i);
        const int next=openat(fd,name.c_str(),base|(slash==std::string::npos?flags:O_PATH));
        if(next<0) throw std::system_error(errno,std::generic_category());
        close(fd);
        fd=next;
        if(slash==std::string::npos) break;
        i=slash+1;
    }
    const int result=fd;
    fd=-1;
    return result;
}

// Validate the leaf name without dereferencing it: create, remove, move and
// download all have their own no-follow semantics, including absent destinations.
inline int openParent(const std::string& path,bool mutation,int flags=O_RDONLY) {
    const auto slash=path.rfind('/');
    if(slash==std::string::npos || slash+1>=path.size() ||
       path.substr(slash+1)=="." || path.substr(slash+1)=="..") throw FilePolicyError{};
    const auto requested=normalize(path);
    policy().check(requested,mutation);
    const auto parent=canonical(requested.substr(0,requested.rfind('/')+1));
    const auto target=child(parent,path.substr(slash+1));
    policy().check(target,mutation);
    const auto fd=openDirectory(parent,flags);
    if(mutation) {
        try {
            bool sysfs=false;
            if(virtualFs(fd,sysfs)) throw FilePolicyError{};
        } catch(...) { close(fd); throw; }
    }
    return fd;
}

inline int openEntry(const std::string& path,int flags,bool mutation=false) {
    const int parent=openParent(path,mutation,O_PATH);
    const int fd=openat(parent,path.c_str()+path.rfind('/')+1,flags|O_CLOEXEC|O_NOFOLLOW);
    const auto error=errno;
    close(parent);
    if(fd<0) throw std::system_error(error,std::generic_category());
    return fd;
}
}

inline void configureFilePolicy(const std::vector<std::string>& roots,const std::vector<std::string>& denied) {
    if(roots.empty()) throw std::runtime_error("At least one file service root is required");
    file_policy::Policy current;
    current.roots.clear();
    for(const auto& root:roots) current.roots.push_back(file_policy::normalize(root));
    for(const auto& path:denied) current.denied.push_back(file_policy::normalize(path));
    file_policy::policy()=current;
}
