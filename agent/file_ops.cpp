#include "file_policy.hpp"
#include "file_ops.hpp"
#include "editor.hpp"

#include <linux/fs.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <fcntl.h>
#include <unistd.h>
#include <cerrno>
#include <stdexcept>
#include <system_error>

namespace {
void checked(bool ok) {
    if(!ok) throw std::system_error(errno,std::generic_category());
}

struct Descriptor {
    int fd;
    ~Descriptor() { if(fd>=0) close(fd); }
};

struct Target {
    std::string name;
    Descriptor parent;
    explicit Target(const std::string& path) : name(validName(path)),
        parent{file_policy::openParent(path,true)} {
        checked(parent.fd>=0);
    }
    static std::string validName(const std::string& path) {
        if(path.empty() || path.front()!='/' || path.find('\0')!=std::string::npos)
            throw std::runtime_error("Expected an absolute Linux path");
        auto name=path.substr(path.rfind('/')+1);
        if(name.empty() || name=="." || name=="..") throw std::runtime_error("Invalid file entry name");
        return name;
    }
    void sync() const { checked(fsync(parent.fd)==0); }
};
}

void createDirectory(const std::string& path) {
    Target target(path);
    checked(mkdirat(target.parent.fd,target.name.c_str(),0755)==0);
    target.sync();
}
void createFile(const std::string& path) {
    Target target(path);
    Descriptor created{openat(target.parent.fd,target.name.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600)};
    checked(created.fd>=0 && fsync(created.fd)==0);
    target.sync();
}
void removeEntry(const std::string& path) {
    Target target(path);
    struct stat info{};
    checked(fstatat(target.parent.fd,target.name.c_str(),&info,AT_SYMLINK_NOFOLLOW)==0);
    checked(unlinkat(target.parent.fd,target.name.c_str(),S_ISDIR(info.st_mode)?AT_REMOVEDIR:0)==0);
    target.sync();
}
void renameEntry(const std::string& path,const std::string& destination) {
#if defined(SYS_renameat2) && defined(RENAME_NOREPLACE)
    Target source(path), target(destination);
    if(syscall(SYS_renameat2,source.parent.fd,source.name.c_str(),target.parent.fd,
               target.name.c_str(),RENAME_NOREPLACE)!=0) {
        if(errno!=EXDEV) checked(false);
        copyFileAtomic(path,destination,true);
        return;
    }
    target.sync();
    source.sync();
#else
    (void)path;
    (void)destination;
    throw std::runtime_error("Safe no-overwrite rename is unavailable");
#endif
}
namespace {
template<typename Modify>
void changeAttributes(const std::string& path,Modify modify) {
    Target target(path);
    Descriptor metadata{openat(target.parent.fd,target.name.c_str(),O_PATH|O_NOFOLLOW|O_CLOEXEC)};
    struct stat info{};
    checked(metadata.fd>=0 && fstat(metadata.fd,&info)==0);
    if(!S_ISREG(info.st_mode) && !S_ISDIR(info.st_mode))
        throw std::runtime_error("Attribute changes require a regular file or directory");
    Descriptor file{open(("/proc/self/fd/"+std::to_string(metadata.fd)).c_str(),O_RDONLY|O_NONBLOCK|O_CLOEXEC)};
    checked(file.fd>=0 && modify(file.fd)==0 && fsync(file.fd)==0);
}
}

void changeMode(const std::string& path,unsigned mode) {
    if(mode>0777) throw std::runtime_error("Expected permission bits from 000 to 777");
    changeAttributes(path,[&](int fd){return fchmod(fd,mode);});
}
void changeOwner(const std::string& path,unsigned uid,unsigned gid) {
    if(geteuid()!=0) throw std::system_error(EPERM,std::generic_category());
    if(uid==static_cast<uid_t>(-1) || gid==static_cast<gid_t>(-1))
        throw std::runtime_error("Invalid numeric owner or group");
    changeAttributes(path,[&](int fd){return fchown(fd,uid,gid);});
}

void changeTimes(const std::string& path,std::uint64_t mtimeMs,bool setAccess,std::uint64_t atimeMs) {
    auto split=[](std::uint64_t ms) {
        const auto seconds=static_cast<time_t>(ms/1000);
        if(seconds<0 || static_cast<std::uint64_t>(seconds)!=ms/1000)
            throw std::runtime_error("Timestamp outside system time range");
        return timespec{seconds,static_cast<long>((ms%1000)*1000000)};
    };
    const timespec times[]={setAccess?split(atimeMs):timespec{0,UTIME_OMIT},split(mtimeMs)};
    changeAttributes(path,[&](int fd){return futimens(fd,times);});
}
