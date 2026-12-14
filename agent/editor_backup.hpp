#pragma once

#include "file_policy.hpp"
#include "stage.hpp"
#include <openssl/sha.h>
#include <algorithm>
#include <chrono>
#include <dirent.h>
#include <memory>
#include <sys/stat.h>
#include <vector>

// Called only under the editor write lock (except single-threaded configuration).
namespace editor_backup {
struct Settings {
    std::string parent;
    std::uint64_t quota=128u*1024*1024;
    unsigned keep=5;
    bool enabled=true;
};
inline Settings& settings() {static Settings value;return value;}

struct Handle {
    int fd;
    ~Handle(){if(fd>=0) close(fd);}
};
struct DirCloser {void operator()(DIR* dir) const {closedir(dir);}};

inline int directory(int parent,const std::string& name,bool create) {
    if(create) {
        if(!mkdirat(parent,name.c_str(),0700)) {
            if(fsync(parent)) throw std::runtime_error("Cannot synchronize backup parent");
        } else requireFileIo(errno==EEXIST,"Cannot create backup directory",errno);
    }
    const int fd=openat(parent,name.c_str(),O_RDONLY|O_CLOEXEC|O_DIRECTORY|O_NOFOLLOW);
    struct stat st{};
    if(fd<0 || fstat(fd,&st)!=0 || st.st_uid!=geteuid() || (st.st_mode&077)!=0) {
        if(fd>=0) close(fd);
        throw std::runtime_error("Expected private editor backup directory");
    }
    return fd;
}
inline std::string key(const std::string& path) {
    unsigned char digest[SHA_DIGEST_LENGTH];
    if(!SHA1(reinterpret_cast<const unsigned char*>(path.data()),path.size(),digest))
        throw std::runtime_error("Cannot key editor backup");
    const char digits[]="0123456789abcdef";
    std::string result;
    for(auto byte:digest) {result+=digits[byte>>4];result+=digits[byte&15];}
    return result;
}

struct Previous {
    bool hex;
    std::string group,name;
    std::uint64_t bytes;
    dev_t device;
    ino_t inode;
};
template<typename Fn>
void forEach(int parent,unsigned& count,Fn visit) {
    const int fd=openat(parent,".",O_CLOEXEC|O_RDONLY|O_DIRECTORY);
    if(fd<0) throw std::runtime_error("Cannot open backup inventory");
    std::unique_ptr<DIR,DirCloser> dir(fdopendir(fd));
    if(!dir) {close(fd);throw std::runtime_error("Cannot list backup inventory");}
    for(;;) {
        errno=0;
        auto entry=readdir(dir.get());
        if(!entry) {
            if(errno) throw std::runtime_error("Cannot finish backup inventory");
            return;
        }
        const std::string name=entry->d_name;
        if(name=="." || name=="..") continue;
        if(++count>16384) throw std::runtime_error("Backup inventory limit reached; archive old copies offline");
        visit(name);
    }
}
inline bool backupName(const std::string& name) {
    // 19-digit nanosecond timestamp; 32 random hexadecimal digits; optional byte
    // offset and replacement length for reversible partial edits.
    if(name.size()<56 || name.size()>99 || name.compare(name.size()-4,4,".bak") ||
       name[19]!='-' || name.find_first_not_of("0123456789")!=19 ||
       name.find_first_not_of("0123456789abcdef",20)!=52) return false;
    if(name.size()==56) return true;
    if(name[52]!='-' || name.find_first_not_of("0123456789-",53)!=name.size()-4) return false;
    const auto sep=name.find('-',53);
    return sep!=std::string::npos && sep>53 && sep<name.size()-5 && name.find('-',sep+1)==std::string::npos;
}

// Only prune private, ordinary, single-link files created in the dedicated
// SHA1(path) layout. Refuse to follow renamed or substituted backup entries.
inline void rotate(int root,int hex,const std::string& group,const std::string& newest) {
    std::vector<Previous> copies;
    unsigned count=0;
    std::uint64_t used=0;
    std::size_t perFile=0;
    for(bool binary:{false,true}) {
        const int top=binary?hex:root;
        forEach(top,count,[&](const std::string& id){
            if(id.size()!=40 || id.find_first_not_of("0123456789abcdef")!=std::string::npos) return;
            Handle dir{directory(top,id,false)};
            forEach(dir.fd,count,[&](const std::string& name){
                if(!backupName(name)) return;
                struct stat info{};
                if(fstatat(dir.fd,name.c_str(),&info,AT_SYMLINK_NOFOLLOW)!=0 || !S_ISREG(info.st_mode) ||
                   info.st_nlink!=1 || info.st_uid!=geteuid() || (info.st_mode&077)!=0 || info.st_size<0)
                    throw std::runtime_error("Invalid backup entry");
                const auto size=std::uint64_t(info.st_size);
                if(size>UINT64_MAX-used) throw FileStorageFull("Backup quota overflow");
                used+=size;
                if(id==group) ++perFile;
                if(id!=group || name!=newest)
                    copies.push_back({binary,id,name,size,info.st_dev,info.st_ino});
            });
        });
    }
    std::sort(copies.begin(),copies.end(),[](const Previous& a,const Previous& b){return a.name<b.name;});
    auto drop=[&](Previous& old) {
        Handle dir{directory(old.hex?hex:root,old.group,false)};
        struct stat info{};
        if(fstatat(dir.fd,old.name.c_str(),&info,AT_SYMLINK_NOFOLLOW)!=0 ||
           info.st_dev!=old.device || info.st_ino!=old.inode || !S_ISREG(info.st_mode) ||
           unlinkat(dir.fd,old.name.c_str(),0) || fsync(dir.fd))
            throw std::runtime_error("Cannot rotate private backups");
        if(old.group==group) --perFile;
        used-=old.bytes;
        old.name.clear();
    };
    for(auto& old:copies) if(perFile>settings().keep && old.group==group) drop(old);
    for(auto& old:copies) if(used>settings().quota && !old.name.empty()) drop(old);
    if(used>settings().quota || perFile>settings().keep) throw FileStorageFull("Editor backup quota reached");
}

template<typename Fill>
std::string save(const std::string& path,int sourceDirectory,bool binary,bool region,
                 std::uint64_t offset,std::uint64_t newLength,std::uint64_t bytes,Fill fill) {
    if(!binary && !settings().enabled) return {};
    if(bytes>settings().quota) throw FileStorageFull("Backup exceeds configured quota");
    auto write=[&](int parent,bool legacy){
        ensureFileSpace(parent,bytes+8u*1024*1024);
        StagedPayload output(parent,".ers-backup-");
        fill(output.fd());
        if(fsync(output.fd())!=0) throw std::runtime_error("Cannot synchronize editor backup");
        const auto now=std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        std::string stamp=std::to_string(now);
        if(stamp.size()>19 || now<0) throw std::runtime_error("Invalid system clock for backup");
        stamp.insert(0,19-stamp.size(),'0');
        auto name=legacy?output.name().substr(1):stamp+"-"+output.name().substr(12)+
            (region?"-"+std::to_string(offset)+"-"+std::to_string(newLength):"")+".bak";
        if(!legacy && !backupName(name)) throw std::runtime_error("Cannot construct private backup name");
        if(!output.linkAs(name) || fsync(parent)) throw std::runtime_error("Cannot publish editor backup");
        return name;
    };
    // Compatibility for embedders calling editor.cpp directly without an Agent configuration.
    if(settings().parent.empty()) return write(sourceDirectory,true);
    Handle parent{file_policy::openDirectory(settings().parent)};
    Handle root{directory(parent.fd,"backup",true)},hex{directory(root.fd,"hex",true)};
    const auto group=key(path);
    Handle dir{directory(binary?hex.fd:root.fd,group,true)};
    const auto name=write(dir.fd,false);
    rotate(root.fd,hex.fd,group,name);
    return file_policy::child(settings().parent,"backup/")+(binary?"hex/":"")+group+"/"+name;
}
}
