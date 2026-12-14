// Test library only, never linked into the Agent. This is a closed catalog of
// one-shot failures, not a general path, syscall or errno injection interface.
#include <dlfcn.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>
#include <unistd.h>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {
bool begins(const char* text,const char* prefix) {
    return std::strncmp(text,prefix,std::strlen(prefix))==0;
}
bool stage(const char* name,const char* prefix,bool directory) {
    if(!begins(name,prefix)) return false;
    name+=std::strlen(prefix);
    return std::strspn(name,"0123456789abcdef")==32 &&
           std::strcmp(name+32,directory?"":"/payload")==0;
}
bool snapshot(const char* name,const char* prefix) {
    if(!begins(name,prefix)) return false;
    const auto tmp=name+std::strlen(prefix);
    return std::strlen(tmp)==6 && !std::strchr(tmp,'/');
}

int selectedError(const char* name,char op,char test) {
    if(stage(name,".ers-edit-",op=='r')) {
        if(test==op && (op=='w' || op=='s' || op=='r')) return EIO;
        if((op=='w' && test=='b') || (op=='s' && test=='g')) return ENOSPC;
    }
    if(stage(name,".ers-upload-",false)) {
        if(op=='w' && test=='u') return EIO;
        if(op=='s' && test=='f') return EIO;
        if(op=='w' && test=='h') return ENOSPC;
        if(op=='s' && test=='e') return ENOSPC;
    }
    const char checkpoint[]="checkpoints/upload-";
    const auto body=begins(name,checkpoint)?name+sizeof(checkpoint)-1:"";
    const auto digits=std::strspn(body,"0123456789");
    if(digits && digits<=9 && body[digits]=='-' && std::strlen(body+digits+1)==64 &&
       std::strspn(body+digits+1,"0123456789abcdef")==64) {
        if(op=='w' && test=='c') return EIO;
        if(op=='d' && test=='d') return EIO;
        if(op=='w' && test=='n') return ENOSPC;
        if(op=='d' && test=='v') return ENOSPC;
    }
    if(!std::strcmp(name,"checkpoints") && op=='s') {
        if(test=='a') return ENOSPC;
        if(test=='o') return EIO;
    }
    if(test=='5' && op=='s' && snapshot(name,"journal.")) return EIO;
    const char dir[]="journal.d/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/";
    if(begins(name,dir)) {
        const auto file=name+sizeof(dir)-1;
        if(test=='1' && op=='s' && snapshot(file,"snapshot.json.")) return EIO;
        if(test=='2' && op=='w' && snapshot(file,"intent.json.")) return ENOSPC;
        if(test=='3' && op=='s' && snapshot(file,"rollback_started.json.")) return EIO;
        if(test=='4' && op=='s' && snapshot(file,"committed.json.")) return EIO;
        if(test=='6' && op=='s' && snapshot(file,"rollback_done.json.")) return ENOSPC;
    }
    return 0;
}

int fileError(int fd,char operation) {
    const auto root=std::getenv("STUDIO_TEST_FILE_FAULT_ROOT");
    if(!root || root[0]!='/') return 0;
    const auto length=std::strlen(root);
    const char suffix[]="/file-faults";
    if(length<sizeof(suffix) || std::strcmp(root+length-(sizeof(suffix)-1),suffix)) return 0;
    char descriptor[64], path[PATH_MAX];
    std::snprintf(descriptor,sizeof(descriptor),"/proc/self/fd/%d",fd);
    const auto bytes=readlink(descriptor,path,sizeof(path)-1);
    if(bytes<=0 || static_cast<std::size_t>(bytes)<=length) return 0;
    path[bytes]='\0';
    if(std::strncmp(path,root,length)!=0 || path[length]!='/') return 0;
    struct stat info{};
    if(lstat(root,&info) || !S_ISDIR(info.st_mode) || info.st_uid!=geteuid() || (info.st_mode&077)) return 0;
    char marker[PATH_MAX];
    const auto size=std::snprintf(marker,sizeof(marker),"%s/inject",root);
    if(size<0 || static_cast<std::size_t>(size)>=sizeof(marker)) return 0;
    const auto control=open(marker,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    if(control<0) return 0;
    char selected=0;
    const bool valid=!fstat(control,&info) && S_ISREG(info.st_mode) && info.st_nlink==1 &&
        info.st_uid==geteuid() && info.st_size==1 && read(control,&selected,1)==1;
    close(control);
    const auto failure=valid?selectedError(path+length+1,operation,selected):0;
    return failure && !unlink(marker)?failure:0;
}

bool failOnce(int fd,char operation) {
    const auto original=errno;
    const auto failure=fileError(fd,operation);
    errno=failure?failure:original;
    return failure!=0;
}
}

extern "C" ssize_t write(int fd,const void* data,std::size_t size) {
    static const auto original=reinterpret_cast<decltype(&write)>(dlsym(RTLD_NEXT,"write"));
    return failOnce(fd,'w')?-1:original(fd,data,size);
}

extern "C" int fsync(int fd) {
    static const auto original=reinterpret_cast<decltype(&fsync)>(dlsym(RTLD_NEXT,"fsync"));
    return failOnce(fd,'s')?-1:original(fd);
}

extern "C" int fdatasync(int fd) {
    static const auto original=reinterpret_cast<decltype(&fdatasync)>(dlsym(RTLD_NEXT,"fdatasync"));
    return failOnce(fd,'d')?-1:original(fd);
}

extern "C" int renameat(int from,const char* source,int to,const char* destination) noexcept {
    static const auto original=reinterpret_cast<decltype(&renameat)>(dlsym(RTLD_NEXT,"renameat"));
    return failOnce(from,'r')?-1:original(from,source,to,destination);
}
