#include "stage.hpp"
#include "file_policy.hpp"
#include "resources.hpp"
#include <openssl/rand.h>
#include <openssl/hmac.h>
#include <openssl/crypto.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <limits>
#include <mutex>
#include <stdexcept>
#include <vector>

namespace {
constexpr const char* entry="payload";
constexpr const char* witness=".owner";
constexpr unsigned maxRecords=128;
constexpr std::size_t maxRecordSize=4608;
constexpr std::time_t lifetime=24*60*60;
constexpr int directoryFlags=O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC;
constexpr int createFlags=O_CREAT|O_EXCL|O_WRONLY|O_NOFOLLOW|O_CLOEXEC;
using Tag=std::array<unsigned char,32>;

void check(bool ok) {
    if(!ok) throw std::runtime_error("Cannot verify staging ownership");
}
struct Fd {
    int fd;
    explicit Fd(int value=-1):fd(value) {}
    Fd(const Fd&)=delete;
    Fd& operator=(const Fd&)=delete;
    ~Fd() { if(fd>=0) close(fd); }
};
struct Registry {
    std::mutex mutex;
    Fd root;
    Tag key{};
    std::uint64_t retained=0;
    ~Registry(){ OPENSSL_cleanse(key.data(),key.size()); }
};
Registry registry;

std::string token() {
    unsigned char bytes[16];
    if(RAND_bytes(bytes,sizeof(bytes))!=1) throw std::runtime_error("Cannot generate staging identity");
    const char digits[]="0123456789abcdef";
    std::string result;
    for(auto byte:bytes) { result+=digits[byte>>4]; result+=digits[byte&15]; }
    return result;
}

bool validName(const std::string& name) {
    for(const char* prefix:{".ers-edit-",".ers-copy-",".ers-backup-",".ers-upload-"}) {
        const auto n=std::strlen(prefix);
        if(name.size()==n+32 && name.compare(0,n,prefix)==0 &&
           name.find_first_not_of("0123456789abcdef",n)==std::string::npos) return true;
    }
    return false;
}

Tag mac(const void* key,std::size_t length,const std::string& data) {
    Tag tag{};
    unsigned bytes=0;
    check(HMAC(EVP_sha256(),key,static_cast<int>(length),
               reinterpret_cast<const unsigned char*>(data.data()),data.size(),tag.data(),&bytes) &&
          bytes==tag.size());
    return tag;
}

struct stat info(int fd) {
    struct stat st{};
    check(fd>=0 && fstat(fd,&st)==0);
    return st;
}
bool same(int fd,int parent,const char* name) {
    struct stat current{},original{};
    return fd>=0 && fstat(fd,&original)==0 && fstatat(parent,name,&current,AT_SYMLINK_NOFOLLOW)==0 &&
           original.st_ino==current.st_ino && original.st_dev==current.st_dev;
}
bool privateDir(const struct stat& st) {
    return S_ISDIR(st.st_mode) && st.st_uid==geteuid() && (st.st_mode&07777)==0700;
}
bool privateFile(const struct stat& st) {
    return S_ISREG(st.st_mode) && st.st_nlink==1 && st.st_uid==geteuid() &&
           (st.st_mode&07777)==0600 && st.st_size>=0;
}
bool ownedParent(const struct stat& st) {
    return S_ISDIR(st.st_mode) && st.st_uid==geteuid() && !(st.st_mode&0022);
}
std::string physical(int parent) {
    const auto link="/proc/self/fd/"+std::to_string(parent);
    char bytes[4096];
    const auto n=readlink(link.c_str(),bytes,sizeof(bytes));
    check(n>0 && static_cast<std::size_t>(n)<sizeof(bytes));
    std::string path(bytes,n);
    check(file_policy::normalize(path)==path);
    return path;
}
bool allowed(const std::string& parent,const std::string& name) {
    try {
        file_policy::policy().check(file_policy::child(parent,name),true);
        return true;
    } catch(const FilePolicyError&) { return false; }
}

void writeAll(int fd,const void* data,std::size_t size) {
    const auto bytes=static_cast<const unsigned char*>(data);
    for(std::size_t pos=0;pos<size;) {
        const auto n=write(fd,bytes+pos,size-pos);
        if(n<0 && errno==EINTR) continue;
        requireFileIo(n>0,"Cannot write staging record",errno);
        pos+=n;
    }
    const auto synced=fsync(fd);
    requireFileIo(synced==0,"Cannot synchronize staging record",errno);
}
int openRecord(int parent,const char* name) {
    // Inspect type first: never read a symlink, device or pipe as metadata.
    Fd path(openat(parent,name,O_PATH|O_NOFOLLOW|O_CLOEXEC));
    check(privateFile(info(path.fd)));
    Fd live(open(("/proc/self/fd/"+std::to_string(path.fd)).c_str(),O_RDONLY|O_CLOEXEC));
    check(privateFile(info(live.fd)) && same(live.fd,parent,name));
    const int fd=live.fd;
    live.fd=-1;
    return fd;
}
std::string readSmall(int fd) {
    const auto st=info(fd);
    check(privateFile(st) && st.st_size>0 && std::uint64_t(st.st_size)<=maxRecordSize);
    std::string value(static_cast<std::size_t>(st.st_size),'\0');
    for(std::size_t pos=0;pos<value.size();) {
        const auto n=pread(fd,&value[pos],value.size()-pos,pos);
        if(n<0 && errno==EINTR) continue;
        check(n>0);
        pos+=n;
    }
    return value;
}

// Stay within the private registry. Never enumerate or glob the destination
// tree. A stage may contain only its single payload and its ownership marker.
std::vector<std::string> names(int directory,unsigned limit) {
    const int copy=openat(directory,".",directoryFlags);
    check(copy>=0);
    struct Close { void operator()(DIR* dir) const { closedir(dir); } };
    std::unique_ptr<DIR,Close> listing(fdopendir(copy));
    if(!listing) { close(copy); check(false); }
    std::vector<std::string> result;
    for(;;) {
        errno=0;
        auto item=readdir(listing.get());
        if(!item) { check(!errno); return result; }
        std::string name=item->d_name;
        if(name=="." || name=="..") continue;
        if(result.size()==limit) throw ResourceLimitExceeded("Staging registry limit reached");
        result.push_back(name);
    }
}

// Fixed-width, endian-independent identifiers. Only the bounded physical
// parent path is variable length. Authenticate before interpreting any path.
void number(std::string& data,std::uint64_t value) {
    for(int shift=56;shift>=0;shift-=8) data.push_back(static_cast<char>(value>>shift));
}
void identity(std::string& data,int fd) {
    const auto st=info(fd);
    number(data,st.st_dev);
    number(data,st.st_ino);
    number(data,st.st_mode);
    number(data,st.st_uid);
    number(data,st.st_gid);
}
std::uint64_t timestamp(const std::string& body) {
    check(body.size()>=8);
    std::uint64_t result=0;
    for(unsigned i=0;i<8;++i) result=(result<<8)|static_cast<unsigned char>(body[i]);
    return result;
}
constexpr std::size_t identityBytes=5*8;
constexpr std::size_t pathStart=8+5*identityBytes; // registry, parent, stage, marker, payload
std::string authenticated(const std::string& name,int fd) {
    auto bytes=readSmall(fd);
    check(bytes.size()>Tag{}.size()+pathStart);
    const auto tail=bytes.substr(bytes.size()-Tag{}.size());
    bytes.resize(bytes.size()-tail.size());
    const auto computed=mac(registry.key.data(),registry.key.size(),name+bytes);
    check(CRYPTO_memcmp(tail.data(),computed.data(),tail.size())==0);
    return bytes;
}

struct Candidate {
    std::string name;
    std::uint64_t size=0,stamp=0;
    bool expired=false;
};

// Two passes: collect small summaries, then re-open and validate the elected
// victims. Never hold one fd per retained stage. Index and leaf checks repeat
// under both an exclusive registry lock and a nonblocking stage lease.
bool inspect(int index,Candidate& item,std::time_t now,bool erase) {
    check(validName(item.name) && privateDir(info(index)));
    const char* leaf=item.name.c_str();
    Fd record(openRecord(index,leaf));
    const auto body=authenticated(item.name,record.fd);
    const auto path=body.substr(pathStart);
    check(path.size()<4096 && file_policy::normalize(path)==path && allowed(path,item.name));
    Fd parent(file_policy::openDirectory(path));
    check(ownedParent(info(parent.fd)) && physical(parent.fd)==path);
    Fd dir(openat(parent.fd,leaf,directoryFlags));
    check(privateDir(info(dir.fd)));
    if(flock(dir.fd,LOCK_EX|LOCK_NB)!=0) {
        if(errno==EWOULDBLOCK || errno==EAGAIN) return false;
        check(false);
    }
    Fd marker(openRecord(dir.fd,witness));
    const auto proof=readSmall(marker.fd);
    const auto expected=mac(registry.key.data(),registry.key.size(),item.name+body);
    check(proof.size()==expected.size() && CRYPTO_memcmp(proof.data(),expected.data(),proof.size())==0);
    std::string verified;
    for(const auto fd:{index,parent.fd,dir.fd,marker.fd}) identity(verified,fd);
    check(body.compare(8,verified.size(),verified)==0);
    const auto members=names(dir.fd,2);
    check(std::find(members.begin(),members.end(),witness)!=members.end());
    const bool havePayload=std::find(members.begin(),members.end(),entry)!=members.end();
    check(members.size()==(havePayload?2u:1u));
    Fd payload(havePayload?openat(dir.fd,entry,O_PATH|O_NOFOLLOW|O_CLOEXEC):-1);
    std::uint64_t size=0;
    auto ageFrom=static_cast<std::time_t>(timestamp(body)/1000000000ull);
    if(havePayload) {
        const auto st=info(payload.fd);
        check(privateFile(st));
        std::string data;
        identity(data,payload.fd);
        check(body.compare(8+verified.size(),data.size(),data)==0);
        size=st.st_size;
        ageFrom=std::max(ageFrom,st.st_mtime);
    }
    check(now>0 && ageFrom>0 && ageFrom<=now);
    if(!erase) {
        item.size=size;
        item.stamp=timestamp(body);
        item.expired=now-ageFrom>=lifetime;
        return true;
    }
    check(item.size==size && item.stamp==timestamp(body) &&
          (!item.expired || now-ageFrom>=lifetime) && same(record.fd,index,leaf) &&
          same(dir.fd,parent.fd,leaf) && same(marker.fd,dir.fd,witness) &&
          physical(parent.fd)==path);
    if(havePayload) {
        check(same(payload.fd,dir.fd,entry) && privateFile(info(payload.fd)));
        check(unlinkat(dir.fd,entry,0)==0);
    }
    check(same(marker.fd,dir.fd,witness) && unlinkat(dir.fd,witness,0)==0 && fsync(dir.fd)==0);
    check(same(dir.fd,parent.fd,leaf) && unlinkat(parent.fd,leaf,AT_REMOVEDIR)==0 && fsync(parent.fd)==0);
    check(same(record.fd,index,leaf) && unlinkat(index,leaf,0)==0 && fsync(index)==0);
    return true;
}
}

std::string StageRecovery::summary() const {
    return "Private staging: removed="+std::to_string(removed)+", retained="+std::to_string(retained)+
           ", busy="+std::to_string(busy)+", unverified="+std::to_string(unverified)+
           ", orphan_bytes="+std::to_string(bytes)+(incomplete?", scan incomplete":"");
}
std::uint64_t retainedStagingBytes() {
    std::lock_guard<std::mutex> lock(registry.mutex);
    return registry.retained;
}

StageRecovery recoverStaging(const std::string& tasksFile,std::uint64_t maximum,
                             const std::string& credential,std::uint64_t uploads,std::time_t now) {
    std::lock_guard<std::mutex> lock(registry.mutex);
    StageRecovery report;
    check(credential.size()>=32 && credential.size()<=256 && !tasksFile.empty() &&
          tasksFile.find('\0')==std::string::npos);
    const auto slash=tasksFile.rfind('/');
    const auto path=file_policy::canonical(slash==std::string::npos?".":tasksFile.substr(0,slash+1));
    const auto leaf=tasksFile.substr(slash==std::string::npos?0:slash+1)+".staging";
    Fd parent(file_policy::openDirectory(path));
    const int made=mkdirat(parent.fd,leaf.c_str(),0700);
    requireFileIo(made==0 || errno==EEXIST,"Cannot create staging registry",errno);
    Fd index(openat(parent.fd,leaf.c_str(),directoryFlags));
    check(privateDir(info(index.fd)) && same(index.fd,parent.fd,leaf.c_str()));
    if(!made) check(fsync(parent.fd)==0);
    // Never expose the registry as ordinary file-service content, even with
    // a broad configured root. No plaintext credential or replay token on disk.
    auto& denied=file_policy::policy().denied;
    const auto state=file_policy::child(path,leaf);
    if(std::find(denied.begin(),denied.end(),state)==denied.end()) denied.push_back(state);
    if(registry.root.fd>=0) close(registry.root.fd);
    registry.root.fd=fcntl(index.fd,F_DUPFD_CLOEXEC,3);
    check(registry.root.fd>=0);
    registry.key=mac(credential.data(),credential.size(),"ERS3/private-stage-registry/v1");
    registry.retained=0;
    Fd scan(openat(index.fd,".",directoryFlags));
    if(scan.fd<0 || flock(scan.fd,LOCK_EX|LOCK_NB)!=0) {
        report.incomplete=true;
        registry.retained=maximum; // fail closed on new upload admission
        return report;
    }
    std::vector<Candidate> candidates;
    try {
        for(const auto& name:names(scan.fd,maxRecords)) {
            Candidate item;
            item.name=name;
            ++report.retained;
            try {
                if(!inspect(scan.fd,item,now,false)) { ++report.busy; continue; }
                check(item.size<=std::numeric_limits<std::uint64_t>::max()-report.bytes);
                report.bytes+=item.size;
                candidates.push_back(item);
            } catch(const std::runtime_error&) { ++report.unverified; }
        }
    } catch(const std::runtime_error&) {
        report.incomplete=true;
        registry.retained=maximum; // fail closed on new upload admission
        return report; // Never evict from a partial ordering.
    }
    std::sort(candidates.begin(),candidates.end(),[](const Candidate& a,const Candidate& b) {
        if(a.expired!=b.expired) return a.expired;
        return a.stamp!=b.stamp?a.stamp<b.stamp:a.name<b.name;
    });
    const auto limit=maximum>uploads?maximum-uploads:0;
    for(auto& item:candidates) if(item.expired || report.bytes>limit) {
        try {
            if(!inspect(scan.fd,item,now,true)) { ++report.busy; continue; }
            ++report.removed;
            --report.retained;
            report.bytes-=item.size;
        } catch(const std::runtime_error&) { ++report.unverified; }
    }
    registry.retained=report.bytes;
    return report;
}

void StagedPayload::registerStage() {
    std::lock_guard<std::mutex> lock(registry.mutex);
    if(registry.root.fd<0) return; // direct embedders have no Agent credentials
    check(validName(name_));
    const auto path=physical(parent_);
    // Trusted internal backups can be outside the service roots. Do not grant
    // a registry record a broader scope than the current file-service policy.
    if(!ownedParent(info(parent_)) || !allowed(path,name_)) return;
    registry_=openat(registry.root.fd,".",directoryFlags);
    check(privateDir(info(registry_)) && flock(registry_,LOCK_EX|LOCK_NB)==0);
    if(names(registry_,maxRecords).size()>=maxRecords)
        throw ResourceLimitExceeded("Staging registry full");
    marker_=openat(directory_,witness,createFlags,0600);
    check(privateFile(info(marker_)) && privateFile(info(fd_)));
    timespec ts{};
    check(clock_gettime(CLOCK_REALTIME,&ts)==0 && ts.tv_sec>0);
    std::string body;
    number(body,std::uint64_t(ts.tv_sec)*1000000000ull+ts.tv_nsec);
    for(auto fd:{registry_,parent_,directory_,marker_,fd_}) identity(body,fd);
    body+=path;
    const auto tag=mac(registry.key.data(),registry.key.size(),name_+body);
    writeAll(marker_,tag.data(),tag.size());
    const auto persisted=fsync(directory_)==0 && fsync(parent_)==0;
    requireFileIo(persisted,"Cannot synchronize staging marker",errno);
    record_=openat(registry_,name_.c_str(),createFlags,0600);
    check(privateFile(info(record_)));
    body.append(reinterpret_cast<const char*>(tag.data()),tag.size());
    writeAll(record_,body.data(),body.size());
    const auto synced=fsync(registry_);
    requireFileIo(synced==0,"Cannot synchronize staging registry",errno);
    check(flock(registry_,LOCK_UN)==0);
}

void requireFileIo(bool success,const char* message,int error) {
    if(success) return;
    if(error==ENOSPC || error==EDQUOT) throw FileStorageFull(message);
    throw std::runtime_error(message);
}

void ensureFileSpace(int directory,std::uint64_t bytes) {
    struct statvfs volume{};
    if(fstatvfs(directory,&volume)!=0 || !volume.f_frsize)
        throw std::runtime_error("Cannot verify filesystem capacity");
    const auto blocks=bytes/volume.f_frsize+(bytes%volume.f_frsize!=0);
    if(volume.f_bavail<blocks) throw FileStorageFull("Insufficient filesystem space for staged file data");
}

StagedPayload::StagedPayload(int parent,const std::string& prefix) : parent_(parent),name_(prefix+token()) {
    check(validName(name_));
    const auto created=mkdirat(parent_,name_.c_str(),0700);
    requireFileIo(created==0,"Cannot create private staging directory",errno);
    directory_=openat(parent_,name_.c_str(),directoryFlags);
    try {
        check(privateDir(info(directory_)) && same(directory_,parent_,name_.c_str()) &&
              flock(directory_,LOCK_EX|LOCK_NB)==0);
    } catch(...) {
        if(directory_>=0) close(directory_);
        throw; // never clean a directory whose identity or lease failed
    }
    try {
        fd_=openat(directory_,entry,createFlags,0600);
        requireFileIo(fd_>=0,"Cannot create staging payload",errno);
        registerStage();
    } catch(...) { cleanup(); throw; }
}

void StagedPayload::cleanup() noexcept {
    // Only unlink the exact entries this instance opened; a replacement
    // or unexpected member is left intact, never followed or recursed into.
    const auto leaf=name_.c_str();
    if(same(directory_,parent_,leaf)) {
        if(same(fd_,directory_,entry)) unlinkat(directory_,entry,0);
        if(same(marker_,directory_,witness)) unlinkat(directory_,witness,0);
        if(same(directory_,parent_,leaf) && unlinkat(parent_,leaf,AT_REMOVEDIR)==0 &&
           same(record_,registry_,leaf)) {
            unlinkat(registry_,leaf,0);
            fsync(registry_);
        }
    }
    for(auto fd:{record_,registry_,marker_,fd_,directory_}) if(fd>=0) close(fd);
    directory_=-1;
}
StagedPayload::~StagedPayload() { cleanup(); }

bool StagedPayload::linkAs(const std::string& destination) const {
    return same(directory_,parent_,name_.c_str()) && same(fd_,directory_,entry) &&
           linkat(directory_,entry,parent_,destination.c_str(),0)==0;
}
bool StagedPayload::replace(const std::string& destination) const {
    return same(directory_,parent_,name_.c_str()) && same(fd_,directory_,entry) &&
           renameat(directory_,entry,parent_,destination.c_str())==0;
}
