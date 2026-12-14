#include "checkpoint.hpp"
#include "protocol.hpp"
#include "resources.hpp"
#include "stage.hpp"
#include "state_file.hpp"
#include "file_policy.hpp"

#include <openssl/evp.h>
#include <fcntl.h>
#include <dirent.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#include <cerrno>
#include <algorithm>
#include <ctime>
#include <memory>
#include <mutex>
#include <stdexcept>

namespace {
std::mutex admission;
std::uint64_t transientBytes=0;

void checkBudget(std::uint64_t retained,std::uint64_t requested,std::uint64_t limit) {
    const auto orphans=retainedStagingBytes(); // excludes active transfers and their checkpoints
    if(orphans>limit || retained>limit-orphans || transientBytes>limit-orphans-retained ||
       requested>limit-orphans-retained-transientBytes)
        throw ResourceLimitExceeded("Upload staging budget exceeded");
}
constexpr unsigned maxCheckpoints=4;
constexpr std::time_t expiry=24*60*60;

void require(bool ok,const char* message) {
    if(!ok) throw std::runtime_error(message);
}

std::string checkpointName(const std::string& token,const std::string& target,std::uint64_t size) {
    require(token.size()==64 && token.find_first_not_of("0123456789abcdef")==std::string::npos,
            "Invalid upload checkpoint token");
    const auto identity=token+":"+std::to_string(size)+":"+target;
    unsigned char digest[32];
    unsigned length=0;
    require(EVP_Digest(identity.data(),identity.size(),digest,&length,EVP_sha256(),nullptr)==1 &&
            length==sizeof(digest),"Cannot identify upload checkpoint");
    const char hex[]="0123456789abcdef";
    std::string name="upload-"+std::to_string(size)+"-";
    for(auto byte:digest) {
        name+=hex[byte>>4];
        name+=hex[byte&15];
    }
    return name;
}

struct Reservation { unsigned count=0; std::uint64_t bytes=0; };

Reservation reservations(int directory) {
    int copy=openat(directory,".",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    require(copy>=0,"Cannot scan upload checkpoints");
    DIR* listing=fdopendir(copy);
    if(!listing) {
        close(copy);
        throw std::runtime_error("Cannot scan upload checkpoints");
    }
    struct CloseDirectory { void operator()(DIR* dir) const { closedir(dir); } };
    std::unique_ptr<DIR,CloseDirectory> entries(listing);
    Reservation reserved;
    const auto now=std::time(nullptr);
    for(;;) {
        errno=0;
        auto entry=readdir(entries.get());
        if(!entry) {
            require(errno==0,"Cannot scan upload checkpoints");
            return reserved;
        }
        const std::string name=entry->d_name;
        if(name.size()<71 || name.compare(0,7,"upload-")!=0) continue;
        const auto separator=name.find('-',7);
        auto size=std::uint64_t(studio::maxTransfer);
        if(separator!=std::string::npos && separator>7 && separator-7<=9 && name.size()==separator+65) {
            const auto length=name.substr(7,separator-7);
            if(length.find_first_not_of("0123456789")==std::string::npos)
                size=std::min(std::uint64_t(studio::maxTransfer),std::uint64_t(std::stoull(length)));
        }
        auto reserve=[&]{ ++reserved.count; reserved.bytes+=size; };
        auto fd=openat(directory,name.c_str(),O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
        if(fd<0) { reserve(); continue; }
        struct stat info{};
        const bool expired=now!=-1 && fstat(fd,&info)==0 && S_ISREG(info.st_mode) &&
            now>info.st_mtime && now-info.st_mtime>expiry;
        if(!expired || flock(fd,LOCK_EX|LOCK_NB)!=0 || unlinkat(directory,name.c_str(),0)!=0) reserve();
        else if(name.size()>=73) {
            const auto key=name.substr(name.size()-64);
            if(key.find_first_not_of("0123456789abcdef")==std::string::npos)
                unlinkat(directory,("meta-"+key+".json").c_str(),0);
        }
        close(fd);
    }
}
}

std::uint64_t recoveredUploadBytes(int directory) {
    if(directory<0) return 0;
    std::lock_guard<std::mutex> lock(admission);
    return reservations(directory).bytes;
}

int openUploadCheckpoints(const std::string& directory) {
    require(!directory.empty() && directory.find('\0')==std::string::npos,"Invalid checkpoint directory");
    require(mkdir(directory.c_str(),0700)==0 || errno==EEXIST,"Cannot create checkpoint directory");
    int fd=open(directory.c_str(),O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    struct stat info{};
    if(fd<0 || fstat(fd,&info)!=0 || info.st_uid!=geteuid() || (info.st_mode&077)!=0) {
        if(fd>=0) close(fd);
        throw std::runtime_error("Upload checkpoint directory must belong to Agent and be private");
    }
    // The private checkpoint and its verification record must not become
    // ordinary files exposed by the configured parent whitelist.
    try { file_policy::policy().denied.push_back(file_policy::canonical("/proc/self/fd/"+std::to_string(fd))); }
    catch(...) {close(fd);throw;}
    return fd;
}

StagingReservation::StagingReservation(int directory,std::uint64_t bytes,std::uint64_t limit)
    :bytes_(bytes) {
    std::lock_guard<std::mutex> lock(admission);
    checkBudget(directory<0?0:reservations(directory).bytes,bytes,limit);
    transientBytes+=bytes;
}

StagingReservation::~StagingReservation() {
    std::lock_guard<std::mutex> lock(admission);
    transientBytes-=bytes_;
}

UploadCheckpoint::UploadCheckpoint(int directory,const std::string& token,const std::string& target,
                                     std::uint64_t size,std::uint64_t limit,const std::string& digest,bool resume)
    : directory_(directory),name_(checkpointName(token,digest.empty()?target:digest+":"+target,size)),
      digest_(digest),size_(size) {
    if(!digest.empty()) manifest_="meta-"+name_.substr(name_.size()-64)+".json";
    std::lock_guard<std::mutex> lock(admission);
    const auto reserved=reservations(directory_);
    checkBudget(reserved.bytes,0,limit);
    fd_=openat(directory_,name_.c_str(),O_RDWR|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    if(fd_<0 && errno==ENOENT && digest.empty()) {
        const auto legacy="upload-"+name_.substr(name_.size()-64);
        fd_=openat(directory_,legacy.c_str(),O_RDWR|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
        if(fd_>=0) name_=legacy;
    }
    if(resume && fd_<0) throw std::runtime_error("Upload checkpoint not found; explicit restart required");
    if(fd_>=0 && !digest.empty() && !resume) {close(fd_);throw std::runtime_error("Checkpoint identity already exists");}
    if(fd_<0 && errno==ENOENT) {
        if(reserved.count>=maxCheckpoints) throw ResourceLimitExceeded("Upload checkpoint count exceeded");
        checkBudget(reserved.bytes,size,limit);
        fd_=openat(directory_,name_.c_str(),O_RDWR|O_CLOEXEC|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
        if(fd_>=0 && fsync(directory_)!=0) {
            const int error=errno;
            close(fd_);
            unlinkat(directory_,name_.c_str(),0);
            requireFileIo(false,"Cannot synchronize new upload checkpoint",error);
        }
    }
    requireFileIo(fd_>=0,"Cannot open upload checkpoint",errno);
    struct stat info{};
    if(flock(fd_,LOCK_EX|LOCK_NB)!=0 || fstat(fd_,&info)!=0 || !S_ISREG(info.st_mode) ||
       info.st_uid!=geteuid() || info.st_nlink!=1 || (info.st_mode&077)!=0) {
        close(fd_);
        throw std::runtime_error("Upload checkpoint unavailable");
    }
}

UploadCheckpoint::~UploadCheckpoint() { close(fd_); }

// Persist only the contiguous durable prefix. Out-of-order data is held
// solely by ReceiveWindow; its unacknowledged suffix must never be resumed.
void UploadCheckpoint::persist(std::uint64_t offset) {
    if(manifest_.empty()) return;
    std::unique_ptr<json_object,decltype(&json_object_put)> record(json_object_new_object(),json_object_put);
    json_object_object_add(record.get(),"task_id",json_object_new_string(task_.c_str()));
    json_object_object_add(record.get(),"size",json_object_new_uint64(size_));
    json_object_object_add(record.get(),"sha256",json_object_new_string(digest_.c_str()));
    json_object_object_add(record.get(),"offset",json_object_new_uint64(offset));
    json_object_object_add(record.get(),"chunk_size",json_object_new_uint64(studio::chunkSize));
    json_object_object_add(record.get(),"contiguous_chunks",json_object_new_uint64(offset/studio::chunkSize));
    writeState("/proc/self/fd/"+std::to_string(directory_)+"/"+manifest_,record.get());
}

void UploadCheckpoint::attach(std::string& task,bool resume) {
    if(!resume) {
        task_=task;
        try {persist(0);} catch(...) {remove();throw;}
        return;
    }
    std::unique_ptr<json_object,decltype(&json_object_put)> record(
        readState("/proc/self/fd/"+std::to_string(directory_)+"/"+manifest_,4096),json_object_put);
    require(bool(record),"Missing upload verification record");
    auto text=[&](const char* key) {
        auto entry=json_object_object_get(record.get(),key);
        require(json_object_is_type(entry,json_type_string),"Invalid upload verification record");
        return std::string(json_object_get_string(entry),json_object_get_string_len(entry));
    };
    auto number=[&](const char* key) {
        auto entry=json_object_object_get(record.get(),key);
        require(json_object_is_type(entry,json_type_int) && json_object_get_int64(entry)>=0,
                "Invalid upload verification number");
        return json_object_get_uint64(entry);
    };
    const auto durable=number("offset");
    task_=text("task_id");
    struct stat info{};
    require(task_.size()<=48 && !task_.compare(0,2,"t-") && text("sha256")==digest_ &&
            number("size")==size_ && number("chunk_size")==studio::chunkSize && durable<=size_ &&
            number("contiguous_chunks")==durable/studio::chunkSize && !fstat(fd_,&info) && info.st_size>=0 &&
            std::uint64_t(info.st_size)>=durable && std::uint64_t(info.st_size)<=size_,"Invalid upload verification record");
    if(std::uint64_t(info.st_size)>durable)
        require(!ftruncate(fd_,static_cast<off_t>(durable)) && !fdatasync(fd_),"Cannot discard unacknowledged suffix");
    task=task_;
}

void UploadCheckpoint::remove() {
    std::lock_guard<std::mutex> lock(admission);
    require(unlinkat(directory_,name_.c_str(),0)==0 &&
            (manifest_.empty() || !unlinkat(directory_,manifest_.c_str(),0) || errno==ENOENT) && fsync(directory_)==0,
            "Cannot clear upload checkpoint");
}
