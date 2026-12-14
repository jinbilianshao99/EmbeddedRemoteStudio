#include "program_log.hpp"
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <exception>
#include <fcntl.h>
#include <poll.h>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>

namespace {
constexpr std::size_t previewLimit=24*1024,queueLimit=256*1024;
struct File {
    int fd;
    explicit File(int descriptor):fd(descriptor) {}
    ~File(){ if(fd>=0) close(fd); }
};
void check(bool ok) {
    if(!ok) throw std::runtime_error("Cannot open, write or rotate private program log");
}
int logFile(const std::string& path,int flags=O_CREAT|O_APPEND|O_RDWR) {
    const auto fd=open(path.c_str(),flags|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK,0600);
    struct stat info{};
    if(fd<0 || fstat(fd,&info) || !S_ISREG(info.st_mode) || info.st_nlink!=1 ||
       info.st_uid!=geteuid() || (info.st_mode&077)) {
        if(fd>=0) close(fd);
        throw std::runtime_error("Program log must be a private regular file");
    }
    return fd;
}
void append(int fd,const char* data,std::size_t count,std::size_t* written=nullptr) {
    while(count) {
        auto n=write(fd,data,count);
        if(n<0 && errno==EINTR) continue;
        check(n>0);
        data+=n;
        count-=n;
        if(written) *written+=n;
    }
}
void previewFile(int fd,std::string& result,bool& truncated,ProgramPosition& pos) {
    struct stat info{};
    check(!fstat(fd,&info));
    const auto size=std::min<std::size_t>(info.st_size,previewLimit);
    std::string next(size,'\0');
    if(size) check(pread(fd,&next[0],size,info.st_size-size)==ssize_t(size));
    const auto start=std::uint64_t(info.st_size)-size;
    const auto overlap=pos.end>start?pos.end-start:0;
    if(pos.inode && (info.st_ino!=pos.inode || info.st_dev!=pos.device ||
       pos.end>std::uint64_t(info.st_size) || overlap>result.size() ||
       result.compare(result.size()-overlap,overlap,next,0,overlap)!=0)) ++pos.revision;
    pos.device=info.st_dev;
    pos.inode=info.st_ino;
    pos.end=info.st_size;
    result.swap(next);
    truncated|=info.st_size>off_t(previewLimit);
}
}

ProgramLog::Stream::~Stream() {
    if(read>=0) close(read);
    if(write>=0) close(write);
}
ProgramLog::ProgramLog(const ProgramLogPolicy& policy):policy_(policy) {
    for(auto stream:{&out_,&err_}) {
        const auto& path=stream==&out_?policy.out:policy.err;
        if(policy.mode=="agent_pipe") {
            File probe(logFile(path));
            stream->queue.reserve(queueLimit);
            int fds[2];
            check(!pipe2(fds,O_CLOEXEC));
            stream->read=fds[0];
            stream->write=fds[1];
            check(!fcntl(fds[0],F_SETFL,O_NONBLOCK));
        } else stream->write=logFile(path,O_CREAT|O_WRONLY|O_APPEND);
    }
    if(policy.mode=="agent_pipe") reader_=std::thread(&ProgramLog::capture,this);
}
void ProgramLog::launched() {
    for(auto stream:{&out_,&err_}) {
        close(stream->write);
        stream->write=-1;
    }
}
ProgramLog::~ProgramLog() {
    stopping_=true;
    if(reader_.joinable()) reader_.join();
}
void ProgramLog::capture() {
    // Drain independently of disk latency. Split the 512 KiB budget evenly so
    // stdout flooding cannot evict stderr.
    pollfd fds[]={{out_.read,POLLIN,0},{err_.read,POLLIN,0}};
    char block[16384];
    while(fds[0].fd>=0 || fds[1].fd>=0) {
        const bool last=stopping_;
        const auto ready=poll(fds,2,last?0:25);
        if(ready<0 && errno==EINTR) continue;
        if(ready<0 || (!ready && last)) return;
        for(int i=0;i<2;++i) {
            if(!fds[i].revents) continue;
            auto& stream=i?err_:out_;
            for(unsigned j=0;j<64;++j) {
                auto n=read(fds[i].fd,block,sizeof(block));
                if(n<0 && errno==EINTR) continue;
                if(n<=0) {
                    if(!n || (errno!=EAGAIN && errno!=EWOULDBLOCK)) fds[i].fd=-1;
                    break;
                }
                std::lock_guard<std::mutex> lock(lock_);
                // Fill once, then overwrite just the oldest bytes. Repeated
                // front erasure would move 256 KiB on every small pipe read.
                const auto fill=std::min<std::size_t>(n,queueLimit-stream.queue.size());
                if(fill) stream.queue.append(block,fill);
                const auto loss=static_cast<std::size_t>(n)-fill;
                if(loss) {
                    const auto first=std::min(loss,queueLimit-stream.head);
                    std::memcpy(&stream.queue[stream.head],block+fill,first);
                    if(first<loss) std::memcpy(&stream.queue[0],block+fill+first,loss-first);
                    stream.head=(stream.head+loss)%queueLimit;
                    stream.lost+=loss;
                    dropped_+=loss;
                }
            }
        }
        if(last) return;
    }
}
std::uint64_t ProgramLog::dropped() {
    std::lock_guard<std::mutex> lock(lock_);
    return dropped_;
}
bool ProgramLog::rotate(const std::string& path,int fd) {
    struct stat info{},named{};
    check(!fstat(fd,&info));
    if(info.st_size<policy_.maximum) return false;
    check(!lstat(path.c_str(),&named) && named.st_dev==info.st_dev && named.st_ino==info.st_ino);
    for(auto i=policy_.keep;i>1;--i) {
        const auto from=path+"."+std::to_string(i-1),to=path+"."+std::to_string(i);
        check(!rename(from.c_str(),to.c_str()) || errno==ENOENT);
    }
    const auto first=path+".1";
    if(policy_.mode=="copytruncate") {
        if(policy_.keep==1) check(!unlink(first.c_str()) || errno==ENOENT);
        File copy(logFile(first,O_EXCL|O_CREAT|O_WRONLY));
        char block[16384];
        for(off_t at=0;at<info.st_size;) {
            const auto n=pread(fd,block,std::min<off_t>(sizeof(block),info.st_size-at),at);
            if(n<0 && errno==EINTR) continue;
            check(n>0);
            append(copy.fd,block,n);
            at+=n;
        }
        check(!fsync(copy.fd) && !ftruncate(fd,0));
    } else {
        check(!rename(path.c_str(),first.c_str()));
        File current(logFile(path,O_CREAT|O_EXCL|O_WRONLY));
    }
    return policy_.mode=="reopen_signal";
}
void ProgramLog::flush(Stream& stream,const std::string& path,std::string& preview,bool& truncated) {
    std::string data;
    std::uint64_t lost;
    {
        std::lock_guard<std::mutex> lock(lock_);
        if(stream.queue.empty()) return;
        data.reserve(stream.queue.size());
        data.append(stream.queue,stream.head,std::string::npos);
        if(stream.head) data.append(stream.queue,0,stream.head);
        stream.queue.clear();
        stream.head=0;
        lost=stream.lost;
        stream.lost=0;
    }
    if(data.empty()) return;
    const std::string marker=lost?"<<< "+std::to_string(lost)+" bytes dropped >>>\n":"";
    if(lost) truncated=true;
    const auto room=previewLimit-marker.size();
    if(preview.size()+data.size()>room) truncated=true;
    if(data.size()>=room) preview.assign(data,data.size()-room,room);
    else {
        if(preview.size()+data.size()>room) preview.erase(0,preview.size()+data.size()-room);
        preview+=data;
    }
    if(lost) preview.insert(0,marker);
    // A loss marker is a new snapshot, never a continuation of an older cursor.
    if(lost) { ++stream.position.revision; stream.position.end=preview.size(); }
    else stream.position.end+=data.size();
    data.insert(0,marker);
    std::size_t offset=0;
    try {
        while(offset<data.size()) {
            File file(logFile(path));
            struct stat info{};
            check(!fstat(file.fd,&info));
            if(info.st_size>=policy_.maximum) {rotate(path,file.fd);continue;}
            const auto n=std::min<std::size_t>(data.size()-offset,policy_.maximum-info.st_size);
            append(file.fd,data.data()+offset,n,&offset);
        }
    } catch(const std::runtime_error&) {
        // Do not misreport an I/O failure as successful capture. The next
        // successful write reports lost payload, not the marker itself.
        const auto unwritten=data.size()-std::max(offset,marker.size());
        std::lock_guard<std::mutex> lock(lock_);
        stream.lost+=unwritten+(offset<marker.size()?lost:0);
        dropped_+=unwritten;
        truncated=true;
        throw;
    }
}
bool ProgramLog::tick(std::string& out,std::string& err,bool& truncated,bool finish) {
    if(policy_.mode=="agent_pipe") {
        if(finish && reader_.joinable()) {
            stopping_=true;
            reader_.join();
        }
        std::exception_ptr failure;
        try { flush(out_,policy_.out,out,truncated); } catch(const std::runtime_error&) { failure=std::current_exception(); }
        try { flush(err_,policy_.err,err,truncated); } catch(const std::runtime_error&) { failure=std::current_exception(); }
        if(failure) std::rethrow_exception(failure);
        return false;
    }
    bool reopen=false;
    for(auto path:{&policy_.out,&policy_.err}) {
        File file(logFile(*path));
        auto& channel=path==&policy_.out?out_:err_;
        previewFile(file.fd,path==&policy_.out?out:err,truncated,channel.position);
        reopen|=rotate(*path,file.fd);
    }
    return reopen && !finish;
}
