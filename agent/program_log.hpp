#pragma once
#include <atomic>
#include <mutex>
#include <string>
#include <thread>
#include <cstdint>

struct ProgramLogPolicy {
    std::string mode="reopen_signal",out,err;
    unsigned maximum=10485760,keep=5;
    bool configured() const {return !out.empty();}
};

// Byte cursors are per channel, not per network frame. Reset on discontinuity.
struct ProgramPosition {
    std::uint64_t end=0,revision=0,device=0,inode=0;
};

class ProgramLog {
    ProgramLogPolicy policy_;
    struct Stream {
        ProgramPosition position;
        int read=-1,write=-1;
        std::string queue;
        std::size_t head=0; // oldest byte when the ring is full
        std::uint64_t lost=0;
        ~Stream();
    } out_,err_;
    std::atomic<bool> stopping_{false};
    std::thread reader_;
    std::mutex lock_;
    std::uint64_t dropped_=0;
    void capture();
    void flush(Stream& stream,const std::string& path,std::string& preview,bool& truncated);
    bool rotate(const std::string& path,int fd);
public:
    explicit ProgramLog(const ProgramLogPolicy& policy);
    ~ProgramLog();
    const ProgramPosition& position(bool error) const { return error?err_.position:out_.position; }
    int stdoutFd() const {return out_.write;}
    int stderrFd() const {return err_.write;}
    void launched();
    bool tick(std::string& out,std::string& err,bool& truncated,bool finish);
    std::uint64_t dropped();
};
