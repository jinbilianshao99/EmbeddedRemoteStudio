#pragma once
#include "errors.hpp"
#include "resources.hpp"
#include <chrono>
#include <string>
#include <vector>

struct LogFailure : std::runtime_error {
    studio::ErrorCode code;
    LogFailure(studio::ErrorCode c,const char* message):std::runtime_error(message),code(c) {}
};
using LogPaths=std::vector<std::string>;
bool kernelLogAvailable();
LogPaths parseLogPaths(json_object* debug);
json_object* logSources(const LogPaths& paths);

class SystemLog {
    ResourceLease lease_;
    int fd_=-1,child_=-1,level_=7;
    std::size_t tail_=32768;
    std::string source_,keyword_,partial_,last_;
    std::uint64_t offset_=0,device_=0,inode_=0;
    bool first_=true,skip_=false;
    void openFile();
    void startJournal();
    std::string readSource();
    void append(std::string& result,const std::string& line);
public:
    using Clock=std::chrono::steady_clock;
    Clock::time_point next=Clock::now();
    std::uint32_t sequence=0;
    SystemLog(Resources& resources,const LogPaths& paths,json_object* params);
    ~SystemLog();
    std::string read(bool follow);
};
