#pragma once

#include <json-c/json.h>
#include <chrono>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include "program_log.hpp"
#include "process_identity.hpp"
#include <signal.h>
#include <mutex>
#include <string>
#include <vector>

class AuditLog;
class Confirmation;

struct ProgramProfile {
    std::string id, name, executable, directory;
    std::vector<std::string> arguments;
    ProgramLogPolicy logs;
    bool restartOnFailure=false;
    unsigned retries=5, graceMs=3000;
    int stopSignal=SIGTERM;
    bool forceKill=true;
    unsigned windowMs=600000,stableMs=60000,initialMs=1000,maxMs=30000,probeMs=200;
};

std::vector<ProgramProfile> readProfiles(json_object* settings);

class Supervisor {
    using Clock=std::chrono::steady_clock;
    const std::string run_=std::to_string(Clock::now().time_since_epoch().count());
    struct Process {
        ProgramPosition stdoutPos,stderrPos;
        std::uint64_t generation=0;
        ProgramProfile profile;
        std::unique_ptr<ProgramLog> logs;
        std::unique_ptr<process_identity::Watch> watch;
        std::uint64_t dropped=0;
        std::string status="STOPPED", output, error, note, cgroup, retryIdentity;
        int pid=-1, exitCode=-1, out=-1, err=-1;
        std::uint64_t started=0;
        bool owned=false, wanted=false, restart=false, truncated=false, grouped=false;
        std::deque<Clock::time_point> failures;
        Clock::time_point deadline{},launched{};
        unsigned delayMs=0;
        int termSignal=0;
    };
    struct JournalLease;
    std::unique_ptr<JournalLease> lease_;
    std::map<std::string,Process> programs_;
    std::mutex mutex_;
    std::string journal_, bootId_;
    AuditLog& audit_;
    void launch(Process& process);
    void signal(Process& process,int signal);
    void persist();
    bool restoreRetry(Process& process,json_object* row);
public:
    Supervisor(const std::vector<ProgramProfile>& profiles,const std::string& journal,AuditLog& audit,const std::string& cgroupRoot={});
    ~Supervisor();
    void tick();
    bool available() const { return !programs_.empty(); }
    json_object* query(bool includeOutput=true);
    struct LogSlice {
        std::string epoch,bytes;
        std::uint64_t end=0;
    };
    LogSlice logSlice(const std::string& profile,bool error);
    std::string operate(const std::string& id,const std::string& action,Confirmation& confirmation,
                        const std::string& token);
};
