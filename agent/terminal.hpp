#pragma once

#include <json-c/json.h>
#include <chrono>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include "resources.hpp"

// One signal per control owner, independent of the takeover/revocation wake.
// The collector holds only weak references; no socket or TLS access from it.
class TerminalWake {
    int fd_;
public:
    TerminalWake();
    ~TerminalWake();
    TerminalWake(const TerminalWake&)=delete;
    TerminalWake& operator=(const TerminalWake&)=delete;
    int fd() const { return fd_; }
    void notify() const;
    bool take() const;
};

struct TerminalSettings {
    std::string shell,term="xterm-256color";
    std::size_t backlog=256*1024;
    std::chrono::milliseconds ttl{1800000};
    bool survive=true;
};

class Terminals {
    using Clock=std::chrono::steady_clock;
    struct Terminal {
        std::string token, output, input;
        std::uint64_t session=0, base=0, offered=0;
        int fd=-1, pid=-1, columns=80, rows=24;
        unsigned watched=0;
        Clock::time_point detached{};
        std::unique_ptr<ResourceLease> lease;
        std::weak_ptr<TerminalWake> signal;
    };
    std::map<std::string,Terminal> terminals_;
    std::mutex mutex_;
    TerminalSettings settings_;
    Resources& resources_;
    int events_=-1;

    Terminal& owned(std::uint64_t session,const std::string& id);
    void watch(Terminal& terminal);
    void terminate(Terminal& terminal);
public:
    Terminals(const TerminalSettings& settings,Resources& resources);
    ~Terminals();
    int descriptor() const { return events_; }
    void collect();
    bool available() const { return !settings_.shell.empty(); }
    json_object* start(std::uint64_t session,int cols,int rows,const std::shared_ptr<TerminalWake>& signal={});
    json_object* takeoverInventory(std::uint64_t previousSession);
    std::uint64_t attach(std::uint64_t session,const std::string& id,const std::string& token,
                         json_object* lastSeq=nullptr,const std::shared_ptr<TerminalWake>& signal={});
    void detach(std::uint64_t session,const std::string& id={});
    struct Update {
        std::string bytes;
        std::size_t credit=0;
        bool exited=false;
    };
    void acceptInput(std::uint64_t session,const std::string& id,const std::string& bytes);
    void consume(std::uint64_t session,const std::string& id,std::uint64_t offset);
    Update inspect(std::uint64_t session,const std::string& id,std::uint64_t offset,std::size_t maximum);
    void close(std::uint64_t session,const std::string& id);
    void resize(std::uint64_t session,const std::string& id,int cols,int rows);
    json_object* exchange(std::uint64_t session,const std::string& id,std::uint64_t offset,const std::string& input);
};
