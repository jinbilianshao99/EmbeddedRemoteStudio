#pragma once

#include <chrono>
#include <cstdint>
#include <mutex>
#include <stdexcept>
#include <string>

class SessionBusy : public std::runtime_error {
public:
    SessionBusy() : std::runtime_error("Device already has an active control session") {}
};

class Sessions {
public:
    struct Counts {
        bool available=false;
        std::size_t activeTasks=0,terminals=0,networkTransactions=0;
    };
    struct Replaced {
        std::uint64_t session=0;
        std::uint32_t address=0;
        Counts counts;
    };
    // Only called after authentication. Zero reserves this fd for an explicit
    // takeover: return the worker to the pool and complete on wake or timeout.
    std::uint64_t claim(int control,int wake,std::uint32_t address,bool takeover,
                        std::string& ticket,Replaced* previous=nullptr);
    std::uint64_t complete(int control,std::string& ticket,Replaced& previous);
    std::uint32_t replacementPeer(std::uint64_t id);
    void summarize(std::uint64_t id,const Counts& counts);
    bool bind(std::uint64_t id,int data,std::uint32_t address,const std::string& ticket);
    std::string renew(std::uint64_t id);
    bool live(std::uint64_t id,int fd=-1);
    // Retire the data channel before slower terminal cleanup and audit sync.
    void quiesce(std::uint64_t id,int control);
    void close(std::uint64_t id,int fd,bool control);
private:
    using Clock=std::chrono::steady_clock;
    struct Active {
        std::uint64_t id=0;
        int control=-1, data=-1, wake=-1;
        std::uint32_t address=0;
        bool draining=false;
        std::string ticket;
        Clock::time_point expires;
        void discardTicket();
    };
    std::uint64_t activate(std::string& ticket,Replaced* previous);
    void retireData();
    void revoke();
    std::mutex mutex_;
    Active active_,pending_;
    Replaced replaced_;
};
