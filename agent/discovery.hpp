#pragma once

#include "config.hpp"
#include <chrono>
#include <cstdint>
#include <map>
#include <string>

// Deliberate whitelist: no config object, credentials, profiles, or file paths
// are reachable from datagram serialization.
struct DiscoveryAdvertisement {
    std::string address,interfaceName,name,identity,fingerprint;
    int control=0,data=0;
    bool networkManager=false,processManager=false,needsAttention=false;
    std::string reply(const char* input,std::size_t length,std::uint64_t uptime) const;
};

class Discovery {
    int fd_=-1;
    unsigned interface_=0;
    std::uint32_t local_=0;
    DiscoveryAdvertisement advertisement_;
    using Clock=std::chrono::steady_clock;
    std::map<std::uint32_t,Clock::time_point> sources_;
    Clock::time_point currentWindow_{};
    unsigned responses_=0;
public:
    explicit Discovery(const AgentConfig& config);
    ~Discovery();
    Discovery(const Discovery&)=delete;
    Discovery& operator=(const Discovery&)=delete;
    int descriptor() const { return fd_; }
    // Called by reactor maintenance; never read transaction journals on UDP receipt.
    void setNeedsAttention(bool value) { advertisement_.needsAttention=value; }
    void receive();
};
