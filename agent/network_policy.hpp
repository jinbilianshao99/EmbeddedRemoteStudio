#pragma once

#include <arpa/inet.h>
#include <algorithm>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

class NetworkBackendConflict : public std::runtime_error {
public:
    explicit NetworkBackendConflict(const std::string& message) : std::runtime_error(message) {}
};

inline std::int64_t remainingNetworkLease(std::int64_t deadline,std::int64_t now,int seconds) {
    if(deadline<=now || now<0 || seconds<30 || seconds>300) return 0;
    return std::min<std::int64_t>(deadline-now,seconds*1000);
}

class NetworkRollbackFailed : public std::runtime_error {
public:
    NetworkRollbackFailed() : std::runtime_error("Previous rollback requires attention") {}
};

// The wire contract uses integer seconds. Never silently truncate a configured
// millisecond timeout or stretch the confirmation lease requested by the client.
struct NetworkWindow {
    int minimum=30, maximum=300, seconds=90;
    static NetworkWindow fromMilliseconds(int minimum,int maximum,int timeout) {
        if(minimum<30000 || maximum>300000 || minimum>timeout || timeout>maximum ||
           minimum%1000 || maximum%1000 || timeout%1000)
            throw std::runtime_error("Network rollback window must be 30-300 whole seconds within configured bounds");
        NetworkWindow result;
        result.minimum=minimum/1000;
        result.maximum=maximum/1000;
        result.seconds=timeout/1000;
        return result;
    }
    void validate(int request) const {
        if(request<minimum || request>maximum || request<30 || request>300)
            throw std::runtime_error("Confirmation window outside configured network rollback bounds");
    }
};

inline bool validBindAddress(const std::string& address) {
    in_addr parsed{};
    if(address.find('\0')!=std::string::npos || inet_pton(AF_INET,address.c_str(),&parsed)!=1) return false;
    const auto first=ntohl(parsed.s_addr)>>24;
    return first!=0 && first<224;
}

// Pure selection policy: the probe is kept separate so an inconclusive lookup
// can never turn into permission to change the interface through bare Netlink.
inline std::string selectNetworkBackend(const std::vector<std::string>& detected,
                                        const std::string& manager,bool adapter) {
    if(detected.empty()) {
        if(!manager.empty()) throw NetworkBackendConflict("Configured network manager is not active: "+manager);
        return adapter?"vendor":"netlink";
    }
    if(detected.size()==1 && adapter && detected.front()==manager) return manager;
    std::string message=detected.size()>1?"Conflicting network managers: ":"Managed interface backend unavailable: ";
    for(const auto& name:detected) message+=name+" ";
    throw NetworkBackendConflict(message);
}
