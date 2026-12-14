#pragma once

#include "network_policy.hpp"
#include "network_plan.hpp"

#include <json-c/json.h>
#include <mutex>
#include <atomic>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>
#include <sys/types.h>

class NetworkBusy : public std::runtime_error {
public:
    NetworkBusy() : std::runtime_error("A network transaction is active") {}
};

class NetworkTransactions {
    std::string path_, resolver_, vendor_, manager_;
    NetworkWindow window_;
    NetworkPlans plans_;
    bool requirePreflight_=false;
    std::mutex mutex_;
    std::string activeId_;
    int guardPipe_=-1;
    pid_t guard_=-1;
    bool checkRecovery_=false;
    std::atomic<bool> attention_{false};

    void spawn(bool recover);
    void reap();
    void prepare(json_object* row,const std::string& iface,int seconds,std::uint32_t peer);
    void accept(json_object* row,const NetworkPlanOptions& plan);
public:
    explicit NetworkTransactions(std::string path,std::string resolver={},std::string vendor={},std::string manager={},
                                 NetworkWindow window={},bool requirePreflight=false);
    int defaultWindow() const { return window_.seconds; }
    ~NetworkTransactions();
    bool enabled() const { return !path_.empty(); }
    bool needsAttention() const noexcept { return attention_.load(std::memory_order_relaxed); }
    void socketReset(const std::string& id);
    void recover();
    void maintenance();
    json_object* begin(const std::string& iface,int mtu,int seconds,std::uint32_t peer,const NetworkPlanOptions& plan={});
    json_object* beginAddress(const std::string& iface,const std::string& address,int prefix,bool add,int seconds,std::uint32_t peer,const NetworkPlanOptions& plan={});
    json_object* beginRoute(const std::string& iface,const std::string& destination,const std::string& gateway,
                            int prefix,int metric,bool add,int seconds,std::uint32_t peer,const NetworkPlanOptions& plan={});
    json_object* beginLinkSettings(const std::string& iface,int speed,bool full,bool autoneg,int seconds,std::uint32_t peer,const std::string& control,const NetworkPlanOptions& plan={});
    bool linkSettingsEnabled() const;
    bool memberPreviewEnabled() const;
    json_object* previewMembers(json_object* request,int controlSocket);
    bool topologyEnabled() const;
    json_object* beginTopology(const std::string& iface,json_object* request,int seconds,
        std::uint32_t peer,const std::string& control,const NetworkPlanOptions& plan);
    json_object* beginDns(const std::string& iface,const std::vector<std::string>& servers,int seconds,std::uint32_t peer,const NetworkPlanOptions& plan={});
    json_object* beginDhcp(const std::string& iface,int seconds,std::uint32_t peer,const NetworkPlanOptions& plan={});
    bool dhcpEnabled() const { return enabled() && !vendor_.empty() && !manager_.empty(); }
    bool dnsEnabled() const { return !resolver_.empty() || dhcpEnabled(); }
    std::string pendingId();
    json_object* status();
    json_object* decide(const std::string& id,bool commit);
};
int runNetworkGuard(const std::string& path,int parentPipe,bool recover,const std::string& vendor,const std::string& manager);
