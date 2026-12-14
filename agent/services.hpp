#pragma once

#include <json-c/json.h>
#include "sample.hpp"
#include <cstdint>
#include <map>
#include <string>

struct MonitorOptions {
    bool enabled=true,temperature=true;
    unsigned minInterval=1000,maxProcesses=500;
};

class SystemMonitor {
public:
    MonitorOptions options;
    bool subscribe(json_object* params);
    void describe(json_object* details);
    json_object* snapshot();
    studio::Sample sample();

private:
    json_object* coreSnapshot();
    std::vector<std::string> mountPaths_;
    std::map<unsigned,std::string> interfaceNames_;
    std::map<std::string,studio::NetworkSample> network_;
    unsigned topProcesses_=20;
    bool networkEnabled_=true,diskEnabled_=true,topologyKnown_=false;
    struct CpuTimes {
        std::uint64_t busy = 0;
        std::uint64_t idle = 0;
    };
    std::map<std::string, CpuTimes> previous_;
    struct ProcessTimes { std::uint64_t ticks=0, start=0; };
    std::map<unsigned,ProcessTimes> processes_;
    std::uint64_t lastProcessSample_=0;
    void appendProcesses(studio::Sample& result);
    void appendCpu(json_object* result);
};
