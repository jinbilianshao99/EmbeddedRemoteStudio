#include "memory.hpp"
#include "services.hpp"
#include "monitor_sources.hpp"
#include "network.hpp"
#include <net/if.h>
#include <memory>
#include <dirent.h>
#include <unistd.h>
#include <cstdlib>
#include <chrono>

#include <sys/utsname.h>
#include <sys/statvfs.h>
#include <sys/sysinfo.h>
#include <algorithm>
#include <array>
#include <fstream>
#include <sstream>
#include <stdexcept>

namespace {
using std::uint64_t;

void addBytes(json_object* data,const char* key,uint64_t value) {
    json_object_object_add(data,key,json_object_new_uint64(value));
}
}

void SystemMonitor::appendCpu(json_object* result) {
    std::ifstream file("/proc/stat");
    std::string line;
    std::map<std::string,CpuTimes> current;
    auto cores = json_object_new_array();
    json_object_object_add(result,"cpu_cores",cores);
    while (std::getline(file,line)) {
        std::istringstream row(line);
        std::string name;
        row >> name;
        if (name.compare(0,3,"cpu") != 0) break;
        std::array<std::uint64_t,8> ticks{};
        if (!(row >> ticks[0] >> ticks[1] >> ticks[2] >> ticks[3])) continue;
        for (unsigned i=4; i<ticks.size(); ++i) {
            if (!(row >> ticks[i])) break;
        }
        // guest and guest_nice are already included in user and nice.
        CpuTimes times;
        times.idle=ticks[3]+ticks[4];
        times.busy=ticks[0]+ticks[1]+ticks[2]+ticks[5]+ticks[6]+ticks[7];
        if(current.size()>=4097) break;
        current.emplace(name,times);
        json_object* value=nullptr;
        const auto previous=previous_.find(name);
        if (previous!=previous_.end() && times.busy>=previous->second.busy &&
            times.idle>=previous->second.idle) {
            const auto busy=times.busy-previous->second.busy;
            const auto idle=times.idle-previous->second.idle;
            if (busy || idle)
                value=json_object_new_double(100.0*busy/(double(busy)+idle));
        }
        if (name=="cpu") {
            json_object_object_add(result,"cpu_percent",value);
        } else {
            auto core=json_object_new_object();
            json_object_object_add(core,"name",json_object_new_string(name.c_str()));
            json_object_object_add(core,"percent",value);
            json_object_array_add(cores,core);
        }
    }
    previous_.swap(current);
}

json_object* SystemMonitor::coreSnapshot() {
    struct utsname name{};
    struct sysinfo info{};
    if (uname(&name) || sysinfo(&info))
        throw std::runtime_error("System statistics unavailable");

    auto data=json_object_new_object();
    json_object_object_add(data,"hostname",json_object_new_string(name.nodename));
    json_object_object_add(data,"architecture",json_object_new_string(name.machine));
    json_object_object_add(data,"kernel",json_object_new_string(name.release));
    json_object_object_add(data,"uptime_seconds",json_object_new_int64(info.uptime));
    appendCpu(data);

    std::ifstream meminfo("/proc/meminfo");
    const auto memory=parseMemory(meminfo,uint64_t(info.totalram)*info.mem_unit,
                                  uint64_t(info.freeram)*info.mem_unit);
    addBytes(data,"ram_bytes",memory.total);
    addBytes(data,"ram_available_bytes",memory.available);
    addBytes(data,"ram_used_bytes",memory.total-memory.available);
    addBytes(data,"ram_free_bytes",memory.free);
    addBytes(data,"ram_cached_bytes",memory.cached);
    json_object_object_add(data,"ram_available_estimated",json_object_new_boolean(memory.estimated));
    const auto swap=uint64_t(info.totalswap)*info.mem_unit;
    addBytes(data,"swap_bytes",swap);
    addBytes(data,"swap_used_bytes",swap-std::min(swap,uint64_t(info.freeswap)*info.mem_unit));

    for (unsigned i=0; i<3; ++i) {
        const char* keys[]={"load_1m","load_5m","load_15m"};
        json_object_object_add(data,keys[i],json_object_new_double(double(info.loads[i])/(1UL<<SI_LOAD_SHIFT)));
    }
    return data;
}

namespace {
using JsonRef=std::unique_ptr<json_object,decltype(&json_object_put)>;
std::map<std::string,studio::NetworkSample> readNetworkStats() {
    std::ifstream input("/proc/net/dev");
    auto result=monitor_source::counters(input);
    try {
        JsonRef primary(networkInterfaces(),json_object_put);
        for(std::size_t i=0;i<std::min<std::size_t>(256,json_object_array_length(primary.get()));++i) {
            const auto row=json_object_array_get_idx(primary.get(),i);
            const auto name=json_object_get_string(json_object_object_get(row,"name"));
            if(!name || !monitor_source::displayable(name) ||
               (!result.count(name) && result.size()>=256)) continue;
            auto get=[row](const char* key,std::uint64_t fallback) {
                auto value=json_object_object_get(row,key);
                return value?json_object_get_uint64(value):fallback;
            };
            auto idx=if_nametoindex(name);
            if(!idx || (!result.count(name) && (!json_object_object_get(row,"rx_bytes") ||
                                               !json_object_object_get(row,"tx_bytes")))) continue;
            auto& net=result[name];
            net.index=idx;
            net.rx=get("rx_bytes",net.rx); net.tx=get("tx_bytes",net.tx);
            net.rxErrors=monitor_source::fit32(get("rx_errors",net.rxErrors));
            net.txErrors=monitor_source::fit32(get("tx_errors",net.txErrors));
            net.rxDropped=monitor_source::fit32(get("rx_dropped",net.rxDropped));
            net.txDropped=monitor_source::fit32(get("tx_dropped",net.txDropped));
        }
    } catch(const std::runtime_error&) { /* cut-down kernel: keep procfs counters */ }
    for(auto it=result.begin();it!=result.end();) {
        auto& idx=it->second.index;
        if(!idx) std::ifstream("/sys/class/net/"+it->first+"/ifindex")>>idx;
        if(!idx) it=result.erase(it);
        else ++it;
    }
    return result;
}

void storage(const std::vector<std::string>& paths,json_object* details,studio::Sample* sample) {
    auto rows=details?json_object_new_array():nullptr;
    if(details) json_object_object_add(details,"mounts",rows);
    for(std::size_t index=0;index<paths.size();++index) {
        struct statvfs disk{};
        if(statvfs(paths[index].c_str(),&disk) || !disk.f_frsize ||
           disk.f_blocks>std::numeric_limits<std::uint64_t>::max()/disk.f_frsize) continue;
        const auto total=std::uint64_t(disk.f_blocks)*disk.f_frsize;
        const auto available=std::uint64_t(std::min(disk.f_blocks,disk.f_bavail))*disk.f_frsize;
        if(sample) {
            studio::DiskSample row;
            row.index=index; row.total=total/1024; row.free=available/1024;
            sample->disks.push_back(row);
        }
        if(details) {
            auto row=json_object_new_object();
            json_object_object_add(row,"path",json_object_new_string(paths[index].c_str()));
            addBytes(row,"index",index);
            addBytes(row,"total_bytes",total);
            addBytes(row,"available_bytes",available);
            json_object_array_add(rows,row);
            if(!index) {
                addBytes(details,"root_total_bytes",total);
                addBytes(details,"root_used_bytes",total-std::uint64_t(std::min(disk.f_blocks,disk.f_bfree))*disk.f_frsize);
                addBytes(details,"root_available_bytes",available);
            }
        }
    }
}
}

bool SystemMonitor::subscribe(json_object* params) {
    json_object* value=nullptr;
    if(json_object_object_get_ex(params,"top_processes",&value) && !value) return false;
    if(value && (!json_object_is_type(value,json_type_int) ||
       json_object_get_int64(value)<0 || json_object_get_int64(value)>500)) return false;
    const auto top=value?json_object_get_int(value):20;
    json_object* metrics=nullptr;
    if(json_object_object_get_ex(params,"metrics",&metrics) && !metrics) return false;
    bool net=true,disk=true,processes=true;
    if(metrics) {
        if(!json_object_is_type(metrics,json_type_array) ||
           !json_object_array_length(metrics) || json_object_array_length(metrics)>16) return false;
        net=false; disk=false; processes=value!=nullptr;
        for(std::size_t i=0;i<json_object_array_length(metrics);++i) {
            auto item=json_object_array_get_idx(metrics,i);
            if(!json_object_is_type(item,json_type_string)) return false;
            std::string name(json_object_get_string(item),json_object_get_string_len(item));
            if(name=="net") net=true;
            else if(name=="disk") disk=true;
            else if(name=="proc" || name=="processes") processes=true;
            else if(name!="cpu" && name!="mem" && name!="load" && name!="swap" && name!="uptime")
                return false;
        }
    }
    const auto saved=options;
    *this=SystemMonitor{};
    options=saved;
    topProcesses_=processes?std::min<unsigned>(top,options.maxProcesses):0;
    networkEnabled_=net;
    diskEnabled_=disk;
    return true;
}

void SystemMonitor::describe(json_object* details) {
    if(diskEnabled_) {
        std::ifstream mounts("/proc/mounts");
        mountPaths_=monitor_source::mounts(mounts);
        storage(mountPaths_,details,nullptr);
    }
    interfaceNames_.clear();
    if(networkEnabled_) {
        auto links=json_object_new_array();
        json_object_object_add(details,"interfaces",links);
        for(const auto& item:readNetworkStats()) {
            const auto index=item.second.index;
            if(!index) continue;
            interfaceNames_[index]=item.first;
            auto row=json_object_new_object();
            addBytes(row,"index",index);
            json_object_object_add(row,"name",json_object_new_string(item.first.c_str()));
            json_object_array_add(links,row);
        }
    }
    topologyKnown_=true;
    if(options.temperature) monitor_source::temperatures(details);
    addBytes(details,"top_processes",topProcesses_);
    addBytes(details,"min_interval_ms",options.minInterval);
    addBytes(details,"max_processes",options.maxProcesses);
}

json_object* SystemMonitor::snapshot() {
    JsonRef data(coreSnapshot(),json_object_put);
    describe(data.get());
    return data.release();
}
void SystemMonitor::appendProcesses(studio::Sample& result) {
    struct CloseDirectory { void operator()(DIR* dir) const { closedir(dir); } };
    std::unique_ptr<DIR,CloseDirectory> entries(opendir("/proc"));
    if(!entries) return;
    const auto clockTicks=sysconf(_SC_CLK_TCK), pageSize=sysconf(_SC_PAGESIZE);
    if(clockTicks<=0 || pageSize<=0) return;
    const auto sampleTime=std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
    const double elapsed=lastProcessSample_ && std::uint64_t(sampleTime)>lastProcessSample_?
        (sampleTime-lastProcessSample_)*0.001:0;
    std::map<unsigned,ProcessTimes> current;
    unsigned inspected=0;
    while(inspected<4096) {
        auto entry=readdir(entries.get());
        if(!entry) break;
        char* trailing=nullptr;
        auto pid=std::strtoul(entry->d_name,&trailing,10);
        if(!pid || pid>0xffffffffu || *trailing) continue;
        ++inspected;
        const auto base="/proc/"+std::to_string(pid);
        std::ifstream stat(base+"/stat");
        std::string line;
        if(!std::getline(stat,line) || line.size()>8192) continue;
        const auto right=line.rfind(')');
        if(right==std::string::npos || right+2>=line.size()) continue;
        std::istringstream fields(line.substr(right+2));
        std::string skipped;
        std::uint64_t user=0,system=0,start=0;
        for(unsigned field=3;field<=22 && fields;++field) {
            if(field==14) fields>>user;
            else if(field==15) fields>>system;
            else if(field==22) fields>>start;
            else fields>>skipped;
        }
        if(!fields || !start) continue;
        ProcessTimes record;
        record.ticks=user+system;
        record.start=start;
        current.emplace(pid,record);
        studio::ProcessSample sample;
        sample.pid=pid;
        const auto previous=processes_.find(pid);
        if(elapsed>0 && previous!=processes_.end() && previous->second.start==start &&
           record.ticks>=previous->second.ticks) {
            const auto usage=10000.0*(record.ticks-previous->second.ticks)/(elapsed*clockTicks);
            sample.cpu=std::min(usage,65534.0);
        }
        std::uint64_t total=0,rss=0;
        if(std::ifstream(base+"/statm")>>total>>rss)
            sample.rss=std::min<std::uint64_t>((rss*pageSize)/1024,0xffffffffu);
        result.processes.push_back(sample);
    }
    processes_.swap(current);
    lastProcessSample_=sampleTime;
    std::sort(result.processes.begin(),result.processes.end(),[](const studio::ProcessSample& a,const studio::ProcessSample& b){
        return a.cpu==b.cpu?a.rss>b.rss:a.cpu>b.cpu;
    });
    if(inspected>=4096 || result.processes.size()>topProcesses_) result.flags|=4;
    if(result.processes.size()>topProcesses_) result.processes.resize(topProcesses_);
}

studio::Sample SystemMonitor::sample() {
    using Json=std::unique_ptr<json_object,decltype(&json_object_put)>;
    Json snapshotData(coreSnapshot(),json_object_put);
    auto value=[&](const char* key){return json_object_object_get(snapshotData.get(),key);};
    auto bytes=[&](const char* key){return json_object_get_uint64(value(key));};
    const auto kb=[&](const char* key){return bytes(key)/1024;};
    auto percent=[](json_object* item){
        return item?std::uint16_t(json_object_get_double(item)*100+0.5):studio::Sample::missing;
    };
    studio::Sample result;
    result.stamp=std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    result.uptime=bytes("uptime_seconds");
    result.load={{float(json_object_get_double(value("load_1m"))),float(json_object_get_double(value("load_5m"))),
        float(json_object_get_double(value("load_15m")))}};
    result.memory={{kb("ram_bytes"),kb("ram_available_bytes"),kb("ram_free_bytes"),kb("ram_cached_bytes"),
        kb("swap_bytes"),(bytes("swap_bytes")-bytes("swap_used_bytes"))/1024}};
    result.cpu=percent(value("cpu_percent"));
    if(result.cpu==studio::Sample::missing) result.flags|=1;
    if(json_object_get_boolean(value("ram_available_estimated"))) result.flags|=2;
    auto cores=value("cpu_cores");
    for(std::size_t i=0;i<std::min<std::size_t>(4096,json_object_array_length(cores));++i)
        result.cores.push_back(percent(json_object_object_get(json_object_array_get_idx(cores,i),"percent")));
    if(diskEnabled_) {
        std::ifstream mounts("/proc/mounts");
        const auto current=monitor_source::mounts(mounts);
        if(!topologyKnown_) mountPaths_=current;
        else if(current!=mountPaths_) result.flags|=8;
        if(current==mountPaths_) storage(mountPaths_,nullptr,&result);
    }
    if(networkEnabled_) {
        const auto current=readNetworkStats();
        std::map<std::string,studio::NetworkSample> latest;
        if(topologyKnown_ && current.size()!=interfaceNames_.size()) result.flags|=8;
        for(const auto& entry:current) {
            auto net=entry.second;
            if(topologyKnown_) {
                const auto expected=interfaceNames_.find(net.index);
                if(expected==interfaceNames_.end() || expected->second!=entry.first) {
                    result.flags|=8;
                    continue;
                }
            }
            const auto previous=network_.find(entry.first);
            if(previous!=network_.end() && previous->second.index==net.index) {
                net.rx=monitor_source::extendCounter(previous->second.rx,net.rx);
                net.tx=monitor_source::extendCounter(previous->second.tx,net.tx);
            }
            latest.emplace(entry.first,net);
            result.network.push_back(net);
        }
        network_.swap(latest);
    }
    if(topProcesses_) appendProcesses(result);
    return result;
}
