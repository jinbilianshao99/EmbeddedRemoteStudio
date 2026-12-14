#include "capability.hpp"
#include "network_eth_program.hpp"
#include "protocol.hpp"

#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <linux/ethtool.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <cerrno>
#include <chrono>
#include <algorithm>
#include <cstring>
#include <map>
#include <mutex>
#include <string>

namespace {

// 探测总预算；单项阻塞（文件读/netlink 收包）都不允许把预算耗穿。
const unsigned probeBudgetMs = 200;
const std::size_t fileHeadBytes = 1024;
const int netlinkTimeoutUs = 30000;

// 不读环境变量 PATH：探测结果不能取决于调用者的环境。
const char* const searchPath[] = {
    "/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin", "/system/bin"};

struct Budget {
    using Clock=std::chrono::steady_clock;
    Clock::time_point deadline;
    explicit Budget(unsigned ms):deadline(Clock::now()+std::chrono::milliseconds(std::min(ms,probeBudgetMs))) {}
    bool expired() const { return Clock::now()>=deadline; }
};

struct Probe {
    bool available = false;
    std::string reason;
    std::string path;
    long zones = -1;
};

const char* errorName(int code) {
    switch(code) {
    case ENOSYS: return "ENOSYS";
    case EPERM: return "EPERM";
    case EACCES: return "EACCES";
    case ENOENT: return "ENOENT";
    case EINVAL: return "EINVAL";
    case EOPNOTSUPP: return "EOPNOTSUPP";
    case EAFNOSUPPORT: return "EAFNOSUPPORT";
    case ENODEV: return "ENODEV";
    case ENOTTY: return "ENOTTY";
    case EMFILE: return "EMFILE";
    case EIO: return "EIO";
    default: return "unavailable";
    }
}

Probe missing(const char* reason) {
    Probe probe;
    probe.reason = reason;
    return probe;
}

bool readableFile(const char* path) {
    const int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if(fd < 0) return false;
    struct stat info = {};
    const bool regular = fstat(fd, &info) == 0 && S_ISREG(info.st_mode);
    close(fd);
    return regular;
}

bool readableDirectory(const char* path) {
    const int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_DIRECTORY);
    if(fd < 0) return false;
    close(fd);
    return true;
}

bool readHead(const char* path, std::string& text) {
    const int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if(fd < 0) return false;
    char buffer[fileHeadBytes];
    const ssize_t count = read(fd, buffer, sizeof(buffer));
    close(fd);
    if(count < 0) return false;
    text.assign(buffer, static_cast<std::size_t>(count));
    return true;
}

std::string findExecutable(const char* name) {
    for(std::size_t i = 0; i < sizeof(searchPath) / sizeof(searchPath[0]); ++i) {
        const std::string candidate = std::string(searchPath[i]) + "/" + name;
        struct stat info = {};
        if(stat(candidate.c_str(), &info) == 0 && S_ISREG(info.st_mode) && access(candidate.c_str(), X_OK) == 0)
            return candidate;
    }
    return std::string();
}

Probe probeCommand(const char* name,bool needsVersion=false) {
    Probe probe;
    probe.path = findExecutable(name);
    if(probe.path.empty()) {
        probe.reason = "not found";
        return probe;
    }
    // Existence does not establish that the executable can run on this
    // target. Never start arbitrary binaries while answering CAPABILITIES.
    if(needsVersion) {
        probe.reason = "version_not_verified";
        return probe;
    }
    probe.available = true;
    return probe;
}

bool netlinkRequest(int protocol, const void* request, std::size_t size, std::string& reply) {
    const int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, protocol);
    if(fd < 0) return false;
    timeval wait = {0, 0};
    wait.tv_usec = netlinkTimeoutUs;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &wait, sizeof(wait));
    sockaddr_nl local = {};
    local.nl_family = AF_NETLINK;
    bool ok = bind(fd, reinterpret_cast<sockaddr*>(&local), sizeof(local)) == 0;
    if(ok) {
        sockaddr_nl kernel = {};
        kernel.nl_family = AF_NETLINK;
        ok = sendto(fd, request, size, 0, reinterpret_cast<sockaddr*>(&kernel), sizeof(kernel)) ==
             static_cast<ssize_t>(size);
        if(ok) {
            char buffer[4096];
            const ssize_t count = recv(fd, buffer, sizeof(buffer), 0);
            ok = count > 0;
            if(ok) reply.assign(buffer, static_cast<std::size_t>(count));
        }
    }
    close(fd);
    return ok;
}

bool netlinkFamilyPresent(const std::string& reply) {
    if(reply.size() < sizeof(nlmsghdr)) return false;
    const nlmsghdr* header = reinterpret_cast<const nlmsghdr*>(reply.data());
    if(header->nlmsg_type == NLMSG_ERROR || header->nlmsg_len > reply.size()) return false;
    std::size_t position = NLMSG_ALIGN(sizeof(nlmsghdr)) + NLMSG_ALIGN(GENL_HDRLEN);
    while(position + NLA_HDRLEN <= header->nlmsg_len) {
        const nlattr* attribute = reinterpret_cast<const nlattr*>(reply.data() + position);
        if(attribute->nla_len < NLA_HDRLEN || position + attribute->nla_len > header->nlmsg_len) break;
        if(attribute->nla_type == CTRL_ATTR_FAMILY_ID) return true;
        position += NLA_ALIGN(attribute->nla_len);
    }
    return false;
}

Probe probeEpoll(Budget& budget) {
    if(budget.expired()) return missing("probe_timeout");
    const int fd = epoll_create1(EPOLL_CLOEXEC);
    if(fd < 0) return missing(errorName(errno));
    close(fd);
    Probe probe;
    probe.available = true;
    return probe;
}

Probe probePidfd(Budget& budget) {
    if(budget.expired()) return missing("probe_timeout");
#if defined(SYS_pidfd_open)
    const long fd = syscall(SYS_pidfd_open, static_cast<pid_t>(getpid()), 0);
    if(fd < 0) return missing(errorName(errno));
    close(static_cast<int>(fd));
    Probe probe;
    probe.available = true;
    return probe;
#else
    return missing("no SYS_pidfd_open");
#endif
}

Probe probeCgroupV2(Budget& budget) {
    if(budget.expired()) return missing("probe_timeout");
    if(!readableFile("/sys/fs/cgroup/cgroup.controllers")) return missing("no cgroup.controllers");
    Probe probe;
    probe.available = true;
    return probe;
}

Probe probeOpenat2(Budget& budget) {
    if(budget.expired()) return missing("probe_timeout");
#if defined(SYS_openat2)
    struct OpenHow {
        std::uint64_t flags;
        std::uint64_t mode;
        std::uint64_t resolve;
    };
    OpenHow how = {O_RDONLY | O_CLOEXEC, 0, 0};
    const long fd = syscall(SYS_openat2, AT_FDCWD, "/", &how, sizeof(how));
    if(fd >= 0) {
        close(static_cast<int>(fd));
        Probe probe;
        probe.available = true;
        return probe;
    }
    // ENOSYS 才是内核没有该 syscall；EPERM/EINVAL 是 seccomp 或参数问题，能力本身在。
    if(errno == ENOSYS) return missing("ENOSYS");
    Probe probe;
    probe.available = true;
    return probe;
#else
    return missing("no SYS_openat2");
#endif
}

Probe probeMemAvailable(Budget& budget) {
    if(budget.expired()) return missing("probe_timeout");
    std::string text;
    if(!readHead("/proc/meminfo", text)) return missing("no /proc/meminfo");
    if(text.find("MemAvailable") == std::string::npos) return missing("no MemAvailable");
    Probe probe;
    probe.available = true;
    return probe;
}

Probe probeNetlinkRoute(Budget& budget) {
    if(budget.expired()) return missing("probe_timeout");
    struct Request {
        nlmsghdr header;
        ifinfomsg info;
    } request = {};
    request.header.nlmsg_len = sizeof(request);
    request.header.nlmsg_type = RTM_GETLINK;
    request.header.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    request.header.nlmsg_seq = 1;
    request.info.ifi_family = AF_UNSPEC;
    std::string reply;
    if(!netlinkRequest(NETLINK_ROUTE, &request, sizeof(request), reply)) return missing("no RTM_GETLINK reply");
    if(reply.size() < sizeof(nlmsghdr)) return missing("short netlink reply");
    const nlmsghdr* header = reinterpret_cast<const nlmsghdr*>(reply.data());
    if(header->nlmsg_len < sizeof(nlmsghdr) || header->nlmsg_len > reply.size()) return missing("bad netlink reply");
    if(header->nlmsg_type == NLMSG_ERROR) return missing("netlink error");
    if(header->nlmsg_type != RTM_NEWLINK && header->nlmsg_type != NLMSG_DONE) return missing("unexpected netlink type");
    Probe probe;
    probe.available = true;
    return probe;
}

Probe probeEthtoolNetlink(Budget& budget) {
    if(budget.expired()) return missing("probe_timeout");
    const char* family = "ethtool";
    const std::size_t familyLength = sizeof("ethtool");  // 含结尾 NUL；必须是常量表达式，否则成了 VLA
    char request[NLMSG_ALIGN(sizeof(nlmsghdr)) + NLMSG_ALIGN(GENL_HDRLEN) + NLA_ALIGN(NLA_HDRLEN + familyLength)] = {};
    nlmsghdr* header = reinterpret_cast<nlmsghdr*>(request);
    header->nlmsg_len = NLMSG_ALIGN(sizeof(nlmsghdr)) + NLMSG_ALIGN(GENL_HDRLEN);
    header->nlmsg_type = GENL_ID_CTRL;
    header->nlmsg_flags = NLM_F_REQUEST;
    header->nlmsg_seq = 1;
    genlmsghdr* genl = reinterpret_cast<genlmsghdr*>(request + NLMSG_ALIGN(sizeof(nlmsghdr)));
    genl->cmd = CTRL_CMD_GETFAMILY;
    genl->version = 1;
    nlattr* attribute = reinterpret_cast<nlattr*>(request + header->nlmsg_len);
    attribute->nla_type = CTRL_ATTR_FAMILY_NAME;
    attribute->nla_len = NLA_HDRLEN + familyLength;
    std::memcpy(reinterpret_cast<char*>(attribute) + NLA_HDRLEN, family, familyLength);
    header->nlmsg_len += NLA_ALIGN(attribute->nla_len);
    std::string reply;
    if(!netlinkRequest(NETLINK_GENERIC, request, header->nlmsg_len, reply)) return missing("no family reply");
    if(!netlinkFamilyPresent(reply)) return missing("no ethtool family");
    Probe probe;
    probe.available = true;
    return probe;
}

Probe probeEthtoolIoctl(Budget& budget) {
    if(budget.expired()) return missing("probe_timeout");
    struct if_nameindex* list = if_nameindex();
    if(!list) return missing("no interfaces");
    const int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    Probe probe;
    bool tried = false;
    for(std::size_t i = 0; list[i].if_index != 0 && list[i].if_name; ++i) {
        if(budget.expired()) {
            probe.reason = "probe_timeout";
            break;
        }
        if(std::strcmp(list[i].if_name, "lo") == 0) continue;
        tried = true;
        ifreq request = {};
        std::strncpy(request.ifr_name, list[i].if_name, IFNAMSIZ - 1);
        ethtool_drvinfo info = {};
        info.cmd = ETHTOOL_GDRVINFO;
        request.ifr_data = reinterpret_cast<char*>(&info);
        if(fd >= 0 && ioctl(fd, SIOCETHTOOL, &request) == 0) {
            probe.available = true;
            break;
        }
    }
    if(fd >= 0) close(fd);
    if_freenameindex(list);
    if(!probe.available && probe.reason.empty()) probe.reason = tried ? "no ETHTOOL_GDRVINFO" : "no non-lo interface";
    return probe;
}

Probe probeSystemd(Budget& budget) {
    if(budget.expired()) return missing("probe_timeout");
    if(!readableDirectory("/run/systemd/system")) return missing("no /run/systemd/system");
    Probe probe = probeCommand("systemctl",true);
    if(probe.path.empty()) probe.reason = "no systemctl";
    return probe;
}

Probe probeThermal(Budget& budget) {
    if(budget.expired()) return missing("probe_timeout");
    DIR* directory = opendir("/sys/class/thermal");
    if(!directory) return missing("no /sys/class/thermal");
    Probe probe;
    unsigned scanned = 0;
    while(dirent* entry = readdir(directory)) {
        if(++scanned > 256 || budget.expired()) {
            if(budget.expired()) probe.reason = "probe_timeout";
            break;
        }
        if(std::strncmp(entry->d_name, "thermal_zone", 12) != 0) continue;
        const std::string path = std::string("/sys/class/thermal/") + entry->d_name + "/temp";
        if(!readableFile(path.c_str())) continue;
        if(probe.zones < 0) probe.zones = 0;
        ++probe.zones;
    }
    closedir(directory);
    if(probe.zones < 0) {
        if(probe.reason.empty()) probe.reason = "no readable thermal zone";
        return probe;
    }
    probe.available = true;
    return probe;
}

Probe probeCorePipe(Budget& budget) {
    if(budget.expired()) return missing("probe_timeout");
    std::string text;
    if(!readHead("/proc/sys/kernel/core_pattern", text)) return missing("no core_pattern");
    if(text.empty() || text[0] != '|') return missing("core_pattern is not a pipe");
    Probe probe;
    probe.available = true;
    return probe;
}

Probe probeProcStat(Budget& budget) {
    if(budget.expired()) return missing("probe_timeout");
    if(!readableFile("/proc/stat")) return missing("no /proc/stat");
    Probe probe;
    probe.available = true;
    return probe;
}

Probe probeProcNet(Budget& budget) {
    if(budget.expired()) return missing("probe_timeout");
    if(!readableFile("/proc/net/dev")) return missing("no /proc/net/dev");
    Probe probe;
    probe.available = true;
    return probe;
}

Probe probeSysfsNet(Budget& budget) {
    if(budget.expired()) return missing("probe_timeout");
    if(!readableDirectory("/sys/class/net")) return missing("no /sys/class/net");
    Probe probe;
    probe.available = true;
    return probe;
}

Probe probeEthtoolCommand(Budget& budget) {
    if(budget.expired()) return missing("probe_timeout");
    networkCli::Program tool;
    if(!networkCli::eligible(tool.policy.get())) return missing("ethtool query disabled by policy");
    if(tool.executable.fd<0) return missing("trusted ethtool executable unavailable");
    Probe probe;
    probe.path = tool.path;
    probe.available = true; // Installed and authorized, not evidence of any driver feature.
    return probe;
}

Probe probeReadelf(Budget& budget) {
    if(budget.expired()) return missing("probe_timeout");
    return probeCommand("readelf",true);
}

Probe probeFileCommand(Budget& budget) {
    if(budget.expired()) return missing("probe_timeout");
    return probeCommand("file",true);
}

Probe probeObjdump(Budget& budget) {
    if(budget.expired()) return missing("probe_timeout");
    return probeCommand("objdump",true);
}

Probe probeTcpdump(Budget& budget) {
    if(budget.expired()) return missing("probe_timeout");
    return probeCommand("tcpdump");
}

Probe probeSs(Budget& budget) {
    if(budget.expired()) return missing("probe_timeout");
    return probeCommand("ss");
}

Probe probePing(Budget& budget) {
    if(budget.expired()) return missing("probe_timeout");
    return probeCommand("ping");
}

Probe probeTracepath(Budget& budget) {
    if(budget.expired()) return missing("probe_timeout");
    return probeCommand("tracepath");
}

typedef Probe (*ProbeFunction)(Budget&);

struct ProbeEntry {
    const char* name;
    ProbeFunction probe;
};

const ProbeEntry probeTable[] = {
    {"epoll", probeEpoll},
    {"pidfd", probePidfd},
    {"cgroup_v2", probeCgroupV2},
    {"openat2", probeOpenat2},
    {"mem_available", probeMemAvailable},
    {"netlink_route", probeNetlinkRoute},
    {"ethtool_netlink", probeEthtoolNetlink},
    {"ethtool_ioctl", probeEthtoolIoctl},
    {"ethtool_cmd", probeEthtoolCommand},
    {"systemd", probeSystemd},
    {"thermal", probeThermal},
    {"proc_stat", probeProcStat},
    {"proc_net", probeProcNet},
    {"sysfs_net", probeSysfsNet},
    {"readelf", probeReadelf},
    {"file_cmd", probeFileCommand},
    {"objdump", probeObjdump},
    {"core_pipe", probeCorePipe},
    {"tcpdump", probeTcpdump},
    {"ss", probeSs},
    {"ping", probePing},
    {"tracepath", probeTracepath},
};

void addProbe(json_object* capabilities, const char* name, const Probe& probe) {
    json_object* entry = json_object_new_object();
    const bool unknown=probe.reason=="probe_timeout" || probe.reason=="version_not_verified";
    json_object_object_add(entry, "available", json_object_new_boolean(probe.available && !unknown));
    json_object_object_add(entry, "status", json_object_new_string(unknown?"unknown":probe.available?"available":"unavailable"));
    if(!probe.reason.empty())
        json_object_object_add(entry, "reason", json_object_new_string(probe.reason.c_str()));
    if(!probe.path.empty()) json_object_object_add(entry, "path", json_object_new_string(probe.path.c_str()));
    if(probe.zones >= 0) json_object_object_add(entry, "zones", json_object_new_int(static_cast<int>(probe.zones)));
    json_object_object_add(capabilities, name, entry);
}

std::mutex probeMutex;
std::mutex cacheMutex;
std::map<std::string, bool> cache;
bool probed = false;

void remember(json_object* capabilities) {
    std::map<std::string, bool> snapshot;
    json_object_object_foreach(capabilities, key, value) {
        json_object* available = json_object_object_get(value, "available");
        snapshot[key] = json_object_get_boolean(available) != 0;
    }
    std::lock_guard<std::mutex> guard(cacheMutex);
    cache.swap(snapshot);
    probed = true;
}
}

json_object* probeCapabilities(unsigned budgetMs) {
    std::lock_guard<std::mutex> guard(probeMutex);
    Budget budget(budgetMs);
    json_object* capabilities = json_object_new_object();
    bool timedOut = false;
    for(std::size_t i = 0; i < sizeof(probeTable) / sizeof(probeTable[0]); ++i) {
        Probe probe;
        if(timedOut || budget.expired()) {
            timedOut = true;
            probe.reason = "probe_timeout";
        } else {
            probe = probeTable[i].probe(budget);
            if(probe.reason == "probe_timeout") timedOut = true;
        }
        addProbe(capabilities, probeTable[i].name, probe);
    }
    // §9.2.1 uses *_cmd keys. Keep the original keys for existing hosts.
    for(const auto name:{"readelf","objdump","tcpdump","ss","ping","tracepath"}) {
        auto entry=json_object_object_get(capabilities,name);
        json_object_object_add(capabilities,(std::string(name)+"_cmd").c_str(),json_object_get(entry));
    }
    json_object* result = json_object_new_object();
    const auto stamp=std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    json_object_object_add(result, "probed_at_ms", json_object_new_int64(stamp));
    json_object_object_add(result, "agent_version", json_object_new_string("2.0.0"));
    json_object_object_add(result, "protocol_version", json_object_new_int(studio::version));
    json_object_object_add(result, "capabilities", capabilities);
    if(timedOut) json_object_object_add(result, "probe_timeout", json_object_new_boolean(true));
    remember(capabilities);
    return result;
}

bool capabilityAvailable(const char* name) {
    if(!name) return false;
    std::lock_guard<std::mutex> guard(cacheMutex);
    if(!probed) return false;
    std::map<std::string, bool>::const_iterator found = cache.find(name);
    return found != cache.end() && found->second;
}
