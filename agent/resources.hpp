#pragma once
#include <json-c/json.h>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <stdexcept>

enum class ResourceKind { Worker, FileTransfer, PtySession, Stream, Task };

struct ResourceLimits {
    unsigned maxWorkers=4, blockingIoThreads=2, maxConnections=4, maxTasks=64;
    unsigned maxFileTransfers=2, maxPtySessions=4, maxStreamsPerSession=8;
    std::size_t maxTaskOutput=1048576, connSendQueueBytes=1048576, connRecvQueueBytes=1048576;
    bool fileService=true;
    std::size_t fileWindowBytes=1048576;
    std::uint64_t maxStagingBytes=536870912;
    std::uint64_t idempotencyRetentionMs=86400000, unknownRetentionMs=604800000, historyRetentionMs=604800000;
};

// 从 agent.json 的 "resource" 段读取；缺项用默认值，越界抛 std::runtime_error（config-check 会捕获）
ResourceLimits readResourceLimits(json_object* configuration);

class Resources {
public:
    explicit Resources(const ResourceLimits& limits);
    bool acquire(ResourceKind kind);       // false = 已达上限，调用方回 7003 RESOURCE_LIMIT
    void release(ResourceKind kind);
    unsigned inUse(ResourceKind kind) const;
    json_object* stats() const;            // {"limits":{...},"inUse":{...}}
    const ResourceLimits& limits() const;

private:
    unsigned capOf(ResourceKind kind) const;
    static std::size_t indexOf(ResourceKind kind);
    ResourceLimits limits_;
    unsigned used_[5];
    mutable std::mutex mutex_;
};

class ResourceLimitExceeded : public std::runtime_error {
public:
    explicit ResourceLimitExceeded(const char* message) : std::runtime_error(message) {}
};

class ResourceLease {
public:
    ResourceLease(Resources& resources,ResourceKind kind)
        : resources_(resources),kind_(kind),acquired_(resources.acquire(kind)) {}
    ~ResourceLease() { if(acquired_) resources_.release(kind_); }
    ResourceLease(const ResourceLease&)=delete;
    ResourceLease& operator=(const ResourceLease&)=delete;
    explicit operator bool() const { return acquired_; }
private:
    Resources& resources_;
    ResourceKind kind_;
    bool acquired_;
};
