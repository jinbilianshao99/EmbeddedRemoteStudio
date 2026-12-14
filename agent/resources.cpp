#include "resources.hpp"

#include <stdexcept>
#include <string>

namespace {
const unsigned maxWorkersCap = 16;
const unsigned blockingIoCap = 8;
const unsigned maxConnectionsCap = 64;
const unsigned maxTasksCap = 1024;
const unsigned maxFileTransfersCap = 16;
const unsigned maxPtySessionsCap = 32;
const unsigned maxStreamsCap = 64;
const std::int64_t minQueueBytes = 4096;
const std::int64_t maxQueueBytes = 64 * 1024 * 1024;
const std::int64_t minStagingBytes = 1024 * 1024;
const std::int64_t maxStagingBytes = 16LL * 1024 * 1024 * 1024;

std::int64_t integer(json_object* section,const char* key,std::int64_t fallback,
                     std::int64_t minimum,std::int64_t maximum,const char* group="resource.") {
    json_object* value=section?json_object_object_get(section,key):nullptr;
    if(!value) return fallback;
    if(!json_object_is_type(value,json_type_int))
        throw std::runtime_error(std::string(group)+key+" must be an integer");
    const std::int64_t number=json_object_get_int64(value);
    if(number<minimum || number>maximum)
        throw std::runtime_error(std::string(group)+key+" is outside its supported range");
    return number;
}
}

ResourceLimits readResourceLimits(json_object* configuration) {
    json_object* section=nullptr;
    if(configuration) {
        section=json_object_object_get(configuration,"resource");
        if(section && !json_object_is_type(section,json_type_object))
            throw std::runtime_error("resource configuration must be an object");
    }
    ResourceLimits limits;
    limits.maxWorkers=static_cast<unsigned>(integer(section,"max_workers",limits.maxWorkers,1,maxWorkersCap));
    limits.blockingIoThreads=static_cast<unsigned>(
        integer(section,"blocking_io_threads",limits.blockingIoThreads,1,blockingIoCap));
    // 与 AgentConfig::maxConnections 同界，避免两处校验给出不同结论。
    limits.maxConnections=static_cast<unsigned>(
        integer(section,"max_connections",limits.maxConnections,2,maxConnectionsCap));
    limits.maxTasks=static_cast<unsigned>(integer(section,"max_tasks",limits.maxTasks,1,maxTasksCap));
    limits.maxFileTransfers=static_cast<unsigned>(
        integer(section,"max_file_transfers",limits.maxFileTransfers,1,maxFileTransfersCap));
    limits.maxPtySessions=static_cast<unsigned>(
        integer(section,"max_pty_sessions",limits.maxPtySessions,1,maxPtySessionsCap));
    limits.maxStreamsPerSession=static_cast<unsigned>(
        integer(section,"max_streams_per_session",limits.maxStreamsPerSession,1,maxStreamsCap));
    limits.maxTaskOutput=static_cast<std::size_t>(integer(section,"max_task_output",
        static_cast<std::int64_t>(limits.maxTaskOutput),minQueueBytes,maxQueueBytes));
    limits.connSendQueueBytes=static_cast<std::size_t>(integer(section,"conn_send_queue_bytes",
        static_cast<std::int64_t>(limits.connSendQueueBytes),minQueueBytes,maxQueueBytes));
    limits.connRecvQueueBytes=static_cast<std::size_t>(integer(section,"conn_recv_queue_bytes",
        static_cast<std::int64_t>(limits.connRecvQueueBytes),minQueueBytes,maxQueueBytes));
    limits.maxStagingBytes=static_cast<std::uint64_t>(integer(section,"max_staging_bytes",
        static_cast<std::int64_t>(limits.maxStagingBytes),minStagingBytes,maxStagingBytes));
    auto task=configuration?json_object_object_get(configuration,"task"):nullptr;
    if(task && !json_object_is_type(task,json_type_object))
        throw std::runtime_error("task configuration must be an object");
    const std::int64_t maxRetention=365LL*86400000;
    limits.idempotencyRetentionMs=integer(task,"idempotency_retention_ms",limits.idempotencyRetentionMs,1,maxRetention,"task.");
    limits.unknownRetentionMs=integer(task,"unknown_retention_ms",limits.unknownRetentionMs,1,maxRetention,"task.");
    limits.historyRetentionMs=integer(task,"history_retention_ms",limits.historyRetentionMs,1,maxRetention,"task.");
    if(limits.unknownRetentionMs<limits.idempotencyRetentionMs)
        throw std::runtime_error("task.unknown_retention_ms must cover the idempotency retention period");
    return limits;
}

Resources::Resources(const ResourceLimits& limits) : limits_(limits) {
    for(std::size_t i=0;i<5;++i) used_[i]=0;
}

std::size_t Resources::indexOf(ResourceKind kind) {
    switch(kind) {
    case ResourceKind::Worker: return 0;
    case ResourceKind::FileTransfer: return 1;
    case ResourceKind::PtySession: return 2;
    case ResourceKind::Stream: return 3;
    case ResourceKind::Task: return 4;
    }
    return 4;
}

unsigned Resources::capOf(ResourceKind kind) const {
    switch(kind) {
    case ResourceKind::Worker: return limits_.maxWorkers;
    case ResourceKind::FileTransfer: return limits_.maxFileTransfers;
    case ResourceKind::PtySession: return limits_.maxPtySessions;
    case ResourceKind::Stream: return limits_.maxStreamsPerSession;
    case ResourceKind::Task: return limits_.maxTasks;
    }
    return limits_.maxTasks;
}

bool Resources::acquire(ResourceKind kind) {
    std::lock_guard<std::mutex> guard(mutex_);
    unsigned& used=used_[indexOf(kind)];
    if(used>=capOf(kind)) return false;
    ++used;
    return true;
}

void Resources::release(ResourceKind kind) {
    std::lock_guard<std::mutex> guard(mutex_);
    unsigned& used=used_[indexOf(kind)];
    if(used>0) --used;
}

unsigned Resources::inUse(ResourceKind kind) const {
    std::lock_guard<std::mutex> guard(mutex_);
    return used_[indexOf(kind)];
}

json_object* Resources::stats() const {
    json_object* limits=json_object_new_object();
    json_object_object_add(limits,"max_workers",json_object_new_int(static_cast<int>(limits_.maxWorkers)));
    json_object_object_add(limits,"blocking_io_threads",json_object_new_int(static_cast<int>(limits_.blockingIoThreads)));
    json_object_object_add(limits,"max_connections",json_object_new_int(static_cast<int>(limits_.maxConnections)));
    json_object_object_add(limits,"max_tasks",json_object_new_int(static_cast<int>(limits_.maxTasks)));
    json_object_object_add(limits,"max_file_transfers",json_object_new_int(static_cast<int>(limits_.maxFileTransfers)));
    json_object_object_add(limits,"max_pty_sessions",json_object_new_int(static_cast<int>(limits_.maxPtySessions)));
    json_object_object_add(limits,"max_streams_per_session",json_object_new_int(static_cast<int>(limits_.maxStreamsPerSession)));
    json_object_object_add(limits,"max_task_output",json_object_new_int64(static_cast<std::int64_t>(limits_.maxTaskOutput)));
    json_object_object_add(limits,"conn_send_queue_bytes",json_object_new_int64(static_cast<std::int64_t>(limits_.connSendQueueBytes)));
    json_object_object_add(limits,"conn_recv_queue_bytes",json_object_new_int64(static_cast<std::int64_t>(limits_.connRecvQueueBytes)));
    json_object_object_add(limits,"max_staging_bytes",json_object_new_int64(static_cast<std::int64_t>(limits_.maxStagingBytes)));
    std::lock_guard<std::mutex> guard(mutex_);
    json_object* usage=json_object_new_object();
    json_object_object_add(usage,"workers",json_object_new_int(static_cast<int>(used_[indexOf(ResourceKind::Worker)])));
    json_object_object_add(usage,"fileTransfers",json_object_new_int(static_cast<int>(used_[indexOf(ResourceKind::FileTransfer)])));
    json_object_object_add(usage,"ptySessions",json_object_new_int(static_cast<int>(used_[indexOf(ResourceKind::PtySession)])));
    json_object_object_add(usage,"streams",json_object_new_int(static_cast<int>(used_[indexOf(ResourceKind::Stream)])));
    json_object_object_add(usage,"tasks",json_object_new_int(static_cast<int>(used_[indexOf(ResourceKind::Task)])));
    json_object* result=json_object_new_object();
    json_object_object_add(result,"limits",limits);
    json_object_object_add(result,"inUse",usage);
    return result;
}

const ResourceLimits& Resources::limits() const {
    return limits_;
}
