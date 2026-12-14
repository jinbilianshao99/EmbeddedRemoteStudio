#pragma once
#include <cstdint>
#include <string>

namespace studio {
struct ITaskReporter {
    virtual ~ITaskReporter() = default;
    virtual void progress(std::uint16_t permille)=0;
};
struct IAuditSink {
    virtual ~IAuditSink() = default;
    virtual void record(bool success,std::uint16_t code)=0;
};
struct IResourceLimiter {
    virtual ~IResourceLimiter() = default;
    virtual bool cancelled() const=0;
    virtual std::size_t maxResultBytes() const=0;
};
struct ExtensionContext {
    std::uint16_t moduleId;
    std::string taskId;
    std::uint64_t sessionId,deadlineMs;
    ITaskReporter* reporter;
    IAuditSink* audit;
    IResourceLimiter* limiter;
};

class IDeviceExtension {
public:
    virtual ~IDeviceExtension() = default;
    virtual const char* name() const=0;
    virtual const char* version() const=0;
    virtual std::uint32_t abiVersion() const=0;
    virtual std::string capabilitiesJson() const=0;
    virtual bool initialize(std::string& error)=0;
    virtual bool handleRequest(const ExtensionContext& ctx,const std::string& operation,
                               const std::string& paramsJson,std::string& resultJson,
                               std::uint16_t& errorCode,std::string& errorJson)=0;
    virtual void shutdown()=0;
};
}
