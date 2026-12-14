#pragma once

#include <json-c/json.h>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <memory>
#include "resources.hpp"
#include <string>

struct AuditContext {
    std::uint64_t session, durationMs;
    std::uint16_t module, errorCode;
    std::string taskId,programId;
    // Numeric completion metadata only; no arbitrary command, path or output bytes.
    struct Completion {
        std::uint64_t observedBytes=0,retainedBytes=0;
        int exitCode=-1,termSignal=0;
        bool present=false,cancelled=false,truncated=false;
    } completion;
    AuditContext(std::uint64_t sessionId=0,std::uint16_t moduleId=0,std::uint16_t code=0,
                 std::uint64_t duration=0,std::string task={},std::string program={});
};

class AuditExport {
public:
    virtual ~AuditExport() = default;
    virtual json_object* next(std::uint32_t sequence)=0;
    virtual bool finished() const=0;
};

class AuditLog {
    std::string path_, deviceId_;
    std::size_t maximum_;
    std::uint64_t sequence_=0;
    std::mutex mutex_;
    void rotate(std::size_t length);
public:
    AuditLog(std::string path,std::size_t maximum,std::string deviceId);
    bool enabled() const { return !path_.empty(); }
    // Only approved target fields are considered; the borrowed request is never stored.
    void append(std::uint32_t peer,const std::string& operation,bool success,const AuditContext& context={},
                json_object* request=nullptr) noexcept;
    json_object* recent();
    std::unique_ptr<AuditExport> snapshot(Resources& resources,json_object* params,bool csv);

    // params: {"since_ms":可选,"until_ms":可选,"operation":可选(子串匹配),"module":可选,
    //          "keyword":可选,"result":"success"|"failure"|可选,
    //          "offset":>=0(默认0),"limit":1..500(默认100)}
    // 返回 {"enabled","events":[...],"total","offset","limit","skipped_lines","truncated"}，时间倒序。
    json_object* query(json_object* params);
    // 同 query 过滤参数。导出内容按控制帧字节预算保留最新的完整记录。
    // 返回 {"format":"json","content":"<JSON Lines 文本>","enabled","total","skipped_lines","truncated"}
    json_object* exportJson(json_object* params);
    // 返回 {"format":"csv","content":"<CSV 文本>","enabled","total","skipped_lines","truncated"}
    json_object* exportCsv(json_object* params);
};
