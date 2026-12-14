#pragma once
#include <json-c/json.h>
#include <string>
#include <vector>
#include <cstdint>

struct CoreSettings {
    bool enabled=true;
    std::vector<std::string> paths;
    enum { maximumList=100 };
    int listLimit=maximumList;
    std::uint64_t downloadLimit=2147483648ULL;
};

CoreSettings parseCoreSettings(json_object* debug);
// Caller owns the JSON object. DEBUG_INFO and CORE_LIST share one schema.
json_object* corePatternInfo(const std::string& rawPattern);
json_object* corePatternInfo();
// Caller owns the pinned descriptor.
int openCoreDump(const std::string& path,const CoreSettings& settings);

// params: {"paths":["/var/lib/systemd/coredump",...] 可选, "limit":1..100(默认100), "max_age_days":可选}
// 返回 {"core_pattern":"...","core_mode":"pipe"|"file","pipe_owner":"systemd-coredump"|null,
//       "cores":[{"path","size","mtime_ms","name"}],"truncated":bool,"searched":["..."],"scanned":N}
// core_mode=pipe 时额外带 "note"（core 由管道程序接管）。
json_object* listCoreDumps(json_object* params,const CoreSettings& settings);

// params: {"path":"...","offset":>=0(默认0),"limit":1..10485760}
// 单次读取受控制帧大小约束。完整下载使用 XFER。
// 返回 {"path","offset","length","base64","truncated"} 或错误
json_object* readCoreDumpChunk(json_object* params,const CoreSettings& settings);

class Confirmation;
std::string deleteCoreDump(const std::string& path,const CoreSettings& settings,
                           Confirmation& confirmation,const std::string& token);
