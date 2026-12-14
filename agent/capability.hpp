#pragma once
#include <json-c/json.h>
#include <string>

// 返回 {"agent_version":"2.0.0","protocol_version":<studio::version>,"capabilities":{...}}
// 每项形如 {"available":true} 或 {"available":false,"reason":"ENOSYS"}
// budgetMs=0 只返回 unknown/probe_timeout，不触碰任何探测目标。
json_object* probeCapabilities(unsigned budgetMs=200);

// 已探测结果（未探测返回 false）。线程安全。
bool capabilityAvailable(const char* name);
