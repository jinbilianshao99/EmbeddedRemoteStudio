#pragma once
#include <json-c/json.h>
#include <string>

// operation ∈ { PING, TRACEROUTE, DNS_LOOKUP, NEIGHBORS, SOCKET_LIST, TCP_INFO, ROUTE_LOOKUP }
// 统一返回：{"available":true,"data":...} 或 {"available":false,"reason":"..."}
// 参数非法时返回 {"available":true,"error":"..."}（由调用方转成 1001）。
json_object* runDiagnostic(const std::string& operation, json_object* params);

// 供 CAPABILITIES 用：逐项可用性 {"ping":{"available":true,"path":"/bin/ping"},...}
json_object* diagnosticCatalog();
