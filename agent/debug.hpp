#pragma once
#include <json-c/json.h>
#include <string>

json_object* inspectElf(const std::string& path);
json_object* debugInfo(const std::string& coreDirectory);
