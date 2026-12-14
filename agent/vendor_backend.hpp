#pragma once
#include <json-c/json.h>
#include <string>

void validateVendorScript(const std::string& path);
void invokeVendor(const std::string& script,const char* operation,json_object* record);
