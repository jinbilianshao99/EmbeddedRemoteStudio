#pragma once
#include <string>
#include <json-c/json.h>

json_object* networkInterfaces();
std::string networkControlPath(int controlSocket);
json_object* networkDetails(int controlSocket);

json_object* networkRoutes();
void appendNetworkState(json_object* data,unsigned index);
json_object* networkSnapshot(const std::string& iface,unsigned index);
