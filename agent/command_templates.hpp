#pragma once

#include <json-c/json.h>
#include <cstdint>
#include <string>
#include <vector>
#include <memory>

struct ShellPolicy {
    bool enabled=true;
    unsigned timeoutMs=60000;
    std::string executable="/bin/sh";
};

class DiagnosticPattern;

struct DiagnosticParameter {
    std::string name, type;
    std::int64_t minimum=0, maximum=0;
    std::vector<std::string> allowed;
    bool required=true;
    std::string pattern;
    std::shared_ptr<const DiagnosticPattern> compiled;
};

struct DiagnosticTemplate {
    std::string id, label, executable;
    std::vector<std::string> fixed;
    std::vector<DiagnosticParameter> parameters;
};

struct DiagnosticInvocation {
    std::string executable;
    std::vector<std::string> arguments;
    std::string signature;
};

std::vector<DiagnosticTemplate> readCommandTemplates(json_object* configuration);
json_object* describeCommands(const std::vector<DiagnosticTemplate>& templates);
DiagnosticInvocation resolveCommand(const std::vector<DiagnosticTemplate>& templates,const std::string& id,json_object* arguments);
