#pragma once

#include <openssl/ssl.h>
#include "supervisor.hpp"
#include "extensions.hpp"
#include "command_templates.hpp"
#include "resources.hpp"
#include "coredump.hpp"
#include "system_log.hpp"
#include "terminal.hpp"
#include "network_policy.hpp"
#include "services.hpp"
#include <memory>
#include <string>

struct AgentConfig {
    std::string address, token, checkpointDirectory, authStateFile, tasksStateFile, networkJournal, auditLog, programJournal, deviceId, resolverPath, vendorScript, networkManager, cgroupRoot;
    std::vector<ProgramProfile> programs;
    std::unique_ptr<Extensions> extensions;
    std::vector<DiagnosticTemplate> commands;
    ShellPolicy shell;
    ResourceLimits resources;
    CoreSettings cores;
    LogPaths logs;
    std::vector<std::string> blockDevices;
    std::vector<std::string> fileRoots{"/"}, deniedPaths;
    NetworkWindow networkWindow;
    MonitorOptions monitor;
    std::uint64_t backupMaxTotalBytes=128u*1024*1024;
    unsigned backupKeepPerFile=5;
    bool backupBeforeSave=true;
    bool requireNetworkPreflight=false;
    TerminalSettings terminal;
    int controlPort=19000, dataPort=19001, backlog=8, maxConnections=4, discoveryPort=0;
    std::size_t auditMaximum=4*1024*1024;
    bool single=false, followEditLinks=true;
    std::unique_ptr<SSL_CTX,decltype(&SSL_CTX_free)> tls{nullptr,SSL_CTX_free};
};

AgentConfig readAgentConfig(const char* path);
