// Test-only stand-in for Linux AF_UNIX control. No local endpoint, no switch in
// the production binary. Signals, shutdown and re-exec use production code.
#include "../agent/lifecycle.hpp"
#include "../agent/config.hpp"
#include <stdexcept>

void Lifecycle::validateStartup(const AgentConfig& input) const {
    if(input.address!="127.0.0.1" || input.discoveryPort || !input.networkJournal.empty() ||
       !input.vendorScript.empty() || !input.networkManager.empty() || !input.cgroupRoot.empty() ||
       !input.blockDevices.empty())
        throw std::runtime_error("Loopback fixture requires local-only test configuration");
}

Lifecycle::Lifecycle(const char* config):path_(config) {
    installSignals();
}

bool Lifecycle::requested(int fd) {
    return fd==signals_ && signalRequested();
}

int Lifecycle::command(const char*,const std::string&) {
    throw std::runtime_error("Local IPC is not part of the loopback test fixture");
}
