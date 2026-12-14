#pragma once

#include "capability_payload.hpp"
#include "../audit.hpp"
#include "../capability.hpp"
#include "../client_loop.hpp"
#include "../diagnostics.hpp"
#include "../extensions.hpp"
#include "../network_txn.hpp"
#include "../supervisor.hpp"
#include "../system_log.hpp"
#include "../tasks.hpp"
#include "../terminal.hpp"

namespace agent_dispatch {
// Borrowed for one synchronous call after the authenticated control gate.
// No transport, request, credential or mutable session state is passed here.
struct CapabilityContext {
    const std::string& deviceId;
    int checkpoints;
    const CoreSettings& cores;
    const LogPaths& logs;
    const MonitorOptions& monitor;
    const Extensions& extensions;
    const Terminals& terminals;
    const Supervisor& programs;
    const AuditLog& audit;
    const NetworkTransactions& network;
    const Resources& resources;
    const std::vector<std::string>& blockDevices;
    const CommandTasks& tasks;
};

// Return one owned "data" object. The caller still owns the reply envelope.
inline json_object* capabilities(const CapabilityContext& c) {
    using Json=std::unique_ptr<json_object,decltype(&json_object_put)>;
    Json probe(probeCapabilities(),json_object_put);
    Json diagnostics(diagnosticCatalog(),json_object_put);
    detail::CapabilityFlags flags;
    flags.audit=c.audit.enabled();
    Json extensions(c.extensions.capabilities(),json_object_put);
    flags.gpio=c.extensions.available("gpio");
    flags.terminal=c.terminals.available();
    flags.pty=flags.terminal && ClientState::terminalSupported(c.resources);
    flags.programs=c.programs.available();
    Json sources(c.cores.enabled?logSources(c.logs):nullptr,json_object_put);
    flags.dns=c.network.dnsEnabled();
    flags.network=c.network.enabled();
    flags.members=c.network.memberPreviewEnabled();
    flags.topology=c.network.topologyEnabled();
    flags.linkSettings=c.network.linkSettingsEnabled();
    flags.dhcp=c.network.dhcpEnabled();
    flags.resume=c.checkpoints>=0;
    flags.editor=EditorInput::supported(c.resources);
    Json commands(c.tasks.describe(),json_object_put);
    auto result=detail::renderCapabilities({c.deviceId,c.cores,c.monitor,c.resources.limits(),c.blockDevices,flags,
                                       probe.get(),diagnostics.get(),extensions.get(),sources.get(),commands.get()});
    const auto& policy=c.tasks.shellPolicy();
    json_object_object_add(result,"allow_shell",json_object_new_boolean(policy.enabled));
    json_object_object_add(result,"default_timeout_ms",json_object_new_int(policy.timeoutMs));
    return result;
}
} // namespace agent_dispatch
