#pragma once

#include "../coredump.hpp"
#include "../resources.hpp"
#include "../services.hpp"
#include "mux.hpp"
#include <algorithm>
#include <memory>
#include <string>
#include <vector>

namespace agent_dispatch {
namespace detail {

// A projection of public features, not a copy of the full device configuration.
struct CapabilityFlags {
    bool audit=false,gpio=false,terminal=false,pty=false,programs=false;
    bool dns=false,network=false,members=false,topology=false,linkSettings=false,dhcp=false;
    bool resume=false,editor=false;
};

// All references and JSON inputs are borrowed for the duration of render().
struct CapabilityPayload {
    const std::string& deviceId;
    const CoreSettings& cores;
    const MonitorOptions& monitor;
    const ResourceLimits& limits;
    const std::vector<std::string>& blockDevices;
    const CapabilityFlags& flags;
    json_object *probe,*diagnostics,*extensions,*logSources,*commands;
};

// Preserve the existing compact JSON insertion order, including optional keys.
// The returned object owns its nested JSON references; caller takes ownership.
inline json_object* renderCapabilities(const CapabilityPayload& input) {
    const auto& flags=input.flags;
    std::unique_ptr<json_object,decltype(&json_object_put)> owned(json_object_new_object(),json_object_put);
    auto capabilities=owned.get();
    const bool files=input.limits.fileService;
    json_object_object_add(capabilities,"file_service",json_object_new_boolean(files));
    json_object_object_add(capabilities,"probed_at_ms",
        json_object_get(json_object_object_get(input.probe,"probed_at_ms")));
    auto probed=json_object_object_get(input.probe,"capabilities");
    json_object_object_add(capabilities,"probe",
        probed?json_object_get(probed):json_object_new_object());
    if(json_object_object_get(input.probe,"probe_timeout"))
        json_object_object_add(capabilities,"probe_timeout",json_object_new_boolean(true));
    json_object_object_add(capabilities,"diagnostics",json_object_get(input.diagnostics));
    json_object_object_add(capabilities,"coredump",json_object_new_boolean(input.cores.enabled));
    json_object_object_add(capabilities,"audit_query",json_object_new_boolean(flags.audit));
    json_object_object_add(capabilities,"audit_export_snapshot",json_object_new_boolean(flags.audit));
    json_object_object_add(capabilities,"resource_stats",json_object_new_boolean(true));
    // Only a verified TLS control session may use this value to
    // scope its owner history. A discovery hint is not proof.
    json_object_object_add(capabilities,"device_id",
        json_object_new_string_len(input.deviceId.data(),static_cast<int>(input.deviceId.size())));
    json_object_object_add(capabilities,"agent_version",json_object_new_string("2.0.0"));
    json_object_object_add(capabilities,"protocol_version",json_object_new_int(studio::version));
    json_object_object_add(capabilities,"sample_v1",json_object_new_boolean(true));
    json_object_object_add(capabilities,"system_monitor",json_object_new_boolean(input.monitor.enabled));
    json_object_object_add(capabilities,"file_operations",json_object_new_boolean(files));
    json_object_object_add(capabilities,"directory_listing",json_object_new_boolean(files));
    json_object_object_add(capabilities,"extensions",json_object_get(input.extensions));
    json_object_object_add(capabilities,"gpio",json_object_new_boolean(flags.gpio));
    json_object_object_add(capabilities,"terminal",json_object_new_boolean(flags.terminal));
    json_object_object_add(capabilities,"pty_stream",
        json_object_new_boolean(flags.terminal && flags.pty));
    json_object_object_add(capabilities,"kill_confirmation",json_object_new_boolean(flags.programs));
    json_object_object_add(capabilities,"program_log_stream",json_object_new_boolean(flags.programs));
    json_object_object_add(capabilities,"process_manager",json_object_new_boolean(flags.programs));
    json_object_object_add(capabilities,"debug",json_object_new_boolean(input.cores.enabled));
    if(input.cores.enabled) json_object_object_add(capabilities,"log_sources",json_object_get(input.logSources));
    if(input.cores.enabled) json_object_object_add(capabilities,"max_core_download_bytes",json_object_new_uint64(input.cores.downloadLimit));
    json_object_object_add(capabilities,"audit_log",json_object_new_boolean(flags.audit));
    json_object_object_add(capabilities,"monitor_min_interval_ms",json_object_new_int(input.monitor.minInterval));
    json_object_object_add(capabilities,"monitor_max_processes",json_object_new_int(input.monitor.maxProcesses));
    json_object_object_add(capabilities,"dns_transactions",json_object_new_boolean(flags.dns));
    json_object_object_add(capabilities,"network_preflight",json_object_new_boolean(flags.network));
    json_object_object_add(capabilities,"topology_member_preview",json_object_new_boolean(flags.members));
    json_object_object_add(capabilities,"topology_transactions",json_object_new_boolean(flags.topology));
    json_object_object_add(capabilities,"link_settings_transactions",json_object_new_boolean(flags.linkSettings));
    json_object_object_add(capabilities,"dhcp_transactions",json_object_new_boolean(flags.dhcp));
    json_object_object_add(capabilities,"network_transactions",json_object_new_boolean(flags.network));
    const auto maxWindow=std::min(input.limits.fileWindowBytes,std::min(input.limits.connSendQueueBytes,
        input.limits.connRecvQueueBytes));
    if(maxWindow>=studio::chunkSize)
        json_object_object_add(capabilities,"mux_window_bytes",json_object_new_int(maxWindow));
    json_object_object_add(capabilities,"upload_window",json_object_new_int(std::min<std::size_t>(8,input.limits.fileWindowBytes/studio::chunkSize)));
    json_object_object_add(capabilities,"xfer_finalize",json_object_new_boolean(files && maxWindow>=studio::chunkSize));
    json_object_object_add(capabilities,"file_download_stream",json_object_new_boolean(files && maxWindow>=studio::chunkSize));
    json_object_object_add(capabilities,"upload_resume",json_object_new_boolean(files && flags.resume));
    json_object_object_add(capabilities,"download_resume",json_object_new_boolean(files));
    auto nodes=json_object_new_array();
    if(files) for(const auto& path:input.blockDevices) json_object_array_add(nodes,json_object_new_string(path.c_str()));
    json_object_object_add(capabilities,"block_devices",nodes);
    json_object_object_add(capabilities,"hex_editor",json_object_new_boolean(files));
    json_object_object_add(capabilities,"text_editor",json_object_new_boolean(files));
    json_object_object_add(capabilities,"editor_stream",json_object_new_boolean(files && flags.editor));
    json_object_object_add(capabilities,"editor_history",json_object_new_boolean(files && flags.editor));
    json_object_object_add(capabilities,"editor_hex_stream",json_object_new_boolean(files && flags.editor));
    json_object_object_add(capabilities,"command_templates",json_object_get(input.commands));
    json_object_object_add(capabilities,"command_tasks",json_object_new_boolean(true));
    json_object_object_add(capabilities,"task_output_paged",json_object_new_boolean(true));
    json_object_object_add(capabilities,"task_events_v1",
        json_object_new_boolean(input.limits.connSendQueueBytes>=studio::chunkSize));
    return owned.release();
}
} // namespace detail
} // namespace agent_dispatch
