#pragma once

#include "control.hpp"
#include "../system_log.hpp"
#include <memory>

class Confirmation;
struct CoreSettings;
namespace studio { class SendWindow; }

namespace agent_dispatch {
struct DebugContext {
    const CoreSettings& cores;
    const LogPaths& paths;
    Resources& resources;
    Confirmation& confirmation;
    // The event loop owns and drives the stream after this call returns.
    std::unique_ptr<SystemLog>& stream;
    std::unique_ptr<studio::SendWindow>& window;
    std::string& pending;
    bool& follow;
};

void handleDebug(const ControlRequest& call,DebugContext debug);
}
