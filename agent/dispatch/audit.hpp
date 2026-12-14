#pragma once

#include "control.hpp"
#include <memory>

class AuditLog;
class AuditExport;
class Resources;

namespace agent_dispatch {
struct AuditContext {
    AuditLog& log;
    Resources& resources;
    std::unique_ptr<AuditExport>& cursor; // Owned by this control connection.
};

void handleAudit(const ControlRequest& call,AuditContext audit);
}
