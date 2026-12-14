#include "audit.hpp"
#include "../audit.hpp"

namespace agent_dispatch {
namespace {
using Code=studio::ErrorCode;

// One cursor per peer. Replacing, stopping or exhausting a snapshot returns
// its stream lease by destroying the cursor, including on bad page requests.
void exportPage(const ControlRequest& call,AuditContext audit) {
    try {
        if(call.operation=="AUDIT_EXPORT_STOP") {
            audit.cursor.reset();
            return;
        }
        std::uint32_t sequence=0;
        if(call.operation=="AUDIT_EXPORT_START") {
            const auto format=field(call.request,"format");
            if(format!="json" && format!="csv")
                throw std::runtime_error("Expected JSON Lines or CSV export");
            audit.cursor.reset();
            audit.cursor=audit.log.snapshot(audit.resources,call.value("params"),format=="csv");
        } else {
            const auto seq=call.value("sequence");
            if(!audit.cursor || !json_object_is_type(seq,json_type_int) ||
               json_object_get_int64(seq)<=0 || json_object_get_uint64(seq)>UINT32_MAX)
                throw std::runtime_error("Invalid audit export request");
            sequence=static_cast<std::uint32_t>(json_object_get_uint64(seq));
        }
        call.data(audit.cursor->next(sequence));
        if(audit.cursor->finished()) audit.cursor.reset();
    } catch(const ResourceLimitExceeded& error) {
        call.fail(Code::ResourceLimit,error.what());
    } catch(const std::runtime_error& error) {
        audit.cursor.reset();
        call.fail(Code::InvalidRequest,error.what());
    }
}

void query(const ControlRequest& call,AuditLog& log) {
    try {
        const auto params=call.value("params");
        if(call.operation=="QUERY_AUDIT") {
            call.data(log.query(params));
            return;
        }
        const auto format=call.value("format");
        const std::string name=format?json_object_get_string(format):"json";
        if(name=="csv") call.data(log.exportCsv(params));
        else if(name=="json") call.data(log.exportJson(params));
        else throw std::runtime_error("Audit export format must be json or csv");
    } catch(const std::runtime_error& error) {
        call.fail(Code::InvalidRequest,error.what());
    }
}
}

void handleAudit(const ControlRequest& call,AuditContext audit) {
    const auto& op=call.operation;
    if(op=="AUDIT_EXPORT_START" || op=="AUDIT_EXPORT_NEXT" || op=="AUDIT_EXPORT_STOP")
        exportPage(call,audit);
    else if(op=="QUERY_AUDIT" || op=="EXPORT_AUDIT")
        query(call,audit.log);
    else if(op=="AUDIT_RECENT") {
        try {
            call.data(audit.log.recent());
        } catch(const std::runtime_error& error) {
            call.fail(Code::InvalidState,error.what());
        }
    } else call.unsupported();
}
}
