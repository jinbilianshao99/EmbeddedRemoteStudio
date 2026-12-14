#pragma once

#include "errors.hpp"
#include <json-c/json.h>
#include <stdexcept>
#include <string>

namespace agent_dispatch {
// Keep one spelling of basic JSON access and error envelopes for both the
// composition root and extracted control handlers.
inline std::string field(json_object* obj,const char* key) {
    auto value=json_object_object_get(obj,key);
    if(!value || json_object_get_type(value)!=json_type_string)
        throw std::runtime_error("Missing string field");
    return std::string(json_object_get_string(value),json_object_get_string_len(value));
}

inline void errorReply(json_object* reply,studio::ErrorCode code,const char* message) {
    json_object_object_add(reply,"code",json_object_new_int(static_cast<int>(code)));
    json_object_object_add(reply,"error",json_object_new_string(message));
}

// Borrowed for one synchronous call after session and channel checks.
// Handlers do not send, retain requests, change identity or finalize receipts.
struct ControlRequest {
    const std::string& operation;
    json_object* request;
    json_object* reply;

    json_object* value(const char* key) const { return json_object_object_get(request,key); }
    void data(json_object* owned) const { json_object_object_add(reply,"data",owned); }
    void fail(studio::ErrorCode code,const char* message) const { errorReply(reply,code,message); }
    void unsupported() const { fail(studio::ErrorCode::UnsupportedOperation,"Unsupported operation"); }
};
}
