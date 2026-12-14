#pragma once

#include "session.hpp"
#include <json-c/json.h>

// Deliberately narrow wire contract. The active control credential authorizes
// takeover, not disclosure of the previous operator's assets or reattach keys.
inline json_object* takeoverCounts(const Sessions::Counts& counts) {
    auto result=json_object_new_object();
    json_object_object_add(result,"available",json_object_new_boolean(counts.available));
    if(counts.available) {
        json_object_object_add(result,"active_tasks",json_object_new_uint64(counts.activeTasks));
        json_object_object_add(result,"terminals",json_object_new_uint64(counts.terminals));
        json_object_object_add(result,"network_transactions",json_object_new_uint64(counts.networkTransactions));
    }
    return result;
}
