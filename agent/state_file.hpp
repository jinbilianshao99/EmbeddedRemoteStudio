#pragma once

#include <json-c/json.h>
#include <cstddef>
#include <cstdint>
#include <string>

// Returns nullptr for an absent state file. Unreadable or invalid state fails closed.
json_object* readState(const std::string& path,std::size_t limit);
// Only the historical command journal may have a top-level array.
json_object* readTaskState(const std::string& path,std::size_t limit);
// A config can be group-readable, but must contain exactly one JSON object.
json_object* readConfiguration(const std::string& path);
void writeState(const std::string& path,json_object* data);

// Serialize one row at a time so long histories do not keep a second object tree.
#include <functional>
void writeTaskState(const std::string& path,std::uint64_t sequence,std::uint64_t reserved,
                    std::size_t count,const std::function<json_object*(std::size_t)>& makeRow);
