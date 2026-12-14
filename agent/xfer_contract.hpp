#pragma once

#include "protocol.hpp"
#include <json-c/json.h>
#include <openssl/rand.h>
#include <chrono>
#include <memory>
#include <stdexcept>
#include <string>

namespace xfer {
inline bool isDigest(const std::string& value) {
    return value.size()==64 && value.find_first_not_of("0123456789abcdef")==std::string::npos;
}
inline std::string randomToken() {
    unsigned char bytes[32];
    if(RAND_bytes(bytes,sizeof(bytes))!=1) throw std::runtime_error("Cannot create transfer identity");
    constexpr char hex[]="0123456789abcdef";
    std::string output;
    for(auto byte:bytes) {output+=hex[byte>>4];output+=hex[byte&15];}
    return output;
}
// The optional event subscription supplies an observation id. A different
// opaque handle is needed by clients that did not subscribe to task events.
inline std::string taskId(const std::string& observation) {
    if(!observation.empty()) return observation;
    std::uint64_t nonce=0;
    if(RAND_bytes(reinterpret_cast<unsigned char*>(&nonce),sizeof(nonce))!=1)
        throw std::runtime_error("Cannot create transfer id");
    const auto now=std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    return "t-"+std::to_string(now)+"-"+std::to_string(nonce);
}
struct Plan {
    std::string id,digest,attempt;
    bool resume=false,mayHavePublished=false;
    std::uint64_t length=UINT64_MAX;
};
struct ChecksumMismatch:std::runtime_error {
    ChecksumMismatch():std::runtime_error("Upload size or SHA-256 mismatch") {}
};
struct Message {
    std::unique_ptr<json_object,decltype(&json_object_put)> root{json_object_new_object(),json_object_put};
    json_object* data;
    explicit Message(const Plan& plan,studio::Header frame):data(json_object_new_object()) {
        json_object_object_add(root.get(),"status",json_object_new_string("success"));
        json_object_object_add(root.get(),"data",data);
        put("task_id",plan.id);
        if(plan.attempt!=plan.id) put("attempt_task_id",plan.attempt);
        put("stream_id",frame.stream);
    }
    void put(const char* key,const std::string& value) {
        json_object_object_add(data,key,json_object_new_string_len(value.data(),value.size()));
    }
    void put(const char* key,std::uint64_t value) {
        json_object_object_add(data,key,json_object_new_uint64(value));
    }
    std::string encode() const {
        return json_object_to_json_string_ext(root.get(),JSON_C_TO_STRING_PLAIN|JSON_C_TO_STRING_NOSLASHESCAPE);
    }
};
}
