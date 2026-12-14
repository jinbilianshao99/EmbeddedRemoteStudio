#include "extensions.hpp"
#include "errors.hpp"
#include "protocol.hpp"
#include <chrono>
#include <algorithm>
#include <stdexcept>

namespace {
using Json=std::unique_ptr<json_object,decltype(&json_object_put)>;
Json parse(const std::string& bytes,std::size_t limit) {
    if(bytes.empty() || bytes.size()>limit) throw std::runtime_error("Extension response size invalid");
    std::unique_ptr<json_tokener,decltype(&json_tokener_free)> parser(json_tokener_new(),json_tokener_free);
    if(!parser) throw std::bad_alloc();
    json_tokener_set_flags(parser.get(),JSON_TOKENER_STRICT|JSON_TOKENER_VALIDATE_UTF8);
    Json obj(json_tokener_parse_ex(parser.get(),bytes.data(),bytes.size()),json_object_put);
    if(!obj || json_tokener_get_error(parser.get())!=json_tokener_success ||
       json_tokener_get_parse_end(parser.get())!=bytes.size())
        throw std::runtime_error("Invalid JSON from device extension");
    return obj;
}
bool valid(const std::string& id) {
    return !id.empty() && id.size()<=64 &&
        id.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.")==std::string::npos;
}
}

Extensions::Entry::~Entry() {
    if(initialized) {
        try { extension->shutdown(); } catch(...) {}
    }
}

Extensions::Extensions(json_object* config) {
    for(auto factory:studio::extensionFactories()) {
        std::unique_ptr<Entry> entry(new Entry);
        entry->extension=factory(config);
        if(!entry->extension) continue;
        auto& module=*entry->extension;
        if(!module.name() || !module.version()) throw std::runtime_error("Missing extension metadata");
        const std::string name=module.name();
        if(module.abiVersion()!=1 || !valid(name) || !valid(module.version()) ||
           modules_.count(name) || modules_.size()>=32)
            throw std::runtime_error("Invalid or duplicate device extension");
        std::string error;
        if(!module.initialize(error)) throw std::runtime_error("Cannot initialize device extension "+name);
        entry->initialized=true;
        entry->capabilities=module.capabilitiesJson();
        auto description=parse(entry->capabilities,8192);
        auto operations=json_object_object_get(description.get(),"operations");
        if(!json_object_is_type(operations,json_type_array) || !json_object_array_length(operations) ||
           json_object_array_length(operations)>64) throw std::runtime_error("Invalid device extension operations");
        json_object *mode=nullptr,*readOnly=nullptr;
        if(json_object_object_get_ex(description.get(),"read_only",&readOnly) &&
           !json_object_is_type(readOnly,json_type_boolean))
            throw std::runtime_error("Extension read_only must be boolean");
        if(json_object_object_get_ex(description.get(),"concurrency",&mode)) {
            if(!json_object_is_type(mode,json_type_string)) throw std::runtime_error("Invalid extension concurrency");
            const std::string value(json_object_get_string(mode),json_object_get_string_len(mode));
            if(value!="single" && value!="parallel") throw std::runtime_error("Invalid extension concurrency");
            entry->serial=value=="single";
        }
        for(std::size_t i=0;i<json_object_array_length(operations);++i) {
            const auto value=json_object_array_get_idx(operations,i);
            if(!json_object_is_type(value,json_type_string)) throw std::runtime_error("Invalid extension operation");
            const std::string operation(json_object_get_string(value),json_object_get_string_len(value));
            if(!valid(operation) || !operations_.emplace(operation,entry.get()).second)
                throw std::runtime_error("Duplicate or invalid device extension operation");
        }
        modules_[name]=std::move(entry);
    }
}

json_object* Extensions::capabilities() const {
    Json catalog(json_object_new_object(),json_object_put);
    for(const auto& item:modules_) {
        auto description=parse(item.second->capabilities,8192);
        json_object_object_add(description.get(),"version",json_object_new_string(item.second->extension->version()));
        json_object_object_add(description.get(),"abi_version",json_object_new_int(1));
        // Surface the actual serialization policy, including the safe default.
        json_object_object_add(description.get(),"concurrency",
                               json_object_new_string(item.second->serial?"single":"parallel"));
        if(!json_object_object_get(description.get(),"read_only"))
            json_object_object_add(description.get(),"read_only",json_object_new_boolean(false));
        json_object_object_add(catalog.get(),item.first.c_str(),description.release());
    }
    return catalog.release();
}

json_object* Extensions::invoke(const studio::ExtensionContext& context,const std::string& operation,
                                json_object* params,std::uint16_t& code) const {
    const auto found=operations_.find(operation);
    if(found==operations_.end()) {
        code=static_cast<std::uint16_t>(studio::ErrorCode::ExtensionNotFound);
        return nullptr;
    }
    if(context.moduleId!=studio::Extension || !context.sessionId || !context.limiter ||
       (params && !json_object_is_type(params,json_type_object))) {
        code=static_cast<std::uint16_t>(studio::ErrorCode::InvalidRequest);
        return nullptr;
    }
    auto& entry=*found->second;
    std::unique_lock<std::timed_mutex> guard(entry.lock,std::defer_lock);
    // §9.11: zero means no deadline, not the steady clock epoch. Still
    // poll cancellation while another request owns a single-threaded module.
    using namespace std::chrono;
    auto now=[]() -> std::uint64_t {
        return duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count();
    };
    auto expired=[&] {
        return context.limiter->cancelled() || (context.deadlineMs && now()>=context.deadlineMs);
    };
    code=static_cast<std::uint16_t>(studio::ErrorCode::Timeout);
    if(entry.serial) {
        while(!context.limiter->cancelled()) {
            const auto stamp=now();
            if(context.deadlineMs && stamp>=context.deadlineMs) return nullptr;
            const auto wait=context.deadlineMs?std::min<std::uint64_t>(25,context.deadlineMs-stamp):25;
            if(guard.try_lock_for(milliseconds(wait))) break;
        }
        if(!guard.owns_lock()) return nullptr;
    }
    if(expired()) return nullptr;
    code=0;
    const std::string payload=params?json_object_to_json_string_ext(params,JSON_C_TO_STRING_PLAIN):"{}";
    std::string result,error;
    const auto failure=static_cast<std::uint16_t>(studio::ErrorCode::ExtensionError);
    const auto timeout=static_cast<std::uint16_t>(studio::ErrorCode::Timeout);
    try {
        const bool success=entry.extension->handleRequest(context,operation,payload,result,code,error);
        if(expired()) code=timeout;
        if(!success && !code) code=failure;
        if(code) return nullptr;
        const auto maximum=std::min<std::size_t>(context.limiter->maxResultBytes(),studio::maxControl-4096);
        Json response=parse(result,maximum);
        if(expired()) { code=timeout; return nullptr; }
        return response.release();
    } catch(const std::bad_alloc&) {
        code=static_cast<std::uint16_t>(studio::ErrorCode::ResourceLimit);
    } catch(...) {
        // Never let implementation exceptions, errorJson or unvalidated output
        // escape the extension boundary into the control response or audit log.
        code=expired()?timeout:failure;
    }
    return nullptr;
}
