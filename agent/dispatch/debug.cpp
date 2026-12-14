#include "debug.hpp"
#include "../coredump.hpp"
#include "../debug.hpp"
#include "mux.hpp"
#include <utility>

namespace agent_dispatch {
namespace {
using Code=studio::ErrorCode;

void openLog(const ControlRequest& call,DebugContext debug) {
    try {
        const bool kernel=call.operation=="KERNEL_LOG";
        const auto follow=call.value("follow");
        if(follow && !json_object_is_type(follow,json_type_boolean))
            throw LogFailure(Code::InvalidRequest,"Expected boolean follow");
        if(debug.stream) throw LogFailure(Code::InvalidState,"Stop existing log stream first");
        std::unique_ptr<SystemLog> stream(new SystemLog(debug.resources,debug.paths,
                                                       kernel?nullptr:call.value("params")));
        std::unique_ptr<json_object,decltype(&json_object_put)> details(json_object_new_object(),json_object_put);
        if(kernel) {
            const auto output=stream->read(false);
            json_object_object_add(details.get(),"output",json_object_new_string(output.c_str()));
        } else {
            debug.follow=follow && json_object_get_boolean(follow);
            debug.stream=std::move(stream);
            json_object_object_add(details.get(),"stream_id",json_object_new_int(4));
        }
        call.data(details.release());
    } catch(const LogFailure& error) {
        call.fail(error.code,error.what());
    }
}

void removeCore(const ControlRequest& call,DebugContext debug) {
    try {
        const auto path=field(call.request,"path");
        const auto token=call.value("confirm_token")?field(call.request,"confirm_token"):std::string{};
        const auto challenge=deleteCoreDump(path,debug.cores,debug.confirmation,token);
        if(!challenge.empty()) {
            call.fail(Code::ConfirmRequired,"Confirm core deletion within 30 seconds");
            json_object_object_add(call.reply,"token",json_object_new_string(challenge.c_str()));
            json_object_object_add(call.reply,"path",json_object_new_string(path.c_str()));
        }
    } catch(const std::runtime_error& error) {
        call.fail(Code::CoreNotFound,error.what());
    }
}
}

void handleDebug(const ControlRequest& call,DebugContext debug) {
    const auto& op=call.operation;
    if(!debug.cores.enabled) {
        call.fail(Code::InvalidState,"Debugging disabled");
    } else if(op=="LOG_STOP") {
        debug.stream.reset();
        debug.window.reset();
        debug.pending.clear();
    } else if(op=="LOG_STREAM" || op=="KERNEL_LOG") {
        openLog(call,debug);
    } else if(op=="CORE_DELETE") {
        removeCore(call,debug);
    } else if(op=="CORE_LIST" || op=="CORE_READ") {
        try {
            const auto params=call.value("params");
            call.data(op=="CORE_LIST"?listCoreDumps(params,debug.cores):readCoreDumpChunk(params,debug.cores));
        } catch(const std::runtime_error& error) {
            call.fail(Code::CoreNotFound,error.what());
        }
    } else if(op=="DEBUG_INFO" || op=="ELF_ANALYZE") {
        try {
            call.data(op=="DEBUG_INFO"?debugInfo(debug.cores.paths.front()):inspectElf(field(call.request,"path")));
        } catch(const std::runtime_error& error) {
            call.fail(op=="ELF_ANALYZE"?Code::ElfParseFailed:Code::InvalidState,error.what());
        }
    } else call.unsupported();
}
}
