#pragma once
#include "tasks.hpp"
#include "errors.hpp"

// Pure observer for the already-authorized operation. Never routes an RPC,
// authorizes a change, stores a request body, or replays an interrupted call.
class TaskReceipt {
    using Result=CommandTasks::Result;
    using Code=studio::ErrorCode;
    CommandTasks& tasks_;
    std::string id_;

    void finish(Result result,Code code=Code::Success,const std::string& evidence={}) {
        if(id_.empty()) return;
        tasks_.endReceipt(id_,result,static_cast<std::uint16_t>(code),evidence);
        id_.clear();
    }
public:
    explicit TaskReceipt(CommandTasks& tasks):tasks_(tasks) {}
    TaskReceipt(const TaskReceipt&)=delete;
    TaskReceipt& operator=(const TaskReceipt&)=delete;
    ~TaskReceipt() { finish(Result::Uncertain); }

    void start(const studio::Header& frame,const std::string& op,json_object* request) {
        const auto dry=json_object_object_get(request,"dry_run");
        const bool preview=frame.module==studio::Network && json_object_is_type(dry,json_type_boolean)
            && json_object_get_boolean(dry) && op!="NETWORK_TXN_CONFIRM" && op!="NETWORK_TXN_CANCEL";
        id_=tasks_.beginReceipt(frame,op,preview);
    }
    const std::string& id() const { return id_; } // observation only, never authorization
    void transfer(Code code=Code::Success,bool cancelled=false) {
        // A failed file sync or a lost final reply does not prove that
        // publication was undone. No automatic retry in either case.
        finish(cancelled?Result::Cancelled:code==Code::Success?Result::Done:
               code==Code::FileAccessFailed?Result::Uncertain:Result::Rejected,code);
    }
    void resolve(std::uint16_t module,json_object* request,json_object* reply) {
        if(id_.empty()) return;
        if(json_object_object_get(reply,"error")) {
            const auto code=static_cast<Code>(json_object_get_int(json_object_object_get(reply,"code")));
            finish(code==Code::FileAccessFailed?Result::Uncertain:Result::Rejected,code);
        } else if(module==studio::Process || module==studio::Network) {
            auto data=module==studio::Process?request:json_object_object_get(reply,"data");
            const auto id=data?json_object_object_get(data,"id"):nullptr;
            if(json_object_is_type(id,json_type_string))
                finish(Result::Pending,Code::Success,std::string(json_object_get_string(id),json_object_get_string_len(id)));
            else finish(Result::Uncertain);
        } else finish(Result::Done);
    }
};
