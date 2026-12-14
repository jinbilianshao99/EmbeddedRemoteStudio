#pragma once
#include "IDeviceExtension.h"
#include "../audit.hpp"
#include "../session.hpp"
#include "protocol.hpp"
#include <chrono>

class ExtensionRequest final : public studio::IAuditSink,public studio::IResourceLimiter {
    Sessions& sessions_;
    AuditLog& audit_;
    const std::string& operation_;
    const std::uint32_t address_;
    const std::uint64_t started_;
    bool recorded_=false,lastSuccess_=false;
    std::uint16_t lastCode_=0;
    static std::uint64_t now() {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
    }
public:
    const studio::ExtensionContext context;
    ExtensionRequest(Sessions& sessions,AuditLog& audit,const std::string& operation,
                     std::uint32_t address,std::uint64_t session)
        :sessions_(sessions),audit_(audit),operation_(operation),address_(address),started_(now()),
         context{studio::Extension,{},session,started_+2000,nullptr,this,this} {}
    bool cancelled() const override {
        return now()>=context.deadlineMs || !sessions_.live(context.sessionId);
    }
    std::size_t maxResultBytes() const override { return studio::maxControl-4096; }
    void record(bool success,std::uint16_t code) override {
        // A handler may use its sink before the dispatcher records the final
        // outcome. Do not duplicate identical events; retain a later failure.
        if(recorded_ && success==lastSuccess_ && code==lastCode_) return;
        recorded_=true;
        lastSuccess_=success;
        lastCode_=code;
        audit_.append(address_,operation_,success,{context.sessionId,studio::Extension,code,now()-started_});
    }
};
