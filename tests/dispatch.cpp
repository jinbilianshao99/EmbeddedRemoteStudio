// Synchronous control handlers only. No listeners, TLS sessions or live log sources.
#include "dispatch/audit.hpp"
#include "dispatch/debug.hpp"
#include "audit.hpp"
#include "confirmation.hpp"
#include "coredump.hpp"
#include "mux.hpp"
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <sys/stat.h>
#include <unistd.h>

namespace {
using Json=std::unique_ptr<json_object,decltype(&json_object_put)>;
using Code=studio::ErrorCode;

void check(bool ok,const char* reason) {
    if(!ok) throw std::runtime_error(reason);
}

struct Files {
    std::string root;
    Files() {
        char path[]="/tmp/ers-dispatch-XXXXXX";
        check(mkdtemp(path)!=nullptr,"create private test directory");
        root=path;
    }
    ~Files() {
        for(auto name:{"/audit","/log","/core.test"}) unlink((root+name).c_str());
        rmdir(root.c_str());
    }
    void seed() const {
        std::ofstream out(root+"/audit");
        check(chmod((root+"/audit").c_str(),0600)==0,"set private audit mode");
        for(unsigned i=0;i<180;++i)
            out<<"{\"time\":1,\"operation\":\"TEST\",\"detail\":\""<<std::string(480,'a')<<"\"}\n";
        out.close();
        check(bool(out),"write audit fixture");
        std::ofstream(root+"/log")<<"fixture log\n";
        std::ofstream(root+"/core.test")<<"abc";
    }
};

template<class Context>
Json invoke(void (*handler)(const agent_dispatch::ControlRequest&,Context),Context context,
            const std::string& op,const std::string& body="{}",Code expected=Code::Success) {
    Json request(json_tokener_parse(body.c_str()),json_object_put);
    Json reply(json_object_new_object(),json_object_put);
    check(bool(request),"fixture JSON");
    handler({op,request.get(),reply.get()},context);
    auto code=json_object_object_get(reply.get(),"code");
    auto error=json_object_object_get(reply.get(),"error");
    check(!json_object_object_get(reply.get(),"status"),"framing belongs to caller");
    if(expected==Code::Success) check(!error && !code,op.c_str());
    else check(error && code && json_object_get_int(code)==static_cast<int>(expected) &&
               !json_object_object_get(reply.get(),"data"),op.c_str());
    return reply;
}

json_object* data(const Json& result) {
    auto value=json_object_object_get(result.get(),"data");
    check(value!=nullptr,"missing dispatch data");
    return value;
}

void auditPages(const Files& files,Resources& resources) {
    using agent_dispatch::handleAudit;
    AuditLog log(files.root+"/audit",1024*1024,"fixture");
    std::unique_ptr<AuditExport> first,second;
    agent_dispatch::AuditContext a{log,resources,first},b{log,resources,second};
    auto query=invoke(handleAudit,a,"QUERY_AUDIT",R"({"params":{"limit":2}})");
    check(json_object_get_int(json_object_object_get(data(query),"total"))==180,"query count");
    check(json_object_array_length(json_object_object_get(data(query),"events"))==2,"query limit");
    check(json_object_array_length(data(invoke(handleAudit,a,"AUDIT_RECENT")))>0,"recent");
    check(agent_dispatch::field(data(invoke(handleAudit,a,"EXPORT_AUDIT")),"format")=="json","default format");
    const auto csv=R"({"format":"csv"})";
    check(agent_dispatch::field(data(invoke(handleAudit,a,"EXPORT_AUDIT",csv)),"format")=="csv","CSV");
    auto page=invoke(handleAudit,a,"AUDIT_EXPORT_START",csv);
    check(json_object_get_boolean(json_object_object_get(data(page),"more")) && first,"first page");
    invoke(handleAudit,b,"AUDIT_EXPORT_START",csv,Code::ResourceLimit);
    check(first && !second && resources.inUse(ResourceKind::Stream)==1,"peer cursor isolation");
    invoke(handleAudit,b,"AUDIT_EXPORT_STOP");
    check(bool(first),"unrelated stop");
    page=invoke(handleAudit,a,"AUDIT_EXPORT_NEXT",R"({"sequence":1})");
    check(json_object_get_int(json_object_object_get(data(page),"total"))==180 && !first,"final page");
    invoke(handleAudit,a,"AUDIT_EXPORT_START",R"({"format":"json"})");
    check(first && resources.inUse(ResourceKind::Stream)==1,"lease reacquired");
    invoke(handleAudit,a,"AUDIT_EXPORT_STOP");
    check(!first && resources.inUse(ResourceKind::Stream)==0,"explicit stop");
    invoke(handleAudit,a,"AUDIT_EXPORT_NEXT",R"({"sequence":1})",Code::InvalidRequest);
    invoke(handleAudit,a,"NOT_SUPPORTED","{}",Code::UnsupportedOperation);
}

void debugStreams(const Files& files,Resources& resources) {
    using agent_dispatch::handleDebug;
    CoreSettings settings;
    settings.paths={files.root};
    const LogPaths paths{files.root+"/log"};
    Confirmation confirmation;
    std::unique_ptr<SystemLog> stream;
    std::unique_ptr<studio::SendWindow> window;
    std::string pending;
    bool follow=false;
    agent_dispatch::DebugContext debug{settings,paths,resources,confirmation,stream,window,pending,follow};
    settings.enabled=false;
    auto disabled=invoke(handleDebug,debug,"CORE_LIST","{}",Code::InvalidState);
    check(agent_dispatch::field(disabled.get(),"error")=="Debugging disabled","debug gate");
    settings.enabled=true;
    invoke(handleDebug,debug,"NOT_SUPPORTED","{}",Code::UnsupportedOperation);
    const auto options=R"({"follow":true,"params":{"source":")"+paths.front()+R"("}})";
    auto opened=invoke(handleDebug,debug,"LOG_STREAM",options);
    check(json_object_get_int(json_object_object_get(data(opened),"stream_id"))==4 && follow &&
          stream && resources.inUse(ResourceKind::Stream)==1,"stream opened");
    invoke(handleDebug,debug,"LOG_STREAM",options,Code::InvalidState);
    window.reset(new studio::SendWindow());
    pending="test";
    invoke(handleDebug,debug,"LOG_STOP");
    check(!window && pending.empty() && !stream && !resources.inUse(ResourceKind::Stream),"stop releases log");
    const auto core=files.root+"/core.test";
    auto chunk=invoke(handleDebug,debug,"CORE_READ",R"({"params":{"path":")"+core+R"("}})");
    check(agent_dispatch::field(data(chunk),"base64")=="YWJj","test core read");
    auto challenge=invoke(handleDebug,debug,"CORE_DELETE",R"({"path":")"+core+R"("})",Code::ConfirmRequired);
    check(!agent_dispatch::field(challenge.get(),"token").empty() &&
          agent_dispatch::field(challenge.get(),"path")==core && !access(core.c_str(),F_OK),
          "confirmation issued without removing file");
}
}

int main() {
    try {
        Files files;
        files.seed();
        ResourceLimits limits;
        limits.maxStreamsPerSession=1;
        Resources resources(limits);
        auditPages(files,resources);
        debugStreams(files,resources);
        std::cout<<"Control-only dispatch: audit pages, debug stream and confirmation passed\n";
    } catch(const std::exception& e) {
        std::cerr<<e.what()<<'\n';
        return 1;
    }
}
