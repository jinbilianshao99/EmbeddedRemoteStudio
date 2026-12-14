#include "audit.hpp"
#include <fstream>
#include <sys/stat.h>
#include <unistd.h>
#include "memory.hpp"
#include "redact.hpp"
#include "extensions.hpp"
#include "errors.hpp"
#include "protocol.hpp"
#include <chrono>
#include <future>
#include <sstream>
#include <stdexcept>

namespace {
void check(bool value) {
    if(!value) throw std::runtime_error("Agent unit check failed");
}
void checkMonitoring() {
    std::istringstream legacy("MemTotal: 100 kB\nMemFree: 10 kB\nBuffers: 5 kB\nCached: 40 kB\n"
                              "SReclaimable: 20 kB\nShmem: 12 kB\n");
    auto sample=parseMemory(legacy,0,0);
    check(sample.estimated && sample.available==63*1024 && sample.total==100*1024);
    std::istringstream current("MemAvailable: 0 kB\nMemFree: 10 kB\n");
    sample=parseMemory(current,102400,0);
    check(!sample.estimated && !sample.available);
    std::istringstream broken("MemAvailable: -2 kB\nCached: 18446744073709551615 kB\nShmem: 11 kB\n");
    sample=parseMemory(broken,102400,10240);
    check(sample.estimated && !sample.available && !sample.cached);
    std::istringstream missing;
    check(parseMemory(missing,100,25).available==25);
}
void checkSnapshot() {
    char directory[]="/tmp/ers-snapshot-XXXXXX";
    check(mkdtemp(directory)!=nullptr);
    const std::string path=std::string(directory)+"/audit";
    Resources resources(ResourceLimits{});
    AuditLog audit(path,4096,"fixture");
    std::ofstream out(path);
    check(!chmod(path.c_str(),0600));
    const std::string detail(480,'x');
    for(int index=0;index<3000;++index)
        out<<"{\"event_id\":\""<<index<<"\",\"operation\":\"TEST\",\"detail\":\""<<detail
           <<" token=private\",\"time\":1}\n";
    out.close();
    check(bool(out));
    using Json=std::unique_ptr<json_object,decltype(&json_object_put)>;
    auto snapshot=audit.snapshot(resources,nullptr,false);
    unsigned sequence=0,count=0;
    std::size_t bytes=0;
    do {
        Json page(snapshot->next(sequence),json_object_put);
        check(json_object_get_uint64(json_object_object_get(page.get(),"sequence"))==sequence);
        if(!sequence) {
            audit.append(0,"NEW",true);
            check(!unlink((path+".1").c_str()));
        }
        std::string rows=json_object_get_string(json_object_object_get(page.get(),"content"));
        check(rows.find("private")==std::string::npos && rows.find("NEW")==std::string::npos);
        bytes+=rows.size();
        std::istringstream input(rows);
        for(std::string line;std::getline(input,line);) {
            Json row(json_tokener_parse(line.c_str()),json_object_put);
            check(row && std::to_string(count++)==json_object_get_string(json_object_object_get(row.get(),"event_id")));
        }
        ++sequence;
    } while(!snapshot->finished());
    snapshot.reset();
    check(sequence>16 && bytes>1048576 && count==3000 && !resources.inUse(ResourceKind::Stream));
    check(!unlink(path.c_str()) && !rmdir(directory));
}
void checkLogs() {
    char directory[]="/tmp/ers-redaction-XXXXXX";
    check(mkdtemp(directory)!=nullptr);
    const std::string path=std::string(directory)+"/audit";
    AuditLog audit(path,4096,"device token=private");
    audit.append(0,"TEST ticket=private",true);
    std::ifstream input(path);
    std::string line;
    check(bool(std::getline(input,line)) && line.find("private")==std::string::npos &&
          line.find("ticket=***")!=std::string::npos);
    std::ofstream(path,std::ios::app)
        <<R"({"detail":"password=private","operation":"LEGACY","extra":"private","ts_ms":"private"})"<<"\n";
    using Json=std::unique_ptr<json_object,decltype(&json_object_put)>;
    for(auto data:{audit.recent(),audit.query(nullptr),audit.exportJson(nullptr),audit.exportCsv(nullptr)}) {
        Json result(data,json_object_put);
        std::string value=json_object_to_json_string(result.get());
        check(value.find("private")==std::string::npos && value.find("password=***")!=std::string::npos);
    }
    Json params(json_tokener_parse(R"({"keyword":"private"})"),json_object_put);
    Json filtered(audit.query(params.get()),json_object_put);
    check(json_object_get_int(json_object_object_get(filtered.get(),"total"))==0);
    check(!unlink(path.c_str()) && !rmdir(directory));
    check(redact("ticket:\n  secret-value")=="ticket:\n  ***");
    check(redact(R"({"Token":"a b\"c","data_ticket":"private","credential":"name,pass"})")==
                 R"({"Token":"***","data_ticket":"***","credential":"***"})");
    check(redact("PASSWORD = 'a b' --secret foo token=one&ticket=two")==
                 "PASSWORD = '***' --secret *** token=***&ticket=***");
    check(redact("tokenizer=ok ticket_count=9")=="tokenizer=ok ticket_count=9");
    check(redact("password=\"unfinished private")=="password=\"***");
}
void checkAuditSchema() {
    using Json=std::unique_ptr<json_object,decltype(&json_object_put)>;
    char directory[]="/tmp/ers-audit-schema-XXXXXX";
    check(mkdtemp(directory)!=nullptr);
    const std::string path=std::string(directory)+"/audit";
    AuditLog log(path,65536,"fixture");
    Json request(json_tokener_parse(R"({"path":"/tmp/fixture/token=private","command":"private","data":"private","iface":"eth0","confirm_token":"private"})"),json_object_put);
    log.append(0,"UPLOAD",true,{18,studio::Xfer},request.get());
    log.append(0,"DOWNLOAD_CORE",true,{18,studio::Xfer},request.get());
    log.append(0,"SET_MTU",true,{18,studio::Network},request.get());
    log.append(0,"SET_MTU",false,{0,studio::Network},request.get());
    log.append(0,"EXECUTE",true,{18,studio::Command,0,10,"42"},request.get());
    log.append(0,"PROCESS_KILL",false,{18,studio::Process,
        static_cast<std::uint16_t>(studio::ErrorCode::ConfirmRequired),10,{},"fixture"},request.get());
    std::ifstream in(path);
    const std::string body((std::istreambuf_iterator<char>(in)),std::istreambuf_iterator<char>());
    check(body.find("private")==std::string::npos && body.find("token=***")!=std::string::npos);
    std::ofstream(path,std::ios::app)
        <<R"({"detail":")"<<std::string(4095,'x')<<u8"文"<<R"(","peer_ip":"127.0.0.1","result":"success","ts_ms":1})"<<"\n";
    Json page(log.recent(),json_object_put);
    check(json_object_array_length(page.get())==7);
    auto field=[&](unsigned i,const char* key) {
        auto value=json_object_object_get(json_object_array_get_idx(page.get(),i),key);
        return value?std::string(json_object_get_string(value)):std::string();
    };
    check(field(0,"peer")=="127.0.0.1" && field(0,"detail").size()==4095);
    check(field(1,"result")=="failure" && field(1,"target")=="fixture" &&
          field(1,"detail")=="confirmation_required" && field(1,"peer")==field(1,"peer_ip"));
    check(field(2,"target").empty() && field(2,"detail")=="task_accepted");
    check(field(3,"target").empty() && field(4,"target")=="eth0");
    check(field(5,"detail")=="sha256_sent" && field(6,"detail")=="sha256_verified");
    check(field(6,"target")=="/tmp/fixture/token=***");
    AuditContext outcome(18,studio::Command,0,73,"42");
    outcome.completion.present=true;
    outcome.completion.exitCode=0;
    outcome.completion.observedBytes=5120;
    outcome.completion.retainedBytes=4096;
    outcome.completion.truncated=true;
    log.append(0,"EXECUTE_FINISHED",true,outcome);
    outcome.completion.exitCode=-1;
    outcome.completion.termSignal=15;
    outcome.completion.cancelled=true;
    log.append(0,"EXECUTE_FINISHED",false,outcome);
    page.reset(log.recent());
    check(field(0,"exit_code").empty() && field(0,"term_signal")=="15" && field(0,"detail")=="cancelled");
    check(field(1,"task_id")=="42" && field(1,"exit_code")=="0" && field(1,"output_bytes")=="5120" &&
          field(1,"retained_bytes")=="4096" && field(1,"truncated")=="true" && field(1,"target").empty());
    Json csv(log.exportCsv(nullptr),json_object_put);
    std::string rows=json_object_get_string(json_object_object_get(csv.get(),"content"));
    check(rows.find("5120,4096,true")!=std::string::npos && rows.find("private")==std::string::npos);
    Json params(json_tokener_parse(R"({"result":"success","keyword":"127.0.0.1"})"),json_object_put);
    Json filtered(log.query(params.get()),json_object_put);
    check(json_object_get_int(json_object_object_get(filtered.get(),"total"))==1);
    check(!unlink(path.c_str()) && !rmdir(directory));
}
std::string catalog;
unsigned stopped=0;
std::promise<void> entered,release;
struct Probe final:studio::IDeviceExtension {
    const char* name() const override {return "probe";}
    const char* version() const override {return "1.0";}
    std::uint32_t abiVersion() const override {return 1;}
    std::string capabilitiesJson() const override {return catalog;}
    bool initialize(std::string&) override {return true;}
    void shutdown() override {++stopped;}
    bool handleRequest(const studio::ExtensionContext&,const std::string& operation,const std::string&,
                       std::string& result,std::uint16_t&,std::string&) override {
        if(operation=="IMMEDIATE") { result="{}"; return true; }
        if(operation=="LARGE") { result=std::string(140,' ')+"{}"; return true; }
        if(operation=="OFFLINE") return false;
        if(operation=="UNAVAILABLE") throw std::runtime_error("fixture offline");
        entered.set_value();
        release.get_future().wait();
        result="{}";
        return true;
    }
};
const studio::Registration reg([](json_object*){return std::unique_ptr<studio::IDeviceExtension>(new Probe);});
struct Limits final:studio::IResourceLimiter {
    bool cancelled() const override {return false;}
    std::size_t maxResultBytes() const override {return 128;}
};
std::uint64_t deadline(unsigned ms) {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count()+ms;
}
void checkExtensions() {
    for(auto invalid:{"{}",R"({"operations":["READ","READ"]})",R"({"operations":["bad name"]})",
                      R"({"operations":["READ"],"concurrency":"single\u0000x"})"}) {
        catalog=invalid;
        bool rejected=false;
        try { Extensions extensions(nullptr); } catch(const std::runtime_error&) {rejected=true;}
        check(rejected);
    }
    check(stopped==4);
    catalog=R"({"operations":["READ","IMMEDIATE","LARGE","OFFLINE","UNAVAILABLE"]})";
    Extensions extensions(nullptr);
    Limits limits;
    std::uint16_t status=0;
    const studio::ExtensionContext unlimited{9,{},1,0,nullptr,nullptr,&limits};
    std::unique_ptr<json_object,decltype(&json_object_put)> inventory(extensions.capabilities(),json_object_put);
    const auto item=json_object_object_get(inventory.get(),"probe");
    check(item && json_object_is_type(json_object_object_get(item,"read_only"),json_type_boolean));
    check(!json_object_get_boolean(json_object_object_get(item,"read_only")));
    check(std::string(json_object_get_string(json_object_object_get(item,"concurrency")))=="single");
    for(auto op:{"LARGE","OFFLINE","UNAVAILABLE"}) {
        check(!extensions.invoke(unlimited,op,nullptr,status));
        check(status==static_cast<std::uint16_t>(studio::ErrorCode::ExtensionError));
    }
    check(!extensions.invoke({9,{},0,0,nullptr,nullptr,&limits},"IMMEDIATE",nullptr,status) &&
          status==static_cast<std::uint16_t>(studio::ErrorCode::InvalidRequest));
    auto immediate=extensions.invoke(unlimited,"IMMEDIATE",nullptr,status);
    check(immediate && !status);
    json_object_put(immediate);
    check(!extensions.invoke(unlimited,"UNKNOWN",nullptr,status) &&
          status==static_cast<std::uint16_t>(studio::ErrorCode::ExtensionNotFound));
    check(!extensions.invoke({9,{},1,0,nullptr,nullptr,nullptr},"IMMEDIATE",nullptr,status) &&
          status==static_cast<std::uint16_t>(studio::ErrorCode::InvalidRequest));
    auto invoke=[&](unsigned ms) {
        std::uint16_t code=0;
        auto response=extensions.invoke({9,{},1,deadline(ms),nullptr,nullptr,&limits},"READ",nullptr,code);
        check(bool(response)==!code);
        if(response) json_object_put(response);
        return code;
    };
    const auto timeout=static_cast<std::uint16_t>(studio::ErrorCode::Timeout);
    check(invoke(0)==timeout);
    auto active=std::async(std::launch::async,invoke,2000);
    entered.get_future().wait();
    const auto second=invoke(20);
    release.set_value();
    check(active.get()==0 && second==timeout);
}
}
int main() {
    checkSnapshot();
    checkLogs();
    checkAuditSchema();
    checkMonitoring();
    checkExtensions();
    check(stopped==5);
}
