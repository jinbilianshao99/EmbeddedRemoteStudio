// Local fixtures only: no sockets, shell invocation, real services or privileges.
#include "../agent/tasks.hpp"
#include "../agent/audit.hpp"
#include "../agent/terminal.hpp"
#include "../agent/supervisor.hpp"
#include "../agent/confirmation.hpp"
#include "../agent/state_file.hpp"
#include <chrono>
#include <cstdio>
#include <cstring>
#include <dirent.h>
#include <memory>
#include <thread>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/stat.h>

namespace {
using Json=std::unique_ptr<json_object,decltype(&json_object_put)>;
Json take(json_object* value) { return Json(value,json_object_put); }
json_object* field(const Json& object,const char* key) { return json_object_object_get(object.get(),key); }
std::string text(const Json& object,const char* key) {
    const auto value=json_object_get_string(field(object,key));
    return value?value:"";
}
void expect(bool ok,const char* message) { if(!ok) throw std::runtime_error(message); }
struct Directory {
    char path[64]="/tmp/ers-runtime-XXXXXX";
    Directory() { expect(mkdtemp(path)!=nullptr,"mkdtemp"); }
    std::string file(const char* name) const { return std::string(path)+"/"+name; }
    ~Directory() {
        const auto folder=file("tasks.outputs");
        if(auto dir=opendir(folder.c_str())) {
            while(auto entry=readdir(dir)) {
                if(entry->d_name[0]>='0' && entry->d_name[0]<='9') unlinkat(dirfd(dir),entry->d_name,0);
            }
            closedir(dir);
            rmdir(folder.c_str());
        }
        for(auto name:{"tasks","processes","processes.lock","stdout","stderr","stdout.1","stderr.1"}) unlink(file(name).c_str());
        rmdir(path);
    }
};
DiagnosticTemplate command(const std::string& id,const std::string& path,const std::vector<std::string>& fixed={}) {
    DiagnosticTemplate value;
    value.id=id;
    value.executable=path;
    value.fixed=fixed;
    return value;
}
Json waitFor(CommandTasks& tasks,const std::string& id,const std::string& state) {
    for(int i=0;i<300;++i) {
        auto row=take(tasks.query(id));
        if(text(row,"status")==state) return row;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    throw std::runtime_error("Task timed out waiting for "+state);
}
template<class Operation>
void rejected(Operation fn,const char* reason) {
    bool denied=false;
    try { fn(); } catch(const std::runtime_error&) { denied=true; }
    expect(denied,reason);
}

void testTemplateValidation() {
    auto config=take(json_tokener_parse(R"({"templates":[{"id":"safe","label":"Validate only","executable":"/bin/true",
      "parameters":[{"name":"value","type":"string","required":true,"pattern":"^[A-Za-z0-9_.-]{1,16}$"},
        {"name":"count","type":"integer","min":1,"max":3,"required":false},
        {"name":"dry","type":"boolean","required":false}]}]})"));
    const auto templates=readCommandTemplates(config.get());
    const auto description=take(describeCommands(templates));
    auto row=json_object_array_get_idx(description.get(),templates.size()-1);
    auto params=json_object_object_get(row,"parameters");
    expect(!json_object_get_boolean(json_object_object_get(json_object_array_get_idx(params,1),"required")),
        "optional descriptor");
    auto resolve=[&](const char* json) {
        auto args=take(json_tokener_parse(json));
        return resolveCommand(templates,"safe",args.get());
    };
    expect(resolve(R"({"value":"abc_1"})").arguments.size()==1,"omitted optional suffix");
    expect(resolve(R"({"value":"A-2","count":3,"dry":false})").arguments.back()=="false","boolean false retained");
    for(auto args:{R"({})",R"({"value":""})",R"({"value":"alpha beta"})",R"({"value":"--invalid"})",
                   R"({"value":"bad;value"})",R"({"value":"ok","dry":true})",R"({"value":"ok","extra":true})",
                   R"({"value":"ok","count":4})",R"({"value":"ok","count":null})",R"({"value":"ok","count":"1"})"})
        rejected([&]{resolve(args);},"invalid parameter accepted");
    auto first=json_object_array_get_idx(json_object_object_get(
        json_object_array_get_idx(field(config,"templates"),0),"parameters"),0);
    for(auto pattern:{"[", "(.+)+", "a{257}", "a{12}{12}", "a{200}b{200}c{200}", ""}) {
        json_object_object_add(first,"pattern",json_object_new_string(pattern));
        rejected([&]{readCommandTemplates(config.get());},"invalid pattern accepted");
    }
}
void testPtyOwners() {
    ResourceLimits limits;
    Resources resources(limits);
    TerminalSettings settings;
    settings.shell="/bin/cat"; // explicit echo-only fixture, not a shell
    settings.backlog=4096;
    settings.ttl=std::chrono::milliseconds(600);
    Terminals pty(settings,resources);
    std::vector<std::string> ids,tokens;
    for(int i=0;i<4;++i) {
        auto row=take(pty.start(77,80,24));
        ids.push_back(text(row,"pty_id"));
        tokens.push_back(text(row,"reattach_token"));
    }
    rejected([&]{take(pty.start(77,80,24));},"fifth PTY accepted");
    auto inventory=take(pty.takeoverInventory(77));
    expect(json_object_array_length(inventory.get())==4 &&
           json_object_array_length(take(pty.takeoverInventory(88)).get())==0,"owner-only inventory");
    const std::string description=json_object_to_json_string(inventory.get());
    for(const auto& token:tokens) expect(description.find(token)==std::string::npos,"inventory revealed token");
    pty.resize(77,ids[1],90,31);
    rejected([&]{pty.resize(88,ids[1],90,31);},"foreign PTY resize");
    rejected([&]{take(pty.exchange(77,ids[0],1,""));},"unoffered output cursor");
    // Saturate only the first terminal. cat has no command parser.
    take(pty.exchange(77,ids[0],0,std::string(8192,'Y')));
    take(pty.exchange(77,ids[1],0,"b2sK"));
    bool paused=false;
    for(unsigned pass=0;pass<120;++pass) {
        pty.collect();
        inventory=take(pty.takeoverInventory(77));
        for(std::size_t i=0;i<json_object_array_length(inventory.get());++i) {
            auto row=json_object_array_get_idx(inventory.get(),i);
            expect(json_object_get_int(json_object_object_get(row,"buffered_bytes"))<=4096,"PTY backlog exceeded");
            paused|=json_object_get_boolean(json_object_object_get(row,"read_paused"));
        }
        if(paused && !text(take(pty.exchange(77,ids[1],0,"")),"output_base64").empty()) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    expect(paused && !text(take(pty.exchange(77,ids[1],0,"")),"output_base64").empty(),"backpressure isolation");
    auto chunk=take(pty.exchange(77,ids[0],0,""));
    auto cursor=take(json_object_new_int64(json_object_get_int64(field(chunk,"next_offset"))));
    expect(json_object_get_int64(cursor.get())==4096,"PTY chunk cursor");
    pty.detach(77);
    expect(!json_object_array_length(take(pty.takeoverInventory(0)).get()),"detached PTY visible");
    rejected([&]{pty.attach(91,ids[0],"wrong");},"wrong PTY token accepted");
    auto bad=take(json_object_new_int64(4097));
    rejected([&]{pty.attach(91,ids[0],tokens[0],bad.get());},"future reattach cursor");
    for(unsigned i=0;i<4;++i) pty.attach(91,ids[i],tokens[i],i?nullptr:cursor.get());
    expect(json_object_array_length(take(pty.takeoverInventory(91)).get())==4,"four-session restore");
    take(pty.exchange(91,ids[0],4096,""));
    rejected([&]{take(pty.exchange(91,ids[0],0,""));},"stale cursor accepted");
    for(unsigned i=0;i<3;++i) pty.close(91,ids[i]);
    pty.detach(91);
    std::this_thread::sleep_for(std::chrono::milliseconds(620));
    rejected([&]{pty.attach(93,ids[3],tokens[3]);},"expired attach token");
    pty.collect();
    expect(resources.inUse(ResourceKind::PtySession)==0,"PTY lease leak");
}


void testTasks() {
    Directory dir;
    auto config=take(json_tokener_parse("{\"task\":{\"history_retention_ms\":3600000}}"));
    auto limits=readResourceLimits(config.get());
    expect(limits.historyRetentionMs==3600000 && limits.idempotencyRetentionMs==86400000,"retention configuration");
    limits.maxWorkers=1;
    Resources resources(limits);
    Terminals terminals(TerminalSettings{},resources);
    AuditLog audit("",0,"test");
    Supervisor programs({},dir.file("processes"),audit);
    const auto templates=std::vector<DiagnosticTemplate>{command("pause","/bin/sleep",{"3"}),
        command("write","/usr/bin/printf",{"%s",std::string(8192,'x')}),command("noop","/bin/true")};
    std::string first;
    std::uint64_t rev=0;
    {
        CommandTasks tasks(resources,terminals,programs);
        tasks.recover(dir.file("tasks"),templates,4096);
        bool denied=false;
        try { take(tasks.startShell("",1000,"forbidden","Command","EXECUTE",0)); }
        catch(const std::runtime_error& e) { denied=std::strstr(e.what(),"idempotency")!=nullptr; }
        expect(denied,"shell key not rejected before invocation");
        auto submitted=take(tasks.start("pause","once",nullptr,77));
        expect(json_object_array_length(take(tasks.activeIds(77)).get())==1 &&
               !json_object_array_length(take(tasks.activeIds(88)).get()),"active task owner isolation");
        first=text(submitted,"task_id");
        expect(text(submitted,"status")=="QUEUED" && !first.empty(),"initial queued state");
        expect(!field(submitted,"key") && text(submitted,"key_digest").size()==64,"public receipt digest");
        auto running=waitFor(tasks,first,"RUNNING");
        expect(json_object_get_uint64(field(running,"rev"))>json_object_get_uint64(field(submitted,"rev")),"running revision");
        auto attached=take(tasks.start("pause","once"));
        expect(text(attached,"task_id")==first && resources.inUse(ResourceKind::Worker)==1,"same key double dispatched");
        bool conflict=false;
        try { take(tasks.start("noop","once")); } catch(const IdempotencyConflict&) { conflict=true; }
        expect(conflict,"different command with same key");
        bool busy=false;
        try { take(tasks.start("noop","distinct")); } catch(const ResourceLimitExceeded&) { busy=true; }
        expect(busy && resources.inUse(ResourceKind::Task)==1,"worker pressure");
        tasks.cancel(first);
        auto done=waitFor(tasks,first,"CANCELLED");
        rev=json_object_get_uint64(field(done,"rev"));
        expect(rev>json_object_get_uint64(field(running,"rev")),"cancel revision");
        auto output=take(tasks.start("write","write-key"));
        auto success=waitFor(tasks,text(output,"task_id"),"SUCCEEDED");
        expect(json_object_get_boolean(field(success,"truncated")) &&
               json_object_get_int(field(success,"output_size"))==4096 &&
               json_object_get_int(field(success,"progress"))==1000,"output cap");
        auto filter=take(json_tokener_parse("{\"status\":[\"SUCCEEDED\"],\"module\":5,\"limit\":1}"));
        auto rows=take(tasks.list(filter.get()));
        expect(json_object_array_length(rows.get())==1,"status filter");
        json_object_object_add(filter.get(),"since_rev",json_object_new_uint64(json_object_get_uint64(field(success,"rev"))));
        expect(json_object_array_length(take(tasks.list(filter.get())).get())==0,"revision filter");
        auto known=take(json_tokener_parse("[\"1\",\"missing\"]"));
        auto delta=take(tasks.resume(rev,known.get()));
        expect(json_object_array_length(field(delta,"tasks"))==1 && json_object_array_length(field(delta,"missing_ids"))==1,
               "resume delta");
        take(tasks.clear(UINT64_MAX));
        expect(!take(tasks.query(first)) && json_object_array_length(take(tasks.list()).get())==0,"history clear");
    }
    {
        CommandTasks tasks(resources,terminals,programs);
        tasks.recover(dir.file("tasks"),templates,4096);
        auto same=take(tasks.start("pause","once"));
        expect(text(same,"task_id")==first && text(same,"status")=="CANCELLED" &&
               json_object_get_uint64(field(same,"rev"))==rev && !resources.inUse(ResourceKind::Task),
               "cleared history lost retained idempotency");
        auto sameOutput=take(tasks.start("write","write-key"));
        expect(!field(sameOutput,"output_base64") && json_object_get_int(field(sameOutput,"output_size"))==0,
               "cleared output retained by receipt");
        auto next=take(tasks.start("noop","next"));
        auto done=waitFor(tasks,text(next,"task_id"),"SUCCEEDED");
        expect(json_object_get_uint64(field(done,"rev"))>rev,"restart monotonicity");
    }
    // Simulate a recorded interruption, without starting an unattended child.
    auto journal=take(readState(dir.file("tasks"),1024*1024));
    auto row=json_object_array_get_idx(field(journal,"tasks"),0);
    const auto previous=json_object_get_uint64(json_object_object_get(row,"rev"));
    json_object_object_add(row,"status",json_object_new_string("RUNNING"));
    writeState(dir.file("tasks"),journal.get());
    {
        CommandTasks tasks(resources,terminals,programs);
        tasks.recover(dir.file("tasks"),templates,4096);
        auto unknown=take(tasks.start("noop","next"));
        expect(text(unknown,"status")=="UNKNOWN" && json_object_get_uint64(field(unknown,"rev"))>previous &&
            !json_object_get_boolean(field(unknown,"cancelable")) && !resources.inUse(ResourceKind::Worker),
            "uncertain task should not be rerun");
    }
}
void testLegacyTaskState() {
    Directory dir;
    ResourceLimits limits;
    Resources resources(limits);
    Terminals terminals(TerminalSettings{},resources);
    AuditLog audit("",0,"test");
    Supervisor programs({},dir.file("processes"),audit);
    auto journal=take(json_tokener_parse(R"([{"task_id":"2","rev":7,"command":"noop","status":"RUNNING"},
        {"task_id":"1","rev":4,"command":"noop","status":"SUCCEEDED","exit_code":0,"output_base64":"b2s="}])"));
    writeState(dir.file("tasks"),journal.get());
    // The compatibility exception must not weaken other state readers.
    rejected([&]{take(readState(dir.file("tasks"),65536));},"non-task state accepted array");
    {
        CommandTasks tasks(resources,terminals,programs);
        tasks.recover(dir.file("tasks"),{},4096);
        auto old=take(tasks.query("1"));
        expect(text(old,"status")=="SUCCEEDED" && text(old,"output_base64")=="b2s=","legacy output");
        auto interrupted=take(tasks.query("2"));
        expect(text(interrupted,"status")=="UNKNOWN" && json_object_get_int(field(interrupted,"rev"))>7 &&
               !resources.inUse(ResourceKind::Worker),"legacy command replayed or stale");
    }
    auto migrated=take(readState(dir.file("tasks"),65536));
    expect(json_object_get_int(field(migrated,"sequence"))==2 &&
           json_object_array_length(field(migrated,"tasks"))==2,"legacy journal not atomically upgraded");
}

void testRecoveryProof() {
    Directory dir;
    std::string boot;
    std::ifstream("/proc/sys/kernel/random/boot_id")>>boot;
    expect(!boot.empty(),"missing boot identity");
    const auto child=fork();
    if(child==0) {
        if(setpgid(0,0)!=0) _exit(1);
        execl("/bin/sleep","sleep","0.6",static_cast<char*>(nullptr));
        _exit(1);
    }
    expect(child>1,"spawn identity fixture");
    for(int i=0;i<100 && getpgid(child)!=child;++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    const auto born=process_identity::born(child);
    expect(born && getpgid(child)==child,"leader proof");
    auto journal=take(json_object_new_object());
    json_object_object_add(journal.get(),"sequence",json_object_new_int(3));
    json_object_object_add(journal.get(),"rev_reserved",json_object_new_int(100));
    json_object_object_add(journal.get(),"tasks",json_object_new_array());
    for(int i=3;i>=1;--i) {
        auto row=json_object_new_object();
        json_object_array_add(field(journal,"tasks"),row);
        json_object_object_add(row,"task_id",json_object_new_string(std::to_string(i).c_str()));
        json_object_object_add(row,"status",json_object_new_string("RUNNING"));
        json_object_object_add(row,"rev",json_object_new_int(i));
        json_object_object_add(row,"leader",json_object_new_int(child));
        json_object_object_add(row,"start_ticks",json_object_new_uint64(born+(i==2?1:0)));
        json_object_object_add(row,"boot_id",json_object_new_string(i==3?"different-boot":boot.c_str()));
    }
    writeState(dir.file("tasks"),journal.get());
    ResourceLimits limits;
    Resources resources(limits);
    Terminals terminals(TerminalSettings{},resources);
    AuditLog audit("",0,"test");
    Supervisor programs({},dir.file("processes"),audit);
    CommandTasks tasks(resources,terminals,programs);
    tasks.recover(dir.file("tasks"),{},4096);
    auto row=take(tasks.query("1"));
    expect(text(row,"status")=="UNKNOWN" && text(row,"recovery_observation")=="LEADER_ALIVE" &&
           !field(row,"leader") && !field(row,"boot_id"),"live identity private proof");
    expect(text(take(tasks.query("2")),"recovery_observation")=="LEADER_UNCONFIRMED","PID reuse must fail closed");
    expect(text(take(tasks.query("3")),"recovery_observation")=="BOOT_CHANGED","boot change must fail closed");
    const auto seen=json_object_get_uint64(field(row,"rev"));
    int status=0;
    expect(waitpid(child,&status,0)==child && WIFEXITED(status) && WEXITSTATUS(status)==0,
           "probe affected the fixture");
    for(int i=0;i<100;++i) {
        row=take(tasks.query("1"));
        if(text(row,"recovery_observation")!="LEADER_ALIVE") break;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    expect(text(row,"status")=="UNKNOWN" && text(row,"recovery_observation")=="LEADER_UNCONFIRMED" &&
           json_object_get_uint64(field(row,"rev"))>seen && resources.inUse(ResourceKind::Worker)==0,
           "monitor lost process without revision update");
}

Json processRow(Supervisor& supervisor) {
    auto rows=take(supervisor.query(false));
    return take(json_object_get(json_object_array_get_idx(rows.get(),0)));
}
void until(Supervisor& supervisor,const std::string& expected) {
    for(int i=0;i<400;++i) {
        supervisor.tick();
        if(text(processRow(supervisor),"status")==expected) return;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    throw std::runtime_error("Program did not reach "+expected);
}
void testPolicies() {
    Directory dir;
    AuditLog audit("",0,"test");
    Confirmation confirmation;
    auto config=take(json_tokener_parse(R"({"profiles":[{"id":"fixture","executable":"/bin/sleep","arguments":["2"],
        "startup_probe_ms":5,"stop_policy":{"signal":"SIGTERM","grace_timeout_ms":500,"force_kill":false},
        "restart_policy":{"mode":"on_failure","stable_uptime_ms":80,"window_ms":1000,"max_retries":2,
        "initial_delay_ms":20,"max_delay_ms":25}}]})"));
    auto profiles=readProfiles(config.get());
    expect(profiles.size()==1 && !profiles[0].forceKill && profiles[0].graceMs==500,"stop policy parse");
    auto invalid=take(json_tokener_parse(R"({"profiles":[{"id":"x","executable":"/bin/true",
        "stop_policy":{"signal":"SIGKILL"}}]})"));
    rejected([&]{readProfiles(invalid.get());},"force signal must not be graceful");
    {
        Supervisor supervisor(profiles,dir.file("processes"),audit);
        sigset_t blocked,prior;
        sigemptyset(&blocked);
        sigaddset(&blocked,SIGTERM);
        expect(sigprocmask(SIG_BLOCK,&blocked,&prior)==0,"block Agent signal");
        supervisor.operate("fixture","PROCESS_START",confirmation,"");
        sigprocmask(SIG_SETMASK,&prior,nullptr);
        until(supervisor,"RUNNING");
        auto row=processRow(supervisor);
        expect(text(row,"identity")=="pidfd" || text(row,"identity")=="starttime","missing identity");
        supervisor.operate("fixture","PROCESS_STOP",confirmation,"");
        until(supervisor,"STOPPED");
        expect(json_object_get_int(field(processRow(supervisor),"term_signal"))==SIGTERM,
               "child inherited signalfd mask");
        supervisor.operate("fixture","PROCESS_START",confirmation,"");
        until(supervisor,"RUNNING");
        const auto initial=json_object_get_int(field(processRow(supervisor),"pid"));
        expect(initial>1 && getpgid(initial)==initial && kill(-initial,SIGTERM)==0,"owned fixture exit");
        until(supervisor,"RESTART_WAIT");
        expect(json_object_get_int(field(processRow(supervisor),"restart_count"))==1,"count initial failure");
        until(supervisor,"RUNNING");
        std::this_thread::sleep_for(std::chrono::milliseconds(110));
        supervisor.tick();
        expect(json_object_get_int(field(processRow(supervisor),"restart_count"))==0,"stable uptime reset");
        const auto token=supervisor.operate("fixture","PROCESS_KILL",confirmation,"");
        expect(!token.empty(),"force kill confirmation");
        supervisor.operate("fixture","PROCESS_KILL",confirmation,token);
        until(supervisor,"STOPPED");
    }
    auto failure=profiles.front();
    failure.executable="/bin/false";
    failure.arguments.clear();
    failure.stableMs=10000;
    failure.windowMs=10000;
    Supervisor supervisor({failure},dir.file("processes"),audit);
    supervisor.operate("fixture","PROCESS_START",confirmation,"");
    until(supervisor,"FAILED_PERMANENT");
    expect(json_object_get_int(field(processRow(supervisor),"restart_count"))==2,"restart cap exceeded");
    for(int i=0;i<4;++i) supervisor.tick();
    expect(text(processRow(supervisor),"status")=="FAILED_PERMANENT","automatic restart after permanent failure");
    supervisor.operate("fixture","PROCESS_START",confirmation,"");
    until(supervisor,"RESTART_WAIT");
    expect(json_object_get_int(field(processRow(supervisor),"restart_count"))==1,"manual restart did not reset");
    supervisor.operate("fixture","PROCESS_STOP",confirmation,"");
}
void testRotation() {
    Directory dir;
    for(const auto mode:{"copytruncate","reopen_signal","agent_pipe"}) {
        ProgramLogPolicy policy;
        policy.mode=mode;
        policy.out=dir.file("stdout");
        policy.err=dir.file("stderr");
        policy.keep=1;
        policy.maximum=4096;
        ProgramLog log(policy);
        const std::string block(4096,'s');
        expect(write(log.stdoutFd(),block.data(),block.size())==4096,"log write");
        if(policy.mode=="agent_pipe") expect(write(log.stdoutFd(),"z",1)==1,"rolling byte");
        log.launched();
        std::string out,err;
        bool truncated=false;
        const auto reopen=log.tick(out,err,truncated,policy.mode=="agent_pipe");
        expect(reopen==(policy.mode=="reopen_signal"),"unexpected reopen policy");
        std::ifstream backup(policy.out+".1",std::ios::binary);
        const std::string contents((std::istreambuf_iterator<char>(backup)),std::istreambuf_iterator<char>());
        expect(contents==block && log.dropped()==0 && !truncated,"rotated log content");
    }
}


void testDurableBackoff() {
    Directory dir;
    AuditLog audit("",0,"test");
    Confirmation confirm;
    ProgramProfile profile;
    profile.id="fixture";
    profile.executable="/bin/false";
    profile.directory=dir.path;
    profile.restartOnFailure=true;
    profile.retries=1;
    profile.initialMs=30000;
    const auto journal=dir.file("processes");
    {
        Supervisor writer({profile},journal,audit);
        rejected([&]{Supervisor duplicate({profile},journal,audit);},"duplicate retry journal owner");
        writer.operate("fixture","PROCESS_START",confirm,"");
        until(writer,"RESTART_WAIT");
    }
    auto original=take(readState(journal,65536));
    {
        Supervisor next({profile},journal,audit);
        auto row=processRow(next);
        expect(text(row,"status")=="RESTART_WAIT" && json_object_get_int(field(row,"restart_count"))==1 &&
               json_object_get_int(field(row,"pid"))==-1,"pending retry did not survive");
        next.operate("fixture","PROCESS_STOP",confirm,"");
    }
    {
        Supervisor stopped({profile},journal,audit);
        expect(text(processRow(stopped),"status")=="STOPPED","manual stop did not revoke durable retry");
    }
    auto refused=[&](const ProgramProfile& changed,json_object* record) {
        writeState(journal,record);
        Supervisor next({changed},journal,audit);
        next.tick();
        expect(text(processRow(next),"status")=="STOPPED","unauthorized resumption of backoff");
    };
    auto changed=profile;
    changed.arguments={"different-argv"};
    refused(changed,original.get());
    changed=profile;
    changed.restartOnFailure=false;
    refused(changed,original.get());
    changed=profile;
    changed.retries=3;
    refused(changed,original.get());
    auto row=json_object_array_get_idx(field(original,"programs"),0);
    json_object_object_add(row,"started",json_object_new_int(42));
    refused(profile,original.get());
    json_object_object_add(row,"started",json_object_new_int(0));
    json_object_object_add(original.get(),"boot_id",json_object_new_string("other-boot"));
    refused(profile,original.get());
}

void testBackoff() {
    Directory dir;
    AuditLog audit("",0,"test");
    ProgramProfile profile;
    profile.id="fixture";
    profile.executable="/bin/false";
    profile.directory=dir.path;
    profile.restartOnFailure=true;
    profile.initialMs=30000;
    Supervisor supervisor({profile},dir.file("processes"),audit);
    Confirmation confirm;
    supervisor.operate("fixture","PROCESS_START",confirm,"");
    auto state=[&]() {
        auto rows=take(supervisor.query(false));
        return std::string(json_object_get_string(json_object_object_get(json_object_array_get_idx(rows.get(),0),"status")));
    };
    for(unsigned i=0;i<100 && state()!="RESTART_WAIT";++i) {
        supervisor.tick();
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    expect(state()=="RESTART_WAIT","expected restart backoff");
    supervisor.operate("fixture","PROCESS_STOP",confirm,"");
    supervisor.tick();
    expect(state()=="STOPPED","cancel restart during backoff");
}
void testIndependentLogFailure() {
    Directory dir;
    ProgramLogPolicy policy;
    policy.mode="agent_pipe";
    policy.out=dir.file("stdout");
    policy.err=dir.file("stderr");
    ProgramLog log(policy);
    expect(write(log.stdoutFd(),"abc",3)==3 && write(log.stderrFd(),"ok",2)==2,"write fixture");
    log.launched();
    // Deliberately invalidate the private-mode contract on our empty fixture.
    expect(chmod(policy.out.c_str(),0640)==0,"set invalid fixture mode");
    std::string out,err;
    bool truncated=false;
    rejected([&]{log.tick(out,err,truncated,true);},"log failure was ignored");
    expect(truncated && log.dropped()==3 && err=="ok","failed stdout masked stderr or lost accounting");
}
void testLog() {
    Directory dir;
    ProgramLogPolicy policy;
    policy.mode="agent_pipe";
    policy.out=dir.file("stdout");
    policy.err=dir.file("stderr");
    policy.keep=1;
    policy.maximum=512*1024;
    ProgramLog log(policy);
    for(int i=0;i<70;++i) {
        const std::string block(4096,char('a'+(i%26)));
        expect(write(log.stdoutFd(),block.data(),block.size())==4096,"pipe write");
    }
    expect(write(log.stderrFd(),"ok",2)==2,"stderr write");
    log.launched();
    std::string out,err;
    bool truncated=false;
    log.tick(out,err,truncated,true);
    expect(truncated && log.dropped()==6*4096 && out.size()<=24*1024 &&
           out.find("<<< 24576 bytes dropped >>>")==0 && out.back()==char('a'+(69%26)) &&
           err=="ok","bounded split log previews");
}
}

int main() {
    try { testTemplateValidation(); testPtyOwners(); testTasks(); testLegacyTaskState(); testRecoveryProof(); testPolicies(); testRotation(); testDurableBackoff(); testBackoff(); testIndependentLogFailure(); testLog(); }
    catch(const std::exception& e) { std::fprintf(stderr,"%s\n",e.what()); return 1; }
    std::puts("Runtime fixtures passed: tasks, replay, restart, pressure, logs and supervision");
    return 0;
}
