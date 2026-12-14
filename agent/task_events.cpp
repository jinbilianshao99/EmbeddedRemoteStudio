#include "tasks.hpp"
#include "state_file.hpp"
#include "errors.hpp"
#include <openssl/crypto.h>
#include <openssl/sha.h>
#include <algorithm>
#include <chrono>
#include <set>
#include <cstring>

namespace {
using Json=std::unique_ptr<json_object,decltype(&json_object_put)>;
using Result=CommandTasks::Result;
constexpr std::size_t observedHistoryLimit=64;
constexpr std::size_t eventBurst=8;

std::uint64_t millis() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}

void require(bool valid,const char* reason) {
    if(!valid) throw std::runtime_error(reason);
}

std::string text(json_object* obj,const char* key) {
    auto value=obj?json_object_object_get(obj,key):nullptr;
    if(!json_object_is_type(value,json_type_string)) return {};
    return std::string(json_object_get_string(value),json_object_get_string_len(value));
}

std::string digest(const std::string& value) {
    unsigned char hash[SHA256_DIGEST_LENGTH];
    require(SHA256(reinterpret_cast<const unsigned char*>(value.data()),value.size(),hash)!=nullptr,
            "Cannot identify event owner");
    const char hex[]="0123456789abcdef";
    std::string result;
    for(auto c:hash) { result+=hex[c>>4]; result+=hex[c&15]; }
    return result;
}

bool validId(const std::string& value) {
    if(value.empty() || value.size()>48) return false;
    if(value.compare(0,2,"t-")!=0)
        return value.size()<=10 && value.front()!='0' && value.find_first_not_of("0123456789")==std::string::npos;
    const auto dash=value.find('-',2);
    return dash!=std::string::npos && dash>2 && dash+1<value.size() &&
        value.find_first_not_of("0123456789",2)==dash &&
        value.find_first_not_of("0123456789",dash+1)==std::string::npos;
}

const char* receiptModule(std::uint16_t module,const std::string& op) {
    if(module==studio::File && (op=="CREATE_DIRECTORY" || op=="CREATE_FILE" || op=="REMOVE_ENTRY" ||
       op=="RENAME_ENTRY" || op=="COPY_FILE" || op=="CHOWN" || op=="CHMOD" || op=="UTIME" ||
       op=="SAVE_TEXT" || op=="SAVE_HEX" || op=="RESTORE_TEXT_BACKUP")) return "File";
    if(module==studio::Xfer && (op=="CREATE_UPLOAD" || op=="FILE_DOWNLOAD" || op=="UPLOAD" || op=="UPLOAD_RESUMABLE" || op=="DOWNLOAD" ||
       op=="DOWNLOAD_CORE")) return "Xfer";
    if(module==studio::Network && (op=="CHANGE_ADDRESS" || op=="CHANGE_ROUTE" || op=="CHANGE_TOPOLOGY" ||
       op=="SET_MTU" || op=="SET_DNS" || op=="SET_LINK_SETTINGS" || op=="SET_DHCP" ||
       op=="NETWORK_TXN_CONFIRM" || op=="NETWORK_TXN_CANCEL")) return "Network";
    if(module==studio::Process && (op=="PROCESS_START" || op=="PROCESS_STOP" ||
       op=="PROCESS_RESTART" || op=="PROCESS_KILL")) return "Process";
    return nullptr;
}
}

bool CommandTasks::visible(const Task& task,std::uint64_t session,bool events) const {
    if(session && task.ownerSession==session) return true;
    // Keep the pre-v1 device history available to legacy clients only. Once
    // scoped, a command stays private even if the next client never opts in.
    if(task.ownerDigest.empty()) return !events && (!session || session!=readerSession_);
    return session && session==readerSession_ && readerDigest_.size()==64 &&
           task.ownerDigest.size()==64 && CRYPTO_memcmp(readerDigest_.data(),task.ownerDigest.data(),64)==0;
}

void CommandTasks::forgetUpdate(const Task& task) {
    if(readerSession_ && visible(task,readerSession_,true))
        discardedThrough_=std::max(discardedThrough_,task.rev);
}

json_object* CommandTasks::eventRow(const Task& task,bool event) const {
    // A positive projection, not a copy of row() with today's secrets removed.
    // request_id is a string so the 64-bit correlation ID also survives JSON UI clients.
    const bool receipt=task.id.compare(0,2,"t-")==0;
    auto data=json_object_new_object();
    if(event) json_object_object_add(data,"event",json_object_new_string("TASK_UPDATED"));
    if(receipt) json_object_object_add(data,"receipt",json_object_new_boolean(true));
    json_object_object_add(data,"task_id",json_object_new_string(task.id.c_str()));
    json_object_object_add(data,"request_id",json_object_new_string(std::to_string(task.requestId).c_str()));
    json_object_object_add(data,"rev",json_object_new_uint64(task.rev));
    json_object_object_add(data,"module",json_object_new_string(task.module.c_str()));
    json_object_object_add(data,"operation",json_object_new_string(task.operation.c_str()));
    json_object_object_add(data,"status",json_object_new_string(name(task.status)));
    json_object_object_add(data,"create_ms",json_object_new_uint64(task.createMs));
    json_object_object_add(data,"start_ms",json_object_new_uint64(task.startMs));
    json_object_object_add(data,"finish_ms",json_object_new_uint64(task.finishMs));
    json_object_object_add(data,"deadline_ms",json_object_new_uint64(task.deadlineMs));
    json_object_object_add(data,"progress",json_object_new_int(task.progress));
    json_object_object_add(data,"cancelable",json_object_new_boolean(task.cancelable));
    json_object_object_add(data,"stream_id",json_object_new_uint64(task.streamId));
    json_object_object_add(data,"error_code",json_object_new_int(task.errorCode));
    json_object_object_add(data,"exit_code",json_object_new_int(task.exitCode));
    json_object_object_add(data,"term_signal",json_object_new_int(task.termSignal));
    json_object_object_add(data,"truncated",json_object_new_boolean(task.truncated));
    json_object_object_add(data,"output_size",json_object_new_uint64(
        std::max(task.outputBytes,static_cast<std::uint64_t>(task.output.size()))));
    return data;
}

std::vector<const CommandTasks::Task*> CommandTasks::changed(std::uint64_t session,std::uint64_t cursor) const {
    std::vector<const Task*> rows;
    for(const auto group:{&tasks_,&observations_})
        for(const auto& task:*group)
            if(task.rev>cursor && visible(task,session,true)) rows.push_back(&task);
    std::sort(rows.begin(),rows.end(),[](const Task* a,const Task* b){return a->rev<b->rev;});
    return rows;
}

json_object* CommandTasks::subscribe(std::uint64_t session,json_object* request,std::uint64_t& cursor) {
    require(session && json_object_is_type(request,json_type_object),"Invalid task owner");
    std::uint64_t since=0;
    std::string scope="session";
    std::set<std::string> known;
    json_object_object_foreach(request,key,value) {
        const std::string field(key);
        if(field=="operation" || field=="window_bytes") continue;
        if(field=="owner_key") {
            const auto keyText=text(request,key);
            require(keyText.size()==64 && keyText.find_first_not_of("0123456789abcdef")==std::string::npos,
                    "Invalid task owner capability");
            scope=digest("ERS3:task-events:"+keyText);
        } else if(field=="last_seen_rev") {
            require(json_object_is_type(value,json_type_int) && json_object_get_int64(value)>=0 &&
                    json_object_get_uint64(value)<=INT64_MAX,"Invalid task cursor");
            since=json_object_get_uint64(value);
        } else if(field=="known_task_ids") {
            require(json_object_is_type(value,json_type_array) && json_object_array_length(value)<=128,
                    "Invalid known_task_ids");
            for(std::size_t i=0;i<json_object_array_length(value);++i) {
                auto id=json_object_array_get_idx(value,i);
                require(json_object_is_type(id,json_type_string) && json_object_get_string_len(id)<=48,
                        "Invalid task identifier");
                std::string name(json_object_get_string(id),json_object_get_string_len(id));
                require(validId(name) && known.insert(name).second,"Invalid or duplicate task identifier");
            }
        } else throw std::runtime_error("Unsupported task subscription option");
    }

    std::lock_guard<std::mutex> lock(mutex_);
    require(since<=revision_,"Task cursor is ahead of this Agent");
    require(discardedThrough_!=UINT64_MAX,"Task observation storage unavailable");
    if(readerSession_==session)
        require(readerDigest_==scope,"Cannot change task identity within a session");
    else discardedThrough_=0;
    readerSession_=session;
    readerDigest_=scope;
    // Snapshot and high-water mark under the SAME lock as bump(). An
    // update racing the snapshot is either in the reply or in the next push.
    cursor=revision_;
    Json reply(json_object_new_object(),json_object_put);
    auto rows=json_object_new_array(), missing=json_object_new_array();
    json_object_object_add(reply.get(),"tasks",rows);
    json_object_object_add(reply.get(),"missing_ids",missing);
    auto visibleRev=since;
    for(auto task:changed(session,0)) {
        known.erase(task->id);
        visibleRev=std::max(visibleRev,task->rev);
        if(task->rev>since) json_object_array_add(rows,eventRow(*task,false));
    }
    for(const auto& id:known) json_object_array_add(missing,json_object_new_string(id.c_str()));
    json_object_object_add(reply.get(),"rev",json_object_new_uint64(visibleRev));
    return reply.release();
}

void CommandTasks::disconnect(std::uint64_t session) {
    std::lock_guard<std::mutex> lock(mutex_);
    if(session!=readerSession_) return;
    readerSession_=discardedThrough_=0;
    readerDigest_.clear();
}

bool CommandTasks::updates(std::uint64_t session,std::uint64_t cursor,std::vector<Update>& batch) {
    std::lock_guard<std::mutex> lock(mutex_);
    if(!session || session!=readerSession_ || cursor<discardedThrough_) return false;
    if(cursor==revision_) return true;
    for(auto task:changed(session,cursor)) {
        Json row(eventRow(*task,true),json_object_put);
        const char* text=json_object_to_json_string_ext(row.get(),JSON_C_TO_STRING_PLAIN);
        if(!text || std::strlen(text)>1024) return false;
        batch.push_back({task->rev,text});
        if(batch.size()==eventBurst) break;
    }
    return true;
}

// Non-command receipts have no executable payload. Keep a bounded, private
// projection in the already pinned task-output directory. Publishing this file
// never grants permission to dispatch or retry anything after a restart.
void CommandTasks::persistObservations() {
    Json root(json_object_new_object(),json_object_put);
    auto rows=json_object_new_array();
    json_object_object_add(root.get(),"receipts",rows);
    for(const auto& task:observations_) {
        if(task.ownerDigest.size()!=64) continue; // anonymous scope dies with its connection
        auto row=eventRow(task,false);
        json_object_object_add(row,"owner_digest",json_object_new_string(task.ownerDigest.c_str()));
        json_object_object_add(row,"request_id",json_object_new_uint64(task.requestId));
        json_object_array_add(rows,row);
    }
    writeState("/proc/self/fd/"+std::to_string(outputDirectory_)+"/events.json",root.get());
}

bool CommandTasks::recoverObservations() {
    Json root(readState("/proc/self/fd/"+std::to_string(outputDirectory_)+"/events.json",128*1024),
              json_object_put);
    if(!root) return false;
    const auto rows=json_object_object_get(root.get(),"receipts");
    require(json_object_is_type(rows,json_type_array) && json_object_array_length(rows)<=observedHistoryLimit,
            "Invalid receipt journal");
    bool interrupted=false;
    std::set<std::string> ids;
    const auto watermark=revision_;
    for(std::size_t i=0;i<json_object_array_length(rows);++i) {
        auto row=json_object_array_get_idx(rows,i);
        require(json_object_is_type(row,json_type_object),"Invalid observation");
        const auto value=[row](const char* field,std::uint64_t maximum) {
            auto item=json_object_object_get(row,field);
            require(json_object_is_type(item,json_type_int) && json_object_get_int64(item)>=0 &&
                    json_object_get_uint64(item)<=maximum,"Invalid receipt journal field");
            return json_object_get_uint64(item);
        };
        Task task;
        task.id=text(row,"task_id");
        task.ownerDigest=text(row,"owner_digest");
        task.module=text(row,"module");
        task.operation=text(row,"operation");
        task.requestId=value("request_id",UINT64_MAX);
        task.streamId=value("stream_id",UINT32_MAX);
        task.rev=value("rev",watermark);
        task.startMs=task.createMs=value("create_ms",INT64_MAX);
        task.finishMs=value("finish_ms",INT64_MAX);
        task.errorCode=value("error_code",UINT16_MAX);
        task.status=parseStatus(text(row,"status"));
        task.cancelable=false;
        const auto module=task.module=="File"?studio::File:task.module=="Xfer"?studio::Xfer:
                          task.module=="Process"?studio::Process:studio::Network;
        const auto allowed=receiptModule(module,task.operation);
        require(task.ownerDigest.size()==64 && task.ownerDigest.find_first_not_of("0123456789abcdef")==std::string::npos &&
                task.id.compare(0,2,"t-")==0 && validId(task.id) && ids.insert(task.id).second &&
                task.rev && task.requestId && allowed && task.module==allowed,"Invalid receipt identity");
        if(task.status==Status::Running) {
            // No completed receipt: a side effect might already be committed.
            // Report only UNKNOWN. Never resurrect an operation or infer success.
            task.status=Status::Unknown;
            task.finishMs=millis();
            bump(task);
            interrupted=true;
        } else require(task.finishMs && (task.status==Status::Succeeded || task.status==Status::Failed ||
                       task.status==Status::Unknown || task.status==Status::Cancelled),"Invalid receipt result");
        if(task.status==Status::Succeeded) task.progress=1000;
        observations_.push_back(std::move(task));
    }
    return interrupted;
}

// Borrow from the same monotonic timeline as command rows, without spending
// the reserve needed for all currently running commands. A lost reservation
// can only disable observation, never change a business RPC's outcome.
void CommandTasks::observationRevision(Task& task) {
    constexpr std::uint64_t reserve=16384u*64;
    if(reservedRevision_<revision_ || reservedRevision_-revision_<=reserve) {
        require(revision_<std::uint64_t(INT64_MAX)-3*reserve,"Task timeline exhausted");
        const auto before=reservedRevision_;
        reservedRevision_=revision_+2*reserve;
        try { persist(); }
        catch(...) { reservedRevision_=before; throw; }
    }
    bump(task);
}

std::string CommandTasks::beginReceipt(const studio::Header& frame,const std::string& operation,bool preview) {
    const auto module=receiptModule(frame.module,operation);
    if(!frame.session || !module || preview) return {};
    std::lock_guard<std::mutex> lock(mutex_);
    if(frame.session!=readerSession_ || discardedThrough_==UINT64_MAX) return {};
    try {
        Task task;
        task.requestId=frame.request;
        task.streamId=frame.stream;
        task.module=module;
        task.operation=operation;
        task.ownerSession=frame.session;
        task.ownerDigest=readerDigest_;
        task.status=Status::Running;
        task.cancelable=false;
        task.startMs=task.createMs=millis();
        observationRevision(task);
        task.id="t-"+std::to_string(task.createMs)+"-"+std::to_string(task.rev);
        if(observations_.size()>=observedHistoryLimit) {
            auto it=std::find_if(observations_.begin(),observations_.end(),
                                 [](const Task& item){return item.status!=Status::Running;});
            if(it==observations_.end()) it=observations_.begin();
            forgetUpdate(*it);
            observations_.erase(it);
        }
        observations_.push_back(std::move(task));
        if(readerDigest_.size()==64) persistObservations();
        return observations_.back().id;
    } catch(const std::runtime_error&) {
        discardedThrough_=UINT64_MAX;
        return {};
    }
}

void CommandTasks::completeReceipt(Task& task,Result result,std::uint16_t code,const std::string& evidence) {
    try {
        observationRevision(task);
        if(result==Result::Pending && !evidence.empty()) {
            // Bind subsequent observations to this exact originating subject.
            // No profile name or transaction ID is exposed in the feed.
            task.evidence=digest(evidence);
            return;
        }
        task.finishMs=millis();
        task.evidence.clear();
        task.errorCode=code;
        task.status=result==Result::Done?Status::Succeeded:result==Result::Rejected?Status::Failed:
                    result==Result::Cancelled?Status::Cancelled:Status::Unknown;
        if(result==Result::Done) task.progress=1000;
        if(task.ownerDigest.size()==64) persistObservations();
    } catch(const std::runtime_error&) {
        discardedThrough_=UINT64_MAX;
    }
}

void CommandTasks::endReceipt(const std::string& id,Result result,std::uint16_t code,const std::string& evidence) {
    if(id.empty()) return;
    std::lock_guard<std::mutex> lock(mutex_);
    for(auto& task:observations_) if(task.id==id && task.status==Status::Running) {
        completeReceipt(task,result,code,evidence);
        if(task.module=="Process" && !task.evidence.empty()) {
            // A later operation on this profile supersedes an unconfirmed
            // start/stop. Never infer an earlier result from the new one.
            for(auto& old:observations_)
                if(old.id!=id && old.module=="Process" && old.evidence==task.evidence)
                    completeReceipt(old,Result::Uncertain,0,{});
        }
        return;
    }
}

unsigned CommandTasks::pendingProbes(std::uint64_t session) {
    std::lock_guard<std::mutex> lock(mutex_);
    unsigned probes=0;
    for(const auto& task:observations_) if(!task.evidence.empty() && visible(task,session,true))
        probes|=task.module=="Process"?Programs:Transaction;
    return probes;
}

void CommandTasks::probeReceipts(std::uint64_t session,json_object* programs,json_object* network) {
    std::lock_guard<std::mutex> lock(mutex_);
    if(!session || readerSession_!=session) return;
    for(auto& task:observations_) {
        if(task.evidence.empty() || !visible(task,session,true)) continue;
        Result result=Result::Uncertain;
        std::uint16_t code=0;
        if(task.module=="Process" && programs) {
            std::string state;
            for(std::size_t i=0;i<json_object_array_length(programs);++i) {
                auto row=json_object_array_get_idx(programs,i);
                if(digest(text(row,"id"))==task.evidence) { state=text(row,"status"); break; }
            }
            const bool starting=task.operation=="PROCESS_START" || task.operation=="PROCESS_RESTART";
            if(state=="STOPPING" || state=="STARTING" || (starting && state=="RESTART_WAIT")) continue;
            if(state==(starting?"RUNNING":"STOPPED")) result=Result::Done;
            else if(state=="FAILED" || state=="FAILED_PERMANENT" || state=="STOP_TIMEOUT") {
                result=Result::Rejected;
                code=static_cast<std::uint16_t>(starting?studio::ErrorCode::ProcessStartFailed:
                                                        studio::ErrorCode::ProcessStopFailed);
            }
        } else if(task.module=="Network" && network) {
            if(digest(text(network,"id"))==task.evidence) {
                const auto state=text(network,"state");
                if(state=="INTENT" || state=="AWAIT_CONFIRM" || state=="ROLLBACK_INTENT" ||
                   state=="ROLLBACK_STARTED") continue;
                if(state=="COMMITTED" || (state=="ROLLED_BACK" && task.operation=="NETWORK_TXN_CANCEL"))
                    result=Result::Done;
                else if(state=="ROLLED_BACK" || state=="ABORTED") result=Result::Cancelled;
                else if(state=="ROLLBACK_FAILED") {
                    result=Result::Rejected;
                    code=static_cast<std::uint16_t>(studio::ErrorCode::NetworkRollbackFailed);
                }
            }
        } else continue;
        completeReceipt(task,result,code,{});
    }
}
