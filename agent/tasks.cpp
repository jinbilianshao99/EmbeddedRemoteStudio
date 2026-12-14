#include "tasks.hpp"
#include "audit.hpp"
#include "state_file.hpp"
#include "children.hpp"
#include "terminal.hpp"
#include "supervisor.hpp"
#include "protocol.hpp"
#include "errors.hpp"

#include <openssl/evp.h>
#include <openssl/sha.h>
#include <dirent.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <stdexcept>
#include <memory>
#include <iostream>
#include <set>

namespace {
constexpr std::size_t legacyOutputLimit=1024*1024;
constexpr std::size_t outputPreview=4096;
constexpr std::size_t commandPreview=512;
constexpr std::size_t maximumJournal=16*1024*1024;
constexpr std::size_t historyLimit=64;
constexpr std::size_t keyLimit=512;

// A digest allows the Host to reconcile a lost acknowledgement without
// broadcasting another client's replay key in LIST_TASKS.
std::string keyDigest(const std::string& key) {
    unsigned char digest[SHA256_DIGEST_LENGTH];
    if(!SHA256(reinterpret_cast<const unsigned char*>(key.data()),key.size(),digest))
        throw std::runtime_error("Cannot digest task key");
    static const char hex[]="0123456789abcdef";
    std::string result;
    for(auto c:digest) { result+=hex[c>>4]; result+=hex[c&15]; }
    return result;
}
// Cover concurrent output updates for the full one-hour deadline.
constexpr std::uint64_t revisionReserve=16384*historyLimit;

struct Descriptor {
    int fd;
    explicit Descriptor(int value=-1) : fd(value) {}
    ~Descriptor() { if(fd>=0) close(fd); }
    Descriptor(const Descriptor&)=delete;
    Descriptor& operator=(const Descriptor&)=delete;
};

bool privateOutput(int fd,struct stat& info) {
    return fstat(fd,&info)==0 && S_ISREG(info.st_mode) && info.st_uid==geteuid() &&
           (info.st_mode&077)==0 && info.st_size>=0;
}

std::size_t appendOutput(int fd,const char* data,std::size_t size) {
    std::size_t written=0;
    while(written<size) {
        const auto count=write(fd,data+written,size-written);
        if(count<0 && errno==EINTR) continue;
        if(count<=0) break;
        written+=static_cast<std::size_t>(count);
    }
    return written;
}

std::string outputSlice(int fd,std::uint64_t offset,std::size_t size) {
    std::string bytes(size,'\0');
    std::size_t received=0;
    while(received<size) {
        const auto count=pread(fd,&bytes[received],size-received,static_cast<off_t>(offset+received));
        if(count<0 && errno==EINTR) continue;
        if(count<=0) throw std::runtime_error("Cannot read task output");
        received+=static_cast<std::size_t>(count);
    }
    return bytes;
}

std::uint64_t nowMs() {
    timespec stamp{};
    clock_gettime(CLOCK_REALTIME,&stamp);
    return std::uint64_t(stamp.tv_sec)*1000+std::uint64_t(stamp.tv_nsec)/1000000;
}

// 诊断模板与 Shell 命令共用一条执行路径：posix_spawn + 独立进程组 + 合并管道。
int spawn(const DiagnosticInvocation& command,int readFd,int writeFd,pid_t& pid) {
    posix_spawn_file_actions_t actions;
    int error=posix_spawn_file_actions_init(&actions);
    if (error) return error;
    posix_spawnattr_t attrs;
    error=posix_spawnattr_init(&attrs);
    if (!error) {
        sigset_t empty;
        sigemptyset(&empty);
        if (!(error=posix_spawnattr_setsigmask(&attrs,&empty)) &&
            !(error=posix_spawn_file_actions_addopen(&actions,STDIN_FILENO,"/dev/null",O_RDONLY,0)) &&
            !(error=posix_spawn_file_actions_adddup2(&actions,writeFd,STDOUT_FILENO)) &&
            !(error=posix_spawn_file_actions_adddup2(&actions,writeFd,STDERR_FILENO)) &&
            !(error=posix_spawn_file_actions_addclose(&actions,readFd)) &&
            !(error=posix_spawn_file_actions_addclose(&actions,writeFd)) &&
            !(error=posix_spawnattr_setpgroup(&attrs,0)) &&
            !(error=posix_spawnattr_setflags(&attrs,POSIX_SPAWN_SETPGROUP|POSIX_SPAWN_SETSIGMASK))) {
            std::vector<char*> argv{const_cast<char*>(command.executable.c_str())};
            for(const auto& value:command.arguments) argv.push_back(const_cast<char*>(value.c_str()));
            argv.push_back(nullptr);
            char locale[]="LC_ALL=C";
            char* env[]{locale,nullptr};
            ChildRegistration child;
            error=posix_spawn(&pid,command.executable.c_str(),&actions,&attrs,argv.data(),env);
            if(!error) child.track(pid);
        }
        posix_spawnattr_destroy(&attrs);
    }
    posix_spawn_file_actions_destroy(&actions);
    return error;
}

std::string stringValue(json_object* obj,const char* key) {
    auto value=obj?json_object_object_get(obj,key):nullptr;
    if(!json_object_is_type(value,json_type_string)) return {};
    return std::string(json_object_get_string(value),json_object_get_string_len(value));
}

std::string encodeBase64(const std::string& raw) {
    if(raw.empty()) return {};
    std::string encoded(4*((raw.size()+2)/3)+1,'\0');
    const auto size=EVP_EncodeBlock(reinterpret_cast<unsigned char*>(&encoded[0]),
        reinterpret_cast<const unsigned char*>(raw.data()),raw.size());
    encoded.resize(size>0?std::size_t(size):0);
    return encoded;
}

// 进度未知用 0xffff 表示（design.md §6.1），其余落在 0..1000。
constexpr std::uint16_t unknownProgress=0xffff;
}

CommandTasks::~CommandTasks() {
    if(worker_.joinable()) {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            stopping_=true;
        }
        notify();
        worker_.join();
    }
    if(wake_>=0) close(wake_);
    if(outputDirectory_>=0) close(outputDirectory_);
}

const char* CommandTasks::name(Status status) {
    switch(status) {
    case Status::Queued: return "QUEUED";
    case Status::Running: return "RUNNING";
    case Status::Succeeded: return "SUCCEEDED";
    case Status::Failed: return "FAILED";
    case Status::CancelRequested: return "CANCEL_REQUESTED";
    case Status::Cancelled: return "CANCELLED";
    case Status::Unknown: return "UNKNOWN";
    }
    throw std::runtime_error("Invalid task status");
}

CommandTasks::Status CommandTasks::parseStatus(const std::string& text) {
    for(auto status:{Status::Queued,Status::Running,Status::Succeeded,Status::Failed,
                     Status::CancelRequested,Status::Cancelled,Status::Unknown})
        if(name(status)==text) return status;
    throw std::runtime_error("Invalid task status");
}

json_object* CommandTasks::row(const Task& task,bool journal) const {
    auto data=json_object_new_object();
    if(journal) {
        if(!task.ownerDigest.empty())
            json_object_object_add(data,"event_owner",json_object_new_string(task.ownerDigest.c_str()));
        if(task.requestId) json_object_object_add(data,"request_id",json_object_new_uint64(task.requestId));
        json_object_object_add(data,"key",json_object_new_string(task.key.c_str()));
        json_object_object_add(data,"signature",json_object_new_string(task.signature.c_str()));
        if(!task.stderrText.empty())
            json_object_object_add(data,"stderr_base64",json_object_new_string(encodeBase64(task.stderrText).c_str()));
        if(!task.stdoutText.empty())
            json_object_object_add(data,"stdout_base64",json_object_new_string(encodeBase64(task.stdoutText).c_str()));
        if(task.receipt) json_object_object_add(data,"receipt",json_object_new_boolean(true));
        if(task.leader>1 && task.startTicks && !task.boot.empty()) {
            json_object_object_add(data,"leader",json_object_new_int(task.leader));
            json_object_object_add(data,"start_ticks",json_object_new_uint64(task.startTicks));
            json_object_object_add(data,"boot_id",json_object_new_string(task.boot.c_str()));
        }
    } else if(!task.key.empty()) {
        json_object_object_add(data,"key_digest",json_object_new_string(keyDigest(task.key).c_str()));
    }
    if(!task.observation.empty())
        json_object_object_add(data,"recovery_observation",json_object_new_string(task.observation.c_str()));
    json_object_object_add(data,"create_ms",json_object_new_uint64(task.createMs));
    json_object_object_add(data,"start_ms",json_object_new_uint64(task.startMs));
    json_object_object_add(data,"finish_ms",json_object_new_uint64(task.finishMs));
    json_object_object_add(data,"deadline_ms",json_object_new_uint64(task.deadlineMs));
    json_object_object_add(data,"term_signal",json_object_new_int(task.termSignal));
    json_object_object_add(data,"rev",json_object_new_uint64(task.rev));
    json_object_object_add(data,"task_id",json_object_new_string(task.id.c_str()));
    auto commandLength=task.command.size();
    if(!journal && commandLength>commandPreview) {
        commandLength=commandPreview;
        while(commandLength && (static_cast<unsigned char>(task.command[commandLength])&0xc0)==0x80)
            --commandLength;
    }
    json_object_object_add(data,"command",json_object_new_string_len(task.command.data(),commandLength));
    json_object_object_add(data,"module",json_object_new_string(task.module.c_str()));
    json_object_object_add(data,"operation",json_object_new_string(task.operation.c_str()));
    json_object_object_add(data,"status",json_object_new_string(name(task.status)));
    json_object_object_add(data,"progress",json_object_new_int(task.progress));
    json_object_object_add(data,"cancelable",json_object_new_boolean(task.cancelable));
    json_object_object_add(data,"stream_id",json_object_new_int(static_cast<int>(task.streamId)));
    json_object_object_add(data,"error_code",json_object_new_int(task.errorCode));
    json_object_object_add(data,"exit_code",json_object_new_int(task.exitCode));
    json_object_object_add(data,"truncated",json_object_new_boolean(task.truncated));
    json_object_object_add(data,"output_size",json_object_new_uint64(
        std::max(task.outputBytes,static_cast<std::uint64_t>(task.output.size()))));
    if(!task.errorMessage.empty())
        json_object_object_add(data,"error_message",json_object_new_string(task.errorMessage.c_str()));
    if(!task.cancelRejected.empty())
        json_object_object_add(data,"cancel_rejected",json_object_new_string(task.cancelRejected.c_str()));
    if(!task.output.empty()) {
        const auto preview=journal?task.output:task.output.substr(0,outputPreview);
        json_object_object_add(data,"output_base64",json_object_new_string(encodeBase64(preview).c_str()));
    }
    if(journal) json_object_object_add(data,"output_file_bytes",json_object_new_uint64(task.outputBytes));
    return data;
}

void CommandTasks::persist() {
    auto task=tasks_.rbegin(), receipt=receipts_.rbegin();
    writeTaskState(journal_,sequence_,reservedRevision_,tasks_.size()+receipts_.size(),
                   [&](std::size_t index) { return index<tasks_.size()?row(*task++,true):row(*receipt++,true); });
}

bool CommandTasks::expire(std::uint64_t now) {
    const auto oldSize=tasks_.size(), oldReceipts=receipts_.size();
    bool changed=false;
    // A backward RTC jump must never permit an early replay.
    const auto& policy=resources_.limits();
    auto elapsed=[now](std::uint64_t since,std::uint64_t period) {
        return since && now>=since && now-since>=period;
    };
    receipts_.erase(std::remove_if(receipts_.begin(),receipts_.end(),[&](const Task& task) {
        return elapsed(task.finishMs,policy.idempotencyRetentionMs);
    }),receipts_.end());
    for(auto it=tasks_.begin();it!=tasks_.end();) {
        if(it->status==Status::Unknown) {
            if(elapsed(it->finishMs,policy.unknownRetentionMs)) { forgetUpdate(*it); it=tasks_.erase(it); continue; }
        } else if(it->status==Status::Failed || it->status==Status::Succeeded || it->status==Status::Cancelled) {
            if(!it->key.empty() && elapsed(it->finishMs,policy.idempotencyRetentionMs)) {
                it->key.clear();
                it->signature.clear();
                changed=true;
            }
            if(elapsed(it->finishMs,policy.historyRetentionMs)) {
                retire(*it);
                it=tasks_.erase(it);
                continue;
            }
        }
        ++it;
    }
    cleanupPending_|=oldSize!=tasks_.size();
    return changed || cleanupPending_ || oldReceipts!=receipts_.size();
}

void CommandTasks::retire(Task& task) {
    forgetUpdate(task);
    if(task.key.empty()) return;
    Task retained=task;
    retained.receipt=true;
    if(retained.ownerDigest!="session") retained.ownerSession=0;
    std::string().swap(retained.output);
    std::string().swap(retained.stdoutText);
    std::string().swap(retained.stderrText);
    retained.outputBytes=0;
    receipts_.push_back(std::move(retained));
}

void CommandTasks::bump(Task& task) { task.rev=++revision_; }

void CommandTasks::cleanOutput() {
    Descriptor scan(openat(outputDirectory_,".",O_DIRECTORY|O_RDONLY|O_CLOEXEC));
    auto directory=scan.fd>=0?fdopendir(scan.fd):nullptr;
    if(!directory) {
        std::cerr << "[WARN] Cannot scan task output directory\n";
        return;
    }
    scan.fd=-1;
    std::set<std::string> retained;
    for(const auto& task:tasks_) retained.insert(task.id);
    while(const auto entry=readdir(directory)) {
        const std::string name(entry->d_name);
        if(name.find_first_not_of("0123456789")==std::string::npos && !retained.count(name) &&
           unlinkat(outputDirectory_,entry->d_name,0)!=0 && errno!=ENOENT)
            std::cerr << "[WARN] Cannot remove expired task output\n";
    }
    closedir(directory);
    cleanupPending_=false;
}

CommandTasks::Task* CommandTasks::find(const std::string& id) {
    for(auto& task:tasks_) if(task.id==id) return &task;
    return nullptr;
}

// 同一幂等键必须对应同一份参数，否则是冲突而不是重放（design.md §6.3）。
json_object* CommandTasks::enqueue(Task task,Job job) {
    std::lock_guard<std::mutex> lock(mutex_);
    if(readerSession_ && task.ownerSession==readerSession_) task.ownerDigest=readerDigest_;
    const auto& key=task.key;
    if(key.size()>80 || key.find_first_not_of(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")!=std::string::npos)
        throw std::runtime_error("Invalid idempotency key");
    expire(nowMs());
    if(!key.empty()) {
        std::size_t count=0;
        for(const auto group:{&tasks_,&receipts_}) for(const auto& old:*group) {
            if(old.key.empty()) continue;
            ++count;
            if(old.key!=key) continue;
            if(!visible(old,task.ownerSession) || old.operation!=task.operation || old.command!=task.command || old.signature!=task.signature)
                throw IdempotencyConflict{};
            return row(old,false);
        }
        if(count>=keyLimit) throw ResourceLimitExceeded("Task idempotency retention full");
    }
    if(sequence_>=0xfffffffeu) throw std::runtime_error("Task identifier range exhausted");
    if(!resources_.acquire(ResourceKind::Task)) throw ResourceLimitExceeded("Task limit reached");
    if(!resources_.acquire(ResourceKind::Worker)) {
        resources_.release(ResourceKind::Task);
        throw ResourceLimitExceeded("Command worker limit reached");
    }
    try {
        if(tasks_.size()>=historyLimit) {
            auto old=std::find_if(tasks_.begin(),tasks_.end(),[](const Task& item){
                return item.status==Status::Succeeded || item.status==Status::Cancelled || item.status==Status::Failed;
            });
            if(old==tasks_.end()) throw ResourceLimitExceeded("Task history full");
            retire(*old);
            tasks_.erase(old);
        }
        task.id=std::to_string(++sequence_);
        task.createMs=nowMs();
        task.deadlineMs=task.createMs+job.timeoutMs;
        if(reservedRevision_-revision_<revisionReserve) reservedRevision_=revision_+revisionReserve;
        bump(task);
        job.id=task.id;
        tasks_.push_back(std::move(task));
        try {
            persist();
            if(cleanupPending_ || tasks_.size()==historyLimit) cleanOutput();
            pending_.push_back(std::move(job));
        } catch(...) {
            tasks_.back().status=Status::Unknown;
            tasks_.back().cancelable=false;
            tasks_.back().finishMs=nowMs();
            bump(tasks_.back());
            throw;
        }
    } catch(...) {
        resources_.release(ResourceKind::Worker);
        resources_.release(ResourceKind::Task);
        throw;
    }
    notify();
    return row(tasks_.back(),false);
}

json_object* CommandTasks::start(const std::string& command,const std::string& idempotencyKey,json_object* arguments,
                                std::uint64_t ownerSession,std::uint32_t auditPeer,std::uint64_t requestId) {
    auto invocation=resolveCommand(templates_,command,arguments);
    Task task;
    task.command=command;
    task.ownerSession=ownerSession;
    task.requestId=requestId;
    task.auditPeer=ownerSession?auditPeer:0;
    task.key=idempotencyKey;
    task.signature=invocation.signature;
    task.module="Command";
    task.operation="RUN_DIAGNOSTIC";
    Job job;
    job.invocation=invocation;
    job.timeoutMs=10000;
    return enqueue(std::move(task),std::move(job));
}

json_object* CommandTasks::startShell(const std::string& command,std::uint64_t timeoutMs,
                                      const std::string& idempotencyKey,const std::string& module,
                                      const std::string& operation,std::uint32_t streamId,std::uint64_t ownerSession,
                                      std::uint32_t auditPeer,std::uint64_t requestId) {
    if(!shell_.enabled) throw std::runtime_error("Shell disabled by device policy");
    if(!idempotencyKey.empty()) throw std::runtime_error("Shell tasks must not use idempotency keys");
    if(command.empty()) throw std::runtime_error("Empty shell command");
    if(command.size()>8192) throw std::runtime_error("Shell command is too long");
    if(command.find('\0')!=std::string::npos) throw std::runtime_error("Shell command contains NUL");
    if(timeoutMs<1000 || timeoutMs>3600000) throw std::runtime_error("Shell timeout must be 1000 to 3600000 ms");
    DiagnosticInvocation invocation;
    invocation.executable=shell_.executable;
    invocation.arguments.push_back("-c");
    invocation.arguments.push_back(command);

    Task task;
    task.command=command;
    task.ownerSession=ownerSession;
    task.requestId=requestId;
    task.auditPeer=ownerSession?auditPeer:0;
    task.module=module.empty()?"Command":module;
    task.operation=operation.empty()?"EXECUTE":operation;
    task.streamId=streamId;

    Job job;
    job.invocation=invocation;
    job.timeoutMs=timeoutMs;
    job.streamId=streamId;
    return enqueue(std::move(task),std::move(job));
}

void CommandTasks::cancel(const std::string& id,std::uint64_t session) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto task=find(id);
    if(!task || !visible(*task,session)) throw std::runtime_error("Unknown task");
    if(task->status!=Status::Running && task->status!=Status::Queued)
        throw std::runtime_error("Task is no longer running");
    if(!task->cancelable) throw std::runtime_error("Task cannot be cancelled");
    task->status=Status::CancelRequested;
    bump(*task);
    notify();
}

// Used only to summarize the previous connection before detach. Never grant
// the successor a session ID, interactive capability, command or task output.
json_object* CommandTasks::activeIds(std::uint64_t ownerSession) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto ids=json_object_new_array();
    for(const auto& task:tasks_)
        if(ownerSession && task.ownerSession==ownerSession &&
           (task.status==Status::Queued || task.status==Status::Running || task.status==Status::CancelRequested))
            json_object_array_add(ids,json_object_new_string(task.id.c_str()));
    return ids;
}

json_object* CommandTasks::list(json_object* filters,std::uint64_t session) {
    std::set<Status> statuses;
    auto get=[filters](const char* key) { return filters?json_object_object_get(filters,key):nullptr; };
    auto state=get("status"), module=get("module"), since=get("since_rev"), maximum=get("limit");
    if(state) {
        if(!json_object_is_type(state,json_type_array) || json_object_array_length(state)>8)
            throw std::runtime_error("Invalid task status filter");
        for(std::size_t i=0;i<json_object_array_length(state);++i) {
            auto value=json_object_array_get_idx(state,i);
            if(!json_object_is_type(value,json_type_string)) throw std::runtime_error("Invalid task status");
            statuses.insert(parseStatus(std::string(json_object_get_string(value),json_object_get_string_len(value))));
        }
    }
    if((since && (!json_object_is_type(since,json_type_int) || json_object_get_int64(since)<0)) ||
       (maximum && (!json_object_is_type(maximum,json_type_int) || json_object_get_int64(maximum)<=0 ||
                    json_object_get_uint64(maximum)>historyLimit)) ||
       (module && !json_object_is_type(module,json_type_string) && !json_object_is_type(module,json_type_int)))
        throw std::runtime_error("Invalid task list filters");
    const auto limit=maximum?json_object_get_uint64(maximum):historyLimit;
    const auto rev=since?json_object_get_uint64(since):0;
    const auto mod=json_object_is_type(module,json_type_int)?
        (json_object_get_int64(module)==studio::Command?"Command":"unsupported"):stringValue(filters,"module");
    std::lock_guard<std::mutex> lock(mutex_);
    auto result=json_object_new_array();
    for(auto item=tasks_.rbegin();item!=tasks_.rend() && json_object_array_length(result)<limit;++item)
        if(visible(*item,session) && item->rev>rev && (!module || item->module==mod) && (statuses.empty() || statuses.count(item->status)))
            json_object_array_add(result,row(*item,false));
    return result;
}

json_object* CommandTasks::query(const std::string& id,std::uint64_t session) {
    std::lock_guard<std::mutex> lock(mutex_);
    if(id.compare(0,2,"t-")==0) {
        for(const auto& task:observations_)
            if(task.id==id && visible(task,session,true)) return eventRow(task,false);
        return nullptr;
    }
    auto task=find(id);
    return task && visible(*task,session)?row(*task,false):nullptr;
}

json_object* CommandTasks::readOutput(const std::string& id,std::uint64_t offset,std::size_t limit,std::uint64_t session) {
    Descriptor file;
    std::uint64_t available=0;
    bool truncated=false;
    std::string bytes;
    std::size_t count=0;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        const auto task=find(id);
        if(!task || !visible(*task,session)) return nullptr;
        available=std::max(task->outputBytes,static_cast<std::uint64_t>(task->output.size()));
        if(offset>available) throw std::runtime_error("Task output offset exceeds available bytes");
        count=std::min<std::uint64_t>(limit,available-offset);
        truncated=task->truncated;
        if(count && task->outputBytes) {
            file.fd=openat(outputDirectory_,task->id.c_str(),O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
            if(file.fd<0) throw std::runtime_error("Task output file is unavailable");
        } else if(count) bytes=task->output.substr(static_cast<std::size_t>(offset),count);
    }
    if(file.fd>=0) {
        struct stat info{};
        if(!privateOutput(file.fd,info)) throw std::runtime_error("Invalid task output file");
        bytes=outputSlice(file.fd,offset,count);
    }
    auto data=json_object_new_object();
    json_object_object_add(data,"offset",json_object_new_uint64(offset));
    json_object_object_add(data,"output_size",json_object_new_uint64(available));
    json_object_object_add(data,"truncated",json_object_new_boolean(truncated));
    json_object_object_add(data,"base64",json_object_new_string(encodeBase64(bytes).c_str()));
    return data;
}

json_object* CommandTasks::clear(std::uint64_t beforeMs,std::uint64_t session) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto count=[&] { return std::count_if(tasks_.begin(),tasks_.end(),
        [&](const Task& task){return visible(task,session);}); };
    const auto oldSize=count();
    const bool expired=expire(nowMs());
    std::size_t removed=oldSize-count();
    for(auto item=tasks_.begin(); item!=tasks_.end();) {
        const bool terminal=item->status!=Status::Running && item->status!=Status::Queued &&
            item->status!=Status::CancelRequested && item->status!=Status::Unknown;
        if(terminal && visible(*item,session) && item->finishMs && item->finishMs<beforeMs) {
            retire(*item);
            item=tasks_.erase(item);
            ++removed;
        } else ++item;
    }
    if(removed || expired) {
        persist();
        cleanOutput();
    }
    auto data=json_object_new_object();
    json_object_object_add(data,"removed_count",json_object_new_int(static_cast<int>(removed)));
    return data;
}

json_object* CommandTasks::resume(std::uint64_t lastRev,json_object* knownIds,std::uint64_t session) {
    std::vector<std::string> known;
    if(knownIds) {
        if(!json_object_is_type(knownIds,json_type_array) || json_object_array_length(knownIds)>128)
            throw std::runtime_error("Invalid known_task_ids");
        for(std::size_t i=0;i<json_object_array_length(knownIds);++i) {
            auto value=json_object_array_get_idx(knownIds,i);
            if(!json_object_is_type(value,json_type_string) || json_object_get_string_len(value)>64)
                throw std::runtime_error("Invalid known task identifier");
            known.emplace_back(json_object_get_string(value),json_object_get_string_len(value));
        }
    }
    std::lock_guard<std::mutex> lock(mutex_);
    auto data=json_object_new_object();
    auto changed=json_object_new_array();
    auto missing=json_object_new_array();
    for(const auto& task:tasks_)
        if(visible(task,session) && task.rev>lastRev) json_object_array_add(changed,row(task,false));
    for(const auto& id:known) {
        const auto task=find(id);
        if(!task || !visible(*task,session)) json_object_array_add(missing,json_object_new_string(id.c_str()));
    }
    json_object_object_add(data,"tasks",changed);
    json_object_object_add(data,"missing_ids",missing);
    return data;
}

json_object* CommandTasks::describe() const { return describeCommands(templates_); }

bool CommandTasks::reconcile(Task& task) {
    if(task.status!=Status::Unknown) return false;
    const auto before=task.observation;
    if(task.leader<=1 || !task.startTicks || task.boot.empty() || bootId_.empty())
        task.observation="IDENTITY_UNAVAILABLE";
    else if(task.boot!=bootId_) task.observation="BOOT_CHANGED";
    else {
        if(!task.watch) task.watch=std::make_shared<process_identity::Watch>(task.leader);
        task.observation=task.watch->same(task.leader,task.startTicks)?"LEADER_ALIVE":"LEADER_UNCONFIRMED";
    }
    if(task.observation!="LEADER_ALIVE") task.watch.reset();
    if(before==task.observation) return false;
    bump(task);
    return true;
}

void CommandTasks::recover(const std::string& path,const std::vector<DiagnosticTemplate>& templates,
                           std::size_t outputLimit,const ShellPolicy& shell) {
    shell_=shell;
    wake_=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC);
    if(wake_<0) throw std::runtime_error("Cannot initialize task scheduler");
    std::ifstream("/proc/sys/kernel/random/boot_id") >> bootId_;
    templates_=templates;
    journal_=path;
    outputLimit_=outputLimit;
    const auto directory=path+".outputs";
    if(mkdir(directory.c_str(),0700)!=0 && errno!=EEXIST)
        throw std::runtime_error("Cannot create task output directory");
    outputDirectory_=open(directory.c_str(),O_DIRECTORY|O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    struct stat directoryInfo{};
    if(outputDirectory_<0 || fstat(outputDirectory_,&directoryInfo)!=0 ||
       directoryInfo.st_uid!=geteuid() || (directoryInfo.st_mode&077)!=0)
        throw std::runtime_error("Task output directory must be private");
    std::unique_ptr<json_object,decltype(&json_object_put)> state(readTaskState(path,maximumJournal),json_object_put);
    if(!state) {
        cleanOutput();
        worker_=std::thread(&CommandTasks::schedule,this);
        return;
    }
    const bool legacy=json_object_is_type(state.get(),json_type_array);
    auto entries=legacy?state.get():json_object_object_get(state.get(),"tasks");
    if(!json_object_is_type(entries,json_type_array) || json_object_array_length(entries)>historyLimit+keyLimit)
        throw std::runtime_error("Invalid task journal");
    std::set<std::string> ids, keys;
    for(auto index=json_object_array_length(entries); index>0; --index) {
        auto rowObject=json_object_array_get_idx(entries,index-1);
        Task task;
        task.id=stringValue(rowObject,"task_id");
        task.requestId=json_object_get_uint64(json_object_object_get(rowObject,"request_id"));
        task.ownerDigest=stringValue(rowObject,"event_owner");
        json_object* marker=nullptr;
        if(json_object_object_get_ex(rowObject,"event_owner",&marker) && task.ownerDigest!="session" &&
            (task.ownerDigest.size()!=64 || task.ownerDigest.find_first_not_of("0123456789abcdef")!=std::string::npos))
            throw std::runtime_error("Invalid task ownership marker");
        task.command=stringValue(rowObject,"command");
        task.key=stringValue(rowObject,"key");
        task.signature=stringValue(rowObject,"signature");
        task.module=stringValue(rowObject,"module");
        task.operation=stringValue(rowObject,"operation");
        if(task.module.empty()) task.module="Command";
        if(task.operation.empty()) task.operation="RUN_DIAGNOSTIC";
        task.status=parseStatus(stringValue(rowObject,"status"));
        task.observation=stringValue(rowObject,"recovery_observation");
        task.startTicks=json_object_get_uint64(json_object_object_get(rowObject,"start_ticks"));
        task.leader=json_object_get_int(json_object_object_get(rowObject,"leader"));
        task.boot=stringValue(rowObject,"boot_id");
        task.receipt=json_object_get_boolean(json_object_object_get(rowObject,"receipt"));
        task.termSignal=json_object_get_int(json_object_object_get(rowObject,"term_signal"));
        task.deadlineMs=json_object_get_uint64(json_object_object_get(rowObject,"deadline_ms"));
        task.streamId=json_object_get_uint64(json_object_object_get(rowObject,"stream_id"));
        task.errorCode=json_object_get_int(json_object_object_get(rowObject,"error_code"));
        task.errorMessage=stringValue(rowObject,"error_message");
        task.cancelRejected=stringValue(rowObject,"cancel_rejected");
        if(json_object_object_get(rowObject,"progress")) {
            const auto progress=json_object_get_uint64(json_object_object_get(rowObject,"progress"));
            if(progress!=unknownProgress && progress>1000) throw std::runtime_error("Invalid task progress");
            task.progress=progress;
        }
        task.rev=json_object_get_uint64(json_object_object_get(rowObject,"rev"));
        task.exitCode=json_object_get_int(json_object_object_get(rowObject,"exit_code"));
        task.truncated=json_object_get_boolean(json_object_object_get(rowObject,"truncated"));
        task.createMs=json_object_get_uint64(json_object_object_get(rowObject,"create_ms"));
        task.startMs=json_object_get_uint64(json_object_object_get(rowObject,"start_ms"));
        task.finishMs=json_object_get_uint64(json_object_object_get(rowObject,"finish_ms"));
        if(task.id.empty() || task.id.find_first_not_of("0123456789")!=std::string::npos)
            throw std::runtime_error("Invalid task journal identity");
        const auto number=std::stoul(task.id);
        if((!task.receipt && number<=sequence_) || number>=0xfffffffful || !number || !task.rev ||
           task.rev>std::uint64_t(INT64_MAX)-revisionReserve || !ids.insert(task.id).second ||
           (!task.key.empty() && !keys.insert(task.key).second) || keys.size()>keyLimit)
            throw std::runtime_error("Invalid task journal identity");
        if(!task.receipt) sequence_=number;
        revision_=std::max(revision_,task.rev);
        task.cancelable=false;
        if(task.receipt) {
            if(task.key.empty() || !task.finishMs || (task.status!=Status::Succeeded &&
               task.status!=Status::Failed && task.status!=Status::Cancelled))
                throw std::runtime_error("Invalid idempotency receipt");
            receipts_.push_back(std::move(task));
            continue;
        }
        if(tasks_.size()>=historyLimit) throw std::runtime_error("Invalid task history size");
        auto decode=[&](const char* key,std::string& target) {
            auto encoded=stringValue(rowObject,key);
            if(encoded.empty()) return;
            if(encoded.size()>4*((legacyOutputLimit+2)/3) || encoded.size()%4)
                throw std::runtime_error("Invalid task journal output length");
            target.resize(encoded.size()/4*3);
            int size=EVP_DecodeBlock(reinterpret_cast<unsigned char*>(&target[0]),
                                     reinterpret_cast<const unsigned char*>(encoded.data()),encoded.size());
            if(size<0) throw std::runtime_error("Invalid task journal output");
            if(encoded[encoded.size()-1]=='=') --size;
            if(encoded[encoded.size()-2]=='=') --size;
            if(size<0 || std::size_t(size)>legacyOutputLimit) throw std::runtime_error("Invalid task journal output size");
            target.resize(size);
        };
        decode("output_base64",task.output);
        decode("stdout_base64",task.stdoutText);
        decode("stderr_base64",task.stderrText);
        task.outputBytes=json_object_get_uint64(json_object_object_get(rowObject,"output_file_bytes"));
        if(task.status==Status::Running || task.status==Status::Queued || task.status==Status::CancelRequested) {
            Descriptor file(openat(outputDirectory_,task.id.c_str(),O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK));
            struct stat outputInfo{};
            if(file.fd>=0 && privateOutput(file.fd,outputInfo) &&
               static_cast<std::uint64_t>(outputInfo.st_size)<=64*1024*1024) {
                task.outputBytes=outputInfo.st_size;
                task.output=outputSlice(file.fd,0,std::min<std::uint64_t>(outputPreview,task.outputBytes));
            }
        }
        tasks_.push_back(std::move(task));
    }
    if(!legacy) {
        const auto sequence=json_object_get_uint64(json_object_object_get(state.get(),"sequence"));
        const auto reserved=json_object_get_uint64(json_object_object_get(state.get(),"rev_reserved"));
        for(const auto& item:receipts_) if(std::stoul(item.id)>sequence)
            throw std::runtime_error("Invalid idempotency receipt counter");
        if(sequence<sequence_ || sequence>=0xfffffffful || reserved<revision_ ||
           reserved>std::uint64_t(INT64_MAX)-revisionReserve)
            throw std::runtime_error("Invalid task journal counters");
        sequence_=sequence;
        revision_=reserved;
    }
    const bool receiptsInterrupted=recoverObservations();
    bool interrupted=receiptsInterrupted;
    for(auto& task:tasks_) {
        if(task.status==Status::Unknown && !task.finishMs) {
            task.finishMs=nowMs();
            interrupted=true;
        }
        if(task.status!=Status::Running && task.status!=Status::Queued && task.status!=Status::CancelRequested) continue;
        task.status=Status::Unknown;
        task.finishMs=nowMs();
        task.progress=unknownProgress;
        task.errorMessage="Agent restarted; command outcome is unconfirmed";
        bump(task);
        interrupted=true;
    }
    interrupted|=expire(nowMs());
    for(auto& task:tasks_) {
        // Do not re-bind a lost identity after later PID reuse.
        if(task.observation.empty() || task.observation=="LEADER_ALIVE") interrupted|=reconcile(task);
    }
    // Reserve the possible transition from LEADER_ALIVE to UNKNOWN for
    // each watch, even if this process never accepts a new command.
    reservedRevision_=revision_;
    for(const auto& task:tasks_) if(task.watch) ++reservedRevision_;
    interrupted|=reservedRevision_!=revision_;
    if(interrupted || legacy) persist();
    if(receiptsInterrupted) persistObservations();
    cleanOutput();
    worker_=std::thread(&CommandTasks::schedule,this);
}

struct CommandTasks::Active {
    using Clock=std::chrono::steady_clock;
    Task result;
    Descriptor output,spool;
    pid_t pid=-1;
    bool outputFailed=false;
    Clock::time_point deadline,lastUpdate,forceAt{};
};

void CommandTasks::notify() {
    const std::uint64_t one=1;
    while(write(wake_,&one,sizeof(one))<0 && errno==EINTR) {}
}

void CommandTasks::launch(Active& active,const Job& job) {
    auto& result=active.result;
    result.id=job.id;
    result.status=Status::Failed;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto current=find(job.id);
        if(stopping_ || !current || current->status==Status::CancelRequested) {
            result.status=Status::Cancelled;
            return;
        }
    }
    active.spool.fd=openat(outputDirectory_,job.id.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600);
    int pipes[2];
    if(active.spool.fd<0 || pipe2(pipes,O_CLOEXEC)!=0) {
        result.output=result.errorMessage="Cannot open command output";
        result.errorCode=static_cast<std::uint16_t>(studio::ErrorCode::CommandFailed);
        return;
    }
    active.output.fd=pipes[0];
    Descriptor writer(pipes[1]);
    const auto flags=fcntl(pipes[0],F_GETFL,0);
    pid_t pid=0;
    const auto error=flags<0 || fcntl(pipes[0],F_SETFL,flags|O_NONBLOCK)<0
        ? errno : spawn(job.invocation,pipes[0],pipes[1],pid);
    if(error) {
        result.errorMessage=result.output="Cannot start command (system error "+std::to_string(error)+")";
        result.errorCode=static_cast<std::uint16_t>(studio::ErrorCode::CommandFailed);
        return;
    }
    active.pid=pid;
    active.lastUpdate=Active::Clock::now();
    active.deadline=active.lastUpdate+std::chrono::milliseconds(job.timeoutMs);
    const auto ticks=process_identity::born(pid);
    std::lock_guard<std::mutex> lock(mutex_);
    auto current=find(job.id);
    if(!current) return;
    if(current->status==Status::Queued) current->status=Status::Running;
    current->startMs=nowMs();
    current->progress=0;
    current->leader=pid;
    current->startTicks=ticks;
    current->boot=bootId_;
    bump(*current);
    // An earlier durable QUEUED record remains authoritative if fsync fails.
    // Recovery will then report identity unavailable, never execute again.
    try { persist(); }
    catch(const std::runtime_error& error) { std::cerr << "[WARN] " << error.what() << '\n'; }
}

void CommandTasks::collect(Active& active) {
    auto& result=active.result;
    char buffer[8192];
    // Bound each turn so a continuously writable pipe cannot starve another job.
    for(unsigned i=0;i<32 && active.output.fd>=0;++i) {
        const auto count=read(active.output.fd,buffer,sizeof(buffer));
        if(count==0) {
            close(active.output.fd);
            active.output.fd=-1;
            break;
        }
        if(count<0) break;
        result.observedBytes+=static_cast<std::uint64_t>(count);
        if(active.outputFailed || result.outputBytes>=outputLimit_) { result.truncated=true; continue; }
        const auto keep=std::min<std::uint64_t>(count,outputLimit_-result.outputBytes);
        const auto written=appendOutput(active.spool.fd,buffer,keep);
        result.output.append(buffer,std::min(written,outputPreview-result.output.size()));
        result.outputBytes+=written;
        if(written!=std::size_t(count)) result.truncated=true;
        if(written!=keep) {
            active.outputFailed=true;
            std::cerr << "[WARN] Cannot write command output file\n";
        }
    }
}

bool CommandTasks::advance(Active& active) {
    auto& result=active.result;
    if(active.pid<=0) return true;
    collect(active);
    const auto now=Active::Clock::now();
    bool cancel=false;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto current=find(result.id);
        cancel=stopping_ || !current || current->status==Status::CancelRequested;
        if(current && now-active.lastUpdate>=std::chrono::milliseconds(250)) {
            if(current->outputBytes!=result.outputBytes || current->truncated!=result.truncated) {
                current->output=result.output;
                current->outputBytes=result.outputBytes;
                current->truncated=result.truncated;
                bump(*current);
            }
            active.lastUpdate=now;
        }
    }
    // Keep the leader unreaped while addressing its process group. This
    // prevents the kernel from recycling the numeric PID during cancellation.
    siginfo_t info{};
    if(waitid(P_PID,active.pid,&info,WEXITED|WNOHANG|WNOWAIT)<0) {
        if(errno==EINTR) return false;
        result.errorCode=static_cast<std::uint16_t>(studio::ErrorCode::CommandFailed);
    } else {
        if(!info.si_pid) {
            if(active.forceAt==Active::Clock::time_point{}) {
                if(!cancel && now<active.deadline) return false;
                if(cancel) result.status=Status::Cancelled;
                else {
                    result.errorCode=static_cast<std::uint16_t>(studio::ErrorCode::CommandTimeout);
                    result.errorMessage="Command timed out";
                }
                kill(-active.pid,SIGTERM);
                active.forceAt=now+std::chrono::seconds(3);
                return false;
            }
            if(now<active.forceAt) return false;
        }
        if(active.forceAt!=Active::Clock::time_point{}) kill(-active.pid,SIGKILL);
        int status=0;
        pid_t done;
        do { done=waitpid(active.pid,&status,0); } while(done<0 && errno==EINTR);
        if(done==active.pid && WIFSIGNALED(status)) result.termSignal=WTERMSIG(status);
        if(active.forceAt==Active::Clock::time_point{}) {
            if(done==active.pid && WIFEXITED(status)) result.exitCode=WEXITSTATUS(status);
            else if(done==active.pid && WIFSIGNALED(status)) result.exitCode=128+WTERMSIG(status);
            if(!result.exitCode) result.status=Status::Succeeded;
            else result.errorCode=static_cast<std::uint16_t>(studio::ErrorCode::CommandFailed);
            if(cancel) result.cancelRejected="process exited before the cancel took effect";
        }
    }
    forgetChild(active.pid);
    collect(active);
    if(result.outputBytes && (fsync(active.spool.fd)!=0 || fsync(outputDirectory_)!=0)) {
        result.truncated=true;
        std::cerr << "[WARN] Cannot synchronize command output file\n";
    }
    return true;
}

void CommandTasks::schedule() {
    std::vector<std::unique_ptr<Active>> active;
    std::vector<pollfd> fds;
    active.reserve(resources_.limits().maxWorkers);
    fds.reserve(resources_.limits().maxWorkers+2);
    auto nextTick=Active::Clock::now();
    auto nextSweep=nextTick+std::chrono::minutes(1);
    auto nextProbe=nextTick;
    bool observing=true;
    const bool maintenance=programs_.available() || terminals_.available();
    for(;;) {
        std::deque<Job> pending;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if(stopping_ && pending_.empty() && active.empty()) return;
            pending.swap(pending_);
        }
        for(const auto& job:pending) {
            active.emplace_back(new Active);
            launch(*active.back(),job);
        }
        fds.clear();
        fds.push_back({wake_,POLLIN,0});
        fds.push_back({terminals_.descriptor(),POLLIN,0});
        for(auto it=active.begin();it!=active.end();) {
            if(advance(**it)) {
                const auto& result=(*it)->result;
                finish(result.id,result);
                it=active.erase(it);
            } else {
                if((*it)->output.fd>=0) fds.push_back({(*it)->output.fd,POLLIN,0});
                ++it;
            }
        }
        const auto now=Active::Clock::now();
        if(maintenance && now>=nextTick) {
            programs_.tick();
            terminals_.collect();
            nextTick=now+std::chrono::milliseconds(100);
        }
        if(observing && now>=nextProbe) {
            std::lock_guard<std::mutex> lock(mutex_);
            bool changed=false;
            observing=false;
            for(auto& task:tasks_) if(task.watch) {
                changed|=reconcile(task);
                observing|=bool(task.watch);
            }
            if(changed) {
                try { persist(); }
                catch(const std::runtime_error& error) { std::cerr << "[WARN] " << error.what() << '\n'; }
            }
            nextProbe=now+std::chrono::milliseconds(500);
        }
        if(now>=nextSweep) {
            std::lock_guard<std::mutex> lock(mutex_);
            if(expire(nowMs())) {
                try { persist(); if(cleanupPending_) cleanOutput(); }
                catch(const std::runtime_error& error) { std::cerr << "[WARN] " << error.what() << '\n'; }
            }
            nextSweep=now+std::chrono::minutes(1);
        }
        // The wake for shutdown may already have been consumed while a
        // diagnostic was active. Do not enter the minute-long idle poll
        // after collecting its final exit or while a new job is pending.
        if(active.empty()) {
            std::lock_guard<std::mutex> lock(mutex_);
            if(stopping_ && pending_.empty()) return;
            if(!pending_.empty()) continue;
        }
        int wait=active.empty()?(observing?500:60000):40;
        if(maintenance) {
            const auto left=std::chrono::duration_cast<std::chrono::milliseconds>(nextTick-Active::Clock::now()).count();
            if(wait<0 || left<wait) wait=left<0?0:int(left)+1;
        }
        if(poll(fds.data(),fds.size(),wait)<=0) continue;
        if(fds[1].revents&POLLIN) terminals_.collect();
        if(fds.front().revents&POLLIN) {
            std::uint64_t count;
            while(read(wake_,&count,sizeof(count))<0 && errno==EINTR) {}
        }
    }
}

void CommandTasks::finish(const std::string& id,const Task& result) {
    std::unique_lock<std::mutex> lock(mutex_);
    auto current=find(id);
    if(!current) return;
    current->output=result.output;
    current->outputBytes=result.outputBytes;
    current->truncated=result.truncated;
    current->exitCode=result.exitCode;
    current->termSignal=result.termSignal;
    current->leader=0;
    current->startTicks=0;
    current->boot.clear();
    if(current->status==Status::CancelRequested && result.status!=Status::Cancelled)
        current->cancelRejected="process exited before the cancel took effect";
    current->status=result.status;
    current->progress=result.status==Status::Succeeded?1000:unknownProgress;
    current->finishMs=nowMs();
    current->cancelable=false;
    if(result.errorCode) current->errorCode=result.errorCode;
    if(!result.errorMessage.empty()) current->errorMessage=result.errorMessage;
    // 副作用已提交时不能报 CANCELLED（design.md §6.5）。
    if(!result.cancelRejected.empty()) current->cancelRejected=result.cancelRejected;
    bump(*current);
    resources_.release(ResourceKind::Worker);
    resources_.release(ResourceKind::Task);
    try {
        persist();
    } catch(const std::runtime_error& error) {
        std::cerr << "[WARN] " << error.what() << '\n';
    }
    if(!audit_ || !audit_->enabled()) return;
    const auto begin=current->startMs?current->startMs:current->createMs;
    const auto elapsed=current->finishMs>begin?current->finishMs-begin:0;
    AuditContext context(current->ownerSession,studio::Command,current->errorCode,elapsed,current->id);
    context.completion.present=true;
    context.completion.exitCode=current->exitCode;
    context.completion.termSignal=current->termSignal;
    context.completion.observedBytes=result.observedBytes;
    context.completion.retainedBytes=result.outputBytes;
    context.completion.truncated=result.truncated;
    context.completion.cancelled=current->status==Status::Cancelled;
    const auto peer=current->auditPeer;
    const bool diagnostic=current->operation=="RUN_DIAGNOSTIC";
    const bool success=current->status==Status::Succeeded;
    // Avoid holding the task mutex during audit rotation and fdatasync.
    lock.unlock();
    audit_->append(peer,diagnostic?"RUN_DIAGNOSTIC_FINISHED":"EXECUTE_FINISHED",success,context);
}
