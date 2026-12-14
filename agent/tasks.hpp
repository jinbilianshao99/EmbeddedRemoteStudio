#pragma once

#include <json-c/json.h>
#include "command_templates.hpp"
#include "process_identity.hpp"
#include "resources.hpp"
#include "protocol.hpp"
#include <cstdint>
#include <stdexcept>
#include <deque>
#include <mutex>
#include <string>
#include <thread>

// 通用任务管理（design.md §6）。既服务诊断模板，也服务自由 Shell 命令。
class Terminals;
class Supervisor;
class AuditLog;
class CommandTasks {
public:
    CommandTasks(Resources& resources,Terminals& terminals,Supervisor& programs,AuditLog* audit=nullptr)
        :resources_(resources),terminals_(terminals),programs_(programs),audit_(audit) {}
    ~CommandTasks();
    void recover(const std::string& path,const std::vector<DiagnosticTemplate>& templates,
                 std::size_t outputLimit,const ShellPolicy& shell=ShellPolicy{});
    const ShellPolicy& shellPolicy() const { return shell_; }
    json_object* describe() const;

    // argv 模式：经诊断模板执行。
    json_object* start(const std::string& command,const std::string& idempotencyKey = {},json_object* arguments=nullptr,
                       std::uint64_t ownerSession=0,std::uint32_t auditPeer=0,std::uint64_t requestId=0);

    // shell 模式：自由命令，交给已配置的 shell -c（design.md §9.6.1）。
    // timeoutMs 上限由调用方保证；streamId 为 0 表示不关联流。
    json_object* startShell(const std::string& command,std::uint64_t timeoutMs,const std::string& idempotencyKey,
                            const std::string& module,const std::string& operation,std::uint32_t streamId,
                            std::uint64_t ownerSession=0,std::uint32_t auditPeer=0,std::uint64_t requestId=0);

    json_object* activeIds(std::uint64_t ownerSession);
    json_object* list(json_object* filters=nullptr,std::uint64_t session=0);
    // 单任务完整 TaskInfo；找不到返回 nullptr。
    json_object* query(const std::string& id,std::uint64_t session=0);
    json_object* readOutput(const std::string& id,std::uint64_t offset,std::size_t limit,std::uint64_t session=0);
    // 删除已终结且 finish 早于 beforeMs 的任务，返回 {"removed_count":n}
    json_object* clear(std::uint64_t beforeMs,std::uint64_t session=0);
    // 重连恢复：返回 {"tasks":[...],"missing_ids":[...]}
    json_object* resume(std::uint64_t lastRev,json_object* knownIds,std::uint64_t session=0);

    void cancel(const std::string& id,std::uint64_t session=0);

    // §6.6: a read-only, owner-scoped projection. No RPC parameters, command
    // text, paths, profile names, output, keys or internal identities on wire.
    json_object* subscribe(std::uint64_t session,json_object* request,std::uint64_t& cursor);
    void disconnect(std::uint64_t session);
    struct Update {
        std::uint64_t rev;
        std::string payload;
    };
    bool updates(std::uint64_t session,std::uint64_t cursor,std::vector<Update>& batch);
    // Observe existing handlers only. These methods cannot execute an action.
    std::string beginReceipt(const studio::Header&,const std::string& operation,bool preview=false);
    enum class Result { Done, Rejected, Uncertain, Cancelled, Pending };
    void endReceipt(const std::string& id,Result result,std::uint16_t code=0,
                    const std::string& evidence={});
    enum Probe { Programs=1, Transaction=2 };
    unsigned pendingProbes(std::uint64_t session);
    void probeReceipts(std::uint64_t session,json_object* programs,json_object* network);


private:
    enum class Status { Queued, Running, Succeeded, Failed, CancelRequested, Cancelled, Unknown };
    static const char* name(Status status);
    static Status parseStatus(const std::string& text);
    struct Task {
        std::string id, command, key, signature;
        // Empty for pre-subscription device history. Never store the capability.
        std::string ownerDigest, evidence;
        std::uint64_t requestId=0;
        std::string module="Command", operation="RUN_DIAGNOSTIC";
        Status status=Status::Queued;
        std::string output, stdoutText, stderrText;
        std::uint64_t outputBytes=0, ownerSession=0;
        // In-memory only. Count bytes observed, including any beyond the retention cap.
        std::uint64_t observedBytes=0;
        std::uint32_t auditPeer=0;
        std::string errorMessage, cancelRejected;
        // Private identity metadata only. Recovered commands are observed,
        // never signalled, restarted or considered successful without evidence.
        int leader=0;
        std::uint64_t startTicks=0;
        std::string boot, observation;
        std::shared_ptr<process_identity::Watch> watch;
        std::uint64_t rev=1, createMs=0, startMs=0, finishMs=0, deadlineMs=0;
        std::uint16_t progress=0xffff;
        std::uint16_t errorCode=0;
        std::uint32_t streamId=0;
        bool cancelable=true, truncated=false, receipt=false;
        int exitCode=-1, termSignal=0;
    };
    struct Job {
        std::string id;
        DiagnosticInvocation invocation;
        std::uint64_t timeoutMs=10000;
        std::uint32_t streamId=0;
    };

    struct Active;
    void schedule();
    void notify();
    bool reconcile(Task& task);
    void launch(Active& active,const Job& job);
    void collect(Active& active);
    bool advance(Active& active);
    bool expire(std::uint64_t now);
    void retire(Task& task);
    json_object* row(const Task& task,bool journal) const;
    void persist();
    void bump(Task& task);
    void cleanOutput();
    json_object* enqueue(Task task,Job job);
    void finish(const std::string& id,const Task& result);
    Task* find(const std::string& id);
    bool visible(const Task&,std::uint64_t session,bool events=false) const;
    void forgetUpdate(const Task&);
    json_object* eventRow(const Task&,bool event) const;
    std::vector<const Task*> changed(std::uint64_t session,std::uint64_t cursor) const;
    void observationRevision(Task&);
    void persistObservations();
    bool recoverObservations();
    void completeReceipt(Task&,Result,std::uint16_t,const std::string&);
    // The Agent already enforces a single authenticated control owner.
    std::uint64_t readerSession_=0, discardedThrough_=0;
    std::string readerDigest_;
    std::deque<Task> observations_;

    std::string journal_, bootId_;
    std::vector<DiagnosticTemplate> templates_;
    std::thread worker_;
    Resources& resources_;
    Terminals& terminals_;
    Supervisor& programs_;
    AuditLog* const audit_;
    std::mutex mutex_;
    std::deque<Job> pending_;
    int wake_=-1;
    bool stopping_=false, cleanupPending_=false;
    unsigned sequence_ = 0;
    std::uint64_t revision_=0, reservedRevision_=0;
    ShellPolicy shell_;
    std::size_t outputLimit_=0;
    int outputDirectory_=-1;
    std::deque<Task> tasks_;
    // Compact receipts outlive the shorter, user-clearable output history.
    std::deque<Task> receipts_;
};

class IdempotencyConflict : public std::runtime_error {
public:
    IdempotencyConflict() : std::runtime_error("Idempotency key is already used by another task") {}
};
