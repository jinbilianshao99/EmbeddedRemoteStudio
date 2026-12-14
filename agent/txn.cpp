#include "txn.hpp"
#include "../common/errors.hpp"
#include "state_file.hpp"
#include <cerrno>
#include <fcntl.h>
#include <dirent.h>
#include <memory>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>

#ifdef STUDIO_VM_BARRIERS
#include <fstream>
#include <cstdio>
#endif

namespace {
#ifdef STUDIO_VM_BARRIERS
// Only compiled into the disposable QEMU test executable.
void barrier(const std::string& phaseName) {
    std::string selected;
    if(std::ifstream("/run/phase")>>selected && selected==phaseName) {
        FILE* console=std::fopen("/dev/console","w");
        if(!console) _exit(125);
        std::fprintf(console,"WAL-BARRIER %s\n",phaseName.c_str());
        std::fclose(console);
        for(;;) pause();
    }
}
#endif
using Json=std::unique_ptr<json_object,decltype(&json_object_put)>;
std::string value(json_object* row,const char* field) {
    const auto entry=json_object_object_get(row,field);
    if(!json_object_is_type(entry,json_type_string)) return {};
    return std::string(json_object_get_string(entry),json_object_get_string_len(entry));
}
std::string location(const std::string& path,json_object* row) {
    const auto id=value(row,"id");
    if(id.size()!=32 || id.find_first_not_of("0123456789abcdef")!=std::string::npos)
        throw std::runtime_error("Invalid transaction identifier");
    return path+".d/"+id;
}
void syncDirectory(const std::string& path) {
    const int fd=open(path.c_str(),O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0) throw std::runtime_error("Cannot open transaction directory");
    const auto rc=fsync(fd);
    close(fd);
    if(rc) throw std::runtime_error("Cannot synchronize transaction directory");
}
void ensure(const std::string& path) {
    if(mkdir(path.c_str(),0700)==0) {
        const auto pos=path.rfind('/');
        syncDirectory(pos==std::string::npos?".":path.substr(0,pos+1));
    } else if(errno!=EEXIST) throw std::runtime_error("Cannot create transaction directory");
    struct stat info{};
    if(lstat(path.c_str(),&info) || !S_ISDIR(info.st_mode) || info.st_uid!=geteuid() || (info.st_mode&077))
        throw std::runtime_error("Transaction directory must be private");
}
bool terminal(const std::string& state) {
    // A failed rollback is intentionally NOT terminal for lease purposes.
    return state=="COMMITTED" || state=="ROLLED_BACK" || state=="ABORTED";
}
void consistent(json_object* record,json_object* initial) {
    for(auto key:{"id","kind","iface","index","address","backend","native_config","vendor_script","network_snapshot",
                  "seconds","old_mtu","new_mtu","ip","prefix","destination","gateway","metric","old_present",
                  "new_present","broadcast","old_dns","new_dns","resolver","servers","old_servers","native_dns",
                  "old_autoneg","new_autoneg","old_speed","new_speed","old_full","new_full","advertising",
                  "old_ipv4","persist","default_families","old_carrier","old_running","control_iface","link_supported",
                      "link_type","target","vlan_id"}) {
        const auto a=json_object_object_get(record,key);
        const auto b=json_object_object_get(initial,key);
        if((a || b) && (!a || !b || !json_object_equal(a,b)))
            throw std::runtime_error("Network journal operation differs from snapshot");
    }
}
void checkBudget(json_object* row,std::size_t limit) {
    std::size_t bytes=0;
    if(!row || !json_object_to_json_string_length(row,JSON_C_TO_STRING_PLAIN,&bytes) || bytes>limit)
        throw std::runtime_error("Network snapshot exceeds journal budget");
}
const char* phase(const std::string& state) {
    if(state=="INTENT") return "intent";
    if(state=="AWAIT_CONFIRM") return "applied";
    if(state=="COMMITTED") return "committed";
    if(state=="ROLLBACK_INTENT") return "rollback_intent";
    if(state=="ROLLBACK_STARTED") return "rollback_started";
    if(state=="ROLLED_BACK") return "rollback_done";
    if(state=="ROLLBACK_FAILED") return "rollback_failed";
    if(state=="ABORTED") return "aborted";
    throw std::runtime_error("Invalid journal state");
}
}

void TransactionStore::reconcilePreparation() const {
    const auto pointer=anchor_+".preparing";
    Json preparing(readState(pointer,262144),json_object_put);
    if(!preparing) return;
    const auto dir=location(anchor_,preparing.get());
    Json index(current(),json_object_put);
    if(!index || value(index.get(),"id")!=value(preparing.get(),"id")) {
        if(index && !terminal(value(index.get(),"state")))
            throw std::runtime_error("Conflicting pending network journals");
        Json intent(readState(dir+"/intent.json",262144),json_object_put);
        if(intent) {
            if(value(intent.get(),"id")!=value(preparing.get(),"id") || value(intent.get(),"state")!="INTENT" ||
               !json_object_equal(preparing.get(),intent.get()))
                throw std::runtime_error("Unexpected pending network intent");
            writeState(anchor_,intent.get());
        } else {
            if(unlink((dir+"/snapshot.json").c_str()) && errno!=ENOENT)
                throw std::runtime_error("Cannot reclaim unused snapshot");
            if(rmdir(dir.c_str()) && errno!=ENOENT && errno!=ENOTEMPTY)
                throw std::runtime_error("Cannot reclaim preparation directory");
            if(!access((anchor_+".d").c_str(),F_OK)) syncDirectory(anchor_+".d");
        }
    }
    if(unlink(pointer.c_str()) && errno!=ENOENT)
        throw std::runtime_error("Cannot clear transaction preparation");
    const auto slash=anchor_.rfind('/');
    syncDirectory(slash==std::string::npos?".":anchor_.substr(0,slash+1));
}

void TransactionStore::recoverIndex() const {
    // The index is a convenience, not the only copy of a decision. If it is
    // missing, only one private, consistent nonterminal WAL may be adopted.
    Json existing(readState(anchor_,262144),json_object_put);
    if(existing) return;
    const auto parent=anchor_+".d";
    struct stat info{};
    if(lstat(parent.c_str(),&info)) {
        if(errno==ENOENT) return;
        throw std::runtime_error("Cannot inspect network journal directory");
    }
    ensure(parent);
    struct Close { void operator()(DIR* fd) const {closedir(fd);} };
    std::unique_ptr<DIR,Close> directory(opendir(parent.c_str()));
    if(!directory) throw std::runtime_error("Cannot enumerate network transaction history");
    Json candidate(nullptr,json_object_put);
    unsigned count=0;
    for(;;) {
        errno=0;
        const auto entry=readdir(directory.get());
        if(!entry) {
            if(errno) throw std::runtime_error("Incomplete network journal scan");
            break;
        }
        const std::string id=entry->d_name;
        if(id.size()!=32 || id.find_first_not_of("0123456789abcdef")!=std::string::npos) continue;
        if(++count>256) throw std::runtime_error("Too many network journal directories for automatic recovery");
        const auto dir=parent+"/"+id;
        ensure(dir);
        Json intent(readState(dir+"/intent.json",262144),json_object_put);
        Json snapshot(readState(dir+"/snapshot.json",262144),json_object_put);
        if(!intent && snapshot) {
            if(value(snapshot.get(),"id")!=id || value(snapshot.get(),"state")!="INTENT")
                throw std::runtime_error("Unrecognized orphan snapshot");
            for(auto name:{"applied","committed","rollback_intent","rollback_started","rollback_done","rollback_failed","aborted"}) {
                Json phaseFile(readState(dir+"/"+name+".json",262144),json_object_put);
                if(phaseFile) throw std::runtime_error("Network marker without intent");
            }
            if(unlink((dir+"/snapshot.json").c_str()) || (rmdir(dir.c_str()) && errno!=ENOTEMPTY))
                throw std::runtime_error("Cannot clean unarmed network snapshot");
            syncDirectory(parent);
            continue;
        }
        if(!intent || !snapshot || !json_object_equal(intent.get(),snapshot.get()) ||
           value(intent.get(),"id")!=id || value(intent.get(),"state")!="INTENT")
            throw std::runtime_error("Incomplete network intent, manual review required");
        Json latest(json_object_get(intent.get()),json_object_put);
        for(auto name:{"applied","rollback_intent","rollback_started","rollback_failed","rollback_done","aborted","committed"}) {
            Json record(readState(dir+"/"+name+".json",262144),json_object_put);
            if(!record) continue;
            const auto prev=value(latest.get(),"state");
            if(std::string(phase(value(record.get(),"state")))!=name || terminal(prev) || prev=="ROLLBACK_FAILED" ||
               (prev=="ROLLBACK_STARTED" && value(record.get(),"state")=="COMMITTED"))
                throw std::runtime_error("Conflicting network transaction outcomes");
            consistent(record.get(),intent.get());
            latest=std::move(record);
        }
        if(terminal(value(latest.get(),"state"))) continue;
        if(candidate) throw std::runtime_error("Multiple unconfirmed network transactions need review");
        candidate=std::move(latest);
    }
    if(candidate) writeState(anchor_,candidate.get());
}

void TransactionStore::start(json_object* row) const {
    if(value(row,"state")!="INTENT") throw std::runtime_error("Expected network transaction intent");
    checkBudget(row,240*1024);
    // A crash between publishing intent.json and updating the compatibility
    // index must not let another start overwrite the only recovery pointer.
    reconcilePreparation();
    recoverIndex();
    Json previous(current(),json_object_put);
    if(previous && !terminal(value(previous.get(),"state")))
        throw std::runtime_error("Previous network transaction is not resolved");
    ensure(anchor_+".d");
    const auto dir=location(anchor_,row);
    struct stat existing{};
    if(!lstat(dir.c_str(),&existing) || errno!=ENOENT)
        throw std::runtime_error("Network transaction identifier is already in use");
    writeState(anchor_+".preparing",row);
    ensure(dir);
    writeState(dir+"/snapshot.json",row);
#ifdef STUDIO_VM_BARRIERS
    barrier("snapshot");
#endif
    transition(row);
    reconcilePreparation();
    // Only reclaim known files from the last terminal transaction.
    if(previous && value(previous.get(),"id")!=value(row,"id")) {
        const auto state=value(previous.get(),"state");
        if(!terminal(state)) return;
        const auto old=location(anchor_,previous.get());
        for(auto file:{"snapshot","intent","applied","rollback_intent","rollback_started","rollback_done",
                       "aborted","committed"})
            unlink((old+"/"+file+".json").c_str());
        if(!rmdir(old.c_str())) syncDirectory(anchor_+".d");
    }
}
void TransactionStore::transition(json_object* row) const {
    checkBudget(row,262144);
    const auto state=value(row,"state");
    const auto dir=location(anchor_,row);
    if(state=="INTENT") {
        Json preparing(readState(anchor_+".preparing",262144),json_object_put);
        Json snapshot(readState(dir+"/snapshot.json",262144),json_object_put);
        if(!preparing || !snapshot || !json_object_equal(preparing.get(),row) ||
           !json_object_equal(snapshot.get(),row))
            throw std::runtime_error("Intent requires a matching durable snapshot");
    } else {
        Json saved(current(),json_object_put);
        if(!saved || value(saved.get(),"id")!=value(row,"id"))
            throw std::runtime_error("Transaction does not match the active lease");
        consistent(row,saved.get());
        const auto old=value(saved.get(),"state");
        const bool valid=
            (old=="INTENT" && (state=="ABORTED" || state=="AWAIT_CONFIRM" || state=="ROLLBACK_INTENT")) ||
            (old=="AWAIT_CONFIRM" && (state=="ROLLBACK_INTENT" || state=="COMMITTED")) ||
            (old=="ROLLBACK_INTENT" && (state=="ROLLBACK_INTENT" || state=="ROLLBACK_STARTED" ||
                 (state=="COMMITTED" && value(saved.get(),"reason")=="timeout"))) ||
            (old=="ROLLBACK_STARTED" && (state=="ROLLBACK_STARTED" || state=="ROLLED_BACK" || state=="ROLLBACK_FAILED"));
        if(!valid) throw std::runtime_error("Invalid network journal transition");
    }
    ensure(anchor_+".d");
    ensure(dir);
    // A completed decision is durable even if the compatibility index update is interrupted.
    writeState(dir+"/"+phase(state)+".json",row);
#ifdef STUDIO_VM_BARRIERS
    barrier(phase(state));
#endif
    writeState(anchor_,row);
}
void TransactionStore::rollback(json_object* row,const std::function<void()>& restoreAndVerify) const {
    const auto setState=[&](const char* name) {
        json_object_object_add(row,"state",json_object_new_string(name));
        transition(row);
    };
    auto entry=json_object_object_get(row,"rollback_attempts");
    int attempts=entry?json_object_get_int(entry):0;
    if(entry && (!json_object_is_type(entry,json_type_int) || attempts<0 || attempts>3))
        throw std::runtime_error("Invalid rollback attempt counter");
    if(value(row,"state")!="ROLLBACK_STARTED" && value(row,"state")!="ROLLBACK_INTENT")
        setState("ROLLBACK_INTENT");
    std::string reason="Rollback attempt budget exhausted during recovery";
    while(attempts<3) {
        // Persist the attempt BEFORE the callback. Killing the guard cannot
        // reset the retry budget and a journal error never triggers a write.
        json_object_object_add(row,"rollback_attempts",json_object_new_int(++attempts));
        setState("ROLLBACK_STARTED");
        try {
            restoreAndVerify();
        } catch(const std::exception& e) {
            reason=std::string(e.what()).substr(0,512);
            continue;
        }
        setState("ROLLED_BACK");
        return;
    }
    json_object_object_add(row,"error",json_object_new_string(reason.c_str()));
    json_object_object_add(row,"error_code",json_object_new_int(static_cast<int>(studio::ErrorCode::NetworkRollbackFailed)));
    json_object_object_add(row,"needs_attention",json_object_new_boolean(true));
    setState("ROLLBACK_FAILED");
}
json_object* TransactionStore::current() const {
    Json index(readState(anchor_,262144),json_object_put);
    if(!index) return nullptr;
    const auto dir=location(anchor_,index.get());
    const auto state=value(index.get(),"state");
    phase(state);
    if(state=="COMMITTED" || state=="ROLLED_BACK" || state=="ROLLBACK_FAILED" || state=="ABORTED")
        return index.release();
    for(auto name:{"committed","rollback_done","rollback_failed","rollback_started","rollback_intent",
                   "aborted","applied"}) {
        Json record(readState(dir+"/"+name+".json",262144),json_object_put);
        if(!record) continue;
        if(value(record.get(),"id")!=value(index.get(),"id") ||
           std::string(phase(value(record.get(),"state")))!=name)
            throw std::runtime_error("Transaction marker does not match its index");
        consistent(record.get(),index.get());
        return record.release();
    }
    return index.release();
}
