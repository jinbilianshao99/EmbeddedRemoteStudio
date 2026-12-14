#include "supervisor.hpp"
#include "state_file.hpp"
#include "children.hpp"
#include "audit.hpp"
#include "confirmation.hpp"
#include "protocol.hpp"
#include "errors.hpp"

#include <openssl/evp.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <sys/file.h>
#include <set>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <linux/magic.h>
#include <unistd.h>
#include <algorithm>
#include <cerrno>
#include <fstream>
#include <memory>
#include <sstream>
#include <stdexcept>

namespace {
constexpr std::size_t outputLimit=24*1024;
using Json=std::unique_ptr<json_object,decltype(&json_object_put)>;
void require(bool ok,const char* message) { if(!ok) throw std::runtime_error(message); }

std::string string(json_object* parent,const char* key,bool required=false) {
    auto value=parent?json_object_object_get(parent,key):nullptr;
    require((!required && !value) || json_object_is_type(value,json_type_string),"Invalid program profile string");
    if(!value) return {};
    std::string text(json_object_get_string(value),json_object_get_string_len(value));
    require(text.find('\0')==std::string::npos && (!required || !text.empty()),"Invalid program profile string");
    return text;
}

unsigned limit(json_object* parent,const char* key,unsigned fallback,unsigned minimum,unsigned maximum) {
    auto value=parent?json_object_object_get(parent,key):nullptr;
    if(!value) return fallback;
    require(json_object_is_type(value,json_type_int) && json_object_get_int64(value)>=minimum &&
            json_object_get_int64(value)<=maximum,"Invalid program profile limit");
    return json_object_get_int(value);
}

void field(json_object* row,const char* key,const std::string& value) {
    json_object_object_add(row,key,json_object_new_string_len(value.data(),value.size()));
}

void encoded(json_object* row,const char* key,const std::string& value) {
    if(value.empty()) return;
    std::string output(4*((value.size()+2)/3)+1,'\0');
    auto size=EVP_EncodeBlock(reinterpret_cast<unsigned char*>(&output[0]),
        reinterpret_cast<const unsigned char*>(value.data()),value.size());
    output.resize(size);
    field(row,key,output);
}

// Compare the complete effective profile plus the executable and working
// directory identities. Never serialize argv or authorize a different binary.
std::string retryIdentity(const ProgramProfile& p) {
    struct stat file{},dir{};
    if(!p.restartOnFailure || !p.retries || stat(p.executable.c_str(),&file) || !S_ISREG(file.st_mode) ||
       stat(p.directory.c_str(),&dir) || !S_ISDIR(dir.st_mode)) return {};
    std::ostringstream key;
    for(const auto* value:{&p.id,&p.name,&p.executable,&p.directory,&p.logs.mode,&p.logs.out,&p.logs.err})
        key<<*value<<'\0';
    for(const auto& arg:p.arguments) key<<arg<<'\0';
    key<<p.arguments.size()<<':'<<p.logs.maximum<<':'<<p.logs.keep<<':'<<p.retries<<':'<<p.graceMs
       <<':'<<p.stopSignal<<':'<<p.forceKill<<':'<<p.windowMs<<':'<<p.stableMs<<':'<<p.initialMs
       <<':'<<p.maxMs<<':'<<p.probeMs<<':'<<geteuid()<<':'<<getegid()<<':'<<dir.st_dev<<':'<<dir.st_ino
       <<':'<<file.st_dev<<':'<<file.st_ino<<':'<<file.st_ctim.tv_sec<<':'<<file.st_ctim.tv_nsec;
    const auto bytes=key.str();
    unsigned char digest[32];
    unsigned length=0;
    if(EVP_Digest(bytes.data(),bytes.size(),digest,&length,EVP_sha256(),nullptr)!=1 ||
       length!=sizeof(digest)) return {};
    std::string result(45,'\0');
    result.resize(EVP_EncodeBlock(reinterpret_cast<unsigned char*>(&result[0]),digest,sizeof(digest)));
    return result;
}

using Millis=std::chrono::milliseconds;
std::int64_t milliseconds(std::chrono::steady_clock::time_point time) {
    return std::chrono::duration_cast<Millis>(time.time_since_epoch()).count();
}

using process_identity::born;

bool groupActive(const std::string& group) {
    if(group.empty()) return false;
    std::ifstream events(group+"/cgroup.events");
    std::string name;
    int value=0;
    while(events>>name>>value) if(name=="populated") return value!=0;
    return false;
}

bool groupSignal(const std::string& group,int sig) {
    if(group.empty()) return false;
    if(sig==SIGKILL) {
        auto fd=open((group+"/cgroup.kill").c_str(),O_WRONLY|O_CLOEXEC|O_NOFOLLOW);
        if(fd>=0) {
            const bool sent=write(fd,"1",1)==1;
            close(fd);
            if(sent) return true;
        }
    }
    std::ifstream tasks(group+"/cgroup.procs");
    bool processed=false;
    for(pid_t pid; tasks>>pid;) {
        if(pid<=1) continue;
        std::ifstream confirmation(group+"/cgroup.procs");
        for(pid_t current; confirmation>>current;) if(current==pid) {
            processed|=kill(pid,sig)==0;
            break;
        }
    }
    return processed || !groupActive(group);
}

std::string initializeCgroup(const std::string& root,const std::string& name) {
    if(root.empty()) return {};
    struct statfs filesystem{};
    require(statfs(root.c_str(),&filesystem)==0 && filesystem.f_type==CGROUP2_SUPER_MAGIC,
            "Program delegation requires a cgroup v2 directory");
    auto path=root+"/ers-"+name;
    require(mkdir(path.c_str(),0755)==0 || errno==EEXIST,"Cannot create delegated program cgroup");
    require(access((path+"/cgroup.procs").c_str(),W_OK)==0,"Program cgroup is not delegated");
    return path;
}

struct Pipe {
    int read=-1, write=-1;
    Pipe() {
        int pair[2];
        require(pipe2(pair,O_CLOEXEC)==0,"Cannot create program output pipe");
        read=pair[0];
        write=pair[1];
        if(fcntl(read,F_SETFL,O_NONBLOCK)!=0) {
            close(read);
            close(write);
            throw std::runtime_error("Cannot make program log pipe non-blocking");
        }
    }
    ~Pipe() { if(read>=0) close(read); if(write>=0) close(write); }
};

void drain(int& fd,std::string& buffer,bool& truncated,ProgramPosition& pos) {
    if(fd<0) return;
    char bytes[4096];
    for(unsigned i=0;i<16;++i) {
        auto size=read(fd,bytes,sizeof(bytes));
        if(size<0 && errno==EINTR) continue;
        if(size<0 && (errno==EAGAIN || errno==EWOULDBLOCK)) break;
        if(size<=0) {
            close(fd);
            fd=-1;
            break;
        }
        buffer.append(bytes,size);
        pos.end+=size;
        if(buffer.size()>outputLimit) {
            buffer.erase(0,buffer.size()-outputLimit);
            truncated=true;
        }
    }
}
}

namespace {
void readLogPolicy(json_object* policy,ProgramLogPolicy& logs) {
    if(!policy) return;
    require(json_object_is_type(policy,json_type_object),"Invalid program log policy");
    const auto mode=string(policy,"mode");
    if(!mode.empty()) logs.mode=mode;
    require(logs.mode=="agent_pipe" || logs.mode=="copytruncate" || logs.mode=="reopen_signal",
            "Unknown program log mode");
    logs.maximum=limit(policy,"max_file_bytes",logs.maximum,4096,1073741824);
    logs.keep=limit(policy,"rotate_keep",logs.keep,1,20);
}
}

std::vector<ProgramProfile> readProfiles(json_object* settings) {
    ProgramLogPolicy defaults;
    readLogPolicy(settings?json_object_object_get(settings,"log_policy"):nullptr,defaults);
    const auto probeMs=limit(settings,"startup_probe_ms",200,0,60000);
    auto enabled=settings?json_object_object_get(settings,"enabled"):nullptr;
    require(!enabled || json_object_is_type(enabled,json_type_boolean),"Invalid process_manager.enabled");
    auto profiles=settings?json_object_object_get(settings,"profiles"):nullptr;
    if(!profiles) return {};
    require(json_object_is_type(profiles,json_type_array) && json_object_array_length(profiles)<=8,
        "program profiles must be an array of at most eight entries");
    std::vector<ProgramProfile> result;
    std::vector<std::string> usedPaths;
    for(std::size_t i=0;i<json_object_array_length(profiles);++i) {
        auto row=json_object_array_get_idx(profiles,i);
        ProgramProfile profile;
        profile.id=string(row,"id",true);
        profile.name=string(row,"name");
        profile.executable=string(row,"executable",true);
        profile.directory=string(row,"working_directory");
        if(profile.directory.empty()) profile.directory="/";
        require(profile.id.size()<=48 && profile.id.find_first_not_of(
            "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_-")==std::string::npos &&
            profile.name.size()<=256 && profile.executable.front()=='/' && profile.directory.front()=='/',
            "Invalid program profile identifier or path");
        require(std::none_of(result.begin(),result.end(),[&](const ProgramProfile& existing){return existing.id==profile.id;}),
            "Duplicate program profile ID");
        auto args=json_object_object_get(row,"arguments");
        if(args) {
            require(json_object_is_type(args,json_type_array) && json_object_array_length(args)<=32,"Invalid program arguments");
            for(std::size_t j=0;j<json_object_array_length(args);++j) {
                auto item=json_object_array_get_idx(args,j);
                require(json_object_is_type(item,json_type_string) && json_object_get_string_len(item)<=256,"Invalid program argument");
                std::string arg(json_object_get_string(item),json_object_get_string_len(item));
                require(arg.find('\0')==std::string::npos,"Invalid program argument");
                profile.arguments.push_back(std::move(arg));
            }
        }
        auto& logs=profile.logs;
        logs=defaults;
        logs.out=string(row,"stdout_log");
        logs.err=string(row,"stderr_log");
        auto policy=json_object_object_get(row,"log_policy");
        if(!logs.out.empty() || !logs.err.empty() || policy) {
            readLogPolicy(policy,logs);
            for(const auto& path:{logs.out,logs.err}) {
                require(!path.empty() && path.front()=='/' && path.back()!='/' && path.size()<=4000 &&
                        path.find("/../")==std::string::npos && path.find("/./")==std::string::npos &&
                        path.find("//")==std::string::npos,"Configure absolute stdout_log and stderr_log paths");
                for(unsigned index=0;index<=logs.keep;++index) {
                    auto name=index?path+"."+std::to_string(index):path;
                    require(std::find(usedPaths.begin(),usedPaths.end(),name)==usedPaths.end(),"Program log paths overlap");
                    usedPaths.push_back(name);
                }
            }
        }
        auto restart=json_object_object_get(row,"restart_policy");
        require(!restart || json_object_is_type(restart,json_type_object),"Invalid restart policy");
        auto mode=string(restart,"mode");
        require(mode.empty() || mode=="never" || mode=="on_failure","Invalid program restart mode");
        profile.restartOnFailure=mode=="on_failure";
        profile.retries=limit(restart,"max_retries",5,0,100);
        profile.windowMs=limit(restart,"window_ms",600000,1,86400000);
        profile.stableMs=limit(restart,"stable_uptime_ms",60000,1,86400000);
        profile.initialMs=limit(restart,"initial_delay_ms",1000,1,3600000);
        profile.maxMs=limit(restart,"max_delay_ms",30000,1,3600000);
        profile.probeMs=limit(row,"startup_probe_ms",probeMs,0,60000);
        auto stop=json_object_object_get(row,"stop_policy");
        require(!stop || json_object_is_type(stop,json_type_object),"Invalid program stop policy");
        const auto graceful=string(stop,"signal");
        if(graceful=="SIGINT") profile.stopSignal=SIGINT;
        else if(graceful=="SIGHUP") profile.stopSignal=SIGHUP;
        else require(graceful.empty() || graceful=="SIGTERM","Invalid graceful stop signal");
        const auto legacy=limit(row,"grace_seconds",3,1,30);
        profile.graceMs=limit(stop,"grace_timeout_ms",legacy*1000,1,60000);
        json_object* force=nullptr;
        if(stop && json_object_object_get_ex(stop,"force_kill",&force)) {
            require(json_object_is_type(force,json_type_boolean),"force_kill must be a boolean");
            profile.forceKill=json_object_get_boolean(force);
        }
        result.push_back(std::move(profile));
    }
    if(enabled && !json_object_get_boolean(enabled)) result.clear();
    return result;
}

// The journal itself is atomically replaced. Lock a stable sibling instead
// so two configurations cannot consume the same retry on the same host.
struct Supervisor::JournalLease {
    int fd;
    explicit JournalLease(const std::string& path)
        :fd(open((path+".lock").c_str(),O_CREAT|O_RDWR|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK,0600)) {
        struct stat info{};
        if(fd<0 || fstat(fd,&info) || !S_ISREG(info.st_mode) || info.st_uid!=geteuid() ||
           (info.st_mode&077) || info.st_nlink!=1 || flock(fd,LOCK_EX|LOCK_NB)) {
            if(fd>=0) close(fd);
            throw std::runtime_error("Program journal must be private and exclusively owned");
        }
    }
    ~JournalLease() { close(fd); }
};

// Only resume an already scheduled retry after a known nonzero waitpid exit.
// A vanished PID, a reboot, a signal or a manual restart is never such proof.
bool Supervisor::restoreRetry(Process& p,json_object* row) {
    const auto key=string(row,"retry_profile");
    auto history=json_object_object_get(row,"failures_ms");
    auto pid=json_object_object_get(row,"pid");
    auto ticks=json_object_object_get(row,"started");
    if(!json_object_is_type(pid,json_type_int) || json_object_get_int64(pid)!=-1 ||
       !json_object_is_type(ticks,json_type_int) || json_object_get_int64(ticks)!=0) return false;
    const auto delay=limit(row,"delay_ms",0,1,4320000);
    const auto code=limit(row,"exit_code",0,1,255);
    if(key.empty() || key!=retryIdentity(p.profile) || !p.cgroup.empty() ||
       !string(row,"cgroup").empty() || string(row,"executable")!=p.profile.executable ||
       !code || !delay || delay>p.profile.maxMs*12/10 ||
       !json_object_is_type(history,json_type_array)) return false;
    const auto count=json_object_array_length(history);
    if(!count || count>p.profile.retries) return false;
    const auto now=milliseconds(Clock::now());
    std::deque<Clock::time_point> failures;
    std::int64_t previous=0;
    for(std::size_t i=0;i<count;++i) {
        auto item=json_object_array_get_idx(history,i);
        const auto when=json_object_get_int64(item);
        if(!json_object_is_type(item,json_type_int) || when<previous || when>now ||
           now-when>p.profile.windowMs+delay) return false;
        failures.emplace_back(Millis(when));
        previous=when;
    }
    p.failures.swap(failures);
    p.deadline=p.failures.back()+Millis(delay);
    p.delayMs=delay;
    p.exitCode=static_cast<int>(code);
    p.retryIdentity=key;
    p.wanted=true;
    p.status="RESTART_WAIT";
    p.note="Recovered pending retry after confirmed failure";
    return true;
}

Supervisor::Supervisor(const std::vector<ProgramProfile>& profiles,const std::string& journal,AuditLog& audit,const std::string& cgroupRoot)
    : journal_(journal),audit_(audit) {
    if(profiles.empty()) return;
    lease_.reset(new JournalLease(journal_));
    std::ifstream("/proc/sys/kernel/random/boot_id") >> bootId_;
    require(!bootId_.empty(),"Cannot identify the Linux boot session");
    for(const auto& profile:profiles) {
        auto& instance=programs_[profile.id];
        instance.profile=profile;
        instance.cgroup=initializeCgroup(cgroupRoot,profile.id);
    }
    Json saved(readState(journal_,64*1024),json_object_put);
    if(saved && string(saved.get(),"boot_id")==bootId_) {
        auto rows=json_object_object_get(saved.get(),"programs");
        if(json_object_is_type(rows,json_type_array)) {
            bool discard=false;
            std::set<std::string> seen;
            require(json_object_array_length(rows)<=8,"Too many program journal entries");
            for(std::size_t i=0;i<json_object_array_length(rows);++i) {
                auto row=json_object_array_get_idx(rows,i);
                auto item=programs_.find(string(row,"id"));
                const bool pending=json_object_object_get(row,"retry_profile")!=nullptr;
                if(item==programs_.end()) { discard|=pending; continue; }
                require(seen.insert(item->first).second,"Duplicate program journal identity");
                auto pid=json_object_get_int(json_object_object_get(row,"pid"));
                auto started=json_object_get_uint64(json_object_object_get(row,"started"));
                if(pending) {
                    if(!restoreRetry(item->second,row)) {
                        discard=true;
                        item->second.note="Pending retry no longer matches; no automatic restart";
                    }
                    continue;
                }
                std::unique_ptr<process_identity::Watch> identity;
                if(pid>1 && started && born(pid)==started) identity.reset(new process_identity::Watch(pid));
                const bool leader=identity && identity->same(pid,started);
                const bool descendants=string(row,"cgroup")==item->second.cgroup && groupActive(item->second.cgroup);
                if((leader || descendants) && string(row,"executable")==item->second.profile.executable) {
                    auto& process=item->second;
                    process.pid=leader?pid:-1;
                    process.started=leader?started:0;
                    if(leader) process.watch=std::move(identity);
                    process.launched=Clock::now();
                    process.grouped=descendants;
                    process.status="RUNNING";
                    process.wanted=true;
                    process.note="Recovered process. Output starts with the next launch.";
                } else if(pid>1 || started) {
                    item->second.note="Prior instance could not be verified; no automatic restart";
                }
            }
            if(discard) persist();
        }
    }
}

Supervisor::~Supervisor() {
    for(auto& item:programs_) {
        if(item.second.out>=0) close(item.second.out);
        if(item.second.err>=0) close(item.second.err);
    }
}

void Supervisor::persist() {
    Json data(json_object_new_object(),json_object_put);
    field(data.get(),"boot_id",bootId_);
    auto rows=json_object_new_array();
    json_object_object_add(data.get(),"programs",rows);
    for(const auto& item:programs_) {
        auto& process=item.second;
        const bool retry=process.status=="RESTART_WAIT" && process.wanted && !process.restart &&
            process.exitCode>0 && !process.retryIdentity.empty() && !process.failures.empty();
        if(!retry && (process.pid<=1 || !process.started) && !process.grouped) continue;
        auto row=json_object_new_object();
        json_object_array_add(rows,row);
        if(retry) {
            field(row,"retry_profile",process.retryIdentity);
            json_object_object_add(row,"delay_ms",json_object_new_int(process.delayMs));
            json_object_object_add(row,"exit_code",json_object_new_int(process.exitCode));
            auto times=json_object_new_array();
            for(auto failure:process.failures) json_object_array_add(times,json_object_new_int64(milliseconds(failure)));
            json_object_object_add(row,"failures_ms",times);
        }
        field(row,"id",item.first);
        field(row,"executable",process.profile.executable);
        field(row,"cgroup",process.cgroup);
        json_object_object_add(row,"pid",json_object_new_int(process.pid));
        json_object_object_add(row,"started",json_object_new_uint64(process.started));
    }
    writeState(journal_,data.get());
}

void Supervisor::launch(Process& process) {
    const auto& profile=process.profile;
    const auto identity=process.cgroup.empty()?retryIdentity(profile):std::string{};
    if(process.status=="RESTART_WAIT" && !process.retryIdentity.empty()) {
        // Consume durably BEFORE fork, including a manual start during backoff.
        // An interrupted launch may be missed, but must never be replayed.
        process.status="STARTING";
        persist();
        require(process.restart || identity==process.retryIdentity,
                "Program changed during pending retry; manual start required");
    }
    process.retryIdentity=identity;
    std::vector<char*> argv{const_cast<char*>(profile.executable.c_str())};
    for(const auto& argument:profile.arguments) argv.push_back(const_cast<char*>(argument.c_str()));
    argv.push_back(nullptr);
    char locale[]="LC_ALL=C", path[]="PATH=/usr/bin:/bin";
    char* env[]{locale,path,nullptr};
    Pipe out, err;
    std::unique_ptr<ProgramLog> logs;
    if(profile.logs.configured()) logs.reset(new ProgramLog(profile.logs));
    const int stdoutFd=logs?logs->stdoutFd():out.write;
    const int stderrFd=logs?logs->stderrFd():err.write;
    struct GroupFd { int fd=-1; ~GroupFd(){if(fd>=0) close(fd);} } group;
    if(!process.cgroup.empty()) {
        require(!groupActive(process.cgroup),"Program cgroup already contains processes");
        group.fd=open((process.cgroup+"/cgroup.procs").c_str(),O_WRONLY|O_CLOEXEC|O_NOFOLLOW);
        require(group.fd>=0,"Cannot join delegated program cgroup");
    }
    ChildRegistration child;
    int pid=fork();
    if(pid==0) {
        // The Agent blocks termination signals for signalfd. Its children must
        // not inherit this mask, otherwise a graceful stop always escalates.
        sigset_t empty;
        sigemptyset(&empty);
        if(sigprocmask(SIG_SETMASK,&empty,nullptr)!=0) _exit(126);
        if((group.fd>=0 && write(group.fd,"0",1)!=1) ||
           setpgid(0,0)!=0 || chdir(profile.directory.c_str())!=0 ||
           dup2(stdoutFd,STDOUT_FILENO)<0 || dup2(stderrFd,STDERR_FILENO)<0) _exit(126);
        int input=open("/dev/null",O_RDONLY|O_CLOEXEC);
        if(input<0 || dup2(input,STDIN_FILENO)<0) _exit(126);
        execve(profile.executable.c_str(),argv.data(),env);
        _exit(127);
    }
    require(pid>1,"Cannot spawn program");
    child.track(pid);
    if(process.out>=0) close(process.out);
    if(process.err>=0) close(process.err);
    process.logs=std::move(logs);
    process.dropped=0;
    if(process.logs) {
        process.logs->launched();
        process.out=process.err=-1;
    } else {
        process.out=out.read;
        process.err=err.read;
        out.read=err.read=-1;
    }
    process.pid=pid;
    process.owned=true;
    process.grouped=group.fd>=0;
    process.restart=false;
    process.started=born(pid);
    process.watch.reset(new process_identity::Watch(pid));
    process.termSignal=0;
    process.launched=Clock::now();
    process.delayMs=0;
    process.status="STARTING";
    process.exitCode=-1;
    ++process.generation;
    process.stdoutPos=process.stderrPos=ProgramPosition{};
    process.output.clear();
    process.error.clear();
    process.note.clear();
    process.truncated=false;
    try {
        persist();
    } catch(...) {
        kill(pid,SIGKILL); // Pre-publication failure, this is the unreaped child just created.
        process.wanted=false;
        process.status="STOPPING";
        process.deadline=Clock::now();
        throw;
    }
}

void Supervisor::signal(Process& process,int sig) {
    const bool grouped=process.grouped && groupSignal(process.cgroup,sig);
    const bool owned=process.watch && process.watch->same(process.pid,process.started);
    if(owned) {
        const bool sent=kill(-process.pid,sig)==0;
        require(sent || grouped,"Cannot signal program group");
    } else require(grouped,"Program identity is no longer available");
}

std::string Supervisor::operate(const std::string& id,const std::string& action,
                                Confirmation& confirmation,const std::string& token) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto item=programs_.find(id);
    require(item!=programs_.end(),"Unknown program profile");
    auto& process=item->second;
    if(action=="PROCESS_START" || (action=="PROCESS_RESTART" && process.pid<0 && !process.grouped)) {
        require(process.pid<0 && !process.grouped,"Program is already running");
        process.failures.clear();
        process.wanted=true;
        try { launch(process); }
        catch(...) {
            process.wanted=false;
            if(process.pid<0) process.status="FAILED";
            throw;
        }
        return {};
    }
    // Stop during backoff cancels only a pending restart, never a PID.
    if(action=="PROCESS_STOP" && process.status=="RESTART_WAIT" && process.pid<0 && !process.grouped) {
        process.wanted=false;
        process.restart=false;
        process.delayMs=0;
        process.status="STOPPED";
        process.deadline=Clock::time_point{};
        persist();
        return {};
    }
    require(process.pid>1 || process.grouped,"Program is not running");
    if(action=="PROCESS_KILL") {
        const auto target="PROCESS_KILL/"+id+"/"+std::to_string(process.pid)+"/"+std::to_string(process.started);
        if(token.empty()) return confirmation.issue(target);
        require(confirmation.consume(token,target),"Invalid or expired process confirmation");
    }
    signal(process,action=="PROCESS_KILL"?SIGKILL:process.profile.stopSignal);
    process.status="STOPPING";
    process.restart=action=="PROCESS_RESTART";
    process.wanted=process.restart;
    process.deadline=Clock::now()+std::chrono::milliseconds(process.profile.graceMs);
    return {};
}

Supervisor::LogSlice Supervisor::logSlice(const std::string& profile,bool error) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto item=programs_.find(profile);
    LogSlice slice;
    if(item==programs_.end()) return slice;
    const auto& p=item->second;
    const auto& pos=p.logs?p.logs->position(error):(error?p.stderrPos:p.stdoutPos);
    slice.epoch=run_+":"+profile+(error?":err:":":out:")+std::to_string(p.generation)+":"+std::to_string(pos.revision);
    slice.bytes=error?p.error:p.output;
    slice.end=pos.end;
    return slice;
}

void Supervisor::tick() {
    std::lock_guard<std::mutex> lock(mutex_);
    auto now=Clock::now();
    for(auto& item:programs_) {
        auto& p=item.second;
        drain(p.out,p.output,p.truncated,p.stdoutPos);
        drain(p.err,p.error,p.truncated,p.stderrPos);
        if(p.logs) {
            try {
                if(p.logs->tick(p.output,p.error,p.truncated,false)) signal(p,SIGUSR1);
            } catch(const std::exception& error) { p.note=error.what(); }
        }
        while(!p.failures.empty() && now-p.failures.front()>=std::chrono::milliseconds(p.profile.windowMs))
            p.failures.pop_front();
        if(p.pid>1 || p.grouped) {
            if(p.status=="STOPPING" && now>=p.deadline && !p.profile.forceKill) {
                p.status="STOP_TIMEOUT";
                p.restart=false;
                p.wanted=false;
                p.note="Grace period elapsed; automatic force kill disabled";
            }
            int result=0;
            pid_t gone=0;
            if(p.owned && p.pid>1) {
                siginfo_t info{};
                if(waitid(P_PID,p.pid,&info,WEXITED|WNOHANG|WNOWAIT)==0 && info.si_pid==p.pid) {
                    // Keep the group leader unreaped while ending any remaining members.
                    if(!p.grouped && p.profile.forceKill && getpgid(p.pid)==p.pid) kill(-p.pid,SIGKILL);
                    gone=waitpid(p.pid,&result,WNOHANG);
                    if(gone==p.pid) forgetChild(p.pid);
                }
            }
            const bool leaderExited=p.pid>1 && (gone==p.pid ||
                (!p.owned && (!p.watch || !p.watch->same(p.pid,p.started))));
            if(leaderExited) {
                p.exitCode=gone==p.pid && WIFEXITED(result)?WEXITSTATUS(result):-1;
                p.termSignal=gone==p.pid && WIFSIGNALED(result)?WTERMSIG(result):0;
                p.watch.reset();
                if(!p.owned && !p.grouped) {
                    p.wanted=false;
                    p.note="Recovered leader is no longer verifiable; exit status unavailable";
                }
                p.pid=-1;
                p.started=0;
            }
            const bool descendants=p.pid<0 && p.grouped && groupActive(p.cgroup);
            if((p.pid>1 || descendants) && (p.status=="STARTING" || p.status=="RUNNING")) {
                const auto uptime=now-p.launched;
                if(uptime>=std::chrono::milliseconds(p.profile.probeMs)) p.status="RUNNING";
                if(uptime>=std::chrono::milliseconds(p.profile.stableMs)) p.failures.clear();
            }
            if(leaderExited || (p.pid<0 && p.grouped)) {
                drain(p.out,p.output,p.truncated,p.stdoutPos);
                drain(p.err,p.error,p.truncated,p.stderrPos);
                if(descendants) {
                    if(p.status=="STOPPING" && now>=p.deadline) {
                        groupSignal(p.cgroup,SIGKILL);
                        p.deadline=now+std::chrono::seconds(1);
                    }
                    try { if(leaderExited) persist(); } catch(const std::exception& error) { p.note=error.what(); }
                    continue;
                }
                if(p.logs) {
                    try { p.logs->tick(p.output,p.error,p.truncated,true); }
                    catch(const std::exception& error) { p.note=error.what(); }
                    p.stdoutPos=p.logs->position(false);
                    p.stderrPos=p.logs->position(true);
                    p.dropped=p.logs->dropped();
                    p.logs.reset();
                }
                p.grouped=false;
                if(p.restart || (p.wanted && p.profile.restartOnFailure && p.exitCode!=0)) {
                    if(!p.restart && p.failures.size()>=p.profile.retries) {
                        p.wanted=false;
                        p.status="FAILED_PERMANENT";
                        audit_.append(0,"PROCESS_FAILED_PERMANENT",false,
                            {0,studio::Process,static_cast<std::uint16_t>(studio::ErrorCode::ProcessPermanentlyFailed),
                             0,{},p.profile.id});
                    } else {
                        p.delayMs=0;
                        if(!p.restart) {
                            unsigned delay=std::min(p.profile.initialMs,p.profile.maxMs);
                            for(std::size_t i=0;i<p.failures.size() && delay<p.profile.maxMs;++i)
                                delay=std::min(2*delay,p.profile.maxMs);
                            unsigned random=0;
                            const unsigned jitter=RAND_bytes(reinterpret_cast<unsigned char*>(&random),sizeof(random))==1?
                                80+random%41:100;
                            p.delayMs=std::max(1u,delay*jitter/100);
                            p.failures.push_back(now);
                        }
                        p.status="RESTART_WAIT";
                        p.deadline=now+std::chrono::milliseconds(p.delayMs);
                    }
                } else {
                    p.status=p.wanted && p.exitCode!=0?"FAILED":"STOPPED";
                    p.wanted=false;
                }
                try { persist(); } catch(const std::exception& error) { p.note=error.what(); }
            } else if(p.status=="STOPPING" && now>=p.deadline) {
                try { signal(p,SIGKILL); } catch(const std::exception& error) { p.note=error.what(); }
                p.deadline=now+std::chrono::seconds(1);
            }
        } else if(p.status=="RESTART_WAIT" && now>=p.deadline) {
            try { launch(p); }
            catch(const std::exception& error) { p.note=error.what(); p.status="FAILED"; }
        }
    }
}

json_object* Supervisor::query(bool includeOutput) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto data=json_object_new_array();
    for(const auto& item:programs_) {
        const auto& p=item.second;
        auto row=json_object_new_object();
        json_object_array_add(data,row);
        field(row,"id",p.profile.id);
        field(row,"name",p.profile.name.empty()?p.profile.id:p.profile.name);
        field(row,"status",p.status);
        field(row,"note",p.note);
        field(row,"identity",p.watch?(p.watch->pidfd()?"pidfd":"starttime"):(p.grouped?"cgroup":"none"));
        json_object_object_add(row,"term_signal",json_object_new_int(p.termSignal));
        json_object_object_add(row,"grace_timeout_ms",json_object_new_int(p.profile.graceMs));
        json_object_object_add(row,"force_kill",json_object_new_boolean(p.profile.forceKill));
        json_object_object_add(row,"restart_max",json_object_new_int(p.profile.retries));
        json_object_object_add(row,"restart_window_ms",json_object_new_int(p.profile.windowMs));
        json_object_object_add(row,"stable_uptime_ms",json_object_new_int(p.profile.stableMs));
        json_object_object_add(row,"restart_remaining_ms",json_object_new_int64(p.status=="RESTART_WAIT"?
            std::max<std::int64_t>(0,std::chrono::duration_cast<std::chrono::milliseconds>(p.deadline-Clock::now()).count()):0));
        field(row,"log_mode",p.profile.logs.configured()?p.profile.logs.mode:"preview");
        json_object_object_add(row,"dropped_bytes",json_object_new_uint64(p.logs?p.logs->dropped():p.dropped));
        json_object_object_add(row,"restart_count",json_object_new_int(p.failures.size()));
        json_object_object_add(row,"restart_delay_ms",json_object_new_int(p.delayMs));
        json_object_object_add(row,"pid",json_object_new_int(p.pid));
        json_object_object_add(row,"cgroup",json_object_new_boolean(p.grouped));
        json_object_object_add(row,"exit_code",json_object_new_int(p.exitCode));
        json_object_object_add(row,"truncated",json_object_new_boolean(p.truncated));
        if(includeOutput) {
            encoded(row,"stdout_base64",p.output);
            encoded(row,"stderr_base64",p.error);
        }
    }
    return data;
}
