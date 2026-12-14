#include "terminal.hpp"
#include "children.hpp"

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <sys/ioctl.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <signal.h>
#include <unistd.h>
#include <algorithm>
#include <cerrno>
#include <stdexcept>
#include <vector>

namespace {
constexpr std::size_t maxInput=8192;
constexpr std::size_t exchangeLimit=8192;

void require(bool ok,const char* message) {
    if(!ok) throw std::runtime_error(message);
}

std::string randomHex(std::size_t size) {
    std::vector<unsigned char> bytes(size);
    require(RAND_bytes(bytes.data(),bytes.size())==1,"Cannot generate terminal identity");
    std::string text;
    const char digits[]="0123456789abcdef";
    for(auto byte:bytes) { text+=digits[byte>>4]; text+=digits[byte&15]; }
    return text;
}

winsize dimensions(int cols,int rows) {
    require(cols>=20 && cols<=500 && rows>=5 && rows<=250,"Invalid terminal dimensions");
    winsize size{};
    size.ws_col=cols;
    size.ws_row=rows;
    return size;
}

std::string fromBase64(const std::string& text) {
    if(text.empty()) return {};
    require(text.size()%4==0 && text.size()<=4*((maxInput+2)/3),"Invalid PTY input length");
    std::string decoded(text.size()/4*3,'\0');
    int length=EVP_DecodeBlock(reinterpret_cast<unsigned char*>(&decoded[0]),
                                reinterpret_cast<const unsigned char*>(text.data()),text.size());
    require(length>=0,"Invalid PTY input encoding");
    if(text.back()=='=') --length;
    if(text[text.size()-2]=='=') --length;
    require(length>=0 && std::size_t(length)<=maxInput,"Invalid PTY input size");
    decoded.resize(length);
    return decoded;
}

std::string base64(const std::string& bytes) {
    if(bytes.empty()) return {};
    std::string output(4*((bytes.size()+2)/3)+1,'\0');
    auto result=EVP_EncodeBlock(reinterpret_cast<unsigned char*>(&output[0]),
        reinterpret_cast<const unsigned char*>(bytes.data()),bytes.size());
    output.resize(result);
    return output;
}
}

TerminalWake::TerminalWake():fd_(eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK)) {
    require(fd_>=0,"Cannot create PTY notification");
}
TerminalWake::~TerminalWake() { ::close(fd_); }
void TerminalWake::notify() const {
    const std::uint64_t one=1;
    while(write(fd_,&one,sizeof(one))<0 && errno==EINTR) {}
}
bool TerminalWake::take() const {
    std::uint64_t count;
    ssize_t size;
    do { size=read(fd_,&count,sizeof(count)); } while(size<0 && errno==EINTR);
    return size==ssize_t(sizeof(count));
}

Terminals::Terminals(const TerminalSettings& settings,Resources& resources)
    : settings_(settings),resources_(resources) {
    if(available()) {
        events_=epoll_create1(EPOLL_CLOEXEC);
        require(events_>=0,"Cannot initialize PTY event monitor");
    }
}
Terminals::~Terminals() {
    if(events_>=0) ::close(events_);
    for(auto& terminal:terminals_) terminate(terminal.second);
}
Terminals::Terminal& Terminals::owned(std::uint64_t session,const std::string& id) {
    auto entry=terminals_.find(id);
    require(session && entry!=terminals_.end() && entry->second.session==session,"Terminal is unavailable");
    return entry->second;
}

json_object* Terminals::start(std::uint64_t session,int cols,int rows,const std::shared_ptr<TerminalWake>& signal) {
    require(available() && session,"Remote terminal is disabled");
    auto size=dimensions(cols,rows);
    auto id=randomHex(12);
    auto token=randomHex(32);
    std::lock_guard<std::mutex> lock(mutex_);
    std::unique_ptr<ResourceLease> lease(new ResourceLease(resources_,ResourceKind::PtySession));
    if(!*lease) throw ResourceLimitExceeded("Terminal limit reached");
    int master=posix_openpt(O_RDWR|O_NOCTTY|O_CLOEXEC|O_NONBLOCK);
    require(master>=0,"Cannot open PTY master");
    char slave[256]{};
    if(grantpt(master)!=0 || unlockpt(master)!=0 || ptsname_r(master,slave,sizeof(slave))!=0) {
        ::close(master);
        throw std::runtime_error("Cannot prepare PTY slave");
    }
    std::string term="TERM="+settings_.term;
    ChildRegistration child;
    int pid=fork();
    if(pid==0) {
        sigset_t empty;
        sigemptyset(&empty);
        if(sigprocmask(SIG_SETMASK,&empty,nullptr)!=0 || setsid()<0) _exit(126);
        int terminal=open(slave,O_RDWR|O_CLOEXEC);
        if(terminal<0 || ioctl(terminal,TIOCSCTTY,0)!=0 || ioctl(terminal,TIOCSWINSZ,&size)!=0 ||
           dup2(terminal,STDIN_FILENO)<0 || dup2(terminal,STDOUT_FILENO)<0 ||
           dup2(terminal,STDERR_FILENO)<0) _exit(126);
        ::close(master);
        char path[]="PATH=/usr/bin:/bin", prompt[]="PS1=studio$ ";
        char* env[]{path,&term[0],prompt,nullptr};
        char* argv[]{const_cast<char*>(settings_.shell.c_str()),nullptr};
        execve(argv[0],argv,env);
        _exit(127);
    }
    if(pid<0) {
        ::close(master);
        throw std::runtime_error("Cannot start terminal process");
    }
    child.track(pid);
    Terminal terminal;
    terminal.session=session;
    terminal.columns=cols;
    terminal.rows=rows;
    terminal.token=token;
    terminal.signal=signal;
    terminal.fd=master;
    terminal.pid=pid;
    terminal.lease=std::move(lease);
    watch(terminal);
    terminals_.emplace(id,std::move(terminal));
    auto data=json_object_new_object();
    json_object_object_add(data,"pty_id",json_object_new_string(id.c_str()));
    json_object_object_add(data,"reattach_token",json_object_new_string(token.c_str()));
    json_object_object_add(data,"root",json_object_new_boolean(geteuid()==0));
    return data;
}

void Terminals::terminate(Terminal& terminal) {
    if(terminal.fd>=0) {
        int foreground=0;
        if(ioctl(terminal.fd,TIOCGPGRP,&foreground)==0 && foreground>1)
            kill(-foreground,SIGHUP);
        ::close(terminal.fd);
        terminal.fd=-1;
    }
    if(terminal.pid>1) {
        kill(-terminal.pid,SIGKILL);
        kill(terminal.pid,SIGKILL);
        while(waitpid(terminal.pid,nullptr,0)<0 && errno==EINTR) {}
        forgetChild(terminal.pid);
        terminal.pid=-1;
    }
}

void Terminals::close(std::uint64_t session,const std::string& id) {
    std::lock_guard<std::mutex> lock(mutex_);
    terminate(owned(session,id));
    terminals_.erase(id);
}

void Terminals::resize(std::uint64_t session,const std::string& id,int cols,int rows) {
    auto size=dimensions(cols,rows);
    std::lock_guard<std::mutex> lock(mutex_);
    auto& terminal=owned(session,id);
    require(terminal.fd>=0 && ioctl(terminal.fd,TIOCSWINSZ,&size)==0,"Cannot resize terminal");
    terminal.columns=cols;
    terminal.rows=rows;
}

// Metadata only: even authenticated clients may not enumerate orphaned PTYs
// or other clients' sessions. Neither tokens nor input/output leave this path.
json_object* Terminals::takeoverInventory(std::uint64_t previousSession) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto result=json_object_new_array();
    for(const auto& entry:terminals_) {
        const auto& terminal=entry.second;
        if(!previousSession || terminal.session!=previousSession) continue;
        auto row=json_object_new_object();
        json_object_array_add(result,row);
        json_object_object_add(row,"pty_id",json_object_new_string(entry.first.c_str()));
        json_object_object_add(row,"cols",json_object_new_int(terminal.columns));
        json_object_object_add(row,"rows",json_object_new_int(terminal.rows));
        json_object_object_add(row,"buffered_bytes",json_object_new_uint64(terminal.output.size()));
        json_object_object_add(row,"read_paused",json_object_new_boolean(terminal.output.size()>=settings_.backlog));
        json_object_object_add(row,"running",json_object_new_boolean(terminal.pid>0));
        json_object_object_add(row,"survive_disconnect",json_object_new_boolean(settings_.survive));
    }
    return result;
}

std::uint64_t Terminals::attach(std::uint64_t session,const std::string& id,const std::string& token,
                                json_object* lastSeq,const std::shared_ptr<TerminalWake>& signal) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto item=terminals_.find(id);
    require(session && item!=terminals_.end() && item->second.signal.expired() &&
            ((!signal && item->second.session==session) ||
            (!item->second.session && Clock::now()-item->second.detached<settings_.ttl)) &&
            token.size()==item->second.token.size() &&
            CRYPTO_memcmp(token.data(),item->second.token.data(),token.size())==0,"Terminal cannot be reattached");
    if(lastSeq) {
        require(json_object_is_type(lastSeq,json_type_int) && json_object_get_int64(lastSeq)>=0 &&
                json_object_get_uint64(lastSeq)>=item->second.base &&
                json_object_get_uint64(lastSeq)<=item->second.offered,"Invalid PTY reattach cursor");
    }
    auto& terminal=item->second;
    terminal.session=session;
    terminal.signal=signal;
    if(signal && lastSeq) {
        const auto cursor=json_object_get_uint64(lastSeq);
        terminal.output.erase(0,cursor-terminal.base);
        terminal.base=cursor;
        watch(terminal);
    }
    return terminal.base;
}

void Terminals::detach(std::uint64_t session,const std::string& id) {
    std::lock_guard<std::mutex> lock(mutex_);
    for(auto it=terminals_.begin();it!=terminals_.end();) {
        auto& terminal=it->second;
        if(session && terminal.session==session && (id.empty() || it->first==id)) {
            if(!settings_.survive) {
                terminate(terminal);
                it=terminals_.erase(it);
                continue;
            }
            // Never replay buffered keystrokes into a resumed interaction.
            terminal.input.clear();
            terminal.signal.reset();
            watch(terminal);
            terminal.session=0;
            terminal.detached=Clock::now();
        }
        ++it;
    }
}

void Terminals::acceptInput(std::uint64_t session,const std::string& id,const std::string& bytes) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto& t=owned(session,id);
    require(!t.signal.expired() && t.fd>=0 && t.pid>0 && !bytes.empty() &&
            bytes.size()<=maxInput-t.input.size(),"Terminal input is unavailable");
    t.input.append(bytes);
    watch(t);
}

// Never free output on send. Only a validated cumulative ACK (or a verified
// reattach cursor) releases scrollback and resumes reads on the PTY master.
void Terminals::consume(std::uint64_t session,const std::string& id,std::uint64_t offset) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto& t=owned(session,id);
    require(!t.signal.expired() && offset>=t.base && offset<=t.offered,"Invalid terminal acknowledgment");
    t.output.erase(0,offset-t.base);
    t.base=offset;
    watch(t);
}

Terminals::Update Terminals::inspect(std::uint64_t session,const std::string& id,std::uint64_t offset,
                                     std::size_t maximum) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto& t=owned(session,id);
    require(!t.signal.expired() && offset>=t.base && offset<=t.offered &&
            offset-t.base<=t.output.size(),"Invalid terminal output cursor");
    Update update;
    update.bytes=t.output.substr(offset-t.base,std::min(maximum,exchangeLimit));
    update.credit=maxInput-t.input.size();
    update.exited=t.pid<0 && t.fd<0 && t.output.empty();
    t.offered=std::max(t.offered,offset+update.bytes.size());
    return update;
}

json_object* Terminals::exchange(std::uint64_t session,const std::string& id,std::uint64_t offset,
                                  const std::string& input) {
    auto decoded=fromBase64(input);
    std::lock_guard<std::mutex> lock(mutex_);
    auto& terminal=owned(session,id);
    require(terminal.signal.expired(),"Terminal is in binary mode");
    require(offset>=terminal.base && offset<=terminal.offered,"Invalid PTY output cursor");
    require(decoded.size()<=maxInput-terminal.input.size(),"Terminal input buffer is full");
    terminal.output.erase(0,offset-terminal.base);
    terminal.base=offset;
    terminal.input.append(decoded);
    watch(terminal);
    auto bytes=terminal.output.substr(0,exchangeLimit);
    terminal.offered=offset+bytes.size();
    auto encoded=base64(bytes);
    auto data=json_object_new_object();
    json_object_object_add(data,"output_base64",json_object_new_string_len(encoded.data(),encoded.size()));
    json_object_object_add(data,"next_offset",json_object_new_uint64(terminal.offered));
    json_object_object_add(data,"input_credit",json_object_new_uint64(maxInput-terminal.input.size()));
    const bool exited=terminal.pid<0 && terminal.fd<0 && bytes.size()==terminal.output.size();
    json_object_object_add(data,"exited",json_object_new_boolean(exited));
    if(exited) terminals_.erase(id);
    return data;
}

void Terminals::watch(Terminal& terminal) {
    if(terminal.fd<0) return;
    epoll_event event{};
    event.data.fd=terminal.fd;
    if(terminal.output.size()<settings_.backlog) event.events|=EPOLLIN;
    if(!terminal.input.empty()) event.events|=EPOLLOUT;
    if(event.events==terminal.watched) return;
    const int operation=!event.events?EPOLL_CTL_DEL:terminal.watched?EPOLL_CTL_MOD:EPOLL_CTL_ADD;
    int result;
    do { result=epoll_ctl(events_,operation,terminal.fd,&event); } while(result<0 && errno==EINTR);
    if(result==0) terminal.watched=event.events;
}

void Terminals::collect() {
    if(events_<0) return;
    std::lock_guard<std::mutex> lock(mutex_);
    epoll_event events[32];
    const auto ready=epoll_wait(events_,events,32,0);
    const auto now=Clock::now();
    for(auto iterator=terminals_.begin();iterator!=terminals_.end();) {
        auto& terminal=iterator->second;
        if(!terminal.session && now-terminal.detached>=settings_.ttl) {
            terminate(terminal);
            iterator=terminals_.erase(iterator);
            continue;
        }
        const auto inputBefore=terminal.input.size(), outputBefore=terminal.output.size();
        const int fdBefore=terminal.fd;
        if(terminal.pid>1 && waitpid(terminal.pid,nullptr,WNOHANG)==terminal.pid) {
            forgetChild(terminal.pid);
            terminal.pid=-1;
        }
        unsigned flags=0;
        for(int i=0;i<ready;++i) if(events[i].data.fd==terminal.fd) flags=events[i].events;
        if((flags&EPOLLOUT) && !terminal.input.empty()) {
            const auto bytes=write(terminal.fd,terminal.input.data(),terminal.input.size());
            if(bytes>0) terminal.input.erase(0,bytes);
        }
        if(flags&(EPOLLIN|EPOLLHUP|EPOLLERR)) {
            char buffer[8192];
            for(unsigned i=0;i<8 && terminal.output.size()<settings_.backlog;++i) {
                const auto count=read(terminal.fd,buffer,std::min(sizeof(buffer),settings_.backlog-terminal.output.size()));
                if(count>0) terminal.output.append(buffer,count);
                else {
                    if(count==0 || (count<0 && errno==EIO)) {
                        if(terminal.pid<0) {
                            ::close(terminal.fd);
                            terminal.fd=-1;
                        } else {
                            // The shell may still be opening the slave or exiting.
                            epoll_ctl(events_,EPOLL_CTL_DEL,terminal.fd,nullptr);
                            terminal.watched=0;
                        }
                    }
                    break;
                }
            }
        }
        if(!flags || terminal.watched) watch(terminal);
        if(inputBefore!=terminal.input.size() || outputBefore!=terminal.output.size() || fdBefore!=terminal.fd)
            if(auto signal=terminal.signal.lock()) signal->notify();
        ++iterator;
    }
}
