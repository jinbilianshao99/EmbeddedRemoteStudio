#include "system_log.hpp"
#include "children.hpp"
#include "redact.hpp"
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <fstream>
#include <memory>
#include <poll.h>
#include <set>
#include <sys/klog.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {
using Code=studio::ErrorCode;
using Json=std::unique_ptr<json_object,decltype(&json_object_put)>;
void require(bool valid,const char* error) {
    if(!valid) throw LogFailure(Code::InvalidRequest,error);
}
std::string text(json_object* value) {
    require(json_object_is_type(value,json_type_string),"Expected a log parameter string");
    std::string str=json_object_get_string(value);
    require(str.size()==std::size_t(json_object_get_string_len(value)) && str.size()<=1024,"Invalid log parameter");
    return str;
}
int integer(json_object* params,const char* key,int fallback,int minimum,int maximum) {
    auto value=params?json_object_object_get(params,key):nullptr;
    if(!value) return fallback;
    auto n=json_object_get_int64(value);
    require(json_object_is_type(value,json_type_int) && n>=minimum && n<=maximum,"Invalid log limit or severity");
    return n;
}
bool restricted() {
    int value=0;
    return (std::ifstream("/proc/sys/kernel/dmesg_restrict")>>value) && value;
}
const char* journalTool() {
    for(auto path:{"/usr/bin/journalctl","/bin/journalctl"}) if(!access(path,X_OK)) return path;
    return nullptr;
}
int openDirectory(const std::string& path) {
    int fd=open("/",O_DIRECTORY|O_CLOEXEC|O_RDONLY);
    for(std::size_t start=1;fd>=0 && start<path.size();) {
        const auto end=path.find('/',start);
        const int next=openat(fd,path.substr(start,end-start).c_str(),
                              O_DIRECTORY|O_CLOEXEC|O_RDONLY|O_NOFOLLOW);
        close(fd);
        fd=next;
        if(end==std::string::npos) break;
        start=end+1;
    }
    return fd;
}
bool allowed(const std::string& name,const LogPaths& paths) {
    auto pos=name.rfind('/');
    if(pos==std::string::npos || name.size()>1024 || pos+1==name.size() || name[pos+1]=='.') return false;
    for(const auto& glob:paths)
        if(glob.substr(0,glob.rfind('/'))==name.substr(0,pos) &&
           !fnmatch(glob.c_str(),name.c_str(),FNM_PATHNAME|FNM_PERIOD)) return true;
    return false;
}
}

bool kernelLogAvailable() {
    char probe;
    return !restricted() && klogctl(3,&probe,1)>=0;
}

LogPaths parseLogPaths(json_object* debug) {
    auto values=debug?json_object_object_get(debug,"log_paths"):nullptr;
    if(!values) return {"/var/log/syslog","/var/log/messages","/var/log/kern.log"};
    require(json_object_is_type(values,json_type_array) && json_object_array_length(values)<=16,
            "debug.log_paths must contain at most 16 filename patterns");
    LogPaths paths;
    for(std::size_t i=0;i<json_object_array_length(values);++i) {
        auto path=text(json_object_array_get_idx(values,i));
        const auto slash=path.rfind('/');
        require(!path.empty() && path[0]=='/' && slash>0 && slash+1<path.size() &&
                path.find("/../")==std::string::npos && path.find("/./")==std::string::npos &&
                path.find("//")==std::string::npos && path.find_first_of("*?[")>slash,
                "debug.log_paths requires absolute directories and filename globs");
        paths.push_back(path);
    }
    return paths;
}

json_object* logSources(const LogPaths& paths) {
    std::set<std::string> sources{"kernel"},directories;
    if(journalTool()) sources.insert("journal");
    for(const auto& path:paths) directories.insert(path.substr(0,path.rfind('/')));
    unsigned budget=4096;
    for(const auto& dir:directories) {
        const int parent=openDirectory(dir);
        if(parent<0) continue;
        DIR* directory=fdopendir(parent);
        if(!directory) { close(parent); continue; }
        while(budget && sources.size()<64) {
            const auto entry=readdir(directory);
            if(!entry) break;
            --budget;
            const auto path=dir+"/"+entry->d_name;
            struct stat info{};
            if(allowed(path,paths) && !fstatat(parent,entry->d_name,&info,AT_SYMLINK_NOFOLLOW) &&
               S_ISREG(info.st_mode) && info.st_nlink==1 && !faccessat(parent,entry->d_name,R_OK,0)) sources.insert(path);
        }
        closedir(directory);
    }
    auto rows=json_object_new_array();
    for(const auto& source:sources) json_object_array_add(rows,json_object_new_string(source.c_str()));
    return rows;
}

SystemLog::SystemLog(Resources& resources,const LogPaths& paths,json_object* params)
    :lease_(resources,ResourceKind::Stream) {
    if(!lease_) throw LogFailure(Code::ResourceLimit,"Stream limit reached");
    require(!params || json_object_is_type(params,json_type_object),"Expected log options");
    auto source=params?json_object_object_get(params,"source"):nullptr;
    auto keyword=params?json_object_object_get(params,"keyword"):nullptr;
    source_=source?text(source):"kernel";
    if(keyword) keyword_=text(keyword);
    level_=integer(params,"level",7,0,7);
    tail_=integer(params,"tail_bytes",32768,1,65536);
    if(source_=="kernel") {
        if(restricted()) throw LogFailure(Code::PermissionDenied,"Kernel log restricted by dmesg_restrict=1");
    } else if(source_=="journal") startJournal();
    else {
        if(!allowed(source_,paths)) throw LogFailure(Code::PathOutOfWhitelist,"Log path is outside debug.log_paths");
        openFile();
    }
}
SystemLog::~SystemLog() {
    if(fd_>=0) close(fd_);
    if(child_>0) {
        kill(child_,SIGKILL);
        while(waitpid(child_,nullptr,0)<0 && errno==EINTR) {}
        forgetChild(child_);
    }
}

void SystemLog::startJournal() {
    const char* tool=journalTool();
    if(!tool) throw LogFailure(Code::UnsupportedOperation,"journalctl unavailable");
    int pipefd[2];
    if(pipe2(pipefd,O_CLOEXEC)) throw LogFailure(Code::ResourceLimit,"Cannot allocate journal pipe");
    ChildRegistration guard;
    const auto parent=getpid();
    child_=fork();
    if(child_==0) {
        if(prctl(PR_SET_PDEATHSIG,SIGKILL) || getppid()!=parent) _exit(127);
        const int null=open("/dev/null",O_RDWR);
        if(null<0 || dup2(null,0)<0 || dup2(null,2)<0 || dup2(pipefd[1],1)<0) _exit(127);
        if(null>2) close(null);
        execl(tool,tool,"--no-pager","--quiet","-n","128","-f","-o","json",
              "--output-fields=MESSAGE,PRIORITY,SYSLOG_IDENTIFIER",static_cast<char*>(nullptr));
        _exit(127);
    }
    close(pipefd[1]);
    if(child_<0) {
        close(pipefd[0]);
        throw LogFailure(Code::ResourceLimit,"Unable to start journalctl");
    }
    guard.track(child_);
    fd_=pipefd[0];
    fcntl(fd_,F_SETFL,O_NONBLOCK);
}

void SystemLog::openFile() {
    const auto slash=source_.rfind('/');
    const int parent=openDirectory(source_.substr(0,slash));
    if(parent<0) throw LogFailure(Code::PermissionDenied,"Cannot open log directory");
    const int file=openat(parent,source_.c_str()+slash+1,O_CLOEXEC|O_NONBLOCK|O_RDONLY|O_NOFOLLOW);
    close(parent);
    struct stat info{};
    if(file<0 || fstat(file,&info) || !S_ISREG(info.st_mode) || info.st_nlink!=1) {
        if(file>=0) close(file);
        throw LogFailure(Code::PermissionDenied,"Log source missing, linked or inaccessible");
    }
    if(first_ || device_!=info.st_dev || inode_!=info.st_ino || offset_>std::uint64_t(info.st_size)) {
        device_=info.st_dev;
        inode_=info.st_ino;
        partial_.clear();
        skip_=false;
        offset_=first_ && std::uint64_t(info.st_size)>tail_?info.st_size-tail_:0;
        char previous;
        skip_=offset_ && (pread(file,&previous,1,offset_-1)!=1 || previous!='\n');
    }
    if(fd_>=0) close(fd_);
    fd_=file;
}

std::string SystemLog::readSource() {
    std::array<char,65536> buffer;
    if(source_=="kernel") {
        if(restricted()) throw LogFailure(Code::PermissionDenied,"Kernel log restricted by dmesg_restrict=1");
        const auto n=klogctl(3,buffer.data(),buffer.size());
        if(n<0) throw LogFailure(errno==EPERM || errno==EACCES?Code::PermissionDenied:Code::InvalidState,
                                "Cannot read kernel messages, check dmesg_restrict and permissions");
        const std::string snapshot(buffer.data(),n);
        auto found=last_.empty()?std::string::npos:snapshot.rfind(last_);
        auto from=found==std::string::npos?(snapshot.size()>tail_?snapshot.size()-tail_:0):found+last_.size();
        if(found==std::string::npos) {
            partial_.clear();
            skip_=from ? snapshot[from-1]!='\n' : snapshot.size()==buffer.size();
        }
        last_=snapshot.substr(snapshot.size()>2048?snapshot.size()-2048:0);
        return snapshot.substr(from);
    }
    ssize_t n;
    if(source_=="journal") {
        if(first_) {
            pollfd p{fd_,POLLIN,0};
            poll(&p,1,250);
        }
        n=::read(fd_,buffer.data(),buffer.size());
        if(n<0 && (errno==EAGAIN || errno==EINTR)) return {};
        if(n==0) throw LogFailure(Code::InvalidState,"journalctl exited");
    } else {
        if(!first_) openFile();
        n=pread(fd_,buffer.data(),buffer.size(),offset_);
        if(n>0) offset_+=n;
    }
    if(n<0) throw LogFailure(Code::FileAccessFailed,"Cannot read system log");
    return std::string(buffer.data(),n);
}

void SystemLog::append(std::string& result,const std::string& line) {
    int priority=7;
    std::string message=line;
    if(source_=="journal") {
        Json row(json_tokener_parse(line.c_str()),json_object_put);
        if(!row) return;
        auto body=json_object_object_get(row.get(),"MESSAGE");
        if(!json_object_is_type(body,json_type_string)) return;
        message=json_object_get_string(body);
        auto severity=json_object_object_get(row.get(),"PRIORITY");
        if(severity) priority=json_object_get_int(severity);
    } else if(!line.empty() && line[0]=='<') {
        unsigned value=0,i=1;
        while(i<line.size() && i<=3 && line[i]>='0' && line[i]<='9') value=value*10+(line[i++]-'0');
        if(i>1 && i<line.size() && line[i]=='>') priority=value&7;
    }
    if(priority>level_) return;
    for(auto& ch:message) if(static_cast<unsigned char>(ch)<32 && ch!='\t') ch=' ';
    const auto safe=redact(message);
    if(safe.find(keyword_)==std::string::npos) return;
    result+=safe;
    result+='\n';
}

std::string SystemLog::read(bool follow) {
    next=Clock::now()+std::chrono::milliseconds(500);
    const auto bytes=readSource();
    std::string result;
    for(auto ch:bytes) {
        if(ch=='\n') {
            if(!skip_) append(result,partial_);
            partial_.clear();
            skip_=false;
        } else if(partial_.size()>=65536) skip_=true;
        else if(!skip_) partial_+=ch;
    }
    if(!follow && !partial_.empty() && !skip_) append(result,partial_);
    if(first_ && result.size()>tail_) result.erase(0,result.size()-tail_);
    first_=false;
    return result;
}
