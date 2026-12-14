#include "vendor_backend.hpp"
#include "children.hpp"
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <memory>
#include <stdexcept>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <signal.h>
#include <unistd.h>
#include <poll.h>
#include <cerrno>

namespace {
void require(bool ok,const char* description) {
    if(!ok) throw std::runtime_error(description);
}
struct File {
    int fd;
    explicit File(int value):fd(value) {}
    ~File() {if(fd>=0) close(fd);}
};
int openVendor(const std::string& path) {
    require(!path.empty() && path.front()=='/' && path.size()<=4096,"Expected absolute vendor_backend_script");
    const auto fd=open(path.c_str(),O_NOFOLLOW|O_RDONLY|O_CLOEXEC|O_NONBLOCK);
    struct stat st{};
    if(fd<0 || fstat(fd,&st) || !S_ISREG(st.st_mode) || (st.st_uid!=0 && st.st_uid!=geteuid()) ||
       st.st_mode&0022 || !(st.st_mode&0111)) {
        if(fd>=0) close(fd);
        throw std::runtime_error("Vendor network backend must be an administrator-owned executable");
    }
    return fd;
}
struct Child {
    pid_t pid=-1;
    bool reaped=false;
    ~Child() {
        if(pid<=0) return;
        if(!reaped) {
            kill(-pid,SIGKILL);
            kill(pid,SIGKILL);
            while(waitpid(pid,nullptr,0)<0 && errno==EINTR) {}
        }
        forgetChild(pid);
    }
};
}
void validateVendorScript(const std::string& path) {
    if(!path.empty()) { File executable(openVendor(path)); }
}

void invokeVendor(const std::string& script,const char* operation,json_object* record) {
    File executable(openVendor(script));
    // Never derive the executable or an argument from a remote request.
    const std::string body=json_object_to_json_string_ext(record,JSON_C_TO_STRING_PLAIN);
    auto release=[](FILE* file){fclose(file);};
    std::unique_ptr<FILE,decltype(release)> input(tmpfile(),release);
    require(input && !fcntl(fileno(input.get()),F_SETFD,FD_CLOEXEC) &&
        fwrite(body.data(),1,body.size(),input.get())==body.size() && !fseek(input.get(),0,SEEK_SET),
        "Cannot stage backend request");
    int pipes[2];
    require(pipe2(pipes,O_CLOEXEC)==0,"Cannot open vendor response pipe");
    File readEnd(pipes[0]),writeEnd(pipes[1]);
    require(fcntl(readEnd.fd,F_SETFL,O_NONBLOCK)==0,"Cannot initialize vendor response");
    char path[]="PATH=/usr/sbin:/usr/bin:/sbin:/bin",locale[]="LC_ALL=C";
    char* env[]{path,locale,nullptr};
    char* argv[]{const_cast<char*>(script.c_str()),const_cast<char*>(operation),nullptr};
    const auto parent=getpid();
    const auto inputFd=fileno(input.get());
    Child child;
    {
        ChildRegistration registration;
        child.pid=fork();
        if(!child.pid) {
            if(prctl(PR_SET_PDEATHSIG,SIGKILL) || getppid()!=parent || setpgid(0,0) ||
               dup2(inputFd,0)<0 || dup2(writeEnd.fd,1)<0 || fcntl(executable.fd,F_SETFD,0)) _exit(126);
            const auto devnull=open("/dev/null",O_WRONLY|O_CLOEXEC);
            if(devnull<0 || dup2(devnull,2)<0) _exit(126);
            fexecve(executable.fd,argv,env);
            _exit(127);
        }
        require(child.pid>0,"Cannot start vendor network backend");
        registration.track(child.pid);
    }
    close(writeEnd.fd);
    writeEnd.fd=-1;
    std::string response;
    using Clock=std::chrono::steady_clock;
    const bool managed=std::strcmp(operation,"snapshot") && json_object_object_get(record,"native_config");
    const auto deadline=Clock::now()+std::chrono::seconds(managed?18:4);
    bool eof=false;
    int status=0;
    while(!eof || !child.reaped) {
        require(Clock::now()<deadline,"Vendor network backend timed out");
        if(!eof) {
            char buffer[4096];
            const auto n=read(readEnd.fd,buffer,sizeof(buffer));
            if(n>0) {
                response.append(buffer,n);
                require(response.size()<=65536,"Vendor response too large");
                continue;
            }
            if(!n) eof=true;
            else require(errno==EINTR || errno==EAGAIN,"Vendor response read failed");
        }
        if(!child.reaped) {
            const auto done=waitpid(child.pid,&status,WNOHANG);
            require(done>=0 || errno==EINTR,"Cannot collect vendor backend");
            child.reaped=done==child.pid;
        }
        if(!child.reaped || !eof) {
            pollfd pending{eof?-1:readEnd.fd,POLLIN,0};
            poll(&pending,1,20);
        }
    }
    require(WIFEXITED(status) && !WEXITSTATUS(status),"Vendor network backend failed");
    using Json=std::unique_ptr<json_object,decltype(&json_object_put)>;
    std::unique_ptr<json_tokener,decltype(&json_tokener_free)> parser(json_tokener_new(),json_tokener_free);
    require(bool(parser),"Cannot allocate vendor parser");
    json_tokener_set_flags(parser.get(),JSON_TOKENER_STRICT|JSON_TOKENER_VALIDATE_UTF8);
    Json result(json_tokener_parse_ex(parser.get(),response.c_str(),response.size()),json_object_put);
    require(result && json_tokener_get_error(parser.get())==json_tokener_success &&
            json_tokener_get_parse_end(parser.get())==response.size() &&
            json_object_is_type(result.get(),json_type_object),"Invalid vendor response");
    auto ok=json_object_object_get(result.get(),"ok");
    require(json_object_is_type(ok,json_type_boolean) && json_object_get_boolean(ok),"Vendor backend rejected request");
    if(!strcmp(operation,"snapshot")) {
        auto snapshot=json_object_object_get(result.get(),"snapshot");
        require(json_object_is_type(snapshot,json_type_object),"Missing vendor snapshot");
        json_object_object_add(record,"native_config",json_object_get(snapshot));
        auto oldServers=json_object_object_get(result.get(),"old_servers");
        if(oldServers && json_object_is_type(oldServers,json_type_array)) {
            require(json_object_array_length(oldServers)<=16,"Unexpected native DNS server count");
            json_object_object_add(record,"old_servers",json_object_get(oldServers));
        }
    } else {
        auto verified=json_object_object_get(result.get(),"verified");
        require(json_object_is_type(verified,json_type_boolean) && json_object_get_boolean(verified),
                "Vendor settings not verified");
    }
}
