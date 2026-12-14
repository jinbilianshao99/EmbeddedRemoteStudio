#include "config.hpp"
#include "config_paths.hpp"
#include "state_file.hpp"
#include "vendor_backend.hpp"
#include "resources.hpp"
#include <json-c/json.h>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <array>
#include <cstring>
#include <stdexcept>

namespace {
json_object* member(json_object* value,const char* key) {
    return value?json_object_object_get(value,key):nullptr;
}

std::string string(json_object* obj,const char* key,const char* fallback="") {
    auto value=member(obj,key);
    if(!value) return fallback;
    if(!json_object_is_type(value,json_type_string))
        throw std::runtime_error(std::string(key)+" must be a string");
    std::string text(json_object_get_string(value),json_object_get_string_len(value));
    if(text.find('\0')!=std::string::npos)
        throw std::runtime_error(std::string(key)+" contains an invalid byte");
    return text;
}

int number(json_object* obj,const char* key,int fallback,int minimum,int maximum) {
    auto value=member(obj,key);
    if(!value) return fallback;
    if(!json_object_is_type(value,json_type_int) ||
       json_object_get_int64(value)<minimum || json_object_get_int64(value)>maximum)
        throw std::runtime_error(std::string(key)+" is outside its supported range");
    return json_object_get_int(value);
}

bool boolean(json_object* obj,const char* key,bool fallback) {
    auto value=member(obj,key);
    if(!value) return fallback;
    if(!json_object_is_type(value,json_type_boolean)) throw std::runtime_error(std::string(key)+" must be a boolean");
    return json_object_get_boolean(value);
}

json_object* section(json_object* root,const char* name,bool required=false) {
    auto value=member(root,name);
    if((required || value) && !json_object_is_type(value,json_type_object))
        throw std::runtime_error(std::string(name)+" configuration must be an object");
    return value;
}

std::string interfaceAddress(const std::string& name) {
    ifaddrs* addresses=nullptr;
    if(getifaddrs(&addresses)!=0) throw std::runtime_error("Cannot resolve bind_interface");
    std::unique_ptr<ifaddrs,decltype(&freeifaddrs)> list(addresses,freeifaddrs);
    for(auto item=addresses;item;item=item->ifa_next) {
        if(name!=item->ifa_name || !item->ifa_addr || item->ifa_addr->sa_family!=AF_INET) continue;
        const auto address=reinterpret_cast<sockaddr_in*>(item->ifa_addr);
        char ip[INET_ADDRSTRLEN];
        if(inet_ntop(AF_INET,&address->sin_addr,ip,sizeof(ip))) return ip;
    }
    throw std::runtime_error("bind_interface has no IPv4 address");
}

std::string readToken(const std::string& path) {
    const int fd=open(path.c_str(),O_RDONLY|O_CLOEXEC|O_NONBLOCK|O_NOFOLLOW);
    if(fd<0) throw std::runtime_error("Cannot open credential_file");
    struct stat info{};
    std::array<char,258> buffer{};
    const auto count=fstat(fd,&info)==0 && S_ISREG(info.st_mode)?read(fd,buffer.data(),buffer.size()):-1;
    close(fd);
    if(count<32 || count>=static_cast<ssize_t>(buffer.size()))
        throw std::runtime_error("Credential must contain 32-256 bytes");
    std::string token(buffer.data(),count);
    if(!token.empty() && token.back()=='\n') token.pop_back();
    if(!token.empty() && token.back()=='\r') token.pop_back();
    if(token.size()<32 || token.size()>256 || token.find_first_of("\r\n")!=std::string::npos ||
       token.find('\0')!=std::string::npos)
        throw std::runtime_error("Credential must contain 32-256 bytes on one line");
    return token;
}

void checkStateParent(const std::string& path) {
    const auto slash=path.rfind('/');
    const auto parent=slash==std::string::npos?".":path.substr(0,slash+1);
    if(access(parent.c_str(),W_OK|X_OK)!=0)
        throw std::runtime_error("State directory is absent or unwritable");
}
}

AgentConfig readAgentConfig(const char* path) {
    std::unique_ptr<json_object,decltype(&json_object_put)> doc(readConfiguration(path),json_object_put);
    if(!doc || !json_object_is_type(doc.get(),json_type_object)) throw std::runtime_error("Invalid Agent configuration");
    auto network=section(doc.get(),"network",true);
    auto auth=section(doc.get(),"authentication",true);
    auto configTls=section(doc.get(),"tls");
    auto resources=section(doc.get(),"resource");
    json_object* fileSection=nullptr;
    if(json_object_object_get_ex(doc.get(),"file_service",&fileSection) && !fileSection)
        throw std::runtime_error("file_service configuration must be an object");
    auto files=section(doc.get(),"file_service");
    auto state=section(doc.get(),"state");
    auto changes=section(doc.get(),"network_manager");
    auto audit=section(doc.get(),"audit");
    auto debug=section(doc.get(),"debug");
    auto programs=section(doc.get(),"process_manager");
    auto pty=section(doc.get(),"pty");
    auto discovery=section(doc.get(),"discovery");
    auto device=section(doc.get(),"agent");
    AgentConfig config;
    json_object* monitor=nullptr;
    if(json_object_object_get_ex(doc.get(),"monitor",&monitor) && !json_object_is_type(monitor,json_type_object))
        throw std::runtime_error("monitor configuration must be an object");
    config.monitor.enabled=boolean(monitor,"enabled",true);
    config.monitor.temperature=boolean(monitor,"enable_temperature",true);
    config.monitor.minInterval=number(monitor,"min_interval_ms",1000,1000,30000);
    config.monitor.maxProcesses=number(monitor,"max_processes",500,1,500);
    json_object* commandSection=nullptr;
    if(json_object_object_get_ex(doc.get(),"command",&commandSection) && !commandSection)
        throw std::runtime_error("command configuration must be an object");
    auto command=section(doc.get(),"command");
    config.commands=readCommandTemplates(command);
    for(auto key:{"allow_shell","default_timeout_ms","max_output_size","shell_path"}) {
        json_object* value=nullptr;
        if(command && json_object_object_get_ex(command,key,&value) && !value)
            throw std::runtime_error(std::string("command.")+key+" must not be null");
    }
    config.shell.enabled=boolean(command,"allow_shell",true);
    config.shell.timeoutMs=number(command,"default_timeout_ms",60000,1000,3600000);
    config.shell.executable=string(command,"shell_path","/bin/sh");
    if(config.shell.enabled || member(command,"shell_path")) {
        struct stat shell{};
        const auto& path=config.shell.executable;
        if(path.empty() || path.front()!='/' || stat(path.c_str(),&shell) ||
           !S_ISREG(shell.st_mode) || access(path.c_str(),X_OK))
            throw std::runtime_error("command.shell_path must be an executable absolute file");
    }
    config.extensions.reset(new Extensions(section(doc.get(),"extensions")));
    config.deviceId=string(device,"device_id","device-agent");
    if(config.deviceId.empty() || config.deviceId.size()>128)
        throw std::runtime_error("Invalid Agent device ID");
    if(boolean(discovery,"enabled",false))
        config.discoveryPort=number(discovery,"port",19002,1,65535);
    const auto interface=string(network,"bind_interface");
    const auto configured=string(network,"bind_address");
    if(!configured.empty() && !validBindAddress(configured))
        throw std::runtime_error("bind_address must be a specific IPv4 unicast address");
    config.address=interface.empty()?configured:interfaceAddress(interface);
    if(!validBindAddress(config.address))
        throw std::runtime_error("Configure bind_interface or a specific IPv4 bind_address");
    const auto mode=string(network,"mode","dual");
    if(mode!="dual" && mode!="single") throw std::runtime_error("network.mode must be dual or single");
    config.single=mode=="single";
    config.controlPort=number(network,"control_port",19000,1,65535);
    config.vendorScript=string(network,"vendor_backend_script");
    const auto adapter=string(changes,"vendor_backend_script");
    if(!adapter.empty() && !config.vendorScript.empty() && adapter!=config.vendorScript)
        throw std::runtime_error("Conflicting vendor_backend_script settings");
    if(!adapter.empty()) config.vendorScript=adapter;
    validateVendorScript(config.vendorScript);
    config.networkManager=string(network,"managed_backend");
    const auto configuredManager=string(changes,"managed_backend");
    if(!configuredManager.empty() && !config.networkManager.empty() && configuredManager!=config.networkManager)
        throw std::runtime_error("Conflicting managed_backend settings");
    if(!configuredManager.empty()) config.networkManager=configuredManager;
    const auto& manager=config.networkManager;
    if(!manager.empty() && (config.vendorScript.empty() || (manager!="NetworkManager" &&
        manager!="systemd-networkd" && manager!="ifupdown" && manager!="ConnMan")))
        throw std::runtime_error("managed_backend requires a supported manager and vendor_backend_script");
    config.dataPort=number(network,"data_port",19001,1,65535);
    if(config.controlPort==config.dataPort) throw std::runtime_error("Control and data ports must differ");
    config.requireNetworkPreflight=boolean(changes,"require_preflight",false);
    config.networkWindow=NetworkWindow::fromMilliseconds(
        number(changes,"rollback_timeout_min_ms",30000,30000,300000),
        number(changes,"rollback_timeout_max_ms",300000,30000,300000),
        number(changes,"rollback_timeout_ms",90000,30000,300000));
    config.backlog=number(network,"connect_backlog",8,1,128);
    config.maxConnections=number(resources,"max_connections",4,2,64);
    config.resources=readResourceLimits(doc.get());
    if(member(command,"max_output_size")) {
        const auto bytes=number(command,"max_output_size",1048576,4096,64*1024*1024);
        if(std::size_t(bytes)<config.resources.maxTaskOutput) config.resources.maxTaskOutput=bytes;
    }
    if(!boolean(auth,"enabled",true) || string(auth,"mode","token")!="token")
        throw std::runtime_error("This build requires token authentication");
    config.token=readToken(string(auth,"credential_file"));
    for(auto key:{"enabled","stream_window_bytes"}) {
        json_object* value=nullptr;
        if(files && json_object_object_get_ex(files,key,&value) && !value)
            throw std::runtime_error(std::string("file_service.")+key+" must not be null");
    }
    config.resources.fileService=boolean(files,"enabled",true);
    config.resources.fileWindowBytes=number(files,"stream_window_bytes",1048576,65536,1048576);
    const auto symlinks=string(files,"symlink_policy","follow");
    if(symlinks!="follow" && symlinks!="reject")
        throw std::runtime_error("file_service.symlink_policy must be follow or reject");
    config.followEditLinks=symlinks=="follow";
    config.fileRoots=policyPaths(files,"root_whitelist",true);
    config.deniedPaths=policyPaths(files,"deny_paths",false);
    config.backupKeepPerFile=number(files,"backup_keep_per_file",5,1,50);
    config.backupBeforeSave=boolean(files,"backup_before_save",true);
    json_object* quota=nullptr;
    if(files && json_object_object_get_ex(files,"backup_max_total_bytes",&quota)) {
        if(!json_object_is_type(quota,json_type_int) || json_object_get_int64(quota)<1024*1024 ||
           json_object_get_uint64(quota)>4ULL*1024*1024*1024)
            throw std::runtime_error("file_service.backup_max_total_bytes must be 1 MiB to 4 GiB");
        config.backupMaxTotalBytes=json_object_get_uint64(quota);
    }
    if(auto devices=files?json_object_object_get(files,"block_devices"):nullptr) {
        if(!json_object_is_type(devices,json_type_array) || json_object_array_length(devices)>16)
            throw std::runtime_error("file_service.block_devices expects at most 16 device paths");
        for(std::size_t i=0;i<json_object_array_length(devices);++i) {
            auto item=json_object_array_get_idx(devices,i);
            const std::string path=json_object_is_type(item,json_type_string)?json_object_get_string(item):"";
            if(path.size()<=5 || path.size()>255 || path.compare(0,5,"/dev/") || path[5]=='.' ||
               path.size()!=std::size_t(json_object_get_string_len(item)) ||
               path.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-",5)!=std::string::npos)
                throw std::runtime_error("Expected direct /dev/ node in file_service.block_devices");
            config.blockDevices.push_back(path);
        }
    }
    if(config.resources.fileService) config.checkpointDirectory=string(files,"checkpoint_directory");
    config.authStateFile=string(auth,"failure_state_file",".auth-failures.json");
    if(config.authStateFile.empty() || config.authStateFile.back()=='/')
        throw std::runtime_error("Authentication state must specify a file");
    checkStateParent(config.authStateFile);
    config.tasksStateFile=string(state,"tasks_file",".tasks.json");
    if(config.tasksStateFile.empty() || config.tasksStateFile.back()=='/')
        throw std::runtime_error("Task state must specify a file");
    checkStateParent(config.tasksStateFile);
    if(boolean(changes,"enable_transactions",boolean(changes,"enable_mtu_transactions",false))) {
        if(!boolean(changes,"enabled",true) || !boolean(changes,"enable_auto_rollback",true) ||
           !boolean(changes,"rollback_on_agent_death",true))
            throw std::runtime_error("Network transactions require enabled network manager and automatic rollback");
        config.networkJournal=string(changes,"journal",".network-journal.json");
        if(config.networkJournal.empty() || config.networkJournal.back()=='/')
            throw std::runtime_error("Network journal must specify a file");
        checkStateParent(config.networkJournal);
        config.resolverPath=string(changes,"resolver_path");
        if(!config.resolverPath.empty() && config.resolverPath.front()!='/')
            throw std::runtime_error("DNS resolver path must be absolute");
    }
    if(!config.checkpointDirectory.empty()) {
        checkStateParent(config.checkpointDirectory);
        struct stat info{};
        if(lstat(config.checkpointDirectory.c_str(),&info)==0 &&
           (!S_ISDIR(info.st_mode) || info.st_uid!=geteuid() || (info.st_mode&077)!=0 ||
            access(config.checkpointDirectory.c_str(),W_OK|X_OK)!=0))
            throw std::runtime_error("Upload checkpoint directory must be private and writable");
    }
    if(boolean(audit,"enabled",true)) {
        config.auditLog=string(audit,"path","audit.log");
        if(config.auditLog.empty() || config.auditLog.back()=='/')
            throw std::runtime_error("Audit log must specify a file");
        checkStateParent(config.auditLog);
        config.auditMaximum=number(audit,"max_size",4*1024*1024,4096,100*1024*1024);
    }
    if(boolean(pty,"enabled",false)) {
        auto& terminal=config.terminal;
        terminal.shell=string(pty,"default_shell",string(pty,"shell","/bin/sh").c_str());
        terminal.term=string(pty,"term","xterm-256color");
        if(terminal.term!="xterm-256color" && terminal.term!="vt100" && terminal.term!="xterm")
            throw std::runtime_error("Unsupported PTY terminal type");
        terminal.survive=boolean(pty,"survive_disconnect",true);
        terminal.ttl=std::chrono::milliseconds(number(pty,"reattach_ttl_ms",1800000,1,86400000));
        terminal.backlog=number(pty,"scrollback_bytes",262144,4096,4194304);
        const auto cap=number(pty,"max_sessions",config.resources.maxPtySessions,1,32);
        if(unsigned(cap)<config.resources.maxPtySessions) config.resources.maxPtySessions=cap;
        if(terminal.shell.empty() || terminal.shell.front()!='/' ||
           access(terminal.shell.c_str(),X_OK)!=0)
            throw std::runtime_error("Configured PTY shell is not an executable absolute path");
    }
    config.programs=readProfiles(programs);
    if(!config.programs.empty()) {
        config.cgroupRoot=string(programs,"cgroup_root");
        if(!config.cgroupRoot.empty() && config.cgroupRoot.front()!='/')
            throw std::runtime_error("Program cgroup root must be absolute");
        config.programJournal=string(programs,"journal",".programs.json");
        if(config.programJournal.empty() || config.programJournal.back()=='/')
            throw std::runtime_error("Program journal must specify a file");
        checkStateParent(config.programJournal);
    }
    config.cores=parseCoreSettings(debug);
    config.logs=parseLogPaths(debug);
    if(!boolean(configTls,"enabled",true)) throw std::runtime_error("This build requires TLS");
    const auto minimum=string(configTls,"min_version","1.2");
    if(minimum!="1.2" && minimum!="1.3") throw std::runtime_error("Minimum TLS version must be 1.2 or 1.3");
    auto certificate=configTls?string(configTls,"certificate"):string(network,"certificate");
    auto key=configTls?string(configTls,"private_key"):string(network,"private_key");
    config.tls.reset(SSL_CTX_new(TLS_server_method()));
    if(!config.tls || !SSL_CTX_set_min_proto_version(config.tls.get(),minimum=="1.3"?TLS1_3_VERSION:TLS1_2_VERSION) ||
       SSL_CTX_use_certificate_chain_file(config.tls.get(),certificate.c_str())!=1 ||
       SSL_CTX_use_PrivateKey_file(config.tls.get(),key.c_str(),SSL_FILETYPE_PEM)!=1 ||
       SSL_CTX_check_private_key(config.tls.get())!=1) throw std::runtime_error("Invalid or mismatched TLS certificate and private key");
    return config;
}
