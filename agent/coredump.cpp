#include "coredump.hpp"
#include "confirmation.hpp"
#include "../common/protocol.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
using Json=std::unique_ptr<json_object,decltype(&json_object_put)>;

const std::size_t maximumEntries=10000;      // 单次遍历目录项上限（防炸）
// Base64 expands by 4/3. Reserve room for an escaped path and the JSON envelope.
const std::size_t maximumChunk=(studio::maxControl-32*1024)/4*3;
const std::size_t maximumPath=4096;
const std::size_t maximumPaths=32;
const unsigned maximumDepth=1;               // /var/lib/systemd/coredump/<machine-id>/
const std::int64_t maximumAgeDays=3650;

void require(bool condition,const char* error) { if(!condition) throw std::runtime_error(error); }

void reject(const char* name,const char* why) {
    throw std::runtime_error(std::string("Core dump parameter '")+name+"' "+why);
}

struct Fd {
    int fd;
    explicit Fd(int descriptor) : fd(descriptor) {}
    Fd(Fd&& other) noexcept : fd(other.fd) { other.fd=-1; }
    Fd(const Fd&)=delete;
    Fd& operator=(const Fd&)=delete;
    ~Fd() { if(fd>=0) close(fd); }
};

std::int64_t integerParam(json_object* params,const char* name,std::int64_t fallback,
                          std::int64_t minimum,std::int64_t maximum) {
    auto value=params?json_object_object_get(params,name):nullptr;
    if(!value || json_object_is_type(value,json_type_null)) return fallback;
    if(!json_object_is_type(value,json_type_int)) reject(name,"must be an integer");
    const auto number=json_object_get_int64(value);
    if(number<minimum || number>maximum) reject(name,"is out of range");
    return number;
}

std::string stringParam(json_object* params,const char* name) {
    auto value=params?json_object_object_get(params,name):nullptr;
    if(!value || json_object_is_type(value,json_type_null)) return std::string();
    if(!json_object_is_type(value,json_type_string)) reject(name,"must be a string");
    return std::string(json_object_get_string(value),json_object_get_string_len(value));
}

// /proc 下的伪文件 st_size 恒为 0，必须读到 EOF 而不是按大小分配。
bool readSmallFile(const char* path,std::string& output,std::size_t maximum) {
    Fd file{open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK)};
    if(file.fd<0) return false;
    char buffer[256];
    for(;;) {
        const auto got=read(file.fd,buffer,sizeof(buffer));
        if(got<0 && errno==EINTR) continue;
        if(got<0) return false;
        if(got==0) break;
        output.append(buffer,static_cast<std::size_t>(got));
        if(output.size()>=maximum) break;
    }
    if(output.size()>maximum) output.resize(maximum);
    return true;
}

std::string trimmed(std::string value) {
    while(!value.empty() && (value[value.size()-1]=='\n' || value[value.size()-1]=='\r' ||
                             value[value.size()-1]==' ' || value[value.size()-1]=='\t'))
        value.erase(value.size()-1);
    return value;
}

// "|/usr/lib/systemd/systemd-coredump %P %u" -> "systemd-coredump"
std::string pipeOwner(const std::string& pattern) {
    std::size_t cursor=1;
    while(cursor<pattern.size()) {
        while(cursor<pattern.size() && (pattern[cursor]==' ' || pattern[cursor]=='\t')) ++cursor;
        if(cursor>=pattern.size()) break;
        const auto start=cursor;
        while(cursor<pattern.size() && pattern[cursor]!=' ' && pattern[cursor]!='\t') ++cursor;
        const std::string token=pattern.substr(start,cursor-start);
        if(token.empty() || token[0]=='-') continue;
        const auto slash=token.rfind('/');
        return slash==std::string::npos?token:token.substr(slash+1);
    }
    return std::string();
}

bool matchesCoreName(const std::string& name) {
    const std::string core="core",suffixCore=".core";
    if(name==core) return true;
    if(name.size()>core.size() && name.compare(0,core.size(),core)==0 && name[core.size()]=='.') return true;
    if(name.size()>suffixCore.size() &&
       name.compare(name.size()-suffixCore.size(),suffixCore.size(),suffixCore)==0) return true;

    for(auto position=name.find(suffixCore);position!=std::string::npos;position=name.find(suffixCore,position+1))
        if(position+suffixCore.size()<name.size() && name[position+suffixCore.size()]=='.') return true;
    return false;
}

std::vector<std::string> pathList(json_object* value,const std::vector<std::string>& defaults) {
    if(!value) return defaults;
    if(!json_object_is_type(value,json_type_array)) reject("paths","must be an array of strings");
    std::vector<std::string> paths;
    const auto count=json_object_array_length(value);
    if(!count) reject("paths","cannot be empty");
    if(count>maximumPaths) reject("paths","lists too many directories");
    for(std::size_t i=0;i<count;++i) {
        auto entry=json_object_array_get_idx(value,i);
        if(!json_object_is_type(entry,json_type_string)) reject("paths","must be an array of strings");
        std::string path(json_object_get_string(entry),json_object_get_string_len(entry));
        if(path.empty() || path[0]!='/') reject("paths","must be absolute");
        if(path.find('\0')!=std::string::npos) reject("paths","contains a NUL byte");
        if(path.size()>maximumPath) reject("paths","contains an oversized path");
        while(path.size()>1 && path.back()=='/') path.pop_back();
        if(std::find(paths.begin(),paths.end(),path)==paths.end()) paths.push_back(path);
    }
    return paths;
}

struct Record {
    std::string path,name;
    std::uint64_t size;
    std::int64_t mtime;
};

bool newer(const Record& left,const Record& right) {
    if(left.mtime!=right.mtime) return left.mtime>right.mtime;
    return left.path<right.path;
}

struct Scan {
    std::vector<Record> records;
    std::vector<std::string> searched;
    std::size_t visited=0;
    bool truncated=false;
    std::int64_t minBytes=0,maxBytes=0;
};

void scanDirectory(const std::string& directory,unsigned depth,std::int64_t oldest,
                   std::size_t limit,Scan& scan) {
    Fd handle{open(directory.c_str(),O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_DIRECTORY|O_NONBLOCK)};
    if(handle.fd<0) {
        if(depth==maximumDepth) scan.searched.push_back(directory+" ("+std::strerror(errno)+")");
        return;
    }
    DIR* stream=fdopendir(handle.fd);
    if(!stream) {
        if(depth==maximumDepth) scan.searched.push_back(directory+" ("+std::strerror(errno)+")");
        return;
    }
    handle.fd=-1;  // 所有权移交给 stream
    if(depth==maximumDepth) scan.searched.push_back(directory);
    while(struct dirent* item=readdir(stream)) {
        if(scan.visited>=maximumEntries) { scan.truncated=true; break; }
        ++scan.visited;
        const std::string name(item->d_name);
        if(name=="." || name=="..") continue;
        struct stat info{};
        // AT_SYMLINK_NOFOLLOW：符号链接既不会被列成 core，也不会被当成目录递归进去。
        if(fstatat(dirfd(stream),name.c_str(),&info,AT_SYMLINK_NOFOLLOW)!=0) continue;
        if(S_ISDIR(info.st_mode)) {
            if(depth) scanDirectory(directory+"/"+name,depth-1,oldest,limit,scan);
            continue;
        }
        if(!S_ISREG(info.st_mode) || info.st_size<scan.minBytes || info.st_size>scan.maxBytes) continue;
        if(!matchesCoreName(name)) continue;
        if(oldest>0 && static_cast<std::int64_t>(info.st_mtim.tv_sec)<oldest) continue;
        Record record;
        record.path=directory+(directory.back()=='/'?"":"/")+name;
        if(record.path.size()>maximumPath) continue;
        record.name=name;
        record.size=info.st_size>0?static_cast<std::uint64_t>(info.st_size):0;
        record.mtime=static_cast<std::int64_t>(info.st_mtim.tv_sec)*1000+info.st_mtim.tv_nsec/1000000;
        if(scan.records.size()==limit) {
            scan.truncated=true;
            if(!newer(record,scan.records.front())) continue;
            std::pop_heap(scan.records.begin(),scan.records.end(),newer);
            scan.records.pop_back();
        }
        scan.records.push_back(std::move(record));
        std::push_heap(scan.records.begin(),scan.records.end(),newer);
    }
    closedir(stream);
}

std::string base64(const unsigned char* data,std::size_t size) {
    static const char table[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string encoded;
    encoded.reserve((size+2)/3*4);
    for(std::size_t i=0;i<size;i+=3) {
        const std::uint32_t value=(std::uint32_t(data[i])<<16)|
            (i+1<size?std::uint32_t(data[i+1])<<8:0u)|(i+2<size?std::uint32_t(data[i+2]):0u);
        encoded+=table[(value>>18)&63];
        encoded+=table[(value>>12)&63];
        encoded+=i+1<size?table[(value>>6)&63]:'=';
        encoded+=i+2<size?table[value&63]:'=';
    }
    return encoded;
}
}

CoreSettings parseCoreSettings(json_object* debug) {
    CoreSettings settings;
    auto enabled=debug?json_object_object_get(debug,"enabled"):nullptr;
    if(enabled) {
        require(json_object_is_type(enabled,json_type_boolean),"debug.enabled must be boolean");
        settings.enabled=json_object_get_boolean(enabled);
    }
    // Legacy configurations permitted 500. Keep them bootable, but never
    // widen the 100-row wire limit from §9.9.2.
    settings.listLimit=static_cast<int>(std::min<std::int64_t>(CoreSettings::maximumList,
        integerParam(debug,"core_list_limit",CoreSettings::maximumList,1,500)));
    settings.downloadLimit=integerParam(debug,"max_core_download_bytes",2147483648LL,1,1099511627776LL);
    auto paths=debug?json_object_object_get(debug,"core_search_paths"):nullptr;
    auto legacy=stringParam(debug,"core_directory");
    if(paths) settings.paths=pathList(paths,{});
    else if(!legacy.empty()) {
        require(legacy.front()=='/' && legacy.size()<=maximumPath && legacy.find('\0')==std::string::npos,
                "Invalid core directory");
        while(legacy.size()>1 && legacy.back()=='/') legacy.pop_back();
        settings.paths.push_back(legacy);
    } else {
        settings.paths={"/var/lib/systemd/coredump","/var/crash","/core"};
        char cwd[maximumPath];
        if(getcwd(cwd,sizeof(cwd)) && std::find(settings.paths.begin(),settings.paths.end(),cwd)==settings.paths.end())
            settings.paths.push_back(cwd);
    }
    return settings;
}

namespace {
int pinCore(const std::string& path,const CoreSettings& settings,Fd* containingDirectory) {
    require(settings.enabled && !path.empty() && path.front()=='/' && path.size()<=maximumPath &&
            path.find('\0')==std::string::npos,"Invalid core path");
    const auto slash=path.rfind('/');
    const auto name=path.substr(slash+1);
    require(matchesCoreName(name),"Invalid core filename");
    for(const auto& root:settings.paths) {
        const auto prefix=root=="/"?root:root+"/";
        if(path.compare(0,prefix.size(),prefix)!=0) continue;
        Fd parent{open(root.c_str(),O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC|O_PATH)};
        if(parent.fd<0) continue;
        int directory=parent.fd;
        Fd child{-1};
        if(slash+1!=prefix.size()) {
            const auto sub=path.substr(prefix.size(),slash-prefix.size());
            if(sub.empty() || sub=="." || sub==".." || sub.find('/')!=std::string::npos) continue;
            directory=child.fd=openat(parent.fd,sub.c_str(),O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC|O_PATH);
            if(directory<0) continue;
        }
        Fd file{openat(directory,name.c_str(),O_PATH|O_NOFOLLOW|O_CLOEXEC)};
        struct stat info{};
        require(file.fd>=0 && fstat(file.fd,&info)==0 && S_ISREG(info.st_mode),"Invalid core file");
        if(containingDirectory) {
            containingDirectory->fd=openat(directory,".",O_DIRECTORY|O_RDONLY|O_CLOEXEC);
            require(containingDirectory->fd>=0,"Cannot pin core directory");
        } else require(info.st_size>=0 && std::uint64_t(info.st_size)<=settings.downloadLimit,"Core exceeds download limit");
        const auto fd=file.fd;
        file.fd=-1;
        return fd;
    }
    throw std::runtime_error("Core is outside configured paths");
}

}

int openCoreDump(const std::string& path,const CoreSettings& settings) {
    return pinCore(path,settings,nullptr);
}

std::string deleteCoreDump(const std::string& path,const CoreSettings& settings,
                           Confirmation& confirmation,const std::string& token) {
    Fd directory{-1};
    Fd file{pinCore(path,settings,&directory)};
    struct stat info{};
    require(fstat(file.fd,&info)==0,"Cannot identify core");
    const auto identity="CORE_DELETE/"+std::to_string(info.st_dev)+"/"+std::to_string(info.st_ino)+
        "/"+std::to_string(info.st_ctim.tv_sec)+"/"+std::to_string(info.st_ctim.tv_nsec)+path;
    if(token.empty()) return confirmation.issue(identity);
    require(confirmation.consume(token,identity),"Invalid or expired core confirmation");
    const auto name=path.substr(path.rfind('/')+1);
    struct stat current{};
    require(fstatat(directory.fd,name.c_str(),&current,AT_SYMLINK_NOFOLLOW)==0 &&
            current.st_dev==info.st_dev && current.st_ino==info.st_ino,"Core changed during confirmation");
    require(unlinkat(directory.fd,name.c_str(),0)==0,"Cannot delete core");
    require(fsync(directory.fd)==0,"Core removed but directory sync failed");
    return {};
}

json_object* corePatternInfo(const std::string& rawPattern) {
    const auto pattern=trimmed(rawPattern.substr(0,256));
    const bool pipe=!pattern.empty() && pattern[0]=='|';
    const std::string owner=pipe?pipeOwner(pattern):std::string();

    Json result(json_object_new_object(),json_object_put);
    json_object_object_add(result.get(),"core_pattern",json_object_new_string(pattern.c_str()));
    json_object_object_add(result.get(),"core_mode",json_object_new_string(pattern.empty()?"unknown":pipe?"pipe":"file"));
    if(pipe && !owner.empty())
        json_object_object_add(result.get(),"pipe_owner",json_object_new_string(owner.c_str()));
    else
        json_object_object_add(result.get(),"pipe_owner",json_object_new_null());
    if(pipe) {
        // 管道模式下"没有 core 文件"是误导：core 被接管程序收走了，必须说明去向。
        const std::string note="core 由 "+(owner.empty()?std::string("管道程序"):owner)+" 接管，文件由收集程序管理";
        json_object_object_add(result.get(),"note",json_object_new_string_len(note.data(),note.size()));
    }
    return result.release();
}

json_object* corePatternInfo() {
    std::string pattern;
    if(!readSmallFile("/proc/sys/kernel/core_pattern",pattern,256)) pattern.clear();
    return corePatternInfo(pattern);
}

json_object* listCoreDumps(json_object* params,const CoreSettings& settings) {
    require(settings.enabled && settings.listLimit>0,"Core listing unavailable");
    const int maximum=std::min<int>(settings.listLimit,CoreSettings::maximumList);
    const auto limit=static_cast<std::size_t>(integerParam(params,"limit",maximum,1,maximum));
    const auto ageDays=integerParam(params,"max_age_days",0,0,maximumAgeDays);
    const auto directories=pathList(params?json_object_object_get(params,"paths"):nullptr,settings.paths);
    for(const auto& path:directories)
        require(std::find(settings.paths.begin(),settings.paths.end(),path)!=settings.paths.end(),"Unconfigured core path");
    const std::int64_t oldest=ageDays>0?static_cast<std::int64_t>(std::time(nullptr))-ageDays*86400:0;
    Scan scan;
    scan.minBytes=integerParam(params,"min_bytes",0,0,INT64_MAX);
    scan.maxBytes=integerParam(params,"max_bytes",INT64_MAX,scan.minBytes,INT64_MAX);
    for(std::size_t i=0;i<directories.size();++i) {
        if(scan.visited>=maximumEntries) { scan.truncated=true; break; }
        scanDirectory(directories[i],maximumDepth,oldest,limit,scan);
    }
    std::sort_heap(scan.records.begin(),scan.records.end(),newer);

    Json result(corePatternInfo(),json_object_put);
    auto searched=json_object_new_array();
    for(const auto& directory:scan.searched)
        json_object_array_add(searched,json_object_new_string_len(directory.data(),directory.size()));
    json_object_object_add(result.get(),"searched",searched);
    const int flags=JSON_C_TO_STRING_PLAIN|JSON_C_TO_STRING_NOSLASHESCAPE;
    std::size_t used=0;
    json_object_to_json_string_length(result.get(),flags,&used);
    auto cores=json_object_new_array();
    for(std::size_t i=0;i<scan.records.size();++i) {
        const auto& record=scan.records[i];
        auto row=json_object_new_object();
        json_object_object_add(row,"path",json_object_new_string_len(record.path.data(),record.path.size()));
        json_object_object_add(row,"size",json_object_new_uint64(record.size));
        json_object_object_add(row,"mtime_ms",json_object_new_int64(record.mtime));
        json_object_object_add(row,"name",json_object_new_string_len(record.name.data(),record.name.size()));
        std::size_t length=0;
        json_object_to_json_string_length(row,flags,&length);
        if(used+length+1>studio::maxControl-1024) {
            json_object_put(row);
            scan.truncated=true;
            break;
        }
        json_object_array_add(cores,row);
        used+=length+1;
    }
    json_object_object_add(result.get(),"cores",cores);
    json_object_object_add(result.get(),"limit",json_object_new_uint64(limit));
    json_object_object_add(result.get(),"truncated",json_object_new_boolean(scan.truncated));
    json_object_object_add(result.get(),"scanned",json_object_new_uint64(scan.visited));
    return result.release();
}

json_object* readCoreDumpChunk(json_object* params,const CoreSettings& settings) {
    const auto path=stringParam(params,"path");
    require(!path.empty(),"Core dump path is required");
    require(path[0]=='/',"Core dump path must be absolute");
    require(path.size()<=maximumPath,"Core dump path is too long");
    require(path.find('\0')==std::string::npos,"Core dump path contains a NUL byte");
    const auto offset=integerParam(params,"offset",0,0,1099511627776LL);
    const auto requested=static_cast<std::size_t>(integerParam(params,"limit",maximumChunk,1,10485760));
    const auto want=std::min(requested,maximumChunk);

    Fd pinned{openCoreDump(path,settings)};
    Fd file{open(("/proc/self/fd/"+std::to_string(pinned.fd)).c_str(),O_RDONLY|O_CLOEXEC|O_NONBLOCK)};
    require(file.fd>=0,"Cannot open core dump");
    struct stat info{};
    require(fstat(file.fd,&info)==0,"Cannot stat core dump");
    require(S_ISREG(info.st_mode) && std::uint64_t(info.st_size)<=settings.downloadLimit,"Invalid core size");
    require(static_cast<std::uint64_t>(offset)<static_cast<std::uint64_t>(info.st_size),
            "Core dump offset is beyond the end of the file");
    const auto available=static_cast<std::uint64_t>(info.st_size)-static_cast<std::uint64_t>(offset);
    const auto length=static_cast<std::size_t>(std::min<std::uint64_t>(want,available));
    std::string bytes(length,'\0');
    for(std::size_t done=0;done<length;) {
        const auto got=pread(file.fd,&bytes[done],length-done,static_cast<off_t>(offset)+static_cast<off_t>(done));
        if(got<0 && errno==EINTR) continue;
        require(got>0,"Cannot read core dump chunk");
        done+=static_cast<std::size_t>(got);
    }

    Json result(json_object_new_object(),json_object_put);
    json_object_object_add(result.get(),"path",json_object_new_string_len(path.data(),path.size()));
    json_object_object_add(result.get(),"offset",json_object_new_int64(offset));
    json_object_object_add(result.get(),"length",json_object_new_uint64(length));
    const auto encoded=base64(reinterpret_cast<const unsigned char*>(bytes.data()),bytes.size());
    json_object_object_add(result.get(),"base64",json_object_new_string_len(encoded.data(),encoded.size()));
    json_object_object_add(result.get(),"truncated",
        json_object_new_boolean(static_cast<std::uint64_t>(offset)+length<static_cast<std::uint64_t>(info.st_size)));
    return result.release();
}
