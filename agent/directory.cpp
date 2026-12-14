#include "file_policy.hpp"
#include "directory.hpp"
#include "protocol.hpp"
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <fnmatch.h>
#include <set>
#include <stdexcept>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#include <system_error>

namespace {
using Json=std::unique_ptr<json_object,decltype(&json_object_put)>;
using Clock=std::chrono::steady_clock;
struct Fd {
    int fd;
    ~Fd(){if(fd>=0) close(fd);}
};
struct CloseDir { void operator()(DIR* dir) const {closedir(dir);} };

const char* type(mode_t mode) {
    if(S_ISREG(mode)) return "file";
    if(S_ISDIR(mode)) return "directory";
    if(S_ISLNK(mode)) return "symlink";
    if(S_ISBLK(mode)) return "block";
    if(S_ISCHR(mode)) return "character";
    if(S_ISFIFO(mode)) return "fifo";
    if(S_ISSOCK(mode)) return "socket";
    return "unknown";
}
std::size_t option(json_object* body,const char* key,std::size_t fallback,std::size_t min,std::size_t max) {
    json_object* value=nullptr;
    if(!body || !json_object_object_get_ex(body,key,&value)) return fallback;
    if(!json_object_is_type(value,json_type_int) || json_object_get_int64(value)<0 ||
       json_object_get_uint64(value)<min || json_object_get_uint64(value)>max)
        throw std::runtime_error(std::string("Invalid ")+key);
    return json_object_get_uint64(value);
}
bool flag(json_object* body,const char* key,bool fallback) {
    json_object* value=nullptr;
    if(!body || !json_object_object_get_ex(body,key,&value)) return fallback;
    if(!json_object_is_type(value,json_type_boolean)) throw std::runtime_error(std::string("Invalid ")+key);
    return json_object_get_boolean(value);
}
void metadata(json_object* row,const struct stat& st,bool virtualFs,bool sysfs,const std::string& name) {
    json_object_object_add(row,"type",json_object_new_string(type(st.st_mode)));
    if(virtualFs && st.st_size==0) json_object_object_add(row,"virtual",json_object_new_boolean(true));
    else json_object_object_add(row,"size",json_object_new_int64(st.st_size));
    if(sysfs && !name.empty() && name.front()=='.') json_object_object_add(row,"kernel_interface",json_object_new_boolean(true));
    if(S_ISCHR(st.st_mode) || S_ISBLK(st.st_mode)) {
        json_object_object_add(row,"major",json_object_new_uint64(major(st.st_rdev)));
        json_object_object_add(row,"minor",json_object_new_uint64(minor(st.st_rdev)));
    }
    json_object_object_add(row,"uid",json_object_new_uint64(st.st_uid));
    json_object_object_add(row,"gid",json_object_new_uint64(st.st_gid));
    json_object_object_add(row,"nlink",json_object_new_uint64(st.st_nlink));
    json_object_object_add(row,"mtime_ms",json_object_new_int64(
        static_cast<int64_t>(st.st_mtim.tv_sec)*1000+st.st_mtim.tv_nsec/1000000));
    json_object_object_add(row,"atime_ms",json_object_new_int64(
        static_cast<int64_t>(st.st_atim.tv_sec)*1000+st.st_atim.tv_nsec/1000000));
    json_object_object_add(row,"mode",json_object_new_int(st.st_mode&07777));
}

// Keep control replies below maxControl even for names with JSON escapes.
bool appendRow(json_object* rows,Json& row,std::size_t& remaining) {
    const std::size_t cost=std::strlen(json_object_to_json_string_ext(row.get(),JSON_C_TO_STRING_PLAIN))+1;
    if(cost>remaining) return false;
    json_object_array_add(rows,row.release());
    remaining-=cost;
    return true;
}

struct Search {
    const std::string pattern;
    const unsigned maxDepth;
    const std::size_t limit;
    const bool hidden;
    json_object* rows;
    const Clock::time_point deadline=Clock::now()+std::chrono::seconds(2);
    std::size_t remaining=studio::maxControl-4096, scanned=0, skipped=0;
    bool truncated=false;
    Search(const std::string& p,json_object* options,json_object* out)
        :pattern(p),maxDepth(option(options,"max_depth",1,0,8)),limit(option(options,"limit",100,1,500)),
         hidden(flag(options,"show_hidden",false)),rows(out){}
    // No symlink traversal. Hold one directory handle per level, never an entire tree.
    void walk(int fd,const std::string& path,unsigned depth) {
        std::unique_ptr<DIR,CloseDir> dir(fdopendir(fd));
        if(!dir) {
            const int error=errno;
            close(fd);
            if(!depth) throw std::system_error(error,std::generic_category());
            ++skipped; return;
        }
        bool sysfs=false;
        if(file_policy::virtualFs(fd,sysfs)) {
            if(!depth) throw FilePolicyError{};
            ++skipped; return;
        }
        while(!truncated) {
            errno=0;
            auto entry=readdir(dir.get());
            if(!entry) {if(errno) ++skipped; return;}
            if(++scanned>65536 || Clock::now()>=deadline) {truncated=true; return;}
            const std::string name=entry->d_name;
            if(name=="." || name==".." || (!hidden && name.front()=='.')) continue;
            const auto full=file_policy::child(path,name);
            if(full.size()>=4096 || !file_policy::policy().permits(full)) continue;
            struct stat info{};
            if(fstatat(fd,name.c_str(),&info,AT_SYMLINK_NOFOLLOW)!=0) {++skipped;continue;}
            if(!fnmatch(pattern.c_str(),name.c_str(),FNM_NOESCAPE)) {
                Json row(json_object_new_object(),json_object_put);
                json_object_object_add(row.get(),"path",json_object_new_string(full.c_str()));
                json_object_object_add(row.get(),"type",json_object_new_string(type(info.st_mode)));
                if(json_object_array_length(rows)>=limit || !appendRow(rows,row,remaining)) {truncated=true;return;}
            }
            if(S_ISDIR(info.st_mode) && depth<maxDepth && !file_policy::within(full,"/proc") &&
               !file_policy::within(full,"/sys")) {
                const int nested=openat(fd,name.c_str(),O_RDONLY|O_CLOEXEC|O_DIRECTORY|O_NOFOLLOW);
                if(nested<0) ++skipped;
                else walk(nested,full,depth+1);
            }
        }
    }
};
}

bool DirectoryReader::advance() {
    for(;;) {
        errno=0;
        auto entry=readdir(directory_.get());
        if(!entry) {
            int error=errno;
            pending_.clear();
            if(error) throw std::system_error(error,std::generic_category());
            return false;
        }
        pending_=entry->d_name;
        if(pending_!="." && pending_!=".." && (hidden_ || pending_.front()!='.') &&
           file_policy::policy().permits(file_policy::child(canonical_,pending_)) &&
           file_policy::policy().permits(file_policy::child(path_,pending_))) return true;
    }
}

json_object* DirectoryReader::page(const std::string& path,bool next,json_object* options) {
    const auto requested=file_policy::normalize(path);
    std::size_t skip=0;
    if(!next) {
        directory_.reset();
        pending_.clear();
        last_.clear();
        auto sort=options?json_object_object_get(options,"sort"):nullptr;
        if(sort && (!json_object_is_type(sort,json_type_string) ||
           (std::strcmp(json_object_get_string(sort),"none") && std::strcmp(json_object_get_string(sort),"name"))))
            throw std::runtime_error("Directory sort must be none or name");
        sorted_=sort && !std::strcmp(json_object_get_string(sort),"name");
        limit_=option(options,"limit",128,1,1000);
        skip=option(options,"offset",0,0,sorted_?4096:65536);
        hidden_=flag(options,"show_hidden",true);
        canonical_=file_policy::resolve(requested);
        const int fd=file_policy::openDirectory(canonical_);
        directory_.reset(fdopendir(fd));
        if(!directory_) {
            const int error=errno;
            close(fd);
            throw std::system_error(error,std::generic_category());
        }
        path_=requested;
        isVirtual_=file_policy::virtualFs(fd,sysfs_);
        if(!sorted_) {
            while(skip && advance()) --skip;
            advance();
        }
    } else if(!directory_ || requested!=path_ || file_policy::resolve(requested)!=canonical_) {
        throw std::runtime_error("Directory cursor expired");
    } else {
        struct stat current{},opened{};
        if(fstat(dirfd(directory_.get()),&opened)!=0 || lstat(canonical_.c_str(),&current)!=0 ||
           current.st_ino!=opened.st_ino || current.st_dev!=opened.st_dev) {
            directory_.reset();
            throw std::runtime_error("Directory cursor expired");
        }
    }
    Json result(json_object_new_object(),json_object_put);
    json_object_object_add(result.get(),"read_only",json_object_new_boolean(isVirtual_));
    auto entries=json_object_new_array();
    json_object_object_add(result.get(),"entries",entries);
    std::size_t remaining=studio::maxControl-4096;
    auto emit=[&](const std::string& name) {
        Json row(json_object_new_object(),json_object_put);
        json_object_object_add(row.get(),"name",json_object_new_string(name.c_str()));
        struct stat st{};
        if(fstatat(dirfd(directory_.get()),name.c_str(),&st,AT_SYMLINK_NOFOLLOW)==0)
            metadata(row.get(),st,isVirtual_,sysfs_,name);
        return appendRow(entries,row,remaining);
    };
    if(sorted_) {
        // Keyset pagination: keep only this page plus one lookahead, not the full directory.
        rewinddir(directory_.get());
        std::set<std::string> names;
        const auto deadline=Clock::now()+std::chrono::seconds(2);
        std::size_t scanned=0;
        while(advance()) {
            if(++scanned>65536 || Clock::now()>=deadline)
                throw std::runtime_error("Directory too large for name sorting; switch to unsorted pages");
            if(pending_<=last_) continue;
            names.insert(pending_);
            if(names.size()>skip+limit_+1) names.erase(--names.end());
        }
        for(auto it=names.begin();it!=names.end() && skip;--skip) it=names.erase(it);
        for(auto it=names.begin();it!=names.end() && json_object_array_length(entries)<limit_;) {
            if(!emit(*it)) break;
            last_=*it;
            it=names.erase(it);
        }
        if(names.empty()) directory_.reset();
    } else {
        while(!pending_.empty() && json_object_array_length(entries)<limit_) {
            if(!emit(pending_)) break;
            advance();
        }
        if(pending_.empty()) directory_.reset();
    }
    json_object_object_add(result.get(),"more",json_object_new_boolean(bool(directory_)));
    return result.release();
}

json_object* statPaths(json_object* paths) {
    if(!json_object_is_type(paths,json_type_array) || !json_object_array_length(paths) || json_object_array_length(paths)>100)
        throw std::runtime_error("STAT requires 1 to 100 paths");
    Json result(json_object_new_object(),json_object_put);
    auto rows=json_object_new_array();
    json_object_object_add(result.get(),"entries",rows);
    std::size_t remaining=studio::maxControl-4096;
    for(std::size_t i=0;i<json_object_array_length(paths);++i) {
        auto entry=json_object_array_get_idx(paths,i);
        if(!json_object_is_type(entry,json_type_string) || json_object_get_string_len(entry)>=4096)
            throw std::runtime_error("Invalid STAT path");
        const auto path=file_policy::normalize(std::string(json_object_get_string(entry),json_object_get_string_len(entry)));
        file_policy::policy().check(path);
        Fd fd{path=="/"?file_policy::openDirectory(path,O_PATH):file_policy::openEntry(path,O_PATH)};
        struct stat info{};
        if(fstat(fd.fd,&info)!=0) throw std::system_error(errno,std::generic_category());
        bool sysfs=false;
        const bool readOnly=file_policy::virtualFs(fd.fd,sysfs);
        Json row(json_object_new_object(),json_object_put);
        json_object_object_add(row.get(),"path",json_object_new_string(path.c_str()));
        json_object_object_add(row.get(),"read_only",json_object_new_boolean(readOnly));
        metadata(row.get(),info,readOnly,sysfs,path.substr(path.rfind('/')+1));
        if(!appendRow(rows,row,remaining)) throw std::runtime_error("STAT response too large; use fewer paths");
    }
    return result.release();
}
json_object* readLinkTarget(const std::string& raw) {
    const auto path=file_policy::normalize(raw);
    Fd fd{file_policy::openEntry(path,O_PATH)};
    struct stat info{};
    if(fstat(fd.fd,&info)!=0 || !S_ISLNK(info.st_mode)) throw std::runtime_error("Expected a symbolic link");
    char target[4096];
    const auto length=readlinkat(fd.fd,"",target,sizeof(target));
    if(length<=0 || length>=static_cast<ssize_t>(sizeof(target))) throw std::runtime_error("Cannot read symbolic link");
    const std::string name(target,length);
    // Validate this pinned link's target, not a second lookup of the link itself.
    const auto parent=file_policy::canonical(path.substr(0,path.rfind('/')+1));
    file_policy::resolve(name.front()=='/'?name:file_policy::child(parent,name));
    auto result=json_object_new_object();
    json_object_object_add(result,"target",json_object_new_string(name.c_str()));
    return result;
}
json_object* searchNames(const std::string& root,const std::string& pattern,json_object* options) {
    if(pattern.empty() || pattern.size()>255 || pattern.find('/')!=std::string::npos ||
       pattern.find('\0')!=std::string::npos) throw std::runtime_error("Expected a filename glob");
    const auto path=file_policy::resolve(root,false);
    if(file_policy::within(path,"/proc") || file_policy::within(path,"/sys")) throw FilePolicyError{};
    Json result(json_object_new_object(),json_object_put);
    auto rows=json_object_new_array();
    json_object_object_add(result.get(),"matches",rows);
    Search search(pattern,options,rows);
    search.walk(file_policy::openDirectory(path),path,0);
    json_object_object_add(result.get(),"truncated",json_object_new_boolean(search.truncated));
    json_object_object_add(result.get(),"skipped",json_object_new_uint64(search.skipped));
    return result.release();
}
