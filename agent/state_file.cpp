#include <memory>
#include "state_file.hpp"
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <cerrno>
#include <cstdint>
#include <array>
#include <cstring>
#include <stdexcept>

namespace {
json_object* readObject(const std::string& path,std::size_t limit,bool state,bool acceptLegacyTasks=false) {
    int fd=open(path.c_str(),O_RDONLY|O_CLOEXEC|O_NONBLOCK|(state?O_NOFOLLOW:0));
    if(fd<0 && state && errno==ENOENT) return nullptr;
    if(fd<0) throw std::runtime_error(state?"Cannot read state file":"Cannot read Agent configuration");
    struct Guard { int fd; ~Guard(){close(fd);} } guard{fd};
    struct stat info{};
    const char* invalid=state?"State file is invalid or not private":"Invalid Agent configuration";
    if(fstat(fd,&info) || !S_ISREG(info.st_mode) || info.st_size<1 || std::uint64_t(info.st_size)>limit ||
       (state && (info.st_uid!=geteuid() || (info.st_mode&077)))) throw std::runtime_error(invalid);
    // Stream large task histories, keeping the same memory bound as the writer.
    std::unique_ptr<json_tokener,decltype(&json_tokener_free)> parser(json_tokener_new(),json_tokener_free);
    if(!parser) throw std::bad_alloc();
    json_tokener_set_flags(parser.get(),JSON_TOKENER_VALIDATE_UTF8);
    std::unique_ptr<json_object,decltype(&json_object_put)> object(nullptr,json_object_put);
    std::array<char,8192> bytes;
    std::size_t total=0,carry=0;
    for(;;) {
        const auto count=read(fd,bytes.data()+carry,bytes.size()-carry);
        if(count<0 && errno==EINTR) continue;
        if(count<0 || std::size_t(count)>limit-total || std::memchr(bytes.data()+carry,0,count))
            throw std::runtime_error(invalid);
        if(!count) break;
        total+=count;
        auto n=std::size_t(count)+carry;
        carry=0;
        if(object) {
            for(std::size_t i=0;i<n;++i)
                if(!std::strchr(" \t\r\n",bytes[i])) throw std::runtime_error(invalid);
            continue;
        }
        // json-c validates UTF-8 per parse_ex call. Keep only an incomplete
        // final code point (at most three bytes) for the next read.
        if(total<std::size_t(info.st_size)) {
            std::size_t start=n-1;
            while(start && n-start<4 && (bytes[start]&0xc0)==0x80) --start;
            const auto lead=static_cast<unsigned char>(bytes[start]);
            const unsigned width=lead>=0xf0?4:lead>=0xe0?3:lead>=0xc0?2:1;
            if(n-start<width) { carry=n-start; n=start; }
            if(!n) continue;
        }
        object.reset(json_tokener_parse_ex(parser.get(),bytes.data(),n));
        if(carry) std::memmove(bytes.data(),bytes.data()+n,carry);
        const auto error=json_tokener_get_error(parser.get());
        if(error==json_tokener_continue) continue;
        const bool permitted=json_object_is_type(object.get(),json_type_object) ||
            (state && acceptLegacyTasks && json_object_is_type(object.get(),json_type_array));
        if(error!=json_tokener_success || !permitted ||
           json_tokener_get_parse_end(parser.get())!=std::size_t(n)) throw std::runtime_error(invalid);
    }
    if(!object || carry || total!=std::size_t(info.st_size)) throw std::runtime_error(invalid);
    return object.release();
}
}

json_object* readState(const std::string& path,std::size_t limit) { return readObject(path,limit,true); }
json_object* readTaskState(const std::string& path,std::size_t limit) { return readObject(path,limit,true,true); }
json_object* readConfiguration(const std::string& path) { return readObject(path,1024*1024,false); }

namespace {
void append(int fd,const char* data,std::size_t size) {
    while(size) {
        const auto count=write(fd,data,size);
        if(count<0 && errno==EINTR) continue;
        if(count<=0) throw std::runtime_error("Cannot write state journal");
        data+=count;
        size-=count;
    }
}
void encodeJson(int fd,json_object* data) {
    std::size_t size=0;
    const auto bytes=json_object_to_json_string_length(data,JSON_C_TO_STRING_PLAIN,&size);
    if(!bytes || !size) throw std::runtime_error("Cannot serialize journal");
    append(fd,bytes,size);
}
void publishState(const std::string& path,const std::function<void(int)>& serialize) {
    auto temporary=path+".XXXXXX";
    int fd=mkostemp(&temporary[0],O_CLOEXEC);
    if(fd<0) throw std::runtime_error("Cannot create state journal");
    try {
        serialize(fd);
        if(fsync(fd)!=0) throw std::runtime_error("Cannot synchronize state journal");
    } catch(...) {
        close(fd);
        unlink(temporary.c_str());
        throw;
    }
    if(close(fd)!=0 || rename(temporary.c_str(),path.c_str())!=0) {
        unlink(temporary.c_str());
        throw std::runtime_error("Cannot publish state journal");
    }
    const auto slash=path.find_last_of('/');
    const auto directory=slash==std::string::npos?".":path.substr(0,slash+1);
    auto parent=open(directory.c_str(),O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    const bool completed=parent>=0 && fsync(parent)==0;
    if(parent>=0) close(parent);
    if(!completed) throw std::runtime_error("Cannot synchronize state directory");
}
}

void writeState(const std::string& path,json_object* data) {
    publishState(path,[&](int fd){ encodeJson(fd,data); });
}

void writeTaskState(const std::string& path,std::uint64_t sequence,std::uint64_t reserved,
                    std::size_t count,const std::function<json_object*(std::size_t)>& makeRow) {
    publishState(path,[&](int fd){
        const auto prefix="{\"sequence\":"+std::to_string(sequence)+",\"rev_reserved\":"+
                          std::to_string(reserved)+",\"tasks\":[";
        append(fd,prefix.data(),prefix.size());
        for(std::size_t i=0;i<count;++i) {
            if(i) append(fd,",",1);
            std::unique_ptr<json_object,decltype(&json_object_put)> row(makeRow(i),json_object_put);
            if(!row) throw std::bad_alloc();
            encodeJson(fd,row.get());
        }
        append(fd,"]}",2);
    });
}
