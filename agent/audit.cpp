#include "audit.hpp"
#include "redact.hpp"
#include <limits>
#include "protocol.hpp"
#include "errors.hpp"

#include <arpa/inet.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <cerrno>
#include <chrono>
#include <ctime>
#include <memory>
#include <stdexcept>
#include <iostream>
#include <algorithm>
#include <cstring>
#include <deque>
#include <functional>
#include <vector>

namespace {
using Json=std::unique_ptr<json_object,decltype(&json_object_put)>;
struct Fd {
    int fd;
    explicit Fd(int descriptor) : fd(descriptor) {}
    Fd(Fd&& other) noexcept : fd(other.fd) { other.fd=-1; }
    Fd(const Fd&)=delete;
    Fd& operator=(const Fd&)=delete;
    ~Fd() { if(fd>=0) close(fd); }
};
constexpr std::size_t pageBytes=64*1024;
json_object* parseEvent(const std::string& line);

// Bound old as well as new events. Redact before trimming and never split a
// multi-byte character. No raw errors, command lines, PTY, or transfer bodies.
std::string boundedText(const std::string& value) {
    auto safe=redact(value);
    std::size_t end=4096;
    if(safe.size()>end) {
        while(end && (static_cast<unsigned char>(safe[end])&0xc0)==0x80) --end;
        safe.resize(end);
    }
    return safe;
}

std::string auditTarget(const AuditContext& context,const std::string& operation,json_object* request) {
    if(!context.session || !json_object_is_type(request,json_type_object)) return {};
    const auto code=static_cast<studio::ErrorCode>(context.errorCode);
    if(code==studio::ErrorCode::InvalidSession || code==studio::ErrorCode::InvalidRequest ||
       code==studio::ErrorCode::UnsupportedOperation || code==studio::ErrorCode::AuthenticationFailed) return {};
    const bool path=context.module==studio::File || context.module==studio::Xfer ||
                    (context.module==studio::Debug && operation=="CORE_DELETE");
    if(!path && context.module!=studio::Network) return {};
    auto value=json_object_object_get(request,path?"path":"iface");
    if(!json_object_is_type(value,json_type_string)) return {};
    const auto size=json_object_get_string_len(value);
    if(size<=0 || size>(path?4096:15)) return {};
    std::string text(json_object_get_string(value),size);
    if(path && text.front()!='/') return {};
    if(!path && text.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-")!=std::string::npos)
        return {};
    for(unsigned char c:text) if(c<32 || c==127) return {};
    return boundedText(text);
}

const char* auditDetail(const AuditContext& context,const std::string& operation,bool success) {
    if(context.completion.present && context.completion.cancelled) return "cancelled";
    if(!success) {
        switch(static_cast<studio::ErrorCode>(context.errorCode)) {
        case studio::ErrorCode::ConfirmRequired: return "confirmation_required";
        case studio::ErrorCode::FileChecksumFailed:
        case studio::ErrorCode::ChecksumError: return "checksum_mismatch";
        case studio::ErrorCode::ResourceLimit: return "resource_limit";
        case studio::ErrorCode::PermissionDenied: return "permission_denied";
        case studio::ErrorCode::CommandTimeout:
        case studio::ErrorCode::Timeout: return "timeout";
        case studio::ErrorCode::VersionConflict: return "version_conflict";
        default: return "failed";
        }
    }
    if(context.module==studio::Xfer) {
        if(operation=="UPLOAD" || operation=="UPLOAD_RESUMABLE") return "sha256_verified";
        // A download response includes a digest, not evidence of peer verification.
        if(operation=="DOWNLOAD" || operation=="DOWNLOAD_CORE") return "sha256_sent";
    }
    if(!context.taskId.empty() && (operation=="EXECUTE" || operation=="CREATE_TASK" ||
                                  operation=="RUN_DIAGNOSTIC")) return "task_accepted";
    if(context.module==studio::Network && operation.compare(0,8,"PREVIEW_")==0) return "preview";
    return "ok";
}

Fd openPrivate(const std::string& path,int flags) {
    Fd file{open(path.c_str(),flags|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK,0600)};
    if(file.fd<0 && errno==ENOENT && !(flags&O_CREAT)) return Fd{-1};
    struct stat info{};
    if(file.fd<0 || fstat(file.fd,&info)!=0 || !S_ISREG(info.st_mode) ||
       info.st_uid!=geteuid() || info.st_nlink!=1 || (info.st_mode&077)!=0)
        throw std::runtime_error("Audit file is inaccessible or not private");
    const auto fd=file.fd;
    file.fd=-1;
    return Fd{fd};
}
}

AuditContext::AuditContext(std::uint64_t sessionId,std::uint16_t moduleId,std::uint16_t code,
                           std::uint64_t duration,std::string task,std::string program)
    : session(sessionId),durationMs(duration),module(moduleId),errorCode(code),taskId(std::move(task)),programId(std::move(program)) {}

AuditLog::AuditLog(std::string path,std::size_t maximum,std::string deviceId)
    : path_(std::move(path)),deviceId_(std::move(deviceId)),maximum_(maximum) {}

void AuditLog::rotate(std::size_t length) {
    struct stat info{};
    if(lstat(path_.c_str(),&info)!=0 ||
       (info.st_size>=0 && std::size_t(info.st_size)+length<=maximum_)) return;
    auto checked=openPrivate(path_,O_RDONLY);
    if(checked.fd<0) return;
    for(int i=3;i>=1;--i) {
        const auto destination=path_+"."+std::to_string(i);
        const auto source=i==1?path_:path_+"."+std::to_string(i-1);
        if(rename(source.c_str(),destination.c_str())!=0 && errno!=ENOENT)
            throw std::runtime_error("Cannot rotate audit log");
    }
}

void AuditLog::append(std::uint32_t peer,const std::string& operation,bool success,
                      const AuditContext& context,json_object* request) noexcept {
    if(!enabled()) return;
    try {
        Json data(json_object_new_object(),json_object_put);
        char address[INET_ADDRSTRLEN]{};
        inet_ntop(AF_INET,&peer,address,sizeof(address));
        const auto stamp=std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        static const char* const modules[]={"","AUTH","SYSTEM","FILE","NETWORK","COMMAND","PROCESS",
            "DEBUG","AUDIT","EXTENSION","TASK","MUX","XFER"};
        std::lock_guard<std::mutex> lock(mutex_);
        const auto id=std::to_string(stamp)+"-"+std::to_string(getpid())+"-"+std::to_string(++sequence_);
        json_object_object_add(data.get(),"event_id",json_object_new_string(id.c_str()));
        json_object_object_add(data.get(),"device_id",json_object_new_string(boundedText(deviceId_).c_str()));
        json_object_object_add(data.get(),"time",json_object_new_int64(stamp/1000));
        json_object_object_add(data.get(),"ts_ms",json_object_new_int64(stamp));
        json_object_object_add(data.get(),"peer",json_object_new_string(address));
        json_object_object_add(data.get(),"peer_ip",json_object_new_string(address));
        json_object_object_add(data.get(),"result",json_object_new_string(success?"success":"failure"));
        json_object_object_add(data.get(),"detail",json_object_new_string(auditDetail(context,operation,success)));
        const auto target=auditTarget(context,operation,request);
        if(!target.empty()) json_object_object_add(data.get(),"target",json_object_new_string(target.c_str()));
        json_object_object_add(data.get(),"operation",json_object_new_string(boundedText(operation).c_str()));
        json_object_object_add(data.get(),"outcome",json_object_new_string(success?"success":"error"));
        if(context.module>0 && context.module<sizeof(modules)/sizeof(modules[0]))
            json_object_object_add(data.get(),"module",json_object_new_string(modules[context.module]));
        if(context.session)
            json_object_object_add(data.get(),"session_id",json_object_new_string(std::to_string(context.session).c_str()));
        if(!context.taskId.empty() && context.taskId.size()<=32 &&
           context.taskId.find_first_not_of("0123456789")==std::string::npos)
            json_object_object_add(data.get(),"task_id",json_object_new_string(context.taskId.c_str()));
        if(!context.programId.empty() && context.programId.size()<=48 &&
           context.programId.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-")==std::string::npos)
        {
            json_object_object_add(data.get(),"program_id",json_object_new_string(context.programId.c_str()));
            if(context.module==studio::Process)
                json_object_object_add(data.get(),"target",json_object_new_string(context.programId.c_str()));
        }
        const auto& done=context.completion;
        if(done.present && context.module==studio::Command) {
            if(done.exitCode>=0) json_object_object_add(data.get(),"exit_code",json_object_new_int(done.exitCode));
            if(done.termSignal>0) json_object_object_add(data.get(),"term_signal",json_object_new_int(done.termSignal));
            json_object_object_add(data.get(),"output_bytes",json_object_new_uint64(done.observedBytes));
            json_object_object_add(data.get(),"retained_bytes",json_object_new_uint64(done.retainedBytes));
            json_object_object_add(data.get(),"truncated",json_object_new_boolean(done.truncated));
        }
        json_object_object_add(data.get(),"error_code",json_object_new_int(context.errorCode));
        json_object_object_add(data.get(),"duration_ms",json_object_new_uint64(context.durationMs));
        auto line=std::string(json_object_to_json_string_ext(data.get(),JSON_C_TO_STRING_PLAIN))+"\n";
        rotate(line.size());
        auto file=openPrivate(path_,O_WRONLY|O_CREAT|O_APPEND);
        for(std::size_t offset=0;offset<line.size();) {
            const auto n=write(file.fd,line.data()+offset,line.size()-offset);
            if(n<0 && errno==EINTR) continue;
            if(n<=0) throw std::runtime_error("Cannot append to audit log");
            offset+=n;
        }
        if(fdatasync(file.fd)!=0) throw std::runtime_error("Cannot synchronize audit log");
    } catch(const std::exception& error) {
        std::cerr << "[WARN] " << error.what() << '\n';
    }
}

json_object* AuditLog::recent() {
    if(!enabled()) throw std::runtime_error("Audit log is disabled");
    std::lock_guard<std::mutex> lock(mutex_);
    Json output(json_object_new_array(),json_object_put);
    for(auto suffix:{"",".1",".2",".3"}) {
        auto file=openPrivate(path_+suffix,O_RDONLY);
        if(file.fd<0) continue;
        const auto end=lseek(file.fd,0,SEEK_END);
        if(end<=0) continue;
        const auto length=std::min<off_t>(end,pageBytes);
        std::string bytes(length,'\0');
        if(pread(file.fd,&bytes[0],bytes.size(),end-length)!=length)
            throw std::runtime_error("Cannot read bounded audit records");
        auto cursor=bytes.size();
        while(cursor>0 && json_object_array_length(output.get())<100) {
            if(bytes[cursor-1]=='\n') --cursor;
            if(!cursor) break;
            auto delimiter=bytes.rfind('\n',cursor-1);
            const bool first=delimiter==std::string::npos;
            if(first && end>length) break;
            const auto start=first?0:delimiter+1;
            auto item=parseEvent(bytes.substr(start,cursor-start));
            if(item) json_object_array_add(output.get(),item);
            cursor=first?0:delimiter+1;
        }
        if(json_object_array_length(output.get())>=100) break;
    }
    return output.release();
}

// ---- 审计查询与导出（§9.10）------------------------------------------------
// 现有记录字段：time(秒) / peer / operation / outcome("success"|"error")。
// 查询与导出都按真实字段名过滤，并额外接受设计文档里的扩展字段（ts_ms 等）。

namespace {
const std::size_t maximumPage=500;
const std::size_t responseBudget=studio::maxControl-2048;
const std::size_t maximumLineBytes=256*1024;
const std::size_t lineChunkBytes=64*1024;
const std::int64_t maximumOffset=1000000000;

void rejectParam(const char* name,const char* why) {
    throw std::runtime_error(std::string("Audit parameter '")+name+"' "+why);
}

struct Filter {
    bool hasSince=false, hasUntil=false, hasResult=false, success=false, hasOperation=false;
    std::int64_t sinceMs=0, untilMs=0, offset=0;
    std::string operation, module, keyword;
    std::size_t limit=100;
};

std::int64_t numberParam(json_object* params,const char* name,std::int64_t fallback,
                         std::int64_t minimum,std::int64_t maximum) {
    auto value=params?json_object_object_get(params,name):nullptr;
    if(!value || json_object_is_type(value,json_type_null)) return fallback;
    if(!json_object_is_type(value,json_type_int)) rejectParam(name,"must be an integer");
    const auto number=json_object_get_int64(value);
    if(number<minimum || number>maximum) rejectParam(name,"is out of range");
    return number;
}

std::string stringParam(json_object* params,const char* name) {
    auto value=params?json_object_object_get(params,name):nullptr;
    if(!value || json_object_is_type(value,json_type_null)) return std::string();
    if(!json_object_is_type(value,json_type_string)) rejectParam(name,"must be a string");
    return std::string(json_object_get_string(value),json_object_get_string_len(value));
}

Filter parseFilter(json_object* params,bool paged) {
    Filter filter;
    auto since=params?json_object_object_get(params,"since_ms"):nullptr;
    if(since && !json_object_is_type(since,json_type_null)) {
        if(!json_object_is_type(since,json_type_int)) rejectParam("since_ms","must be an integer");
        filter.hasSince=true;
        filter.sinceMs=json_object_get_int64(since);
    }
    auto until=params?json_object_object_get(params,"until_ms"):nullptr;
    if(until && !json_object_is_type(until,json_type_null)) {
        if(!json_object_is_type(until,json_type_int)) rejectParam("until_ms","must be an integer");
        filter.hasUntil=true;
        filter.untilMs=json_object_get_int64(until);
    }
    const auto operation=stringParam(params,"operation");
    if(!operation.empty()) { filter.hasOperation=true; filter.operation=operation; }
    filter.module=stringParam(params,"module");
    filter.keyword=stringParam(params,"keyword");
    if(filter.operation.size()>256 || filter.module.size()>64 || filter.keyword.size()>256)
        throw std::runtime_error("Audit filter text exceeds its limit");
    const auto result=stringParam(params,"result");
    if(!result.empty()) {
        // 记录里的 outcome 是 "success"/"error"，这里对外统一成 success/failure 语义。
        if(result!="success" && result!="failure") rejectParam("result","must be success or failure");
        filter.hasResult=true;
        filter.success=result=="success";
    }
    if(paged) {
        filter.offset=numberParam(params,"offset",0,0,maximumOffset);
        filter.limit=static_cast<std::size_t>(numberParam(params,"limit",100,1,static_cast<std::int64_t>(maximumPage)));
    }
    return filter;
}

std::int64_t eventTimeMs(json_object* item) {
    auto stamp=json_object_object_get(item,"ts_ms");
    if(stamp && json_object_is_type(stamp,json_type_int)) return json_object_get_int64(stamp);
    auto seconds=json_object_object_get(item,"time");
    if(seconds && json_object_is_type(seconds,json_type_int)) {
        const auto number=json_object_get_int64(seconds);
        if(number>=0 && number<=INT64_MAX/1000) return number*1000;
    }
    return -1;
}

bool matchesFilter(json_object* item,const Filter& filter) {
    const auto stamp=eventTimeMs(item);
    if(filter.hasSince && stamp<filter.sinceMs) return false;
    if(filter.hasUntil && stamp>filter.untilMs) return false;
    if(!filter.module.empty()) {
        auto module=json_object_object_get(item,"module");
        if(!json_object_is_type(module,json_type_string) || filter.module!=json_object_get_string(module)) return false;
    }
    if(filter.hasResult) {
        auto result=json_object_object_get(item,"result");
        const bool success=result && json_object_is_type(result,json_type_string) &&
            std::strcmp(json_object_get_string(result),"success")==0;
        if(success!=filter.success) return false;
    }
    if(filter.hasOperation) {
        auto operation=json_object_object_get(item,"operation");
        if(!operation || !json_object_is_type(operation,json_type_string)) return false;
        const std::string text(json_object_get_string(operation),json_object_get_string_len(operation));
        if(text.find(filter.operation)==std::string::npos) return false;
    }
    if(!filter.keyword.empty()) {
        for(auto field:{"peer","operation","target","detail","task_id"}) {
            auto value=json_object_object_get(item,field);
            if(!json_object_is_type(value,json_type_string)) continue;
            const std::string text(json_object_get_string(value),json_object_get_string_len(value));
            if(text.find(filter.keyword)!=std::string::npos) return true;
        }
        return false;
    }
    return true;
}

json_object* normalizeEvent(json_object* item) {
    static const char* const textFields[]={"event_id","device_id","session_id","task_id","program_id","peer","peer_ip",
        "module","operation","target","outcome","result","detail"};
    static const char* const numberFields[]={"time","ts_ms","error_code","duration_ms",
        "exit_code","term_signal","output_bytes","retained_bytes"};
    auto row=json_object_new_object();
    for(std::size_t i=0;i<sizeof(textFields)/sizeof(textFields[0]);++i) {
        auto value=json_object_object_get(item,textFields[i]);
        if(json_object_is_type(value,json_type_string)) {
            const auto safe=boundedText(json_object_get_string(value));
            json_object_object_add(row,textFields[i],json_object_new_string(safe.c_str()));
        }
    }
    for(std::size_t i=0;i<sizeof(numberFields)/sizeof(numberFields[0]);++i) {
        auto value=json_object_object_get(item,numberFields[i]);
        if(json_object_is_type(value,json_type_int)) json_object_object_add(row,numberFields[i],json_object_get(value));
    }
    auto truncated=json_object_object_get(item,"truncated");
    if(json_object_is_type(truncated,json_type_boolean)) json_object_object_add(row,"truncated",json_object_get(truncated));
    json_object_object_add(row,"time_ms",json_object_new_int64(eventTimeMs(item)));
    for(auto key:{"peer","peer_ip"}) {
        auto peer=json_object_object_get(row,key);
        if(!peer) continue;
        const char* alias=std::strcmp(key,"peer")?"peer":"peer_ip";
        if(!json_object_object_get(row,alias)) json_object_object_add(row,alias,json_object_get(peer));
        break;
    }
    if(!json_object_object_get(row,"result")) {
        auto outcome=json_object_object_get(row,"outcome");
        const bool success=outcome && json_object_is_type(outcome,json_type_string) &&
            std::strcmp(json_object_get_string(outcome),"success")==0;
        json_object_object_add(row,"result",json_object_new_string(success?"success":"failure"));
    }
    return row;
}

std::string csvEscape(const std::string& value) {
    const auto first=value.find_first_not_of(" \t\r\n");
    const bool formula=first!=std::string::npos && std::strchr("=+-@",value[first]);
    bool quote=false;
    for(std::size_t i=0;i<value.size() && !quote;++i)
        quote=value[i]==',' || value[i]=='"' || value[i]=='\n' || value[i]=='\r';
    if(!quote && !formula) return value;
    std::string escaped(formula?"\"'":"\"");
    for(std::size_t i=0;i<value.size();++i) {
        if(value[i]=='"') escaped+="\"\"";
        else escaped+=value[i];
    }
    escaped+='"';
    return escaped;
}

std::string csvValue(json_object* item,const char* name) {
    if(std::strcmp(name,"time_ms")==0) return std::to_string(eventTimeMs(item));
    auto value=json_object_object_get(item,name);
    if(!value) return std::string();
    if(json_object_is_type(value,json_type_string))
        return csvEscape(std::string(json_object_get_string(value),json_object_get_string_len(value)));
    if(json_object_is_type(value,json_type_int)) return std::to_string(json_object_get_int64(value));
    if(json_object_is_type(value,json_type_boolean)) return json_object_get_boolean(value)?"true":"false";
    return std::string();
}

const char* const csvColumns[]={"time_ms","time","peer","operation","outcome","result","detail",
    "event_id","device_id","session_id","task_id","module","target","error_code","duration_ms","program_id","peer_ip",
    "exit_code","term_signal","output_bytes","retained_bytes","truncated"};

std::string csvRow(json_object* item) {
    std::string row;
    for(std::size_t i=0;i<sizeof(csvColumns)/sizeof(csvColumns[0]);++i) {
        if(i) row+=',';
        row+=csvValue(item,csvColumns[i]);
    }
    row+='\n';
    return row;
}

std::string csvHeader() {
    std::string header;
    for(std::size_t i=0;i<sizeof(csvColumns)/sizeof(csvColumns[0]);++i) {
        if(i) header+=',';
        header+=csvColumns[i];
    }
    header+='\n';
    return header;
}

std::size_t escapedSize(const std::string& text) {
    std::size_t size=0;
    for(unsigned char byte:text) {
        switch(byte) {
        case '"': case '\\': case '\b': case '\f': case '\n': case '\r': case '\t': size+=2; break;
        default: size+=byte<32?6:1; break;
        }
    }
    return size;
}

// 流式行读取：整文件绝不一次性载入，超长行整行丢弃并计入 skipped_lines。
class LineReader {
    int fd_;
    std::string buffer_;
    std::size_t start_=0;
    bool eof_=false, failed_=false;
    std::uint64_t remaining_;

    bool fill() {
        char chunk[lineChunkBytes];
        for(;;) {
            if(!remaining_) { eof_=true; return true; }
            const auto got=read(fd_,chunk,std::min<std::uint64_t>(sizeof(chunk),remaining_));
            if(got<0 && errno==EINTR) continue;
            if(got<0) { failed_=true; eof_=true; return false; }
            if(got==0) {
                failed_=remaining_!=std::numeric_limits<std::uint64_t>::max();
                eof_=true;
                return !failed_;
            }
            if(remaining_!=std::numeric_limits<std::uint64_t>::max()) remaining_-=got;
            buffer_.append(chunk,static_cast<std::size_t>(got));
            return true;
        }
    }
    void compact() {
        if(start_==buffer_.size()) { buffer_.clear(); start_=0; }
        else if(start_>=lineChunkBytes) { buffer_.erase(0,start_); start_=0; }
    }
    bool skipLongLine() {
        for(;;) {
            const auto newline=buffer_.find('\n',start_);
            if(newline!=std::string::npos) { start_=newline+1; compact(); return true; }
            buffer_.clear();
            start_=0;
            if(eof_) return true;
            if(!fill()) return false;
        }
    }
public:
    explicit LineReader(int fd,std::uint64_t length=std::numeric_limits<std::uint64_t>::max())
        : fd_(fd),remaining_(length) {}
    bool failed() const { return failed_; }
    bool next(std::string& line,bool& oversized) {
        oversized=false;
        for(;;) {
            const auto newline=buffer_.find('\n',start_);
            if(newline!=std::string::npos) {
                line.assign(buffer_,start_,newline-start_);
                start_=newline+1;
                compact();
                return true;
            }
            if(eof_) {
                if(start_>=buffer_.size()) return false;
                line.assign(buffer_,start_,buffer_.size()-start_);
                start_=buffer_.size();
                compact();
                return true;
            }
            if(buffer_.size()-start_>maximumLineBytes) {
                if(!skipLongLine()) return false;
                oversized=true;
                return true;
            }
            if(!fill() && failed_) return false;
        }
    }
};

Fd openAuditFile(const std::string& path) {
    try { return openPrivate(path,O_RDONLY); } catch(const std::exception&) { return Fd{-1}; }
}

// 按时间升序扫描（.3 最旧 -> .1 -> 当前），visitor 返回 false 提前结束。
void scanLog(const std::string& path,const std::function<bool(const std::string&,bool)>& visit) {
    for(int i=3;i>=0;--i) {
        const auto name=i?path+"."+std::to_string(i):path;
        auto file=openAuditFile(name);
        if(file.fd<0) continue;
        LineReader reader(file.fd);
        std::string line;
        bool oversized=false;
        while(reader.next(line,oversized)) {
            if(!visit(line,oversized)) return;
        }
    }
}

json_object* parseEvent(const std::string& line) {
    // Apply the same allowlist before filtering, recent views and every export,
    // including old log files written before redaction was enabled.
    Json item(json_tokener_parse(line.c_str()),json_object_put);
    if(!json_object_is_type(item.get(),json_type_object)) return nullptr;
    return normalizeEvent(item.get());
}

void countMatches(const std::string& path,const Filter& filter,std::size_t& total,std::size_t& skipped) {
    scanLog(path,[&filter,&total,&skipped](const std::string& line,bool oversized) {
        if(oversized) { ++skipped; return true; }
        if(line.empty()) return true;
        auto item=parseEvent(line);
        if(!item) { ++skipped; return true; }
        if(matchesFilter(item,filter)) ++total;
        json_object_put(item);
        return true;
    });
}
}

json_object* AuditLog::query(json_object* params) {
    const auto filter=parseFilter(params,true);
    Json result(json_object_new_object(),json_object_put);
    auto events=json_object_new_array();
    json_object_object_add(result.get(),"events",events);
    json_object_object_add(result.get(),"enabled",json_object_new_boolean(enabled()));
    json_object_object_add(result.get(),"offset",json_object_new_int64(filter.offset));
    json_object_object_add(result.get(),"limit",json_object_new_int64(static_cast<std::int64_t>(filter.limit)));
    if(!enabled()) {
        json_object_object_add(result.get(),"total",json_object_new_int64(0));
        json_object_object_add(result.get(),"skipped_lines",json_object_new_int64(0));
        json_object_object_add(result.get(),"truncated",json_object_new_boolean(false));
        return result.release();
    }
    std::lock_guard<std::mutex> lock(mutex_);
    std::size_t total=0,skipped=0;
    countMatches(path_,filter,total,skipped);

    // 日志是追加写，文件内时间升序；倒序分页即取升序的尾部窗口，只需缓存一页。
    const auto first=static_cast<std::size_t>(filter.offset)>=total?total:
        total-static_cast<std::size_t>(filter.offset)>filter.limit?
            total-static_cast<std::size_t>(filter.offset)-filter.limit:0;
    const auto last=static_cast<std::size_t>(filter.offset)>=total?0:total-static_cast<std::size_t>(filter.offset);
    std::deque<Json> page;
    std::size_t index=0, bytes=0;
    if(last>first) {
        scanLog(path_,[&](const std::string& line,bool oversized) {
            if(oversized || line.empty()) return true;
            auto item=parseEvent(line);
            if(!item) return true;
            const bool keep=matchesFilter(item,filter);
            if(keep && index>=first && index<last) {
                Json normalized(json_object_get(item),json_object_put);
                const int flags=JSON_C_TO_STRING_PLAIN|JSON_C_TO_STRING_NOSLASHESCAPE;
                std::size_t length=0;
                json_object_to_json_string_length(normalized.get(),flags,&length);
                bytes+=length+1;
                page.push_back(std::move(normalized));
                while(bytes>responseBudget) {
                    json_object_to_json_string_length(page.front().get(),flags,&length);
                    bytes-=length+1;
                    page.pop_front();
                }
            }
            if(keep) ++index;
            json_object_put(item);
            return index<last;
        });
    }
    for(auto i=page.rbegin();i!=page.rend();++i) json_object_array_add(events,i->release());
    json_object_object_add(result.get(),"total",json_object_new_int64(static_cast<std::int64_t>(total)));
    json_object_object_add(result.get(),"skipped_lines",json_object_new_int64(static_cast<std::int64_t>(skipped)));
    json_object_object_add(result.get(),"truncated",
        json_object_new_boolean(static_cast<std::size_t>(filter.offset)+page.size()<total));
    return result.release();
}

json_object* AuditLog::exportJson(json_object* params) {
    const auto filter=parseFilter(params,false);
    Json result(json_object_new_object(),json_object_put);
    json_object_object_add(result.get(),"format",json_object_new_string("json"));
    json_object_object_add(result.get(),"enabled",json_object_new_boolean(enabled()));
    std::string content;
    std::size_t total=0,skipped=0;
    bool truncated=false;
    if(enabled()) {
        std::lock_guard<std::mutex> lock(mutex_);
        countMatches(path_,filter,total,skipped);
        // Preserve whole records and reserve space for the outer JSON envelope.
        std::deque<std::string> lines;
        std::size_t bytes=0;
        scanLog(path_,[&filter,&lines,&bytes,&truncated](const std::string& line,bool oversized) {
            if(oversized || line.empty()) return true;
            auto item=parseEvent(line);
            if(!item) return true;
            if(matchesFilter(item,filter)) {
                std::string encoded(json_object_to_json_string_ext(item,JSON_C_TO_STRING_PLAIN));
                encoded+='\n';
                const auto length=escapedSize(encoded);
                if(length>responseBudget) { truncated=true; json_object_put(item); return true; }
                bytes+=length;
                lines.push_back(std::move(encoded));
                while(bytes>responseBudget) {
                    bytes-=escapedSize(lines.front());
                    lines.pop_front();
                    truncated=true;
                }
            }
            json_object_put(item);
            return true;
        });
        for(auto i=lines.rbegin();i!=lines.rend();++i) content+=*i;
    }
    json_object_object_add(result.get(),"content",json_object_new_string_len(content.data(),content.size()));
    json_object_object_add(result.get(),"total",json_object_new_int64(static_cast<std::int64_t>(total)));
    json_object_object_add(result.get(),"skipped_lines",json_object_new_int64(static_cast<std::int64_t>(skipped)));
    json_object_object_add(result.get(),"truncated",json_object_new_boolean(truncated));
    return result.release();
}

json_object* AuditLog::exportCsv(json_object* params) {
    const auto filter=parseFilter(params,false);
    Json result(json_object_new_object(),json_object_put);
    json_object_object_add(result.get(),"format",json_object_new_string("csv"));
    json_object_object_add(result.get(),"enabled",json_object_new_boolean(enabled()));
    std::string content=csvHeader();
    std::size_t total=0,skipped=0;
    bool truncated=false;
    if(enabled()) {
        std::lock_guard<std::mutex> lock(mutex_);
        countMatches(path_,filter,total,skipped);
        std::deque<std::string> rows;
        std::size_t bytes=escapedSize(content);
        scanLog(path_,[&filter,&rows,&bytes,&truncated](const std::string& line,bool oversized) {
            if(oversized || line.empty()) return true;
            auto item=parseEvent(line);
            if(!item) return true;
            if(matchesFilter(item,filter)) {
                const auto row=csvRow(item);
                const auto length=escapedSize(row);
                if(length>responseBudget) { truncated=true; json_object_put(item); return true; }
                bytes+=length;
                rows.push_back(row);
                while(bytes>responseBudget) {
                    bytes-=escapedSize(rows.front());
                    rows.pop_front();
                    truncated=true;
                }
            }
            json_object_put(item);
            return true;
        });
        for(auto i=rows.rbegin();i!=rows.rend();++i) content+=*i;
    }
    json_object_object_add(result.get(),"content",json_object_new_string_len(content.data(),content.size()));
    json_object_object_add(result.get(),"total",json_object_new_int64(static_cast<std::int64_t>(total)));
    json_object_object_add(result.get(),"skipped_lines",json_object_new_int64(static_cast<std::int64_t>(skipped)));
    json_object_object_add(result.get(),"truncated",json_object_new_boolean(truncated));
    return result.release();
}

namespace {
// Pin all four inode/length pairs while holding the writer lock. Rotation and
// append can continue during export, without changing the snapshot.
class Snapshot final : public AuditExport {
    ResourceLease lease_;
    Filter filter_;
    bool csv_;
    std::vector<Fd> files_;
    std::vector<std::unique_ptr<LineReader>> readers_;
    std::size_t file_=0,total_=0,skipped_=0;
    std::uint32_t sequence_=0;
public:
    Snapshot(Resources& resources,const std::string& path,json_object* params,bool csv)
        :lease_(resources,ResourceKind::Stream),filter_(parseFilter(params,false)),csv_(csv) {
        if(!lease_) throw ResourceLimitExceeded("Audit export stream limit reached");
        for(int i=3;i>=0;--i) {
            auto file=openPrivate(i?path+"."+std::to_string(i):path,O_RDONLY);
            if(file.fd<0) continue;
            struct stat info{};
            if(fstat(file.fd,&info) || info.st_size<0) throw std::runtime_error("Cannot snapshot audit size");
            files_.push_back(std::move(file));
            readers_.emplace_back(new LineReader(files_.back().fd,info.st_size));
        }
    }
    bool finished() const override {return file_==readers_.size();}
    json_object* next(std::uint32_t sequence) override {
        if(sequence!=sequence_) throw std::runtime_error("Unexpected audit export sequence");
        std::string content=csv_ && !sequence?csvHeader():std::string{};
        std::size_t scanned=0;
        while(!finished() && scanned<1024 && content.size()<65536) {
            auto& reader=*readers_[file_];
            std::string line;
            bool oversized=false;
            if(!reader.next(line,oversized)) {
                if(reader.failed()) throw std::runtime_error("Audit snapshot was truncated");
                ++file_;
                continue;
            }
            ++scanned;
            if(oversized || line.size()>65536) { ++skipped_; continue; }
            Json item(parseEvent(line),json_object_put);
            if(!item) { ++skipped_; continue; }
            if(!matchesFilter(item.get(),filter_)) continue;
            if(csv_) content+=csvRow(item.get());
            else {
                content+=json_object_to_json_string_ext(item.get(),JSON_C_TO_STRING_PLAIN);
                content+='\n';
            }
            ++total_;
        }
        if(escapedSize(content)>responseBudget) throw std::runtime_error("Audit record exceeds frame limit");
        auto result=json_object_new_object();
        json_object_object_add(result,"sequence",json_object_new_uint64(sequence_++));
        json_object_object_add(result,"content",json_object_new_string_len(content.data(),content.size()));
        json_object_object_add(result,"total",json_object_new_uint64(total_));
        json_object_object_add(result,"skipped_lines",json_object_new_uint64(skipped_));
        json_object_object_add(result,"more",json_object_new_boolean(!finished()));
        return result;
    }
};
}
std::unique_ptr<AuditExport> AuditLog::snapshot(Resources& resources,json_object* params,bool csv) {
    if(!enabled()) throw std::runtime_error("Audit is disabled");
    std::lock_guard<std::mutex> lock(mutex_);
    return std::unique_ptr<AuditExport>(new Snapshot(resources,path_,params,csv));
}
