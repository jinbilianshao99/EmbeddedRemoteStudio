#include "file_policy.hpp"
#include "editor_backup.hpp"
#include "confirmation.hpp"
#ifdef STUDIO_WITH_ICONV
#include <iconv.h>
#endif
#include <linux/fs.h>
#include <sys/ioctl.h>
#include <openssl/sha.h>
#include "editor.hpp"
#include "protocol.hpp"
#include "stage.hpp"

#include <fcntl.h>
#include <linux/magic.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/vfs.h>
#include <sys/xattr.h>
#include <unistd.h>
#include <algorithm>
#include <array>
#include <chrono>
#include <cerrno>
#include <mutex>
#include <memory>
#include <vector>

namespace {
std::mutex editLock;

void require(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
}

struct Fd {
    int value;
    ~Fd() { if (value>=0) close(value); }
};

std::string identity(const struct stat& info) {
    return std::to_string(info.st_dev)+":"+std::to_string(info.st_ino)+":"+std::to_string(info.st_size)+":"+
        std::to_string(info.st_mtim.tv_sec)+":"+std::to_string(info.st_mtim.tv_nsec)+":"+
        std::to_string(info.st_ctim.tv_sec)+":"+std::to_string(info.st_ctim.tv_nsec);
}

// Protocol 3 already treats versions as opaque strings. Keep ctime and device
// identity in this stronger token as well as size, nanosecond mtime and inode.
std::string version(const struct stat& info) {
    const auto key=identity(info);
    unsigned char digest[SHA256_DIGEST_LENGTH];
    if(!SHA256(reinterpret_cast<const unsigned char*>(key.data()),key.size(),digest))
        throw std::runtime_error("Cannot compute file version");
    const char digits[]="0123456789abcdef";
    std::string result;
    result.reserve(32);
    for(unsigned i=0;i<16;++i) {
        result+=digits[digest[i]>>4];
        result+=digits[digest[i]&15];
    }
    return result;
}

bool isText(const std::string& text) {
    if(text.size()>3*studio::maxEditorBytes) return false;
    // Validate Unicode scalar values, and reject controls that the editor cannot round-trip.
    for(std::size_t i=0;i<text.size();) {
        const auto first=static_cast<unsigned char>(text[i++]);
        if(first<0x80) {
            if((first<0x20 && first!='\t' && first!='\n' && first!='\r') || first==0x7f) return false;
            continue;
        }
        if(first<0xc2 || first>0xf4) return false;
        unsigned count=first<0xe0?1:first<0xf0?2:3;
        unsigned code=first & (0x7f >> (count+1));
        if(count>text.size()-i) return false;
        for(unsigned n=0;n<count;++n) {
            const auto byte=static_cast<unsigned char>(text[i++]);
            if((byte&0xc0)!=0x80) return false;
            code=(code<<6)|(byte&0x3f);
        }
        if((count==2 && code<0x800) || (count==3 && code<0x10000) ||
            (code>=0xd800 && code<=0xdfff) || code>0x10ffff ||
            code==0x2028 || code==0x2029) return false;
    }
    return true;
}

class Source {
    const std::string name_;
    static std::string nameOf(const std::string& path) {
        require(!path.empty() && path.front()=='/' && path.find('\0')==std::string::npos,
                "Expected an absolute Linux path");
        auto name=path.substr(path.rfind('/')+1);
        require(!name.empty() && name!="." && name!="..","Invalid editor filename");
        return name;
    }
public:
    Fd parent, entry, file;
    struct stat original{};
    explicit Source(const std::string& path, std::uint64_t limit = studio::maxEditorBytes,bool mutation=false) : name_(nameOf(path)),
        parent{file_policy::openParent(path,mutation)},
        entry{parent.value<0?-1:openat(parent.value,name_.c_str(),O_PATH|O_NOFOLLOW|O_CLOEXEC)},
        file{-1} {
        struct statfs fs{};
        require(entry.value>=0 && fstat(entry.value,&original)==0 && S_ISREG(original.st_mode),
                "Editor requires a regular file");
        if(original.st_size<0 || uint64_t(original.st_size)>limit) throw EditorFileTooLarge{};
        require(fstatfs(entry.value,&fs)==0 && fs.f_type!=PROC_SUPER_MAGIC && fs.f_type!=SYSFS_MAGIC,
                "Cannot edit procfs or sysfs");
        file.value=open(("/proc/self/fd/"+std::to_string(entry.value)).c_str(),O_RDONLY|O_CLOEXEC|O_NONBLOCK);
        require(file.value>=0,"Cannot read source file");
    }
    const std::string& name() const { return name_; }
    void verify() const {
        struct stat current{};
        if(fstatat(parent.value,name_.c_str(),&current,AT_SYMLINK_NOFOLLOW)!=0) throw EditConflict{};
        if(identity(current)!=identity(original)) throw EditConflict(version(current));
    }
    void readAt(void* buffer,std::size_t size,off_t position) const {
        auto out=static_cast<char*>(buffer);
        std::size_t offset=0;
        while(offset<size) {
            auto count=pread(file.value,out+offset,size-offset,position+offset);
            if(count<0 && errno==EINTR) continue;
            if(count==0) throw EditConflict{};
            require(count>0,"Cannot read source file");
            offset+=count;
        }
    }
};

void copyAttributes(int source,int target,const struct stat& info) {
    struct stat staged{};
    require(fstat(target,&staged)==0,"Cannot stat staged file");
    if(staged.st_uid!=info.st_uid || staged.st_gid!=info.st_gid)
        require(fchown(target,info.st_uid,info.st_gid)==0,"Cannot preserve ownership");
    require(fchmod(target,info.st_mode&07777)==0,"Cannot preserve file mode");
    auto length=flistxattr(source,nullptr,0);
    if(length<0 && errno==ENOTSUP) return;
    require(length>=0,"Cannot list file attributes");
    if(!length) return;
    std::vector<char> names(length);
    require(flistxattr(source,names.data(),names.size())==length,"File attributes changed");
    for(std::size_t offset=0;offset<names.size();) {
        const auto name=std::string(names.data()+offset);
        const auto size=fgetxattr(source,name.c_str(),nullptr,0);
        require(size>=0,"Cannot read file attribute");
        std::vector<char> value(size);
        require(fgetxattr(source,name.c_str(),value.data(),value.size())==size &&
                fsetxattr(target,name.c_str(),value.data(),value.size(),0)==0,"Cannot preserve file attribute");
        offset+=name.size()+1;
    }
}

class Stage {
    StagedPayload payload_;
public:
    Stage(int parent,const std::string& prefix) : payload_(parent,prefix) {}
    int fd() const { return payload_.fd(); }
    const std::string& name() const { return payload_.name(); }
    bool publishBackup(const std::string& name) const { return payload_.linkAs(name); }
    bool replace(const std::string& name) const { return payload_.replace(name); }
    void append(const char* data,std::size_t size) {
        std::size_t offset=0;
        while(offset<size) {
            const auto count=write(fd(),data+offset,size-offset);
            if(count<0 && errno==EINTR) continue;
            requireFileIo(count>0,"Cannot write staged editor file",count<0?errno:0);
            offset+=count;
        }
    }
    void sync(const Source& source) {
        copyAttributes(source.file.value,fd(),source.original);
        const auto synced=fsync(fd());
        requireFileIo(synced==0,"Cannot synchronize staged editor file",errno);
    }

};

void validateSave(const Source& source,const std::string& expected) {
    const auto current=version(source.original);
    if(current!=expected) throw EditConflict(current);
    require((source.original.st_mode&(S_ISUID|S_ISGID))==0,"Cannot edit a set-ID file");
}

std::size_t pageLength(const Source& source,std::uint64_t offset) {
    const auto size=static_cast<std::uint64_t>(source.original.st_size);
    require(offset<=size && offset%studio::hexPageBytes==0,"Invalid HEX page offset");
    return std::min<std::uint64_t>(size-offset,studio::hexPageBytes);
}

int hexDigit(char ch) {
    if(ch>='0' && ch<='9') return ch-'0';
    if(ch>='a' && ch<='f') return ch-'a'+10;
    if(ch>='A' && ch<='F') return ch-'A'+10;
    throw std::runtime_error("Invalid hexadecimal digit");
}

std::string parseHex(const std::string& hex,std::size_t maximum) {
    require(hex.size()<=maximum*2 && hex.size()%2==0,"Invalid hexadecimal length");
    std::string data;
    data.reserve(hex.size()/2);
    for(std::size_t i=0;i<hex.size();i+=2)
        data+=static_cast<char>(16*hexDigit(hex[i])+hexDigit(hex[i+1]));
    return data;
}

// Each control reply is independently bounded. A page never splits either a
// multi-byte code point or the two bytes of CRLF, even across a long line.
struct UnrecognizedText : std::runtime_error {
    UnrecognizedText():std::runtime_error("Unrecognized encoding or incomplete character; use HEX or download") {}
};
struct TextPage {
    std::string text,encoding;
    std::size_t bytes=0;
};
#ifdef STUDIO_WITH_ICONV
bool transcode(const std::string& input,const char* from,const char* to,std::string& result) {
    const auto converter=iconv_open(to,from);
    if(converter==(iconv_t)-1) return false;
    std::string out(input.size()*3+8,'\0');
    auto in=const_cast<char*>(input.data());
    auto target=&out[0];
    std::size_t left=input.size(),room=out.size();
    const auto rc=iconv(converter,&in,&left,&target,&room);
    iconv_close(converter);
    if(rc!=0 || left!=0) return false;
    out.resize(out.size()-room);
    result.swap(out);
    return true;
}
#endif

template<class Reader>
TextPage extract(const Reader& source,std::uint64_t offset,std::size_t limit,const std::string& requested) {
    const auto total=std::uint64_t(source.original.st_size);
    require(offset<=total && limit<=studio::maxEditorBytes,"Invalid text page range");
    const auto count=std::min<std::uint64_t>(limit,total-offset);
    std::string raw(count+(offset+count<total),'\0');
    if(!raw.empty()) source.readAt(&raw[0],raw.size(),offset);
    if(offset && !raw.empty() && raw[0]=='\n') {
        char previous;
        source.readAt(&previous,1,offset-1);
        require(previous!='\r',"Page begins in the middle of CRLF");
    }
    const bool partial=raw.size()>count;
    const bool pair=partial && count && raw[count-1]=='\r' && raw[count]=='\n';
    const auto next=partial?static_cast<unsigned char>(raw[count]):0;
    raw.resize(count-pair);
    const bool bom=offset==0 && raw.compare(0,3,"\xef\xbb\xbf")==0;
    TextPage page;
    if(requested!="GBK" || bom) {
        auto utf=raw;
        if(partial && !pair && (next&0xc0)==0x80 && !utf.empty()) {
            auto pos=utf.size()-1;
            while(pos>0 && utf.size()-pos<4 && (utf[pos]&0xc0)==0x80) --pos;
            const auto lead=static_cast<unsigned char>(utf[pos]);
            const unsigned width=lead<0xc2?0:lead<0xe0?2:lead<0xf0?3:lead<=0xf4?4:0;
            if(width>utf.size()-pos) utf.resize(pos);
        }
        if((!utf.empty() || count==0) && isText(utf)) {
            const bool ascii=std::all_of(utf.begin(),utf.end(),[](unsigned char b){return b<128;});
            page.encoding=ascii?"ASCII":bom?"UTF-8 BOM":"UTF-8";
            page.bytes=utf.size();
            page.text.swap(utf);
            return page;
        }
    }
#ifdef STUDIO_WITH_ICONV
    if(!bom && (requested.empty() || requested=="GBK")) {
        // A missing trailing byte is tolerable only at an actual page boundary.
        if(partial && !raw.empty()) {
            std::size_t pos=0;
            while(pos<raw.size()) {
                const auto lead=static_cast<unsigned char>(raw[pos]);
                if(lead>=0x81 && lead<=0xfe && pos+1==raw.size()) {raw.resize(pos);break;}
                pos+=lead>=0x81 && lead<=0xfe?2:1;
            }
        }
        std::string roundTrip;
        if((!raw.empty() || count==0) && transcode(raw,"GBK","UTF-8",page.text) && isText(page.text) &&
           transcode(page.text,"UTF-8","GBK",roundTrip) && roundTrip==raw) {
            page.encoding="GBK";
            page.bytes=raw.size();
            return page;
        }
    }
#endif
    throw UnrecognizedText{};
}

template<class Reader>
void copyTo(const Reader& source,std::uint64_t first,std::uint64_t last,int fd) {
    std::array<char,studio::chunkSize> buffer;
    while(first<last) {
        const auto count=std::min<std::uint64_t>(last-first,buffer.size());
        source.readAt(buffer.data(),count,first);
        std::size_t done=0;
        while(done<count) {
            const auto n=write(fd,buffer.data()+done,count-done);
            if(n<0 && errno==EINTR) continue;
            requireFileIo(n>0,"Cannot write editor backup",n<0?errno:0);
            done+=n;
        }
        first+=count;
    }
}
std::string archive(const Source& source,const std::string& path,bool binary,bool region,
                    std::uint64_t offset,std::uint64_t count,std::uint64_t newLength) {
    source.verify();
    const auto first=region?offset:0;
    const auto length=region?count:std::uint64_t(source.original.st_size);
    return editor_backup::save(path,source.parent.value,binary,region,offset,newLength,length,[&](int fd){
        copyTo(source,first,first+length,fd);
        source.verify();
    });
}
void reportBackup(json_object* result,const std::string& backup,bool region) {
    if(!backup.empty()) {
        json_object_object_add(result,"backup",json_object_new_string(backup.c_str()));
        json_object_object_add(result,"backup_path",json_object_new_string(backup.c_str()));
        json_object_object_add(result,"backup_region",json_object_new_boolean(region));
    }
}

}
json_object* readTextFile(const std::string& path,std::uint64_t offset,std::size_t limit,
                          const std::string& encoding,const std::string& expected,bool detection) {
    Source source(path,studio::maxTransfer);
    const auto size=std::uint64_t(source.original.st_size);
    const auto token=version(source.original);
    if(!expected.empty() && token!=expected) throw EditConflict(token);
    require(limit>0 && offset<=size,"Invalid text range");
    TextPage page;
    try {
        page=extract(source,offset,std::min(limit,studio::maxEditorBytes),encoding);
    } catch(const UnrecognizedText&) {
        if(!detection) throw;
        source.verify();
        auto result=json_object_new_object();
        json_object_object_add(result,"encoding",json_object_new_string("UTF-8"));
        json_object_object_add(result,"confidence",json_object_new_double(0));
        json_object_object_add(result,"recognized",json_object_new_boolean(false));
        json_object_object_add(result,"eol",json_object_new_string("unknown"));
        json_object_object_add(result,"bom",json_object_new_boolean(false));
        return result;
    }
    source.verify();
    const auto& text=page.text;
    auto result=json_object_new_object();
    json_object_object_add(result,"version",json_object_new_string(token.c_str()));
    json_object_object_add(result,"version_token",json_object_new_string(token.c_str()));
    unsigned crlf=0,lf=0,cr=0;
    for(std::size_t i=0;i<text.size();++i) {
        if(text[i]=='\r') {
            if(i+1<text.size() && text[i+1]=='\n') {++crlf; ++i;}
            else ++cr;
        } else if(text[i]=='\n') ++lf;
    }
    const bool mixed=(crlf>0)+(cr>0)+(lf>0)>1;
    json_object_object_add(result,"encoding",json_object_new_string(page.encoding.c_str()));
    json_object_object_add(result,"recognized",json_object_new_boolean(true));
    json_object_object_add(result,"confidence",json_object_new_double(page.encoding=="GBK"?0.75:1.0));
    json_object_object_add(result,"bom",json_object_new_boolean(page.encoding=="UTF-8 BOM"));
    json_object_object_add(result,"eol",json_object_new_string(mixed?"mixed":crlf?"CRLF":cr?"CR":lf?"LF":"none"));
    json_object_object_add(result,"offset",json_object_new_uint64(offset));
    json_object_object_add(result,"page_bytes",json_object_new_uint64(page.bytes));
    json_object_object_add(result,"next_offset",json_object_new_uint64(offset+page.bytes));
    json_object_object_add(result,"size",json_object_new_uint64(size));
    json_object_object_add(result,"truncated",json_object_new_boolean(offset+page.bytes<size));
    json_object_object_add(result,"backup_before_save",json_object_new_boolean(editor_backup::settings().enabled));
    if(!detection) json_object_object_add(result,"text",json_object_new_string_len(text.data(),text.size()));
    return result;
}

json_object* saveTextFile(const std::string& path,const std::string& expected,const std::string& text,
                          std::uint64_t offset,std::uint64_t pageLength,const std::string& encoding) {
    require(isText(text),"Invalid text for this editor page");
    std::lock_guard<std::mutex> lock(editLock);
    Source source(path,studio::maxTransfer,true);
    validateSave(source,expected);
    const auto size=std::uint64_t(source.original.st_size);
    if(pageLength==UINT64_MAX) {
        require(!offset && size<=studio::maxEditorBytes,"Large file requires an explicit page range");
        pageLength=size;
    }
    require(offset<=size && pageLength<=studio::maxEditorBytes && pageLength<=size-offset,
            "Invalid text page range");
    // A zero-length replacement must not insert bytes into a multibyte
    // character. Empty files and insertion at a proven edge are unambiguous.
    require(pageLength || offset==0 || offset==size,"Reload the page before inserting text");
    const auto old=extract(source,offset,pageLength,encoding);
    require(old.bytes==pageLength,"Range ends in an incomplete character or CRLF");
    std::string encoded=text;
#ifdef STUDIO_WITH_ICONV
    if(old.encoding=="GBK") {
        std::string roundTrip;
        require(transcode(text,"UTF-8","GBK",encoded) && transcode(encoded,"GBK","UTF-8",roundTrip) &&
                roundTrip==text,"Text cannot round-trip through GBK");
    }
#endif
    require(encoded.size()<=studio::maxEditorBytes,"Text page exceeds 128 KiB");
    const auto newSize=size-pageLength+encoded.size();
    if(newSize>studio::maxTransfer) throw EditorFileTooLarge{};
    const auto dir=source.parent.value;
    const auto& policy=editor_backup::settings();
    const bool region=size>policy.quota;
    const auto reserve=std::uint64_t(8u*1024*1024);
    auto required=newSize+reserve;
    if(policy.enabled) {
        const auto backupBytes=region?pageLength:size;
        if(policy.parent.empty()) required+=backupBytes;
        else {
            Fd state{file_policy::openDirectory(policy.parent)};
            struct stat volume{};
            require(!fstat(state.value,&volume),"Cannot inspect the backup filesystem");
            if(volume.st_dev==source.original.st_dev) required+=backupBytes;
            else ensureFileSpace(state.value,backupBytes+reserve);
        }
    }
    ensureFileSpace(dir,required);
    Stage replacement(dir,".ers-edit-");
    const int allocation=newSize?posix_fallocate(replacement.fd(),0,newSize):0;
    requireFileIo(allocation!=ENOSPC && allocation!=EDQUOT,"Cannot reserve editor space",allocation);
    copyTo(source,0,offset,replacement.fd());
    replacement.append(encoded.data(),encoded.size());
    copyTo(source,offset+pageLength,size,replacement.fd());
    replacement.sync(source);
    const auto backup=archive(source,path,false,region,offset,pageLength,encoded.size());
    source.verify();
    require(replacement.replace(source.name()),"Cannot replace source file");
    require(fsync(dir)==0,"File replaced, but cannot synchronize its directory");
    struct stat current{};
    require(fstat(replacement.fd(),&current)==0,"File replaced, but cannot read its new version");
    const auto newVersion=version(current);
    auto result=json_object_new_object();
    json_object_object_add(result,"version",json_object_new_string(newVersion.c_str()));
    json_object_object_add(result,"new_version",json_object_new_string(newVersion.c_str()));
    json_object_object_add(result,"size",json_object_new_uint64(newSize));
    json_object_object_add(result,"offset",json_object_new_uint64(offset));
    json_object_object_add(result,"page_bytes",json_object_new_uint64(encoded.size()));
    json_object_object_add(result,"next_offset",json_object_new_uint64(offset+encoded.size()));
    json_object_object_add(result,"truncated",json_object_new_boolean(offset+encoded.size()<newSize));
    reportBackup(result,backup,region);
    if(source.original.st_nlink>1)
        json_object_object_add(result,"warning",json_object_new_string("Other hard links retain the previous inode"));
    if(allocation) json_object_object_add(result,"allocation_warning",json_object_new_boolean(true));
    return result;
}
namespace {
std::string hexString(const std::string& bytes) {
    std::string output;
    output.reserve(bytes.size()*2);
    constexpr char digits[]="0123456789abcdef";
    for(unsigned char b:bytes) {output+=digits[b>>4];output+=digits[b&15];}
    return output;
}
bool overwrite(int fd,const std::string& bytes,std::uint64_t offset,std::size_t& done) {
    while(done<bytes.size()) {
        const auto n=pwrite(fd,bytes.data()+done,bytes.size()-done,offset+done);
        if(n<0 && errno==EINTR) continue;
        if(n<=0) return false;
        done+=n;
    }
    return fsync(fd)==0;
}
bool verifySegment(int fd,const std::string& bytes,std::uint64_t offset) {
    std::array<char,studio::chunkSize> check;
    std::size_t done=0;
    while(done<bytes.size()) {
        const auto n=pread(fd,check.data(),std::min(check.size(),bytes.size()-done),offset+done);
        if(n<0 && errno==EINTR) continue;
        if(n<=0 || bytes.compare(done,n,check.data(),n)!=0) return false;
        done+=n;
    }
    return true;
}
}
json_object* readHexPage(const std::string& path,std::uint64_t offset,std::size_t length,
                         const std::string& expected,std::string* content) {
    Source source(path,INT64_MAX);
    const auto size=std::uint64_t(source.original.st_size);
    const auto token=version(source.original);
    if(!expected.empty() && token!=expected) throw EditConflict(token);
    require(offset<=size && length && length<=studio::chunkSize,"Invalid HEX range");
    const auto count=std::min<std::uint64_t>(size-offset,length);
    std::string bytes(count,'\0');
    if(count) source.readAt(&bytes[0],count,offset);
    source.verify();
    auto result=json_object_new_object();
    json_object_object_add(result,"offset",json_object_new_uint64(offset));
    json_object_object_add(result,"size",json_object_new_uint64(size));
    json_object_object_add(result,"editable",json_object_new_boolean(count && source.original.st_nlink==1 &&
        !(source.original.st_mode&(S_ISUID|S_ISGID))));
    if(content) content->swap(bytes);
    else {
        const auto hex=hexString(bytes);
        json_object_object_add(result,"hex",json_object_new_string_len(hex.data(),hex.size()));
    }
    json_object_object_add(result,"version",json_object_new_string(token.c_str()));
    json_object_object_add(result,"range_io",json_object_new_boolean(true));
    return result;
}

json_object* saveHexPage(const std::string& path,const std::string& expected,std::uint64_t offset,
                         const std::string& hex,bool region,std::size_t declaredLength) {
    return saveHexBytes(path,expected,offset,parseHex(hex,studio::chunkSize),region,declaredLength);
}

json_object* saveHexBytes(const std::string& path,const std::string& expected,std::uint64_t offset,
                          const std::string& bytes,bool region,std::size_t declaredLength) {
    require(bytes.size()<=studio::chunkSize,"HEX page exceeds 64 KiB");
    std::lock_guard<std::mutex> lock(editLock);
    Source source(path,INT64_MAX,true);
    validateSave(source,expected);
    const auto size=std::uint64_t(source.original.st_size);
    if(!declaredLength) declaredLength=pageLength(source,offset);
    require(!bytes.empty() && bytes.size()==declaredLength && offset<=size && bytes.size()<=size-offset,
            "HEX saves require exactly the declared number of bytes inside the file");
    require(source.original.st_nlink==1,"Refusing in-place writes to a hard-linked file");
    // The original regular file was opened O_PATH | O_NOFOLLOW. Reopen its
    // pinned handle, never the mutable pathname, so no replacement can turn
    // this path into the separate block-device write operation.
    Fd target{open(("/proc/self/fd/"+std::to_string(source.entry.value)).c_str(),O_RDWR|O_CLOEXEC|O_NONBLOCK)};
    require(target.value>=0 && !flock(target.value,LOCK_EX|LOCK_NB),"Cannot exclusively open editable regular file");
    struct stat current{};
    require(!fstat(target.value,&current) && S_ISREG(current.st_mode),"Expected a writable regular file");
    if(identity(current)!=identity(source.original)) throw EditConflict(version(current));
    const auto cap=fgetxattr(target.value,"security.capability",nullptr,0);
    require(cap<0 && (errno==ENODATA || errno==ENOTSUP),"Refusing to change a file with special capabilities");
    std::string old(bytes.size(),'\0');
    source.readAt(&old[0],old.size(),offset);
    // Legacy v3 clients expect a complete backup for small files. New clients
    // request range-only rollback; large files always use bounded range backups.
    region=region || size>studio::maxHexEditBytes || size>editor_backup::settings().quota;
    const auto backup=archive(source,path,true,region,offset,bytes.size(),bytes.size());
    source.verify();
    std::size_t written=0;
    if(!overwrite(target.value,bytes,offset,written) || !verifySegment(target.value,bytes,offset)) {
        if(!written) throw std::runtime_error("HEX write failed before modification");
        // Do not undo a concurrent writer's changes. If we cannot establish
        // ownership of the partial change, preserve the backup for inspection.
        std::size_t restored=0;
        if(!fstat(target.value,&current) && current.st_size==source.original.st_size &&
           current.st_nlink==1 && verifySegment(target.value,bytes.substr(0,written),offset) &&
           overwrite(target.value,old.substr(0,written),offset,restored) &&
           verifySegment(target.value,old,offset))
            throw std::runtime_error("HEX write failed; original range restored and verified");
        throw std::runtime_error("HEX write or verification failed; inspect private backup before retrying: "+backup);
    }
    require(!fstat(target.value,&current) && current.st_size==source.original.st_size,
            "HEX write verified but file length changed externally");
    struct stat named{};
    if(fstatat(source.parent.value,source.name().c_str(),&named,AT_SYMLINK_NOFOLLOW) ||
       identity(named)!=identity(current)) throw EditConflict{};
    auto result=json_object_new_object();
    json_object_object_add(result,"version",json_object_new_string(version(current).c_str()));
    json_object_object_add(result,"size",json_object_new_uint64(size));
    json_object_object_add(result,"offset",json_object_new_uint64(offset));
    json_object_object_add(result,"length",json_object_new_uint64(bytes.size()));
    json_object_object_add(result,"verified",json_object_new_boolean(true));
    reportBackup(result,backup,region);
    return result;
}

json_object* hexDiff(const std::string& a,const std::string& b,std::uint64_t offset,std::uint64_t length) {
    Source left(a,INT64_MAX),right(b,INT64_MAX);
    const auto leftSize=std::uint64_t(left.original.st_size),rightSize=std::uint64_t(right.original.st_size);
    const auto size=std::max(leftSize,rightSize);
    require(offset<=size && length && length<=8u*1024*1024,"HEX_DIFF length must be 1 to 8 MiB per request");
    const auto end=offset+std::min(length,size-offset);
    std::unique_ptr<json_object,decltype(&json_object_put)> result(json_object_new_object(),json_object_put);
    auto blocks=json_object_new_array();
    json_object_object_add(result.get(),"blocks",blocks);
    std::array<char,studio::hexPageBytes> first,second;
    while(offset<end) {
        const auto n=std::min<std::uint64_t>(end-offset,first.size());
        const auto l=offset<leftSize?std::min(leftSize-offset,n):0;
        const auto r=offset<rightSize?std::min(rightSize-offset,n):0;
        if(l) left.readAt(first.data(),l,offset);
        if(r) right.readAt(second.data(),r,offset);
        if(l!=r || !std::equal(first.begin(),first.begin()+l,second.begin())) {
            auto row=json_object_new_object();
            json_object_object_add(row,"offset",json_object_new_uint64(offset));
            json_object_object_add(row,"length_a",json_object_new_uint64(l));
            json_object_object_add(row,"length_b",json_object_new_uint64(r));
            json_object_array_add(blocks,row);
        }
        offset+=n;
    }
    left.verify();right.verify();
    json_object_object_add(result.get(),"next_offset",json_object_new_uint64(end));
    json_object_object_add(result.get(),"more",json_object_new_boolean(end<size));
    json_object_object_add(result.get(),"version_a",json_object_new_string(version(left.original).c_str()));
    json_object_object_add(result.get(),"version_b",json_object_new_string(version(right.original).c_str()));
    return result.release();
}
json_object* findHex(const std::string& path,const std::string& hex,std::uint64_t offset,unsigned maxHits) {
    require(maxHits && maxHits<=100,"Invalid HEX hit limit");
    using Clock=std::chrono::steady_clock;
    const auto pattern=parseHex(hex,256);
    require(!pattern.empty(),"HEX search requires at least one byte");
    Source source(path,INT64_MAX);
    const auto size=std::uint64_t(source.original.st_size);
    require(offset<=size,"HEX search offset exceeds the file size");
    std::vector<std::size_t> fallback(pattern.size());
    for(std::size_t i=1,k=0;i<pattern.size();++i) {
        while(k && pattern[i]!=pattern[k]) k=fallback[k-1];
        if(pattern[i]==pattern[k]) ++k;
        fallback[i]=k;
    }

    std::unique_ptr<json_object,decltype(&json_object_put)> result(json_object_new_object(),json_object_put);
    auto hits=json_object_new_array();
    json_object_object_add(result.get(),"matches",hits);
    std::array<char,studio::chunkSize> buffer;
    const auto deadline=Clock::now()+std::chrono::seconds(6);
    std::size_t matched=0;
    auto position=offset;
    for(;position<size && Clock::now()<deadline && json_object_array_length(hits)<maxHits;) {
        const auto count=std::min<std::uint64_t>(size-position,buffer.size());
        source.readAt(buffer.data(),count,position);
        for(std::size_t i=0;i<count && json_object_array_length(hits)<maxHits;++i,++position) {
            const auto value=buffer[i];
            while(matched && value!=pattern[matched]) matched=fallback[matched-1];
            if(value==pattern[matched]) ++matched;
            if(matched==pattern.size()) {
                json_object_array_add(hits,json_object_new_uint64(position+1-pattern.size()));
                matched=fallback[matched-1];
            }
        }
    }
    source.verify();
    json_object_object_add(result.get(),"more",json_object_new_boolean(position<size));
    json_object_object_add(result.get(),"next_offset",json_object_new_uint64(position<size?position-matched:size));
    json_object_object_add(result.get(),"version",json_object_new_string(version(source.original).c_str()));
    return result.release();
}

void copyFileAtomic(const std::string& from,const std::string& to,bool move) {
    require(!to.empty() && to.front()=='/' && to.find('\0')==std::string::npos,
            "Expected an absolute Linux destination");
    const auto slash=to.rfind('/');
    const auto name=to.substr(slash+1);
    require(!name.empty() && name!="." && name!="..","Invalid destination filename");
    std::lock_guard<std::mutex> lock(editLock);
    Source source(from,studio::maxTransfer,move);
    require((source.original.st_mode&(S_ISUID|S_ISGID))==0,"Cannot copy a set-ID file");
    Fd dir{file_policy::openParent(to,true)};
    require(dir.value>=0,"Cannot open copy destination directory");
    ensureFileSpace(dir.value,std::uint64_t(source.original.st_size)+8u*1024*1024);
    Stage copy(dir.value,".ers-copy-");
    copyTo(source,0,source.original.st_size,copy.fd());
    copy.sync(source);
    source.verify();
    require(copy.publishBackup(name),
            "Cannot publish copy. Destination may already exist");
    require(fsync(dir.value)==0,"Copy published, but directory synchronization failed");
    if(move) {
        source.verify();
        require(unlinkat(source.parent.value,source.name().c_str(),0)==0,
                "Copy published, but original could not be removed");
        require(fsync(source.parent.value)==0,"Move published, but original directory synchronization failed");
    }
}


std::string resolveEditorPath(const std::string& path,bool follow) {
    require(!path.empty() && path.front()=='/' && path.find('\0')==std::string::npos,
            "Expected an absolute Linux path");
    auto resolved=file_policy::resolve(path,follow);
    if(!follow) {
        // Check every component without following directory links.
        const auto slash=resolved.rfind('/');
        Fd parent{file_policy::openDirectory(slash?resolved.substr(0,slash):"/",O_PATH)};
        struct stat entry{};
        if(fstatat(parent.value,resolved.c_str()+slash+1,&entry,AT_SYMLINK_NOFOLLOW)!=0)
            throw std::system_error(errno,std::generic_category());
        if(S_ISLNK(entry.st_mode)) throw FileLinkRejected{};
    }
    return resolved;
}

json_object* blockHexPage(const std::string& path,std::uint64_t offset,bool writing,
                          bool danger,const std::string& expected,const std::string& hex) {
    if(writing && !danger) throw BlockAlignmentError();
    std::lock_guard<std::mutex> lock(editLock);
    Fd device{file_policy::openEntry(path,O_NONBLOCK|(writing?O_RDWR|O_EXCL:O_RDONLY),writing)};
    struct stat info{};
    std::uint64_t size=0;
    int sector=0;
    require(device.value>=0 && !fstat(device.value,&info) && S_ISBLK(info.st_mode) &&
            !ioctl(device.value,BLKSSZGET,&sector) && sector>0 &&
            !ioctl(device.value,BLKGETSIZE64,&size) && size<=INT64_MAX && offset<size,
            "Block device unavailable, busy or offset out of bounds");
    const auto count=std::min<std::uint64_t>(size-offset,studio::hexPageBytes);
    const auto aligned=offset%sector==0 && count%sector==0;
    if(writing && (!aligned || hex.size()!=2*count)) throw BlockAlignmentError();
    auto readPage=[&] {
        std::string bytes(count,'\0');
        require(pread(device.value,&bytes[0],count,offset)==ssize_t(count),"Short block read");
        return bytes;
    };
    const auto encode=[](const std::string& bytes) {
        std::string result;
        constexpr char digits[]="0123456789abcdef";
        result.reserve(bytes.size()*2);
        for(unsigned char ch:bytes) {result+=digits[ch>>4]; result+=digits[ch&15];}
        return result;
    };
    auto fingerprint=[&](const std::string& data) {
        unsigned char hash[SHA256_DIGEST_LENGTH];
        SHA256(reinterpret_cast<const unsigned char*>(data.data()),data.size(),hash);
        return "block:"+std::to_string(info.st_rdev)+":"+std::to_string(size)+":"+
            std::to_string(offset)+":"+encode(std::string(reinterpret_cast<char*>(hash),sizeof(hash)));
    };
    auto data=readPage();
    if(writing) {
        if(fingerprint(data)!=expected) throw EditConflict{};
        const auto bytes=parseHex(hex,studio::hexPageBytes);
        require(bytes.size()==count,"Invalid block length");
        require(pwrite(device.value,bytes.data(),count,offset)==ssize_t(count) && !fsync(device.value),
                "Block write incomplete, inspect device before retrying");
        data=readPage();
        require(data==bytes,"Block verification failed");
    }
    auto result=json_object_new_object();
    json_object_object_add(result,"block_device",json_object_new_boolean(true));
    json_object_object_add(result,"sector_size",json_object_new_int(sector));
    json_object_object_add(result,"size",json_object_new_uint64(size));
    json_object_object_add(result,"offset",json_object_new_uint64(offset));
    json_object_object_add(result,"editable",json_object_new_boolean(aligned));
    json_object_object_add(result,"version",json_object_new_string(fingerprint(data).c_str()));
    json_object_object_add(result,"hex",json_object_new_string(encode(data).c_str()));
    return result;
}

void configureEditorBackups(const std::string& state,std::uint64_t quota,unsigned keep,bool enabled) {
    if(!keep || keep>50 || !quota || state.empty()) throw std::runtime_error("Invalid backup configuration");
    const auto slash=state.rfind('/');
    auto& config=editor_backup::settings();
    config.parent=file_policy::canonical(slash==std::string::npos?".":state.substr(0,slash+1));
    config.quota=quota;
    config.keep=keep;
    config.enabled=enabled;
    file_policy::policy().denied.push_back(file_policy::child(config.parent,"backup"));
}

// Compare corresponding lines incrementally (not an LCS edit script). Return
// byte ranges so large files and long changed lines never inflate the reply.
json_object* textDiff(const std::string& a,const std::string& b,std::uint64_t startA,
                      std::uint64_t startB,std::uint64_t firstLine) {
    struct Reader {
        const Source file;
        std::uint64_t position;
        std::array<unsigned char,studio::chunkSize> buffer;
        std::size_t available=0,cursor=0;
        Reader(const std::string& path,std::uint64_t start):file(path,studio::maxTransfer),position(start) {
            require(position<=std::uint64_t(file.original.st_size),"Invalid line comparison offset");
        }
        bool more() const {return position<std::uint64_t(file.original.st_size);}
        int peek() {
            if(!more()) return -1;
            if(cursor==available) {
                cursor=0;
                available=std::min<std::uint64_t>(buffer.size(),file.original.st_size-position);
                file.readAt(buffer.data(),available,position);
            }
            return buffer[cursor];
        }
        int next(bool& done) {
            if(done || !more()) {done=true;return -1;}
            const auto c=peek();
            ++position; ++cursor;
            if(c=='\r' && peek()=='\n') {
                ++position; ++cursor;
                done=true;
                return 256;
            }
            done=c=='\r' || c=='\n' || !more();
            return c;
        }
    };
    Reader left(a,startA),right(b,startB);
    require(firstLine && firstLine<=studio::maxTransfer+1,"Invalid first line");
    const std::size_t budget=8u*1024*1024;
    std::unique_ptr<json_object,decltype(&json_object_put)> result(json_object_new_object(),json_object_put);
    auto rows=json_object_new_array();
    json_object_object_add(result.get(),"lines",rows);
    while((left.more() || right.more()) && json_object_array_length(rows)<1000 &&
          left.position-startA<budget && right.position-startB<budget) {
        const auto x=left.position,y=right.position;
        bool endA=false,endB=false,same=true;
        while(!endA || !endB) {
            if(left.next(endA)!=right.next(endB)) same=false;
            require(left.position-x<=budget && right.position-y<=budget,"Line exceeds 8 MiB; use HEX_DIFF");
        }
        if(!same) {
            auto row=json_object_new_object();
            json_object_object_add(row,"line",json_object_new_uint64(firstLine));
            json_object_object_add(row,"offset_a",json_object_new_uint64(x));
            json_object_object_add(row,"offset_b",json_object_new_uint64(y));
            json_object_object_add(row,"length_a",json_object_new_uint64(left.position-x));
            json_object_object_add(row,"length_b",json_object_new_uint64(right.position-y));
            json_object_array_add(rows,row);
        }
        ++firstLine;
    }
    left.file.verify();right.file.verify();
    json_object_object_add(result.get(),"next_a",json_object_new_uint64(left.position));
    json_object_object_add(result.get(),"next_b",json_object_new_uint64(right.position));
    json_object_object_add(result.get(),"next_line",json_object_new_uint64(firstLine));
    json_object_object_add(result.get(),"more",json_object_new_boolean(left.more() || right.more()));
    json_object_object_add(result.get(),"version_a",json_object_new_string(version(left.file.original).c_str()));
    json_object_object_add(result.get(),"version_b",json_object_new_string(version(right.file.original).c_str()));
    return result.release();
}

namespace {
using HistoryJson=std::unique_ptr<json_object,decltype(&json_object_put)>;

// Never accept a backup directory or filename path from the caller. Resolve the
// authorized live file first; only its private, fixed SHA1 group is reachable.
int historyDirectory(const std::string& path) {
    const auto& config=editor_backup::settings();
    require(!config.parent.empty(),"No persistent editor history");
    Fd parent{file_policy::openDirectory(config.parent)};
    struct stat info{};
    if(fstatat(parent.value,"backup",&info,AT_SYMLINK_NOFOLLOW) && errno==ENOENT) return -1;
    Fd root{editor_backup::directory(parent.value,"backup",false)};
    const auto group=editor_backup::key(path);
    if(fstatat(root.value,group.c_str(),&info,AT_SYMLINK_NOFOLLOW) && errno==ENOENT) return -1;
    return editor_backup::directory(root.value,group,false);
}

struct BackupSnapshot {
    Fd entry{-1},file{-1};
    struct stat original{};
    BackupSnapshot(int dir,const std::string& id) {
        require(dir>=0 && editor_backup::backupName(id),"Unknown backup");
        entry.value=openat(dir,id.c_str(),O_CLOEXEC|O_PATH|O_NOFOLLOW);
        require(entry.value>=0 && !fstat(entry.value,&original) && S_ISREG(original.st_mode) &&
                original.st_nlink==1 && original.st_uid==geteuid() && !(original.st_mode&077) &&
                original.st_size>=0 && std::uint64_t(original.st_size)<=studio::maxTransfer,
                "Expected a private text backup");
        file.value=open(("/proc/self/fd/"+std::to_string(entry.value)).c_str(),O_RDONLY|O_CLOEXEC);
        require(file.value>=0,"Cannot read backup");
    }
    void verify() const {
        struct stat latest{};
        require(!fstat(file.value,&latest) && identity(latest)==identity(original),
                "Backup changed; preview again");
    }
    void readAt(void* data,std::size_t count,std::uint64_t start) const {
        std::size_t done=0;
        while(done<count) {
            const auto n=pread(file.value,static_cast<char*>(data)+done,count-done,start+done);
            if(n<0 && errno==EINTR) continue;
            require(n>0,"Incomplete text backup");
            done+=n;
        }
    }
};

bool canRestore(const Source& current,const std::string& id,const BackupSnapshot& snapshot) {
    const auto& config=editor_backup::settings();
    // A historic page delta has no proof of the version that immediately
    // followed it. Never apply it to an unrelated version of the file.
    return id.size()==56 && config.enabled && !(current.original.st_mode&(S_ISUID|S_ISGID)) &&
        std::uint64_t(current.original.st_size)<=config.quota &&
        std::uint64_t(snapshot.original.st_size)<=config.quota;
}
std::string restoreTarget(const std::string& path,const std::string& expected,const std::string& id,
                          const BackupSnapshot& snapshot) {
    return editor_backup::key(path)+":"+expected+":"+id+":"+version(snapshot.original);
}
}

json_object* listTextBackups(const std::string& path,const std::string& expected) {
    std::lock_guard<std::mutex> lock(editLock);
    Source current(path,studio::maxTransfer);
    if(version(current.original)!=expected) throw EditConflict(version(current.original));
    Fd dir{historyDirectory(path)};
    std::vector<std::string> names;
    unsigned count=0;
    if(dir.value>=0) editor_backup::forEach(dir.value,count,[&](const std::string& name){
        if(editor_backup::backupName(name)) names.push_back(name);
    });
    std::sort(names.rbegin(),names.rend());
    if(names.size()>editor_backup::settings().keep) names.resize(editor_backup::settings().keep);
    HistoryJson result(json_object_new_object(),json_object_put);
    json_object_object_add(result.get(),"version",json_object_new_string(expected.c_str()));
    auto rows=json_object_new_array();
    json_object_object_add(result.get(),"backups",rows);
    for(const auto& id:names) {
        BackupSnapshot snapshot(dir.value,id);
        auto row=json_object_new_object();
        json_object_array_add(rows,row);
        json_object_object_add(row,"id",json_object_new_string(id.c_str()));
        json_object_object_add(row,"created_ms",json_object_new_uint64(std::stoull(id.substr(0,13))));
        json_object_object_add(row,"size",json_object_new_uint64(snapshot.original.st_size));
        json_object_object_add(row,"region",json_object_new_boolean(id.size()!=56));
        json_object_object_add(row,"restorable",json_object_new_boolean(canRestore(current,id,snapshot)));
    }
    current.verify();
    return result.release();
}

json_object* previewTextBackup(const std::string& path,const std::string& expected,const std::string& id,
                               std::uint64_t offset,std::size_t limit,Confirmation& confirmation) {
    std::lock_guard<std::mutex> lock(editLock);
    Source current(path,studio::maxTransfer);
    if(version(current.original)!=expected) throw EditConflict(version(current.original));
    Fd dir{historyDirectory(path)};
    BackupSnapshot snapshot(dir.value,id);
    require(limit>0 && limit<=studio::maxEditorBytes,"Invalid preview size");
    const auto page=extract(snapshot,offset,limit,"");
    current.verify();
    snapshot.verify();
    HistoryJson result(json_object_new_object(),json_object_put);
    json_object_object_add(result.get(),"version",json_object_new_string(expected.c_str()));
    json_object_object_add(result.get(),"backup_id",json_object_new_string(id.c_str()));
    json_object_object_add(result.get(),"offset",json_object_new_uint64(offset));
    json_object_object_add(result.get(),"size",json_object_new_uint64(snapshot.original.st_size));
    json_object_object_add(result.get(),"page_bytes",json_object_new_uint64(page.bytes));
    json_object_object_add(result.get(),"encoding",json_object_new_string(page.encoding.c_str()));
    json_object_object_add(result.get(),"text",json_object_new_string_len(page.text.data(),page.text.size()));
    json_object_object_add(result.get(),"region",json_object_new_boolean(id.size()!=56));
    if(canRestore(current,id,snapshot)) {
        const auto token=confirmation.issue(restoreTarget(path,expected,id,snapshot));
        json_object_object_add(result.get(),"confirm_token",json_object_new_string(token.c_str()));
    }
    return result.release();
}

json_object* restoreTextBackup(const std::string& path,const std::string& expected,const std::string& id,
                               const std::string& token,Confirmation& confirmation) {
    std::lock_guard<std::mutex> lock(editLock);
    Source current(path,studio::maxTransfer,true);
    validateSave(current,expected);
    Fd dir{historyDirectory(path)};
    BackupSnapshot snapshot(dir.value,id);
    require(canRestore(current,id,snapshot),"Cannot restore a partial backup or exceed backup quota");
    if(!confirmation.consume(token,restoreTarget(path,expected,id,snapshot))) throw EditorConfirmationRequired{};
    const auto size=std::uint64_t(snapshot.original.st_size);
    const auto target=current.parent.value;
    const auto reserve=std::uint64_t(8)*1024*1024;
    const bool sameDevice=current.original.st_dev==snapshot.original.st_dev;
    ensureFileSpace(target,size+reserve+(sameDevice?current.original.st_size:0));
    if(!sameDevice) ensureFileSpace(dir.value,current.original.st_size+reserve);
    Stage data(target,".ers-edit-");
    const int allocation=size?posix_fallocate(data.fd(),0,size):0;
    requireFileIo(allocation!=ENOSPC && allocation!=EDQUOT,"Cannot reserve editor space",allocation);
    copyTo(snapshot,0,size,data.fd());
    snapshot.verify();
    data.sync(current); // preserve current ownership, permissions, ACLs and xattrs
    const auto backup=archive(current,path,false,false,0,current.original.st_size,size);
    current.verify();
    require(data.replace(current.name()),"Cannot publish restored file");
    require(!fsync(target),"File restored but directory synchronization failed");
    struct stat info{};
    require(!fstat(data.fd(),&info),"File restored but cannot read its version");
    const auto updated=version(info);
    auto result=json_object_new_object();
    json_object_object_add(result,"version",json_object_new_string(updated.c_str()));
    json_object_object_add(result,"new_version",json_object_new_string(updated.c_str()));
    json_object_object_add(result,"size",json_object_new_uint64(size));
    reportBackup(result,backup,false);
    if(current.original.st_nlink>1)
        json_object_object_add(result,"warning",json_object_new_string("Other hard links retain the previous inode"));
    if(allocation) json_object_object_add(result,"allocation_warning",json_object_new_boolean(true));
    return result;
}
