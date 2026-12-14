#include "system_log.hpp"
#include "debug.hpp"
#include "coredump.hpp"
#include "file_policy.hpp"

#include <elf.h>
#include <set>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <vector>

namespace {
void require(bool condition,const char* error) {
    if(!condition) throw std::runtime_error(error);
}

struct File {
    int fd;
    ~File() { if(fd>=0) close(fd); }
};

void stringField(json_object* row,const char* name,const std::string& value) {
    json_object_object_add(row,name,json_object_new_string_len(value.data(),value.size()));
}

class Elf {
    File file_{-1};
    std::uint64_t size_=0;
    bool little_=true, wide_=false;
    using Buffer=std::vector<unsigned char>;
    struct Segment {
        unsigned type;
        std::uint64_t offset, address, size;
    };

    Buffer read(std::uint64_t offset,std::size_t count) const {
        require(offset<=size_ && count<=size_-offset,"ELF field exceeds file bounds");
        Buffer data(count);
        for(std::size_t done=0;done<count;) {
            auto got=pread(file_.fd,data.data()+done,count-done,offset+done);
            if(got<0 && errno==EINTR) continue;
            require(got>0,"Cannot read complete ELF field");
            done+=got;
        }
        return data;
    }

    std::uint64_t integer(const Buffer& data,std::size_t start,unsigned width) const {
        require(start<=data.size() && width<=data.size()-start,"ELF field exceeds entry bounds");
        std::uint64_t value=0;
        for(unsigned i=0;i<width;++i) value=(value<<8)|data[start+(little_?width-i-1:i)];
        return value;
    }

    std::string cString(std::uint64_t offset,std::uint64_t maximum) const {
        auto bytes=read(offset,std::min<std::uint64_t>(maximum,1024));
        const auto end=std::find(bytes.begin(),bytes.end(),0);
        require(end!=bytes.end(),"ELF string is missing a terminator");
        std::string result;
        for(auto i=bytes.begin();i!=end;++i) result+=*i>=32 && *i<=126?static_cast<char>(*i):'?';
        return result;
    }

    void appendMappings(json_object* data,const std::vector<Segment>& segments) const {
        const unsigned word=wide_?8:4;
        auto paths=json_object_new_array();
        json_object_object_add(data,"mapped_files",paths);
        std::set<std::string> seen;
        std::size_t total=0;
        for(const auto& segment:segments) {
            if(segment.type!=PT_NOTE) continue;
            require(segment.size<=4*1024*1024-total,"Core note budget exceeded");
            total+=segment.size;
            const auto bytes=read(segment.offset,segment.size);
            std::size_t pos=0;
            while(bytes.size()-pos>=12) {
                const auto name=integer(bytes,pos,4),desc=integer(bytes,pos+4,4);
                const auto type=integer(bytes,pos+8,4);
                pos+=12;
                const auto paddedName=(name+3)&~3ULL,paddedDesc=(desc+3)&~3ULL;
                require(paddedName<=bytes.size()-pos,"Invalid core note name");
                const bool core=name==5 && std::memcmp(bytes.data()+pos,"CORE",5)==0;
                pos+=paddedName;
                require(desc<=bytes.size()-pos,"Truncated core note");
                const auto base=pos;
                pos+=std::min<std::uint64_t>(paddedDesc,bytes.size()-pos);
                if(!core || type!=NT_FILE) continue;
                require(desc>=2*word,"Truncated NT_FILE header");
                const auto count=integer(bytes,base,word);
                require(count<=(desc/word-2)/3 && count<=65536,"Invalid NT_FILE mapping count");
                auto cursor=bytes.begin()+base+(2+3*count)*word;
                const auto end=bytes.begin()+base+desc;
                for(std::uint64_t i=0;i<count;++i) {
                    const auto nul=std::find(cursor,end,0);
                    require(nul!=end,"Unterminated NT_FILE path");
                    if(nul!=cursor && *cursor=='/' && nul-cursor<=1024) {
                        const std::string path(cursor,nul);
                        if(seen.insert(path).second)
                            json_object_array_add(paths,json_object_new_string(path.c_str()));
                        if(seen.size()>=64) {
                            json_object_object_add(data,"mappings_truncated",json_object_new_boolean(true));
                            return;
                        }
                    }
                    cursor=nul+1;
                }
            }
        }
    }

    // PT_NOTE also works for stripped executables. SHT_NOTE covers objects
    // without a program table. Never invoke the target or an external loader.
    void buildId(json_object* data,std::uint64_t offset,std::uint64_t length,
                 std::size_t& budget) const {
        if(json_object_object_get(data,"build_id") || !length) return;
        if(length>budget) {
            json_object_object_add(data,"notes_truncated",json_object_new_boolean(true));
            return;
        }
        budget-=length;
        const auto bytes=read(offset,length);
        std::size_t cursor=0;
        while(bytes.size()-cursor>=12) {
            const auto name=integer(bytes,cursor,4),desc=integer(bytes,cursor+4,4);
            const auto type=integer(bytes,cursor+8,4);
            cursor+=12;
            const auto paddedName=(name+3)&~3ULL;
            if(paddedName>bytes.size()-cursor) break;
            const bool gnu=name==4 && !std::memcmp(bytes.data()+cursor,"GNU",4);
            cursor+=paddedName;
            if(desc>bytes.size()-cursor) break;
            if(gnu && type==NT_GNU_BUILD_ID && desc>0 && desc<=128) {
                static const char hex[]="0123456789abcdef";
                std::string id;
                for(std::size_t i=0;i<desc;++i) {
                    const auto byte=bytes[cursor+i];
                    id+=hex[byte>>4];
                    id+=hex[byte&15];
                }
                stringField(data,"build_id",id);
                return;
            }
            cursor+=std::min<std::uint64_t>((desc+3)&~3ULL,bytes.size()-cursor);
        }
    }

    void appendSections(json_object* data,const Buffer& header,std::size_t& noteBudget) const {
        const unsigned word=wide_?8:4;
        const auto offset=integer(header,wide_?40:32,word);
        const auto stride=integer(header,wide_?58:46,2);
        const auto count=integer(header,wide_?60:48,2);
        const auto strings=integer(header,wide_?62:50,2);
        auto rows=json_object_new_array();
        json_object_object_add(data,"sections",rows);
        if(!count) {
            require(!offset && !strings,"Unsupported extended ELF section numbering");
            return;
        }
        require(count<=4096 && stride>=(wide_?64u:40u) && stride<=256 &&
                offset>=header.size() && offset<=size_ && count*stride<=size_-offset &&
                strings<count,"Invalid ELF section header table");
        const auto entries=read(offset,count*stride);
        auto range=[&](std::size_t base) {
            const auto pos=integer(entries,base+(wide_?24:16),word);
            const auto size=integer(entries,base+(wide_?32:20),word);
            return std::make_pair(pos,size);
        };
        const auto table=range(strings*stride);
        if(strings) require(integer(entries,strings*stride+4,4)==SHT_STRTAB &&
                    table.first<=size_ && table.second<=size_-table.first,"Invalid ELF section name table");
        // Reserve ample space in the 1 MiB control frame for dependencies and core paths.
        if(count>512) json_object_object_add(data,"sections_truncated",json_object_new_boolean(true));
        std::size_t nameBudget=65536;
        for(std::size_t i=0;i<count;++i) {
            const auto base=i*stride;
            const auto name=integer(entries,base,4),type=integer(entries,base+4,4);
            const auto span=range(base);
            if(type!=SHT_NOBITS && type!=SHT_NULL)
                require(span.first<=size_ && span.second<=size_-span.first,"ELF section exceeds file bounds");
            if(type==SHT_NOTE) buildId(data,span.first,span.second,noteBudget);
            if(i>=512) continue;
            std::string label;
            if(name) {
                require(strings && name<table.second,"Invalid ELF section name");
                label=cString(table.first+name,table.second-name);
                require(label.size()<=nameBudget,"ELF section name budget exceeded");
                nameBudget-=label.size();
            }
            auto row=json_object_new_object();
            json_object_array_add(rows,row);
            stringField(row,"name",label);
            json_object_object_add(row,"type",json_object_new_uint64(type));
            stringField(row,"size",std::to_string(span.second));
            stringField(row,"addr",std::to_string(integer(entries,base+(wide_?16:12),word)));
        }
    }

    void appendDynamic(json_object* data,const std::vector<Segment>& segments) const {
        const auto dynamic=std::find_if(segments.begin(),segments.end(),[](const Segment& segment){
            return segment.type==PT_DYNAMIC;
        });
        auto libraries=json_object_new_array();
        json_object_object_add(data,"needed",libraries);
        if(dynamic==segments.end()) return;
        const unsigned word=wide_?8:4;
        const auto count=std::min<std::uint64_t>(dynamic->size/(2*word),4096);
        auto table=read(dynamic->offset,count*2*word);
        std::uint64_t stringAddress=0,stringSize=0;
        std::vector<std::uint64_t> names;
        std::uint64_t rpath=0,runpath=0;
        bool hasRpath=false,hasRunpath=false,terminated=false;
        for(std::size_t i=0;i<count;++i) {
            const auto tag=integer(table,i*2*word,word);
            if(tag==DT_NULL) { terminated=true; break; }
            const auto value=integer(table,(i*2+1)*word,word);
            if(tag==DT_STRTAB) stringAddress=value;
            if(tag==DT_STRSZ) stringSize=value;
            if(tag==DT_RPATH) { hasRpath=true; rpath=value; }
            if(tag==DT_RUNPATH) { hasRunpath=true; runpath=value; }
            if(tag==DT_NEEDED) {
                require(names.size()<128,"ELF library count exceeds limit");
                names.push_back(value);
            }
        }
        require(terminated,"Missing ELF dynamic terminator or table exceeds limit");
        if(names.empty() && !hasRpath && !hasRunpath) return;
        auto strings=std::find_if(segments.begin(),segments.end(),[&](const Segment& segment){
            return segment.type==PT_LOAD && stringAddress>=segment.address &&
                  stringAddress-segment.address<segment.size &&
                  stringSize<=segment.size-(stringAddress-segment.address);
        });
        require(strings!=segments.end(),"Cannot map ELF dynamic string table");
        const auto start=strings->offset+(stringAddress-strings->address);
        if(hasRpath) {
            require(rpath<stringSize,"Invalid ELF RPATH offset");
            stringField(data,"rpath",cString(start+rpath,stringSize-rpath));
        }
        if(hasRunpath) {
            require(runpath<stringSize,"Invalid ELF RUNPATH offset");
            stringField(data,"runpath",cString(start+runpath,stringSize-runpath));
        }
        for(auto name:names) {
            require(name<stringSize,"Invalid ELF library name offset");
            json_object_array_add(libraries,json_object_new_string(cString(start+name,stringSize-name).c_str()));
        }
    }

public:
    explicit Elf(const std::string& path) {
        require(!path.empty() && path.front()=='/' && path.find('\0')==std::string::npos,
                "Expected an absolute Linux ELF path");
        File entry{file_policy::openEntry(path,O_PATH)};
        struct stat info{};
        require(entry.fd>=0 && fstat(entry.fd,&info)==0 && S_ISREG(info.st_mode) && info.st_size>=EI_NIDENT,
                "ELF analysis requires a regular file");
        size_=info.st_size;
        file_.fd=open(("/proc/self/fd/"+std::to_string(entry.fd)).c_str(),O_RDONLY|O_NONBLOCK|O_CLOEXEC);
        require(file_.fd>=0,"Cannot open ELF file");
    }

    json_object* inspect() {
        const auto ident=read(0,EI_NIDENT);
        require(ident[0]==ELFMAG0 && ident[1]==ELFMAG1 && ident[2]==ELFMAG2 && ident[3]==ELFMAG3 &&
                (ident[EI_CLASS]==ELFCLASS32 || ident[EI_CLASS]==ELFCLASS64) &&
                (ident[EI_DATA]==ELFDATA2LSB || ident[EI_DATA]==ELFDATA2MSB) && ident[EI_VERSION]==EV_CURRENT,
                "Unsupported or invalid ELF identification");
        wide_=ident[EI_CLASS]==ELFCLASS64;
        little_=ident[EI_DATA]==ELFDATA2LSB;
        const auto header=read(0,wide_?64:52);
        require(integer(header,20,4)==EV_CURRENT,"Unsupported ELF header version");
        const auto programOffset=integer(header,wide_?32:28,wide_?8:4);
        const auto programSize=integer(header,wide_?54:42,2);
        const auto programCount=integer(header,wide_?56:44,2);
        require(programCount<=1024 && (!programCount ||
            (programSize>=(wide_?56u:32u) && programSize<=256 && programOffset<=size_ &&
                programCount*programSize<=size_-programOffset)),"Invalid ELF program header table");

        std::unique_ptr<json_object,decltype(&json_object_put)> data(json_object_new_object(),json_object_put);
        json_object_object_add(data.get(),"bits",json_object_new_int(wide_?64:32));
        stringField(data.get(),"byte_order",little_?"little":"big");
        json_object_object_add(data.get(),"type",json_object_new_uint64(integer(header,16,2)));
        json_object_object_add(data.get(),"machine",json_object_new_uint64(integer(header,18,2)));
        stringField(data.get(),"entry",std::to_string(integer(header,24,wide_?8:4)));
        json_object_object_add(data.get(),"program_headers",json_object_new_uint64(programCount));
        json_object_object_add(data.get(),"section_headers",json_object_new_uint64(integer(header,wide_?60:48,2)));
        std::vector<Segment> segments;
        auto programs=json_object_new_array();
        json_object_object_add(data.get(),"segments",programs);
        std::size_t noteBudget=1024*1024;
        const bool core=integer(header,16,2)==ET_CORE;
        auto entries=read(programOffset,programCount*programSize);
        for(std::size_t i=0;i<programCount;++i) {
            auto base=i*programSize;
            Segment segment{static_cast<unsigned>(integer(entries,base,4)),integer(entries,base+(wide_?8:4),wide_?8:4),
                integer(entries,base+(wide_?16:8),wide_?8:4),integer(entries,base+(wide_?32:16),wide_?8:4)};
            require(segment.offset<=size_ && segment.size<=size_-segment.offset,"ELF segment exceeds file bounds");
            if(segment.type==PT_INTERP) stringField(data.get(),"interpreter",cString(segment.offset,segment.size));
            auto row=json_object_new_object();
            json_object_array_add(programs,row);
            json_object_object_add(row,"type",json_object_new_uint64(segment.type));
            json_object_object_add(row,"flags",json_object_new_uint64(integer(entries,base+(wide_?4:24),4)));
            stringField(row,"vaddr",std::to_string(segment.address));
            stringField(row,"memsz",std::to_string(integer(entries,base+(wide_?40:20),wide_?8:4)));
            if(!core && segment.type==PT_NOTE) buildId(data.get(),segment.offset,segment.size,noteBudget);
            segments.push_back(segment);
        }
        appendSections(data.get(),header,noteBudget);
        if(core) appendMappings(data.get(),segments);
        else appendDynamic(data.get(),segments);
        return data.release();
    }
};
}

json_object* inspectElf(const std::string& path) { return Elf(path).inspect(); }

json_object* debugInfo(const std::string& coreDirectory) {
    auto data=corePatternInfo();
    if(!coreDirectory.empty()) stringField(data,"core_directory",coreDirectory);
    json_object_object_add(data,"kernel_log",json_object_new_boolean(kernelLogAvailable()));
    return data;
}
