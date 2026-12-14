#include "debug.hpp"
#include "coredump.hpp"
#include "capability.hpp"
#include "file_policy.hpp"
#include <elf.h>
#include <cstdint>
#include <fstream>
#include <memory>
#include <stdexcept>
#include <vector>

// No reading live logs and no executing the ELF input.
bool kernelLogAvailable() { return false; }

namespace {
using Json=std::unique_ptr<json_object,decltype(&json_object_put)>;
void check(bool condition) {
    if(!condition) throw std::runtime_error("ELF fixture mismatch");
}
struct Fixture {
    char path[64]="/tmp/ers-elf-XXXXXX";
    Fixture() {
        const int fd=mkstemp(path);
        check(fd>=0);
        close(fd);
    }
    ~Fixture() { unlink(path); }
};
void checkUnprobedCapabilities() {
    Json snapshot(probeCapabilities(0),json_object_put);
    check(json_object_get_int64(json_object_object_get(snapshot.get(),"probed_at_ms"))>0);
    check(json_object_get_boolean(json_object_object_get(snapshot.get(),"probe_timeout")));
    auto flags=json_object_object_get(snapshot.get(),"capabilities");
    for(auto key:{"epoll","readelf","readelf_cmd","objdump_cmd","file_cmd","tcpdump_cmd",
                  "ss_cmd","ping_cmd","tracepath_cmd","systemd","core_pipe"}) {
        auto flag=json_object_object_get(flags,key);
        check(flag && !json_object_get_boolean(json_object_object_get(flag,"available")));
        check(std::string(json_object_get_string(json_object_object_get(flag,"status")))=="unknown");
        check(std::string(json_object_get_string(json_object_object_get(flag,"reason")))=="probe_timeout");
        check(!capabilityAvailable(key));
    }
    check(!capabilityAvailable("unknown_key"));
}
void checkCollectorMetadata() {
    for(const auto name:{"systemd-coredump","apport"}) {
        const std::string pattern=std::string("|/usr/lib/")+name+" %P %u";
        Json report(corePatternInfo(pattern+"\n"),json_object_put);
        auto field=[&](const char* key) {
            return std::string(json_object_get_string(json_object_object_get(report.get(),key)));
        };
        check(field("core_mode")=="pipe" && field("pipe_owner")==name);
        check(field("core_pattern")==pattern && field("note").find(name)!=std::string::npos);
    }
    Json file(corePatternInfo("/tmp/core.%p"),json_object_put);
    check(std::string(json_object_get_string(json_object_object_get(file.get(),"core_mode")))=="file");
    check(!json_object_object_get(file.get(),"pipe_owner") && !json_object_object_get(file.get(),"note"));
    Json unknown(corePatternInfo(""),json_object_put);
    check(std::string(json_object_get_string(json_object_object_get(unknown.get(),"core_mode")))=="unknown");
}
void checkCoreLimits() {
    Json config(json_tokener_parse(R"({"core_list_limit":500,"max_core_download_bytes":4})"),json_object_put);
    CoreSettings settings=parseCoreSettings(config.get());
    check(settings.listLimit==100);
    char directory[]="/tmp/ers-core-fixtures-XXXXXX";
    check(mkdtemp(directory)!=nullptr);
    settings.paths={directory};
    const auto path=[&](int index){ return std::string(directory)+"/core.fixture-"+std::to_string(index); };
    for(int i=0;i<101;++i) {
        std::ofstream out(path(i));
        out<<(i==0?"sample":"data");
        check(bool(out));
    }
    Json result(listCoreDumps(nullptr,settings),json_object_put);
    check(json_object_get_int(json_object_object_get(result.get(),"limit"))==100);
    check(json_object_array_length(json_object_object_get(result.get(),"cores"))==100);
    check(json_object_get_boolean(json_object_object_get(result.get(),"truncated")));
    Json filters(json_tokener_parse(R"({"limit":1,"min_bytes":6})"),json_object_put);
    Json filtered(listCoreDumps(filters.get(),settings),json_object_put);
    auto rows=json_object_object_get(filtered.get(),"cores");
    check(json_object_array_length(rows)==1);
    check(path(0)==json_object_get_string(json_object_object_get(json_object_array_get_idx(rows,0),"path")));
    check(!json_object_get_boolean(json_object_object_get(filtered.get(),"truncated")));
    bool overSize=false;
    try { close(openCoreDump(path(0),settings)); } catch(const std::runtime_error&) { overSize=true; }
    check(overSize);
    Json request(json_object_new_object(),json_object_put);
    json_object_object_add(request.get(),"path",json_object_new_string(path(1).c_str()));
    Json chunk(readCoreDumpChunk(request.get(),settings),json_object_put);
    check(std::string(json_object_get_string(json_object_object_get(chunk.get(),"base64")))=="ZGF0YQ==");
    auto rejected=[&]() {
        try { Json ignored(listCoreDumps(filters.get(),settings),json_object_put); }
        catch(const std::runtime_error&) { return true; }
        return false;
    };
    settings.enabled=false;
    check(rejected());
    settings.enabled=true;
    settings.listLimit=500; // direct construction must obey the same hard ceiling
    json_object_object_add(filters.get(),"limit",json_object_new_int(101));
    check(rejected());
    settings.listLimit=2;
    json_object_object_add(filters.get(),"limit",json_object_new_int(3));
    check(rejected());
    for(int i=0;i<101;++i) check(unlink(path(i).c_str())==0);
    check(rmdir(directory)==0);
}
void exercise(bool wide,bool little) {
    Fixture fixture;
    std::vector<unsigned char> bytes(1024);
    auto put=[&](unsigned pos,unsigned width,std::uint64_t value) {
        for(unsigned i=0;i<width;++i)
            bytes.at(pos+(little?i:width-1-i))=static_cast<unsigned char>(value>>(8*i));
    };
    auto text=[&](unsigned pos,const std::string& value) {
        std::copy(value.begin(),value.end(),bytes.begin()+pos);
    };
    const unsigned word=wide?8:4,eh=wide?64:52,ph=wide?56:32,sh=wide?64:40;
    const std::uint64_t addr=wide?0x20000000000001ULL:0x1234;
    text(0,ELFMAG);
    bytes[EI_CLASS]=wide?ELFCLASS64:ELFCLASS32;
    bytes[EI_DATA]=little?ELFDATA2LSB:ELFDATA2MSB;
    bytes[EI_VERSION]=EV_CURRENT;
    put(16,2,ET_DYN); put(18,2,EM_ARM); put(20,4,EV_CURRENT);
    put(24,word,addr); put(24+word,word,eh); put(24+2*word,word,640);
    put(eh-12,2,eh); put(eh-10,2,ph); put(eh-8,2,3);
    put(eh-6,2,sh); put(eh-4,2,3); put(eh-2,2,1);
    auto segment=[&](unsigned n,unsigned type,unsigned start,unsigned length) {
        const auto base=eh+n*ph;
        put(base,4,type); put(base+(wide?4:24),4,PF_R);
        put(base+word,word,start); put(base+2*word,word,addr+start);
        put(base+4*word,word,length); put(base+5*word,word,length);
    };
    segment(0,PT_LOAD,0,1024); segment(1,PT_DYNAMIC,256,12*word); segment(2,PT_NOTE,400,20);
    auto dynamic=[&](unsigned n,unsigned type,std::uint64_t value) {
        put(256+2*n*word,word,type); put(256+(2*n+1)*word,word,value);
    };
    dynamic(0,DT_STRTAB,addr+500); dynamic(1,DT_STRSZ,80); dynamic(2,DT_NEEDED,1);
    dynamic(3,DT_RPATH,20); dynamic(4,DT_RUNPATH,40); dynamic(5,DT_NULL,0);
    put(400,4,4); put(404,4,4); put(408,4,NT_GNU_BUILD_ID); text(412,"GNU");
    bytes[416]=0x12; bytes[417]=0x34; bytes[418]=0xf0; bytes[419]=0xff;
    text(501,"libsample.so"); text(520,"/opt/lib"); text(540,"$ORIGIN/lib");
    put(640+sh,4,1); put(640+sh+4,4,SHT_STRTAB);
    put(640+sh+(wide?24:16),word,900); put(640+sh+(wide?32:20),word,32);
    put(640+2*sh,4,12); put(640+2*sh+4,4,SHT_NOBITS);
    put(640+2*sh+(wide?16:12),word,addr); put(640+2*sh+(wide?32:20),word,4096);
    text(901,".shstrtab"); text(912,".bss");
    auto writeFixture=[&] {
        std::ofstream file(fixture.path,std::ios::binary);
        file.write(reinterpret_cast<const char*>(bytes.data()),bytes.size());
        check(bool(file));
    };
    writeFixture();
    Json obj(inspectElf(fixture.path),json_object_put);
    auto field=[](json_object* obj,const char* key) {
        auto value=json_object_object_get(obj,key);
        check(value!=nullptr);
        return value;
    };
    auto value=[&](json_object* obj,const char* key) {
        return std::string(json_object_get_string(field(obj,key)));
    };
    check(value(obj.get(),"bits")==std::to_string(word*8));
    check(value(obj.get(),"byte_order")== (little?"little":"big"));
    check(value(obj.get(),"build_id")=="1234f0ff");
    check(value(obj.get(),"rpath")=="/opt/lib" && value(obj.get(),"runpath")=="$ORIGIN/lib");
    auto needed=field(obj.get(),"needed");
    check(json_object_array_length(needed)==1 &&
          std::string(json_object_get_string(json_object_array_get_idx(needed,0)))=="libsample.so");
    auto load=json_object_array_get_idx(field(obj.get(),"segments"),0);
    check(value(load,"vaddr")==std::to_string(addr) && value(load,"memsz")=="1024");
    auto bss=json_object_array_get_idx(field(obj.get(),"sections"),2);
    check(value(bss,"name")==".bss" && value(bss,"size")=="4096" &&
          value(bss,"addr")==std::to_string(addr));
    auto rejects=[&] {
        try { Json ignored(inspectElf(fixture.path),json_object_put); }
        catch(const std::runtime_error&) { return true; }
        return false;
    };
    configureFilePolicy({"/"},{fixture.path});
    check(rejects());
    configureFilePolicy({"/"},{});
    bytes.resize(900);
    writeFixture();
    check(rejects());
}
}

int main() {
    checkUnprobedCapabilities();
    checkCollectorMetadata();
    checkCoreLimits();
    for(bool wide:{false,true}) for(bool little:{false,true}) exercise(wide,little);
    Json self(inspectElf(file_policy::canonical("/proc/self/exe")),json_object_put);
    check(json_object_array_length(json_object_object_get(self.get(),"segments"))>0);
}
