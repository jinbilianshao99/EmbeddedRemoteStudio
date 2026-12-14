// Bounded, private, ordinary-file contracts. No hardware or live endpoints.
#include "../agent/directory.hpp"
#include "../agent/editor.hpp"
#include "../agent/file_ops.hpp"
#include "../agent/file_policy.hpp"
#include "protocol.hpp"
#include <fstream>
#include <iostream>
#include <memory>
#include <sys/stat.h>
#include <vector>

namespace {
using Doc=std::unique_ptr<json_object,decltype(&json_object_put)>;
Doc take(json_object* raw){return Doc(raw,json_object_put);}
json_object* get(const Doc& doc,const char* key) {
    auto value=json_object_object_get(doc.get(),key);
    if(!value) throw std::runtime_error(key);
    return value;
}
void expect(bool ok,const char* error){if(!ok) throw std::runtime_error(error);}
std::string key(const Doc& doc,const char* k){return json_object_get_string(get(doc,k));}
std::uint64_t number(const Doc& doc,const char* k){return json_object_get_uint64(get(doc,k));}
std::string read(const std::string& path) {
    std::ifstream stream(path,std::ios::binary);
    expect(stream.good(),"Expected readable file");
    return std::string(std::istreambuf_iterator<char>(stream),std::istreambuf_iterator<char>());
}
void put(const std::string& path,const std::string& content) {
    std::ofstream stream(path,std::ios::binary|std::ios::trunc);
    stream<<content;
    expect(stream.good(),"Cannot create test data");
}
void cleanup(const std::string& root,unsigned depth=0) {
    if(depth>5) return;
    DIR* dir=opendir(root.c_str());
    if(!dir) return;
    while(auto entry=readdir(dir)) {
        const std::string name=entry->d_name;
        if(name=="." || name=="..") continue;
        struct stat info{};
        if(fstatat(dirfd(dir),name.c_str(),&info,AT_SYMLINK_NOFOLLOW)) continue;
        if(S_ISDIR(info.st_mode)) cleanup(root+"/"+name,depth+1);
        else unlinkat(dirfd(dir),name.c_str(),0);
    }
    closedir(dir);
    rmdir(root.c_str());
}
struct Fixture {
    std::string path;
    Fixture(){
        char root[]="/tmp/studio-file-services-XXXXXX";
        expect(mkdtemp(root),"Temporary workspace");
        path=root;
        configureFilePolicy({path},{path+"/excluded"});
        configureEditorBackups(path+"/tasks.json",1024u*1024,5,true);
    }
    ~Fixture(){cleanup(path);}
};
void metadata(const std::string& root) {
    put(root+"/b.txt","b");
    put(root+"/a.txt","a");
    put(root+"/.hidden.txt","h");
    put(root+"/excluded","private");
    createDirectory(root+"/sub");
    put(root+"/sub/c.txt","c");
    expect(!symlink("a.txt",(root+"/alias").c_str()),"Create temporary alias");
    auto link=take(readLinkTarget(root+"/alias"));
    expect(key(link,"target")=="a.txt","Pinned readlink");
    changeTimes(root+"/a.txt",1700000000123ull,true,1700000000456ull);
    auto paths=take(json_object_new_array());
    json_object_array_add(paths.get(),json_object_new_string((root+"/a.txt").c_str()));
    json_object_array_add(paths.get(),json_object_new_string((root+"/alias").c_str()));
    auto records=take(statPaths(paths.get()));
    auto first=take(json_object_get(json_object_array_get_idx(get(records,"entries"),0)));
    expect(number(first,"mtime_ms")==1700000000123ull && number(first,"atime_ms")==1700000000456ull,"UTIME + STAT");
    auto second=take(json_object_get(json_object_array_get_idx(get(records,"entries"),1)));
    expect(key(second,"type")=="symlink","STAT does not follow links");
    auto options=take(json_tokener_parse(R"({"limit":2,"show_hidden":false,"sort":"name","max_depth":1})"));
    DirectoryReader reader;
    auto page=take(reader.page(root,false,options.get()));
    expect(json_object_array_length(get(page,"entries"))==2 && json_object_get_boolean(get(page,"more")),"Directory page");
    auto row=take(json_object_get(json_object_array_get_idx(get(page,"entries"),0)));
    expect(key(row,"name")=="a.txt","Sort and hide");
    page=take(reader.page(root,true));
    expect(json_object_array_length(get(page,"entries"))==2 && !json_object_get_boolean(get(page,"more")),"Cursor next");
    auto matches=take(searchNames(root,"*.txt",options.get()));
    expect(json_object_array_length(get(matches,"matches"))==2 && json_object_get_boolean(get(matches,"truncated")),"Search limit");
    options=take(json_tokener_parse(R"({"max_depth":0})"));
    matches=take(searchNames(root,"*.txt",options.get()));
    expect(json_object_array_length(get(matches,"matches"))==2,"Search depth");
    options=take(json_tokener_parse(R"({"max_depth":1})"));
    matches=take(searchNames(root,"*.txt",options.get()));
    expect(json_object_array_length(get(matches,"matches"))==3,"Search names through one level");
}
void text(const std::string& root) {
    const auto path=root+"/text";
    const std::string prefix(studio::maxEditorBytes-1,'a');
    const std::string tail="测\r\nline two\n";
    put(path,prefix+tail);
    auto page=take(readTextFile(path));
    expect(key(page,"text")==prefix && number(page,"next_offset")==prefix.size(),"UTF-8 character boundary");
    auto next=take(readTextFile(path,prefix.size(),4,"",key(page,"version")));
    expect(key(next,"text")=="测" && number(next,"page_bytes")==3,"CRLF boundary");
    auto saved=take(saveTextFile(path,key(next,"version"),"测试",prefix.size(),3));
    expect(read(path)==prefix+"测试\r\nline two\n","Paged insertion retains prefix and suffix");
    expect(read(key(saved,"backup"))==prefix+tail,"Private text backup");
    expect(!file_policy::policy().permits(key(saved,"backup")),"Backup unavailable through FILE_SVC");
    bool stale=false;
    try {auto ignored=take(saveTextFile(path,key(page,"version"),"stale",0,1));}
    catch(const EditConflict&){stale=true;}
    expect(stale,"Page save version conflict");
    std::vector<std::string> copies{key(saved,"backup")};
    for(int n=0;n<5;++n) {
        saved=take(saveTextFile(path,key(saved,"version"),std::string(1,'b'+n),0,1));
        copies.push_back(key(saved,"backup"));
    }
    expect(access(copies.front().c_str(),F_OK)!=0 && !access(copies[1].c_str(),F_OK),"Keep five backups");
    put(root+"/line1","a\r\nb\rc\n");
    put(root+"/line2","a\r\nx\rc\nd");
    auto diff=take(textDiff(root+"/line1",root+"/line2"));
    expect(json_object_array_length(get(diff,"lines"))==2,"Line diff with mixed EOL and added tail");
    put(root+"/opaque",std::string("x\0y",3));
    auto detect=take(readTextFile(root+"/opaque",0,64,"","",true));
    expect(!json_object_get_boolean(get(detect,"recognized")),"No silent conversion of unrecognized text");
#ifdef STUDIO_WITH_ICONV
    put(root+"/gbk",std::string("\xd6\xd0\xce\xc4\r\n",6));
    auto gbk=take(readTextFile(root+"/gbk"));
    expect(key(gbk,"encoding")=="GBK" && key(gbk,"text")=="中文\r\n","GBK detection");
    auto converted=take(saveTextFile(root+"/gbk",key(gbk,"version"),"中文!",0,6,"GBK"));
    expect(read(root+"/gbk")==std::string("\xd6\xd0\xce\xc4!",5),"Lossless GBK save");
#endif
}
void largeTextAndQuota(const std::string& root) {
    const auto path=root+"/large-text";
    const std::string block(64u*1024,'q');
    {
        std::ofstream out(path,std::ios::binary);
        for(unsigned n=0;n<129;++n) out<<block;
        out<<"tail";
        expect(out.good(),"Large text fixture");
    }
    const auto offset=129u*block.size();
    auto page=take(readTextFile(path,offset,studio::maxEditorBytes));
    expect(key(page,"text")=="tail" && number(page,"size")==offset+4,"Read beyond 8 MiB");
    auto result=take(saveTextFile(path,key(page,"version"),"new tail",offset,4));
    expect(json_object_get_boolean(get(result,"backup_region")) && read(key(result,"backup"))=="tail",
           "Large file uses a reversible page delta above the backup budget");
    auto end=take(readTextFile(path,offset-1,32));
    expect(key(end,"text")=="qnew tail","Large save retains prefix");
    const auto sparse=root+"/over-limit";
    put(sparse,"x");
    expect(!truncate(sparse.c_str(),studio::maxTransfer+1),"Sparse limit fixture");
    bool large=false;
    try {auto ignored=take(readTextFile(sparse));} catch(const EditorFileTooLarge&){large=true;}
    expect(large,"Reject text over 512 MiB without reading the body");
    // Two 600 KiB copies must not coexist under this fixture's 1 MiB quota.
    const std::string pathA=root+"/copyA",pathB=root+"/copyB";
    put(pathA,std::string(600u*1024,'a'));
    put(pathB,std::string(600u*1024,'b'));
    auto a=take(saveTextFile(pathA,key(take(readTextFile(pathA)),"version"),"A",0,1));
    auto b=take(saveTextFile(pathB,key(take(readTextFile(pathB)),"version"),"B",0,1));
    expect(access(key(a,"backup").c_str(),F_OK)!=0 && access(key(b,"backup").c_str(),F_OK)==0,
           "Global backup budget removes older copies first");
    configureEditorBackups(root+"/tasks.json",1024u*1024,5,false);
    auto without=take(saveTextFile(pathA,key(a,"version"),"C",0,1));
    expect(!json_object_object_get(without.get(),"backup"),"Explicit text backup setting");
}
void hex(const std::string& root) {
    const auto path=root+"/hex",base=root+"/base";
    const auto offset=std::uint64_t(18)*1024*1024;
    put(path,"begin");
    expect(!truncate(path.c_str(),offset+17),"Large sparse fixture");
    auto page=take(readHexPage(path,0,studio::chunkSize));
    expect(key(page,"hex").size()==studio::chunkSize*2 && json_object_get_boolean(get(page,"editable")),"HEX chunk");
    const auto before=key(page,"version");
    struct stat old{},current{};
    expect(!stat(path.c_str(),&old),"HEX stat");
    auto saved=take(saveHexPage(path,before,offset+1,"abcd",true,2));
    expect(!stat(path.c_str(),&current) && old.st_ino==current.st_ino && old.st_size==current.st_size,"In-place write");
    expect(read(key(saved,"backup"))==std::string(2,'\0') && json_object_get_boolean(get(saved,"verified")),"Region backup");
    auto tail=take(readHexPage(path,offset,17,key(saved,"version")));
    expect(key(tail,"hex").substr(0,8)=="00abcd00","Readback and adjacent bytes");
    bool stale=false;
    try {auto ignored=take(saveHexPage(path,before,offset+1,"0000",true,2));}
    catch(const EditConflict&){stale=true;}
    expect(stale,"HEX conflict");
    auto restored=take(saveHexPage(path,key(saved,"version"),offset+1,"0000",true,2));
    expect(key(take(readHexPage(path,offset+1,2)),"hex")=="0000","HEX undo");
    put(base,"begin");
    auto diff=take(hexDiff(path,base,0,8192));
    expect(json_object_array_length(get(diff,"blocks"))==2 && number(diff,"next_offset")==8192,"Block diff");
    auto hits=take(findHex(path,"0000",offset,3));
    expect(json_object_array_length(get(hits,"matches"))==3 && json_object_get_boolean(get(hits,"more")),"Search limit");
}
}
int main() try {
    Fixture fixture;
    metadata(fixture.path);
    text(fixture.path);
    largeTextAndQuota(fixture.path);
    hex(fixture.path);
    std::cout<<"file metadata, bounded paging, retention, regional writes and diffs passed\n";
    return 0;
} catch(const std::exception& error) {
    std::cerr<<error.what()<<'\n';
    return 1;
}
