// Offline contract test: all file operations target this test's own temporary fixture.
#include "../agent/directory.hpp"
#include "../agent/editor.hpp"
#include "../agent/file_ops.hpp"
#include "../agent/file_policy.hpp"
#include <sys/stat.h>
#include <sys/xattr.h>
#include <fstream>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

namespace {
struct Fixture {
    std::string root;
    Fixture() {
        char path[]="/tmp/studio-file-test-XXXXXX";
        if(!mkdtemp(path)) throw std::runtime_error("mkdtemp failed");
        root=path;
    }
    ~Fixture() {
        DIR* dir=opendir(root.c_str());
        if(!dir) return;
        while(const auto item=readdir(dir)) {
            std::string name=item->d_name;
            if(name!="." && name!="..") unlinkat(dirfd(dir),name.c_str(),0);
        }
        closedir(dir);
        rmdir(root.c_str());
    }
};
using Doc=std::unique_ptr<json_object,decltype(&json_object_put)>;
void check(bool ok,const char* message) {
    if(!ok) throw std::runtime_error(message);
}
std::string field(json_object* doc,const char* key) {
    const auto value=json_object_object_get(doc,key);
    check(json_object_is_type(value,json_type_string),key);
    return json_object_get_string(value);
}
}

int main() try {
    Fixture f;
    const auto file=f.root+"/note", link=f.root+"/link",privateNote=f.root+"/private";
    const std::string original="\xef\xbb\xbfhello\r\n";
    std::ofstream(file,std::ios::binary)<<original;
    std::ofstream(privateNote)<<"not listed";
    check(symlink("note",link.c_str())==0,"create local alias");
    configureFilePolicy({f.root},{privateNote});
    check(file_policy::within(f.root+"/note",f.root) &&
        !file_policy::within(f.root+"-other",f.root),"component boundary");
    check(!file_policy::policy().permits(privateNote),"explicit exclusion");
    check(resolveEditorPath(link,true)==file,"follow local alias");
    bool rejected=false;
    try {resolveEditorPath(link,false);} catch(const FileLinkRejected&) {rejected=true;}
    check(rejected,"reject policy");
    DirectoryReader reader;
    Doc listing(reader.page(f.root,false),json_object_put);
    auto entries=json_object_object_get(listing.get(),"entries");
    check(json_object_array_length(entries)==2,"listing respects excluded path");
    for(std::size_t i=0;i<2;++i) {
        auto row=json_object_array_get_idx(entries,i);
        check(field(row,"name")!="private" && json_object_object_get(row,"mtime_ms") &&
              json_object_object_get(row,"uid") && json_object_object_get(row,"gid"),"directory metadata");
    }
    changeMode(file,0640);
    const auto hasAttr=setxattr(file.c_str(),"user.studio_test","x",1,0)==0;
    Doc before(readTextFile(file),json_object_put);
    check(field(before.get(),"text")==original && field(before.get(),"encoding")=="UTF-8 BOM" &&
          field(before.get(),"eol")=="CRLF","text classification");
    const std::string version=field(before.get(),"version");
    check(version.size()==32,"opaque version format");
    Doc saved(saveTextFile(file,version,"next\r"),json_object_put);
    struct stat metadata{};
    check(!stat(file.c_str(),&metadata) && (metadata.st_mode&0777)==0640,"preserve permissions");
    char value=0;
    if(hasAttr) check(getxattr(file.c_str(),"user.studio_test",&value,1)==1 && value=='x',"preserve xattr");
    Doc backup(readTextFile(f.root+"/"+field(saved.get(),"backup")),json_object_put);
    check(field(backup.get(),"text")==original,"backup preserves bytes");
    bool conflict=false;
    try {Doc ignored(saveTextFile(file,version,"stale"),json_object_put);}
    catch(const EditConflict& error) {conflict=error.currentVersion==field(saved.get(),"version");}
    check(conflict,"stale edit reports current version");
    Doc current(readTextFile(file),json_object_put);
    check(field(current.get(),"text")=="next\r" && field(current.get(),"encoding")=="ASCII" &&
          field(current.get(),"eol")=="CR","preserve CR-only and reject stale save");
    copyFileAtomic(file,f.root+"/copy",false);
    renameEntry(f.root+"/copy",f.root+"/renamed");
    removeEntry(f.root+"/renamed");
    createFile(f.root+"/new");
    removeEntry(f.root+"/new");
    std::cout<<"file policy, metadata, backup and version contracts passed\n";
    return 0;
} catch(const std::exception& error) {
    std::cerr<<error.what()<<'\n';
    return 1;
}
