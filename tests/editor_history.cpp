// Ordinary private temporary files only. No device or network operations.
#include "../agent/confirmation.hpp"
#include "../agent/editor.hpp"
#include "../agent/file_policy.hpp"
#include <dirent.h>
#include <fstream>
#include <iostream>
#include <memory>
#include <sys/stat.h>
#include <sys/xattr.h>

namespace {
void check(bool ok,const char* message){ if(!ok) throw std::runtime_error(message); }
using Doc=std::unique_ptr<json_object,decltype(&json_object_put)>;
Doc take(json_object* raw) { return Doc(raw,json_object_put); }
json_object* get(json_object* obj,const char* key) {
    auto value=json_object_object_get(obj,key);
    check(value,key);
    return value;
}
std::string str(const Doc& doc,const char* key) { return json_object_get_string(get(doc.get(),key)); }
void put(const std::string& path,const std::string& text) {
    std::ofstream file(path,std::ios::binary|std::ios::trunc);
    file<<text;
    check(file.good(),"Write fixture");
}
std::string read(const std::string& path) {
    std::ifstream file(path,std::ios::binary);
    check(file.good(),"Read fixture");
    return std::string(std::istreambuf_iterator<char>(file),std::istreambuf_iterator<char>());
}
void cleanup(const std::string& path,unsigned depth=0) {
    if(depth>4) return;
    if(auto dir=opendir(path.c_str())) {
        while(auto entry=readdir(dir)) {
            const std::string name=entry->d_name;
            if(name=="." || name=="..") continue;
            struct stat info{};
            if(fstatat(dirfd(dir),name.c_str(),&info,AT_SYMLINK_NOFOLLOW)) continue;
            if(S_ISDIR(info.st_mode)) cleanup(path+"/"+name,depth+1);
            else unlinkat(dirfd(dir),name.c_str(),0);
        }
        closedir(dir);
        rmdir(path.c_str());
    }
}
struct Fixture {
    std::string root;
    Fixture(){
        char folder[]="/tmp/ers-text-history-XXXXXX";
        check(mkdtemp(folder),"Temporary directory");
        root=folder;
        configureFilePolicy({root},{});
        configureEditorBackups(root+"/tasks.json",1024*1024,5,true);
    }
    ~Fixture(){cleanup(root);}
};
}

int main() try {
    Fixture fixture;
    auto path=fixture.root+"/notes";
    const auto original=std::string(192*1024,'a')+"\r\nend";
    put(path,original);
    auto page=take(readTextFile(path,0,3));
    auto first=take(saveTextFile(path,str(page,"version"),"update",0,3));
    check(!file_policy::policy().permits(str(first,"backup")),"Private storage");
    check(!chmod(path.c_str(),0640),"Set current mode");
    const bool xattr=!setxattr(path.c_str(),"user.ers","keep",4,0);
    auto current=take(readTextFile(path,0,6));
    const auto baseline=str(current,"version");
    auto list=take(listTextBackups(path,baseline));
    auto rows=get(list.get(),"backups");
    check(json_object_array_length(rows)==1,"One durable backup");
    auto row=json_object_array_get_idx(rows,0);
    check(json_object_get_boolean(get(row,"restorable")),"Full backup available");
    const std::string id=json_object_get_string(get(row,"id"));
    Confirmation session;
    auto preview=take(previewTextBackup(path,baseline,id,192*1024,1024,session));
    check(str(preview,"text")=="\r\nend","Bounded preview page");
    const auto edited=read(path);
    Confirmation otherSession;
    bool unconfirmed=false;
    try{auto ignored=take(restoreTextBackup(path,baseline,id,str(preview,"confirm_token"),otherSession));}
    catch(const EditorConfirmationRequired&){unconfirmed=true;}
    check(unconfirmed && read(path)==edited,"Preview belongs to original session");
    bool stale=false;
    try{auto ignored=take(restoreTextBackup(path,str(page,"version"),id,str(preview,"confirm_token"),session));}
    catch(const EditConflict&){stale=true;}
    check(stale && read(path)==edited,"Stale restore rejected");
    auto restored=take(restoreTextBackup(path,baseline,id,str(preview,"confirm_token"),session));
    check(read(path)==original && read(str(restored,"backup"))==edited,"Recovery and rollback copy");
    struct stat metadata{};
    check(!stat(path.c_str(),&metadata) && (metadata.st_mode&0777)==0640 &&
          metadata.st_uid==geteuid() && metadata.st_gid==getegid(),"Preserve live metadata");
    if(xattr) {
        char value[4];
        check(getxattr(path.c_str(),"user.ers",value,4)==4 && std::string(value,4)=="keep","Preserve live xattrs");
    }
    check(str(restored,"version")==str(take(readTextFile(path)),"version"),"Published version");
    auto large=fixture.root+"/over-quota";
    put(large,std::string(2*1024*1024,'c'));
    auto changed=take(saveTextFile(large,str(take(readTextFile(large)),"version"),"x",2,1));
    auto partial=take(listTextBackups(large,str(changed,"version")));
    auto delta=json_object_array_get_idx(get(partial.get(),"backups"),0);
    check(json_object_get_boolean(get(delta,"region")) && !json_object_get_boolean(get(delta,"restorable")),
          "Do not restore an unbound page delta");
    std::cout<<"Version history: preview, confirmation, CAS, metadata, rollback, region policy passed\n";
    return 0;
} catch(const std::exception& error) {
    std::cerr<<error.what()<<'\n';
    return 1;
}
