#pragma once
#include <dirent.h>
#include <json-c/json.h>
#include <memory>
#include <string>

class DirectoryReader {
public:
    json_object* page(const std::string& path, bool next,json_object* options=nullptr);
private:
    struct Close { void operator()(DIR* dir) const { closedir(dir); } };
    std::unique_ptr<DIR, Close> directory_;
    std::string path_, canonical_, last_;
    bool isVirtual_=false,sysfs_=false,hidden_=true,sorted_=false;
    std::size_t limit_=128;
    std::string pending_;
    bool advance();
};

json_object* statPaths(json_object* paths);
json_object* readLinkTarget(const std::string& path);
json_object* searchNames(const std::string& root,const std::string& pattern,json_object* options);
