#pragma once

#include <string>
void createDirectory(const std::string& path);
void createFile(const std::string& path);
void removeEntry(const std::string& path);
void renameEntry(const std::string& path,const std::string& destination);
void changeMode(const std::string& path,unsigned mode);

void changeOwner(const std::string& path,unsigned uid,unsigned gid);

#include <cstdint>
void changeTimes(const std::string& path,std::uint64_t mtimeMs,bool setAccess=false,std::uint64_t atimeMs=0);
