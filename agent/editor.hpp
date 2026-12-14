#pragma once

#include <json-c/json.h>
#include <stdexcept>
#include <cstdint>
#include <string>

class EditConflict : public std::runtime_error {
public:
    std::string currentVersion;
    explicit EditConflict(const std::string& version={})
        : std::runtime_error("Remote file changed since it was opened"), currentVersion(version) {}
};

json_object* readTextFile(const std::string& path,std::uint64_t offset=0,std::size_t limit=128u*1024,
                          const std::string& encoding={},const std::string& expected={},bool detection=false);
json_object* saveTextFile(const std::string& path,const std::string& version,const std::string& text,
                          std::uint64_t offset=0,std::uint64_t pageBytes=UINT64_MAX,const std::string& encoding={});

json_object* readHexPage(const std::string& path,std::uint64_t offset,std::size_t length=4096,
                         const std::string& expected={},std::string* content=nullptr);
json_object* saveHexBytes(const std::string& path,const std::string& version,std::uint64_t offset,
                          const std::string& bytes,bool region,std::size_t declaredLength);
json_object* hexDiff(const std::string& a,const std::string& b,std::uint64_t offset,std::uint64_t length);
json_object* saveHexPage(const std::string& path, const std::string& version, std::uint64_t offset,
                         const std::string& hex,bool region=true,std::size_t declaredLength=0);

json_object* findHex(const std::string& path,const std::string& pattern,std::uint64_t offset,unsigned maxHits=100);

void copyFileAtomic(const std::string& source,const std::string& target,bool move);

std::string resolveEditorPath(const std::string& path,bool follow);

struct BlockAlignmentError : std::runtime_error {
    BlockAlignmentError():std::runtime_error("Block writes require explicit danger mode and aligned full pages") {}
};
struct BlockPathError : std::runtime_error {
    BlockPathError():std::runtime_error("Block device not enabled in file_service.block_devices") {}
};
json_object* blockHexPage(const std::string& path,std::uint64_t offset,bool writing,
                          bool danger,const std::string& expected,const std::string& hex);

void configureEditorBackups(const std::string& tasksStateFile,std::uint64_t quota=128u*1024*1024,
                            unsigned keepPerFile=5,bool beforeSave=true);
struct EditorFileTooLarge:std::runtime_error {
    EditorFileTooLarge():std::runtime_error("File exceeds 512 MiB; use a HEX viewer or download") {}
};
json_object* textDiff(const std::string& a,const std::string& b,std::uint64_t startA=0,
                      std::uint64_t startB=0,std::uint64_t firstLine=1);

class Confirmation;
struct EditorConfirmationRequired : std::runtime_error {
    EditorConfirmationRequired() : std::runtime_error("Preview this version again before restoring") {}
};
json_object* listTextBackups(const std::string& path,const std::string& expected);
json_object* previewTextBackup(const std::string& path,const std::string& expected,const std::string& id,
                               std::uint64_t offset,std::size_t limit,Confirmation& confirmation);
json_object* restoreTextBackup(const std::string& path,const std::string& expected,const std::string& id,
                               const std::string& token,Confirmation& confirmation);
