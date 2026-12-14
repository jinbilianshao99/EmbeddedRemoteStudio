#pragma once
#include <cstdint>
#include <stdexcept>
#include <string>
#include <ctime>

class FileStorageFull : public std::runtime_error {
public:
    explicit FileStorageFull(const char* message) : std::runtime_error(message) {}
};

void requireFileIo(bool success,const char* message,int error);
void ensureFileSpace(int directory,std::uint64_t bytes);

// Called once after policy, credentials and checkpoint recovery, before any
// client can create a stage. Only known destination-side stages participate.
struct StageRecovery {
    unsigned removed=0, retained=0, busy=0, unverified=0;
    std::uint64_t bytes=0;
    bool incomplete=false;
    std::string summary() const;
};
StageRecovery recoverStaging(const std::string& tasksFile,std::uint64_t maximum,
                             const std::string& credential,std::uint64_t retainedUploads=0,
                             std::time_t now=std::time(nullptr));
std::uint64_t retainedStagingBytes();

class StagedPayload {
    int parent_=-1, directory_=-1, fd_=-1;
    std::string name_;
    int registry_=-1, record_=-1, marker_=-1;
    void registerStage();
    void cleanup() noexcept;
public:
    StagedPayload(int parent,const std::string& prefix);
    StagedPayload(const StagedPayload&)=delete;
    StagedPayload& operator=(const StagedPayload&)=delete;
    ~StagedPayload();
    int fd() const { return fd_; }
    const std::string& name() const { return name_; }
    bool linkAs(const std::string& destination) const;
    bool replace(const std::string& destination) const;
};
