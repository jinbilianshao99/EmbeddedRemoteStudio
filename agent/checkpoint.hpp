#pragma once

#include <string>
#include <cstdint>

int openUploadCheckpoints(const std::string& directory);

std::uint64_t recoveredUploadBytes(int directory);

class StagingReservation {
    std::uint64_t bytes_;
public:
    StagingReservation(int directory,std::uint64_t bytes,std::uint64_t limit);
    ~StagingReservation();
    StagingReservation(const StagingReservation&)=delete;
    StagingReservation& operator=(const StagingReservation&)=delete;
};

class UploadCheckpoint {
    int directory_;
    int fd_=-1;
    std::string name_,manifest_,digest_,task_;
    std::uint64_t size_=0;
public:
    UploadCheckpoint(int directory,const std::string& token,const std::string& target,std::uint64_t size,std::uint64_t limit,
                     const std::string& digest={},bool resume=false);
    UploadCheckpoint(const UploadCheckpoint&)=delete;
    UploadCheckpoint& operator=(const UploadCheckpoint&)=delete;
    ~UploadCheckpoint();
    int descriptor() const { return fd_; }
    void attach(std::string& task,bool resume);
    void persist(std::uint64_t offset);
    void remove();
};
