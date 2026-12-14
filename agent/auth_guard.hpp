#pragma once

#include <cstdint>
#include <ctime>
#include <deque>
#include <map>
#include <mutex>
#include <string>

class AuthGuard {
public:
    explicit AuthGuard(std::string statePath);
    bool locked(std::uint32_t peer);
    // True only on the transition to a global lock, for one audit alert.
    bool failure(std::uint32_t peer);
private:
    struct Entry { std::deque<std::time_t> failures; std::time_t lockedUntil=0; };
    std::mutex mutex_;
    std::map<std::uint32_t,Entry> peers_;
    Entry global_;
    std::string path_;
    void prune(std::time_t now);
    void load();
    void save();
};
