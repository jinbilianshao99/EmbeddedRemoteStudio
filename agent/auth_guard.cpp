#include "auth_guard.hpp"
#include "state_file.hpp"

#include <json-c/json.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <algorithm>
#include <cerrno>
#include <limits>
#include <memory>
#include <iostream>

namespace {
constexpr int window=60;
constexpr std::size_t maxPeers=512;
using Json=std::unique_ptr<json_object,decltype(&json_object_put)>;

void pruneTimes(std::deque<std::time_t>& times,std::time_t now) {
    while(!times.empty() && times.front()<=now-window) times.pop_front();
}

}

AuthGuard::AuthGuard(std::string statePath) : path_(std::move(statePath)) { load(); }

void AuthGuard::prune(std::time_t now) {
    pruneTimes(global_.failures,now);
    for(auto it=peers_.begin();it!=peers_.end();) {
        pruneTimes(it->second.failures,now);
        if(it->second.failures.empty() && it->second.lockedUntil<=now) it=peers_.erase(it);
        else ++it;
    }
}

bool AuthGuard::locked(std::uint32_t peer) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto now=std::time(nullptr);
    prune(now);
    const auto found=peers_.find(peer);
    return global_.lockedUntil>now || (found!=peers_.end() && found->second.lockedUntil>now);
}

bool AuthGuard::failure(std::uint32_t peer) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto now=std::time(nullptr);
    prune(now);
    if(global_.lockedUntil>now) return false;
    if(peers_.count(peer) || peers_.size()<maxPeers) {
        auto& entry=peers_[peer];
        if(entry.lockedUntil<=now) {
            entry.failures.push_back(now);
            if(entry.failures.size()>=5) {
                entry.lockedUntil=now+300;
                entry.failures.clear();
            }
        }
    }
    global_.failures.push_back(now);
    if(global_.failures.size()>=50) {
        global_.lockedUntil=now+60;
        global_.failures.clear();
    }
    save();
    return global_.lockedUntil>now;
}

void AuthGuard::load() {
    Json saved(readState(path_,128*1024),json_object_put);
    const auto now=std::time(nullptr);
    auto restore=[now](json_object* obj,Entry& entry,std::size_t max) {
        const auto until=json_object_get_int64(json_object_object_get(obj,"until"));
        if(until>now && until<=now+300) entry.lockedUntil=until;
        const auto times=json_object_object_get(obj,"failures");
        for(std::size_t i=0;i<std::min(max,json_object_array_length(times));++i) {
            const auto time=json_object_get_int64(json_object_array_get_idx(times,i));
            if(time>now-window && time<=now) entry.failures.push_back(time);
        }
        std::sort(entry.failures.begin(),entry.failures.end());
    };
    if(!saved || !json_object_is_type(saved.get(),json_type_object)) return;
    auto all=json_object_object_get(saved.get(),"global");
    if(all && json_object_is_type(json_object_object_get(all,"failures"),json_type_array)) restore(all,global_,50);
    auto peers=json_object_object_get(saved.get(),"peers");
    if(!peers || !json_object_is_type(peers,json_type_array)) return;
    for(std::size_t i=0;i<std::min(maxPeers,json_object_array_length(peers));++i) {
        auto entry=json_object_array_get_idx(peers,i);
        const auto peer=json_object_get_int64(json_object_object_get(entry,"peer"));
        if(peer>=0 && peer<=std::numeric_limits<std::uint32_t>::max() &&
           json_object_is_type(json_object_object_get(entry,"failures"),json_type_array)) restore(entry,peers_[peer],5);
    }
    prune(now);
}

void AuthGuard::save() {
    auto encode=[](const Entry& entry) {
        auto result=json_object_new_object();
        auto times=json_object_new_array();
        for(auto stamp:entry.failures) json_object_array_add(times,json_object_new_int64(stamp));
        json_object_object_add(result,"failures",times);
        json_object_object_add(result,"until",json_object_new_int64(entry.lockedUntil));
        return result;
    };
    Json data(json_object_new_object(),json_object_put);
    auto peers=json_object_new_array();
    for(const auto& peer:peers_) {
        auto entry=encode(peer.second);
        json_object_object_add(entry,"peer",json_object_new_uint64(peer.first));
        json_object_array_add(peers,entry);
    }
    json_object_object_add(data.get(),"global",encode(global_));
    json_object_object_add(data.get(),"peers",peers);
    try {
        writeState(path_,data.get());
    } catch(const std::runtime_error& error) {
        std::cerr << "[WARN] " << error.what() << '\n';
    }
}
