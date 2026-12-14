#include "session.hpp"
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <cerrno>
#include <utility>
#include <sys/socket.h>
#include <unistd.h>

namespace {
std::string newTicket() {
    unsigned char random[32];
    if(RAND_bytes(random,sizeof(random))!=1) throw std::runtime_error("Cannot generate ticket");
    std::string ticket;
    ticket.reserve(sizeof(random)*2);
    const char hex[]="0123456789abcdef";
    for(auto byte:random) {
        ticket+=hex[byte>>4];
        ticket+=hex[byte&15];
    }
    OPENSSL_cleanse(random,sizeof(random));
    return ticket;
}
bool notify(int fd) {
    const std::uint64_t signal=1;
    ssize_t sent;
    do { sent=write(fd,&signal,sizeof(signal)); } while(sent<0 && errno==EINTR);
    return sent==sizeof(signal);
}
}

void Sessions::Active::discardTicket() {
    if(!ticket.empty()) OPENSSL_cleanse(&ticket[0],ticket.size());
    ticket.clear();
    expires=Clock::time_point{};
}

void Sessions::retireData() {
    active_.draining=true;
    active_.discardTicket();
    if(active_.data>=0) shutdown(active_.data,SHUT_RDWR);
    active_.data=-1;
}

void Sessions::revoke() {
    retireData();
    if(active_.control>=0) shutdown(active_.control,SHUT_RDWR);
    active_=Active{};
}

std::uint64_t Sessions::activate(std::string& ticket,Replaced* previous) {
    ticket=pending_.ticket;
    if(previous) *previous=replaced_;
    active_=std::move(pending_);
    active_.expires=Clock::now()+std::chrono::seconds(10);
    pending_=Active{};
    replaced_=Replaced{};
    return active_.id;
}

std::uint64_t Sessions::claim(int control,int wake,std::uint32_t address,bool takeover,std::string& ticket,Replaced* previous) {
    if(previous) *previous=Replaced{};
    std::lock_guard<std::mutex> lock(mutex_);
    if(pending_.id || (active_.id && !takeover)) throw SessionBusy{};
    Active candidate;
    candidate.ticket=newTicket();
    do {
        if(RAND_bytes(reinterpret_cast<unsigned char*>(&candidate.id),sizeof(candidate.id))!=1)
            throw std::runtime_error("Cannot generate session ID");
    } while(!candidate.id || candidate.id==active_.id);
    candidate.control=control;
    candidate.wake=wake;
    candidate.address=address;
    pending_=std::move(candidate);
    if(active_.id) {
        replaced_.session=active_.id;
        replaced_.address=active_.address;
        pending_.expires=Clock::now()+std::chrono::seconds(2);
        if(notify(active_.wake)) {
            ticket.clear();
            return 0;
        }
        revoke();
    }
    return activate(ticket,previous);
}

std::uint64_t Sessions::complete(int control,std::string& ticket,Replaced& previous) {
    std::lock_guard<std::mutex> lock(mutex_);
    if(!pending_.id || control!=pending_.control) throw SessionBusy{};
    if(active_.id) {
        if(Clock::now()<pending_.expires) return 0;
        revoke();
    } else {
        // The old owner has released both links. Consume its receipt before
        // reusing this nonblocking eventfd as the next takeover notification.
        std::uint64_t receipt;
        while(read(pending_.wake,&receipt,sizeof(receipt))<0 && errno==EINTR) {}
    }
    return activate(ticket,&previous);
}

std::uint32_t Sessions::replacementPeer(std::uint64_t id) {
    std::lock_guard<std::mutex> lock(mutex_);
    return id && id==active_.id && pending_.id?pending_.address:0;
}

void Sessions::summarize(std::uint64_t id,const Counts& counts) {
    std::lock_guard<std::mutex> lock(mutex_);
    if(id && id==active_.id && id==replaced_.session && pending_.id) replaced_.counts=counts;
}

bool Sessions::bind(std::uint64_t id,int data,std::uint32_t address,const std::string& ticket) {
    std::lock_guard<std::mutex> lock(mutex_);
    if(!id || id!=active_.id || active_.draining || pending_.id || active_.address!=address ||
       active_.expires<=Clock::now() || active_.ticket.empty() ||
       active_.ticket.size()!=ticket.size() || CRYPTO_memcmp(active_.ticket.data(),ticket.data(),ticket.size())!=0)
        return false;
    if(active_.data>=0) shutdown(active_.data,SHUT_RDWR);
    active_.discardTicket();
    active_.data=data;
    return true;
}

std::string Sessions::renew(std::uint64_t id) {
    auto ticket=newTicket();
    std::lock_guard<std::mutex> lock(mutex_);
    if(!id || id!=active_.id || active_.draining || pending_.id) throw std::runtime_error("Session expired");
    active_.discardTicket();
    active_.ticket=ticket;
    active_.expires=Clock::now()+std::chrono::seconds(10);
    return ticket;
}

bool Sessions::live(std::uint64_t id,int fd) {
    std::lock_guard<std::mutex> lock(mutex_);
    return id && id==active_.id && !active_.draining && (fd<0 || fd==active_.control || fd==active_.data);
}

void Sessions::quiesce(std::uint64_t id,int control) {
    std::lock_guard<std::mutex> lock(mutex_);
    if(id && id==active_.id && control==active_.control) retireData();
}

void Sessions::close(std::uint64_t id,int fd,bool control) {
    std::lock_guard<std::mutex> lock(mutex_);
    if(!id && pending_.id && fd==pending_.control) {
        pending_.discardTicket();
        pending_=Active{};
        replaced_=Replaced{};
        return;
    }
    if(!id || id!=active_.id) return;
    if(control && fd==active_.control) {
        retireData();
        active_=Active{};
        if(pending_.id) notify(pending_.wake);
    } else if(!control && fd==active_.data) {
        active_.data=-1;
    }
}
