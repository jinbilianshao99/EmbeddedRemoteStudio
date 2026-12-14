#pragma once
#include <openssl/rand.h>
#include <chrono>
#include <stdexcept>
#include <string>

// Each authenticated control connection has one outstanding challenge.
class Confirmation {
    using Clock=std::chrono::steady_clock;
    std::string token_,target_;
    Clock::time_point expires_;
public:
    std::string issue(const std::string& target) {
        token_.clear();
        unsigned char bytes[24];
        if(RAND_bytes(bytes,sizeof(bytes))!=1) throw std::runtime_error("Cannot generate confirmation");
        const char digits[]="0123456789abcdef";
        for(auto byte:bytes) {
            token_+=digits[byte>>4];
            token_+=digits[byte&15];
        }
        target_=target;
        expires_=Clock::now()+std::chrono::seconds(30);
        return token_;
    }
    bool consume(const std::string& token,const std::string& target) {
        const bool valid=!token_.empty() && token_==token && target==target_ && Clock::now()<expires_;
        token_.clear();
        target_.clear();
        return valid;
    }
};
