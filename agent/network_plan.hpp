#pragma once

#include <json-c/json.h>
#include <openssl/rand.h>
#include <openssl/hmac.h>
#include <openssl/crypto.h>
#include <algorithm>
#include <array>
#include <chrono>
#include <deque>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>

struct NetworkPlanOptions {
    bool preview=false;
    std::string id;
};

inline NetworkPlanOptions networkPlanOptions(json_object* request) {
    NetworkPlanOptions options;
    json_object* value=nullptr;
    if(json_object_object_get_ex(request,"dry_run",&value)) {
        if(!json_object_is_type(value,json_type_boolean)) throw std::runtime_error("Expected boolean dry_run");
        options.preview=json_object_get_boolean(value);
    }
    if(json_object_object_get_ex(request,"plan_id",&value)) {
        if(options.preview || !json_object_is_type(value,json_type_string) || json_object_get_string_len(value)!=64)
            throw std::runtime_error("Invalid network plan_id");
        options.id.assign(json_object_get_string(value),64);
        if(options.id.find_first_not_of("0123456789abcdef")!=std::string::npos)
            throw std::runtime_error("Invalid network plan_id");
    }
    return options;
}

// The caller holds the transaction mutex. Preview never persists a secret or
// returns native profiles. MAC inputs deliberately exclude random ids, timestamps,
// neighbour counters and address lifetimes, but bind the exact action and profile.
class NetworkPlans {
    using Clock=std::chrono::steady_clock;
    using Json=std::unique_ptr<json_object,decltype(&json_object_put)>;
    std::array<unsigned char,32> key_{};
    bool initialized_=false;
    struct Saved { std::string id, signature; Clock::time_point expires; };
    std::deque<Saved> live_;
    static std::string field(json_object* row,const char* key) {
        auto v=json_object_object_get(row,key);
        return v?json_object_get_string(v):"";
    }
    static std::string describe(json_object* row,bool old) {
        const auto kind=field(row,"kind");
        const auto value=[&](const char* key){return field(row,key);};
        if(kind=="mtu") return "MTU "+value(old?"old_mtu":"new_mtu");
        if(kind=="topology") {
            const auto target=value("link_type")+" "+value("target")+
                (value("link_type")=="vlan"?" id="+value("vlan_id")+" parent="+value("iface"):" (no ports)");
            return (value(old?"old_present":"new_present")=="true"?"present: ":"absent: ")+target;
        }
        if(kind=="dhcp") return old?"IPv4: "+value("old_ipv4"):"IPv4: DHCP";
        if(kind=="dns") return "DNS: "+value(old?"old_servers":"servers");
        if(kind=="link_settings") {
            if(value(old?"old_autoneg":"new_autoneg")=="true") return "auto";
            return value(old?"old_speed":"new_speed")+" Mbps "+
                   (value(old?"old_full":"new_full")=="true"?"full":"half");
        }
        std::string target=value(kind=="route"?"destination":"ip")+"/"+value("prefix");
        if(kind=="route") target+=" via "+value("gateway")+" metric "+value("metric");
        return (value(old?"old_present":"new_present")=="true"?"present: ":"absent: ")+target;
    }
    std::string signature(json_object* row) {
        if(!initialized_) {
            if(RAND_bytes(key_.data(),key_.size())!=1) throw std::runtime_error("Cannot initialize network plans");
            initialized_=true;
        }
        Json stable(json_object_new_object(),json_object_put);
        for(auto key:{"iface","index","address","backend","seconds","kind","old_mtu","new_mtu","ip","prefix",
                      "destination","gateway","metric","old_present","new_present","broadcast","old_dns","new_dns",
                      "servers","old_servers","resolver","old_autoneg","new_autoneg","old_speed","new_speed",
                      "old_full","new_full","advertising","old_ipv4","native_config","vendor_script","persist",
                      "default_families","old_carrier","old_running","control_iface","link_supported",
                      "link_type","target","vlan_id"}) {
            auto entry=json_object_object_get(row,key);
            if(entry) json_object_object_add(stable.get(),key,json_object_get(entry));
        }
        std::size_t length=0;
        auto bytes=json_object_to_json_string_length(stable.get(),JSON_C_TO_STRING_PLAIN,&length);
        unsigned char mac[EVP_MAX_MD_SIZE];
        unsigned size=0;
        if(!bytes || !HMAC(EVP_sha256(),key_.data(),key_.size(),reinterpret_cast<const unsigned char*>(bytes),
                          length,mac,&size) || size!=32) throw std::runtime_error("Cannot sign network plan");
        const char hex[]="0123456789abcdef";
        std::string id;
        for(unsigned i=0;i<size;++i) { id+=hex[mac[i]>>4]; id+=hex[mac[i]&15]; }
        return id;
    }
public:
    ~NetworkPlans() {OPENSSL_cleanse(key_.data(),key_.size());}
    // Returns false for PREVIEW: the caller must not start a journal or guard.
    bool check(json_object* row,const NetworkPlanOptions& options,Clock::time_point now=Clock::now()) {
        while(!live_.empty() && live_.front().expires<=now) live_.pop_front();
        if(!options.preview && options.id.empty()) {
            const auto kind=field(row,"kind");
            if(kind=="dhcp" || kind=="link_settings" || kind=="topology")
                throw std::runtime_error("Operation requires preview and confirmation");
            return true; // compatibility for pre-existing, explicitly enabled API operations
        }
        const auto proof=signature(row);
        if(!options.preview) {
            const auto found=std::find_if(live_.begin(),live_.end(),[&](const Saved& entry){
                return options.id.size()==64 && !CRYPTO_memcmp(options.id.data(),entry.id.data(),64);
            });
            if(found==live_.end() || CRYPTO_memcmp(proof.data(),found->signature.data(),64))
                throw std::runtime_error("Network plan expired or configuration changed; preview again");
            live_.clear(); // invalidate other preflights on any confirmed mutation
            return true;
        }
        unsigned char nonce[32];
        if(RAND_bytes(nonce,sizeof(nonce))!=1) throw std::runtime_error("Cannot allocate network plan id");
        const char hex[]="0123456789abcdef";
        std::string id;
        for(auto byte:nonce) { id+=hex[byte>>4]; id+=hex[byte&15]; }
        if(live_.size()>=8) live_.pop_front();
        live_.push_back({id,proof,now+std::chrono::seconds(60)});
        auto diff=json_object_new_object();
        json_object_object_add(diff,"before",json_object_new_string(describe(row,true).c_str()));
        json_object_object_add(diff,"after",json_object_new_string(describe(row,false).c_str()));
        json_object_object_add(row,"diff",diff);
        json_object_object_add(row,"plan_id",json_object_new_string(id.c_str()));
        json_object_object_add(row,"plan_ttl_ms",json_object_new_int(60000));
        json_object_object_add(row,"state",json_object_new_string("PREVIEW"));
        for(auto key:{"id","native_config","network_snapshot","vendor_script","old_dns","new_dns","resolver"})
            json_object_object_del(row,key);
        return false;
    }
};
