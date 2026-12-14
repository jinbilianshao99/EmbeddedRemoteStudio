#pragma once
#include "extension/Registry.hpp"
#include <map>
#include <mutex>

class Extensions {
    struct Entry {
        std::unique_ptr<studio::IDeviceExtension> extension;
        std::string capabilities;
        bool serial=true,initialized=false;
        mutable std::timed_mutex lock;
        ~Entry();
    };
    std::map<std::string,std::unique_ptr<Entry>> modules_;
    std::map<std::string,Entry*> operations_;
public:
    explicit Extensions(json_object* config);
    bool available(const std::string& name) const { return modules_.count(name)!=0; }
    bool supports(const std::string& operation) const { return operations_.count(operation)!=0; }
    json_object* capabilities() const;
    json_object* invoke(const studio::ExtensionContext& context,const std::string& operation,
                        json_object* params,std::uint16_t& code) const;
};
