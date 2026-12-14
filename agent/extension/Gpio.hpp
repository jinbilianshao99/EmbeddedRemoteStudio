#pragma once
#include "Registry.hpp"
#include <algorithm>
#include <fstream>
#include <stdexcept>

namespace {
struct GpioProbe {
    unsigned pin;
    std::string label;
};
std::vector<GpioProbe> readGpioProbes(json_object* config) {
    auto rows=config?json_object_object_get(config,"gpio"):nullptr;
    if(!rows) return {};
    if(!json_object_is_type(rows,json_type_array) || json_object_array_length(rows)>32)
        throw std::runtime_error("extensions.gpio must contain at most 32 inputs");
    std::vector<GpioProbe> result;
    for(std::size_t i=0;i<json_object_array_length(rows);++i) {
        auto row=json_object_array_get_idx(rows,i);
        if(!json_object_is_type(row,json_type_object)) throw std::runtime_error("Invalid GPIO probe");
        auto pin=json_object_object_get(row,"pin");
        auto label=json_object_object_get(row,"label");
        const auto number=json_object_get_int64(pin);
        if(!json_object_is_type(pin,json_type_int) || number<0 || number>65535 ||
           (label && (!json_object_is_type(label,json_type_string) || json_object_get_string_len(label)>128)))
            throw std::runtime_error("Invalid GPIO extension input");
        if(std::any_of(result.begin(),result.end(),[&](const GpioProbe& probe){return probe.pin==number;}))
            throw std::runtime_error("Duplicate GPIO extension input");
        result.push_back({static_cast<unsigned>(number),label?std::string(json_object_get_string(label),
            json_object_get_string_len(label)):std::string{}});
    }
    return result;
}


class GpioExtension final : public studio::IDeviceExtension {
    const std::vector<GpioProbe> gpio_;
public:
    explicit GpioExtension(std::vector<GpioProbe> probes):gpio_(std::move(probes)) {}
    const char* name() const override { return "gpio"; }
    const char* version() const override { return "1.0.0"; }
    std::uint32_t abiVersion() const override { return 1; }
    std::string capabilitiesJson() const override {
        return R"({"operations":["GPIO_READ"],"read_only":true,"concurrency":"parallel"})";
    }
    bool initialize(std::string&) override { return true; }
    void shutdown() override {}
    bool handleRequest(const studio::ExtensionContext& ctx,const std::string& operation,
                       const std::string&,std::string& result,std::uint16_t&,std::string&) override {
        if(operation!="GPIO_READ") return false;
        std::unique_ptr<json_object,decltype(&json_object_put)> rows(json_object_new_array(),json_object_put);
        for(const auto& probe:gpio_) {
            if(ctx.limiter->cancelled()) return false;
            auto row=json_object_new_object();
            json_object_array_add(rows.get(),row);
            json_object_object_add(row,"pin",json_object_new_int(probe.pin));
            json_object_object_add(row,"label",json_object_new_string_len(probe.label.data(),probe.label.size()));
            const auto base="/sys/class/gpio/gpio"+std::to_string(probe.pin)+"/";
            int value=-1;
            const bool readable=bool(std::ifstream(base+"value")>>value) && (value==0 || value==1);
            json_object_object_add(row,"available",json_object_new_boolean(readable));
            if(readable) json_object_object_add(row,"value",json_object_new_int(value));
            std::string direction;
            if(std::ifstream(base+"direction")>>direction)
                json_object_object_add(row,"direction",json_object_new_string(direction.c_str()));
        }
        result=json_object_to_json_string_ext(rows.get(),JSON_C_TO_STRING_PLAIN);
        return true;
    }
};

std::unique_ptr<studio::IDeviceExtension> makeGpio(json_object* config) {
    auto probes=readGpioProbes(config);
    if(probes.empty()) return {};
    return std::unique_ptr<studio::IDeviceExtension>(new GpioExtension(std::move(probes)));
}
const studio::Registration registerGpio(makeGpio);
}
