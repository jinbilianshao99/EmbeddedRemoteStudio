#pragma once
#include <linux/ethtool.h>
#include <cstdint>
#include <stdexcept>

// Pure validation and read-modify-read sequence. A driver may return success
// while silently declining a request. The final reply is always a fresh read.
namespace networkLink {
struct Mode {
    bool automatic;
    int speed;
    bool full;
    std::uint32_t advertising;
    bool matches(const ethtool_cmd& c) const {
        return c.autoneg==(automatic?AUTONEG_ENABLE:AUTONEG_DISABLE) &&
            (automatic?c.advertising==advertising:
             ethtool_cmd_speed(&c)==std::uint32_t(speed) && c.duplex==(full?DUPLEX_FULL:DUPLEX_HALF));
    }
    void supportedBy(const ethtool_cmd& c) const {
        std::uint32_t bit=0;
        if(automatic) {
            if(speed!=0 || !advertising) throw std::runtime_error("Missing or ambiguous autonegotiation settings");
            bit=SUPPORTED_Autoneg;
        } else if(speed==10) bit=full?SUPPORTED_10baseT_Full:SUPPORTED_10baseT_Half;
        else if(speed==100) bit=full?SUPPORTED_100baseT_Full:SUPPORTED_100baseT_Half;
        else if(speed==1000 && full) bit=SUPPORTED_1000baseT_Full;
        else if(speed==2500 && full) bit=SUPPORTED_2500baseX_Full;
        else if(speed==10000 && full) bit=SUPPORTED_10000baseT_Full;
        if(!bit || !(c.supported&bit)) throw std::runtime_error("Driver does not advertise the requested link mode");
    }
};
inline Mode snapshot(const ethtool_cmd& c) {
    const auto speed=ethtool_cmd_speed(&c);
    if(c.autoneg!=AUTONEG_DISABLE && c.autoneg!=AUTONEG_ENABLE)
        throw std::runtime_error("Unknown autonegotiation state");
    if(!c.autoneg && (speed==0 || speed>1000000 || (c.duplex!=DUPLEX_FULL && c.duplex!=DUPLEX_HALF)))
        throw std::runtime_error("Unknown forced link settings");
    Mode result{c.autoneg==AUTONEG_ENABLE,c.autoneg?0:int(speed),c.duplex==DUPLEX_FULL,c.advertising};
    result.supportedBy(c); // refuse a mode we cannot later restore
    return result;
}
template<class Read,class Write,class Vendor>
ethtool_cmd apply(const Mode& before,const Mode& after,bool restore,bool managed,Read read,Write write,Vendor vendor) {
    auto settings=read();
    const Mode& wanted=restore?before:after;
    if((!restore && !before.matches(settings)) ||
       (restore && !before.matches(settings) && !after.matches(settings)))
        throw std::runtime_error("Link settings changed outside this transaction");
    if(!restore) wanted.supportedBy(settings);
    if(managed) vendor();
    else if(!wanted.matches(settings)) {
        settings.autoneg=wanted.automatic?AUTONEG_ENABLE:AUTONEG_DISABLE;
        if(!wanted.automatic) {
            settings.duplex=wanted.full?DUPLEX_FULL:DUPLEX_HALF;
            ethtool_cmd_speed_set(&settings,wanted.speed);
        }
        settings.advertising=wanted.advertising;
        write(settings);
    }
    const auto actual=read();
    if(!wanted.matches(actual)) throw std::runtime_error("Link settings readback differs from journal");
    return actual;
}
}
