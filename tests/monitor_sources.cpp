// Strictly local samples and synthetic BSP input. Does not access real interfaces.
#include "services.hpp"
#include "monitor_sources.hpp"
#include <iostream>
#include <sstream>
#include <stdexcept>

json_object* networkInterfaces() { throw std::runtime_error("no netlink in this fixture"); }
namespace {
void expect(bool value) { if(!value) throw std::runtime_error("monitor contract"); }
}
int main() {
    using namespace monitor_source;
    std::istringstream table("dev / ext4 rw 0 0\n"
                             "dev /mnt/two\\040words ext4 rw 0 0\n"
                             "dev /mnt/two\\040words ext4 rw 0 0\n"
                             "sysfs /sys sysfs rw 0 0\n"
                             "proc /proc proc rw 0 0\n"
                             "host /mnt/remote nfs rw 0 0\n"
                             "tmpfs /dev/shm tmpfs rw 0 0\n"
                             "dev /mnt/中文 jffs2 rw 0 0\n");
    auto paths=mounts(table);
    expect(paths.size()==3 && paths[0]=="/" && paths[1]=="/mnt/two words" && paths[2]=="/mnt/中文");
    expect(decodeMountPath("/a\\000b").empty());
    expect(decodeMountPath("relative").empty());
    expect(decodeMountPath("/mnt/escaped\\134slash")=="/mnt/escaped\\slash");
    expect(!displayable(std::string("\xff",1)));
    double value=0;
    expect(celsius(47250,value) && value==47.25);
    expect(celsius(-11000,value) && value== -11);
    expect(celsius(62,value) && value==62);
    expect(!celsius(999999,value));
    std::istringstream data("Inter-|  Receive | Transmit\n"
                            "  eth0: 1234 12 4 5 0 0 0 0 7456 34 3 2 0 0 0 0\n"
                            "    lo: 1024 10 0 0 0 0 0 0 1024 10 0 0 0 0 0 0\n"
                            "   bad: 1 2 3\n");
    auto net=counters(data);
    expect(net.size()==2 && net.at("eth0").rx==1234 && net.at("eth0").txErrors==3);
    expect(net.at("lo").rx==1024 && net.at("lo").tx==1024);
    expect(extendCounter(0xfffffffeu,4)==0x100000004ULL);
    expect(extendCounter(0x100000004ULL,5)==0x100000005ULL);
    expect(extendCounter(30,2)==2);
    std::cout<<"Monitor fixtures: mount paths, thermal units, procfs network and wrapping passed\n";
}
