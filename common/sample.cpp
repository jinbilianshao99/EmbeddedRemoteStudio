#include "sample.hpp"
#include <cstring>
#include <stdexcept>

namespace studio {
namespace {
void require(bool ok) {
    if(!ok) throw std::runtime_error("Invalid system monitor sample");
}
void put(Bytes& bytes,std::uint64_t value,unsigned units) {
    while(units--) { bytes.push_back(value&0xff); value>>=8; }
}
class Reader {
    const std::uint8_t* bytes_;
    std::size_t size_, index_=0;
public:
    Reader(const std::uint8_t* bytes,std::size_t size) : bytes_(bytes),size_(size) {}
    std::uint64_t get(unsigned units) {
        require(units<=size_-index_);
        std::uint64_t value=0;
        for(unsigned i=0;i<units;++i) value|=std::uint64_t(bytes_[index_++])<<(8*i);
        return value;
    }
    bool done() const { return index_==size_; }
};
std::uint64_t limited(Reader& reader,std::size_t limit) {
    const auto count=reader.get(2);
    require(count<=limit);
    return count;
}
}
Bytes encodeSample(const Sample& sample) {
    require(sample.cores.size()<=4096 && sample.network.size()<=256 &&
        sample.disks.size()<=128 && sample.processes.size()<=500);
    Bytes data;
    data.reserve(84+2*sample.cores.size()+36*sample.network.size()+18*sample.disks.size()+10*sample.processes.size());
    put(data,1,1);
    put(data,sample.flags,1);
    put(data,sample.cores.size(),2);
    put(data,sample.stamp,8);
    put(data,sample.uptime,4);
    static_assert(sizeof(float)==4 && std::numeric_limits<float>::is_iec559,"sample v1 requires IEEE754 binary32");
    for(auto load:sample.load) {
        std::uint32_t bits;
        std::memcpy(&bits,&load,sizeof(bits));
        put(data,bits,4);
    }
    for(auto value:sample.memory) put(data,value,8);
    put(data,sample.cpu,2);
    for(auto usage:sample.cores) put(data,usage,2);
    put(data,sample.network.size(),2);
    for(const auto& interface:sample.network) {
        put(data,interface.index,4);
        put(data,interface.rx,8);
        put(data,interface.tx,8);
        put(data,interface.rxErrors,4);
        put(data,interface.txErrors,4);
        put(data,interface.rxDropped,4);
        put(data,interface.txDropped,4);
    }
    put(data,sample.disks.size(),2);
    for(const auto& disk:sample.disks) {
        put(data,disk.index,2);
        put(data,disk.total,8);
        put(data,disk.free,8);
    }
    put(data,sample.processes.size(),2);
    for(const auto& process:sample.processes) {
        put(data,process.pid,4);
        put(data,process.cpu,2);
        put(data,process.rss,4);
    }
    return data;
}

Sample decodeSample(const std::uint8_t* bytes,std::size_t size) {
    Reader reader(bytes,size);
    require(reader.get(1)==1);
    Sample sample;
    sample.flags=reader.get(1);
    const auto cores=limited(reader,4096);
    sample.stamp=reader.get(8);
    sample.uptime=reader.get(4);
    for(auto& value:sample.load) {
        auto bits=std::uint32_t(reader.get(4));
        std::memcpy(&value,&bits,sizeof(value));
    }
    for(auto& value:sample.memory) value=reader.get(8);
    sample.cpu=reader.get(2);
    sample.cores.resize(cores);
    for(auto& core:sample.cores) core=reader.get(2);
    sample.network.resize(limited(reader,256));
    for(auto& interface:sample.network) {
        interface.index=reader.get(4);
        interface.rx=reader.get(8);
        interface.tx=reader.get(8);
        interface.rxErrors=reader.get(4);
        interface.txErrors=reader.get(4);
        interface.rxDropped=reader.get(4);
        interface.txDropped=reader.get(4);
    }
    sample.disks.resize(limited(reader,128));
    for(auto& disk:sample.disks) {
        disk.index=reader.get(2);
        disk.total=reader.get(8);
        disk.free=reader.get(8);
    }
    sample.processes.resize(limited(reader,500));
    for(auto& process:sample.processes) {
        process.pid=reader.get(4);
        process.cpu=reader.get(2);
        process.rss=reader.get(4);
    }
    require(reader.done());
    return sample;
}
}
