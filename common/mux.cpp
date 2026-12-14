#include "mux.hpp"
#include "detail/ack_wire.hpp"
#include <algorithm>
#include <limits>
#include <utility>

namespace studio {
namespace {
std::size_t checked(std::size_t limit) {
    if(!limit || limit>kStreamWindow) throw WindowError("Invalid stream window");
    return limit;
}
}

std::string StreamAck::bitmap() const {
    return detail::ack_wire::bitmap(*this);
}

void StreamAck::parseBitmap(const std::string& hex) {
    detail::ack_wire::parseBitmap(*this,hex);
}

std::string StreamAck::encode(std::uint32_t stream) const {
    return detail::ack_wire::encode(*this,stream);
}

SendWindow::SendWindow(std::size_t limit):limit_(checked(limit)) {}
bool SendWindow::available(std::size_t size) const {
    return size && size<=maxChunk && size<=limit_-used_ && retained_.size()<kNackBits &&
           next_!=std::numeric_limits<std::uint32_t>::max();
}
std::uint32_t SendWindow::push(const void* payload,std::size_t size) {
    if(!payload || !available(size)) throw WindowError("Stream credit exhausted");
    const auto bytes=static_cast<const std::uint8_t*>(payload);
    Block entry;
    entry.payload.assign(bytes,bytes+size);
    retained_.push_back(std::move(entry));
    used_+=size;
    return next_++;
}
const Bytes& SendWindow::block(std::uint32_t sequence) const {
    if(sequence<base_ || sequence>=next_) throw WindowError("Sequence outside retained window");
    return retained_[sequence-base_].payload;
}
std::vector<std::uint32_t> SendWindow::acknowledge(const StreamAck& ack) {
    if(ack.cursor<base_) return {};
    if(ack.cursor>next_) throw WindowError("ACK beyond last transmitted block");
    std::size_t released=0;
    for(auto seq=base_;seq<ack.cursor;++seq) released+=block(seq).size();
    if(ack.cursor!=base_ && ack.credit!=released) throw WindowError("Incorrect stream credit");
    std::vector<std::uint32_t> resend;
    for(unsigned i=0;i<kNackBits;++i) {
        if(!(ack.missing[i/8]&(1u<<(i%8)))) continue;
        if(i>=next_-ack.cursor) throw WindowError("NACK beyond last transmitted block");
        if(retained_[ack.cursor-base_+i].retries>=3) throw WindowError("Retransmission limit exceeded");
        resend.push_back(ack.cursor+i);
    }
    while(base_<ack.cursor) {
        retained_.pop_front();
        ++base_;
    }
    used_-=released;
    for(auto seq:resend) ++retained_[seq-base_].retries;
    return resend;
}

ReceiveWindow::ReceiveWindow(std::size_t limit):limit_(checked(limit)) {}
std::vector<Bytes> ReceiveWindow::accept(std::uint32_t sequence,Bytes payload) {
    if(sequence<next_) return {};
    if(sequence==std::numeric_limits<std::uint32_t>::max() || sequence-next_>=kNackBits ||
       payload.empty() || payload.size()>maxChunk) throw WindowError("Invalid stream sequence or size");
    auto prior=reorder_.find(sequence);
    if(prior!=reorder_.end()) {
        if(prior->second!=payload) throw WindowError("Conflicting duplicate stream block");
        return {};
    }
    if(payload.size()>limit_-buffered_-credit_) throw WindowError("Stream receive window exceeded");
    if(deadline_==Clock::time_point::max()) deadline_=Clock::now()+std::chrono::milliseconds(100);
    buffered_+=payload.size();
    reorder_.emplace(sequence,std::move(payload));
    ++accepted_;
    std::vector<Bytes> ordered;
    while(!reorder_.empty() && reorder_.begin()->first==next_) {
        auto& block=reorder_.begin()->second;
        buffered_-=block.size();
        credit_+=block.size();
        ordered.push_back(std::move(block));
        reorder_.erase(reorder_.begin());
        ++next_;
    }
    return ordered;
}
bool ReceiveWindow::due() const {
    // Count distinct arrivals, not just the contiguous prefix: holes must also trigger an ACK.
    return accepted_>=kAckInterval || credit_+buffered_==limit_ ||
        Clock::now()>=deadline_;
}
StreamAck ReceiveWindow::acknowledge() {
    StreamAck ack;
    ack.cursor=next_;
    ack.credit=credit_;
    if(!reorder_.empty()) {
        for(auto seq=next_;seq<reorder_.rbegin()->first;++seq) {
            const auto i=seq-next_;
            if(!reorder_.count(seq)) ack.missing[i/8]|=1u<<(i%8);
        }
    }
    accepted_=0;
    credit_=0;
    deadline_=Clock::time_point::max();
    return ack;
}
}
