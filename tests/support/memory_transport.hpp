#pragma once

#include "transport.hpp"
#include <algorithm>
#include <deque>
#include <memory>

class MemoryTransport : public studio::ITransport {
    struct Queue {
        std::deque<std::uint8_t> bytes;
        bool writerClosed=false, readerClosed=false;
    };
    std::shared_ptr<Queue> in_,out_;
    std::size_t limit_;

    MemoryTransport(std::shared_ptr<Queue> in,std::shared_ptr<Queue> out,std::size_t limit)
        :in_(std::move(in)),out_(std::move(out)),limit_(limit) {}
public:
    static std::pair<std::unique_ptr<MemoryTransport>,std::unique_ptr<MemoryTransport>> pair(std::size_t limit) {
        const auto first=std::make_shared<Queue>(), second=std::make_shared<Queue>();
        return {std::unique_ptr<MemoryTransport>(new MemoryTransport(first,second,limit)),
                std::unique_ptr<MemoryTransport>(new MemoryTransport(second,first,limit))};
    }
    ~MemoryTransport() override { close(); }
    studio::TransportResult write(const std::uint8_t* data,std::size_t size,std::size_t& done) override {
        done=0;
        if(out_->writerClosed || out_->readerClosed) return studio::TransportResult::Closed;
        done=std::min(size,limit_-out_->bytes.size());
        if(!done) return studio::TransportResult::WouldBlock;
        out_->bytes.insert(out_->bytes.end(),data,data+done);
        return studio::TransportResult::Ok;
    }
    studio::TransportResult read(std::uint8_t* data,std::size_t size,std::size_t& done) override {
        done=0;
        if(in_->readerClosed) return studio::TransportResult::Closed;
        done=std::min(size,in_->bytes.size());
        if(!done) return in_->writerClosed?studio::TransportResult::Closed:studio::TransportResult::WouldBlock;
        for(std::size_t i=0;i<done;++i) {
            data[i]=in_->bytes.front();
            in_->bytes.pop_front();
        }
        return studio::TransportResult::Ok;
    }
    std::intptr_t nativeHandle() const override { return -1; }
    bool isSecure() const override { return false; }
    void close() override { in_->readerClosed=true; out_->writerClosed=true; }
};
