#include "mux.hpp"
#include <chrono>
#include <iostream>
#include <thread>

namespace {
void check(bool value,const char* label) {
    if(!value) throw std::runtime_error(label);
}
void goldenAck() {
    studio::StreamAck ack;
    ack.cursor=8;
    ack.credit=524288;
    const std::string expected=
        "{\"operation\":\"ACK\",\"stream_id\":3,\"cumulative_seq\":8,\"nack_bitmap\":"
        "\"0000000000000000000000000000000000000000000000000000000000000000\","
        "\"window_update\":{\"operation\":\"WINDOW_UPDATE\",\"sequence\":8,\"credit_bytes\":524288}}";
    check(ack.encode(3)==expected,"file ACK wire contract");
    const std::string bits="010200000000000000000000000000000000000000000000000000000000ab40";
    ack.parseBitmap(bits);
    check(ack.missing[0]==1 && ack.missing[1]==2 && ack.missing[30]==0xab && ack.missing[31]==0x40,
          "NACK byte order");
    check(ack.bitmap()==bits,"NACK wire digits");
}
template<typename F> void reject(F operation) {
    try { operation(); }
    catch(const studio::WindowError&) { return; }
    throw std::runtime_error("invalid window transition accepted");
}
}
int main() {
    try {
        goldenAck();
        studio::SendWindow tx(6);
        studio::ReceiveWindow rx(6);
        for(unsigned char i=0;i<3;++i) {
            const unsigned char bytes[]={i,i};
            check(tx.push(bytes,2)==i,"sequence");
        }
        check(!tx.available(1),"credit");
        reject([&]{tx.push("x",1);});
        check(rx.accept(2,tx.block(2)).empty(),"premature delivery");
        check(rx.accept(2,tx.block(2)).empty(),"duplicate delivery");
        reject([&]{rx.accept(2,{9,9});});
        check(rx.accept(0,tx.block(0)).size()==1,"first block");
        auto ack=rx.acknowledge();
        check(ack.cursor==1 && ack.credit==2 && ack.missing[0]==1,"gap bitmap");
        auto forged=ack;
        forged.credit=6;
        reject([&]{tx.acknowledge(forged);});
        check(tx.inFlight()==6,"invalid ACK changed state");
        auto missing=tx.acknowledge(ack);
        check(missing.size()==1 && missing.front()==1 && tx.inFlight()==4,"selective retry");
        const auto ordered=rx.accept(1,tx.block(1));
        check(ordered.size()==2 && ordered[0][0]==1 && ordered[1][0]==2 && !rx.buffered(),"reorder");
        auto end=rx.acknowledge();
        tx.acknowledge(end);
        tx.acknowledge(end);
        tx.acknowledge(ack);
        check(tx.inFlight()==0 && tx.available(6) && !tx.available(7),"credit replay");
        reject([&]{rx.accept(3,studio::Bytes(7,0));});
        reject([&]{rx.accept(259,{1});});
        reject([&]{ack.parseBitmap("zz");});
        // A 14-block negotiated window previously alternated 8 and 6
        // contiguous blocks per ACK. The first ACK replenishes credit for
        // the rest of the next interval even if the sender has not seen it.
        studio::SendWindow pipeline(14);
        studio::ReceiveWindow consumer(14);
        unsigned sent=0,delivered=0,acks=0;
        const unsigned total=1600;
        while(delivered<total) {
            while(sent<total && pipeline.available(1)) {
                const unsigned char byte=static_cast<unsigned char>(sent++);
                pipeline.push(&byte,1);
                check(pipeline.requestAck(sent==total?0:1)==(sent==total),"redundant ACK requested");
            }
            check(sent>delivered,"pipeline stalled");
            check(consumer.accept(delivered,pipeline.block(delivered)).size()==1,"pipeline delivery");
            ++delivered;
            if(consumer.due() || delivered==total) {
                pipeline.acknowledge(consumer.acknowledge());
                ++acks;
            }
        }
        check(acks==total/studio::kAckInterval && !pipeline.inFlight(),"ACK cadence");
        studio::SendWindow partial(5);
        partial.push("abc",3);
        check(partial.requestAck(3) && !partial.requestAck(2) && partial.requestAck(0),"small-window ACK");
        studio::ReceiveWindow gaps;
        gaps.accept(255,{1});
        const auto map=gaps.acknowledge().bitmap();
        ack.parseBitmap(map);
        check(map.size()==64 && ack.missing[0]==255 && ack.missing[31]==127,"256 bit NACK");
        studio::ReceiveWindow timer;
        timer.accept(0,{1});
        std::this_thread::sleep_for(std::chrono::milliseconds(105));
        check(timer.due(),"ACK timer");
        timer.acknowledge();
        check(!timer.due(),"ACK reset");
        for(unsigned i=1;i<=8;++i) timer.accept(i,{1});
        check(timer.due(),"ACK interval");
    } catch(const std::exception& error) {
        std::cerr<<error.what()<<'\n';
        return 1;
    }
}
