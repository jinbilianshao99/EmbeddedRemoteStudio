// Offline contract checks. No network listeners, external processes or real credentials.
#include "auth_guard.hpp"
#include "control_json.hpp"
#include "dispatch/capability_payload.hpp"
#include "discovery.hpp"
#include "mux.hpp"
#include "serial_frames.hpp"
#include "session.hpp"
#include "takeover.hpp"
#include "transport.hpp"

#include <fcntl.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cstdlib>
#include <iostream>
#include <stdexcept>


namespace {
void check(bool ok,const char* why) {
    if(!ok) throw std::runtime_error(why);
}
void capabilityPayload() {
    using Json=std::unique_ptr<json_object,decltype(&json_object_put)>;
    using agent_dispatch::detail::renderCapabilities;
    const std::string id="test-device";
    const std::vector<std::string> devices;
    CoreSettings cores;
    cores.enabled=false;
    MonitorOptions monitor;
    ResourceLimits limits;
    limits.connRecvQueueBytes=65536;
    agent_dispatch::detail::CapabilityFlags flags;
    flags.audit=true;
    flags.editor=true;
    Json probe(json_tokener_parse(R"({"probed_at_ms":42,"capabilities":{"sample":true}})"),json_object_put);
    Json diagnostics(json_object_new_object(),json_object_put);
    Json extensions(json_object_new_object(),json_object_put);
    Json commands(json_object_new_array(),json_object_put);
    Json result(renderCapabilities({id,cores,monitor,limits,devices,flags,probe.get(),diagnostics.get(),
                                    extensions.get(),nullptr,commands.get()}),json_object_put);
    cores.enabled=true;
    limits.connRecvQueueBytes=8192;
    Json sources(json_object_new_array(),json_object_put);
    json_object_object_add(probe.get(),"probe_timeout",json_object_new_boolean(true));
    flags.editor=false;
    Json limited(renderCapabilities({id,cores,monitor,limits,devices,flags,probe.get(),diagnostics.get(),
                                     extensions.get(),sources.get(),commands.get()}),json_object_put);
    // The complete response outlives all the borrowed service catalogs.
    probe.reset(); diagnostics.reset(); extensions.reset(); commands.reset(); sources.reset();
    const std::string expected=
        R"({"file_service":true,"probed_at_ms":42,"probe":{"sample":true},"diagnostics":{},"coredump":false,)"
        R"("audit_query":true,"audit_export_snapshot":true,"resource_stats":true,"device_id":"test-device",)"
        R"("agent_version":"2.0.0","protocol_version":3,"sample_v1":true,"system_monitor":true,)"
        R"("file_operations":true,"directory_listing":true,"extensions":{},"gpio":false,"terminal":false,)"
        R"("pty_stream":false,"kill_confirmation":false,"program_log_stream":false,"process_manager":false,)"
        R"("debug":false,"audit_log":true,"monitor_min_interval_ms":1000,"monitor_max_processes":500,)"
        R"("dns_transactions":false,"network_preflight":false,"topology_member_preview":false,)"
        R"("topology_transactions":false,"link_settings_transactions":false,"dhcp_transactions":false,)"
        R"("network_transactions":false,"mux_window_bytes":65536,"upload_window":8,"xfer_finalize":true,)"
        R"("file_download_stream":true,"upload_resume":false,"download_resume":true,"block_devices":[],)"
        R"("hex_editor":true,"text_editor":true,"editor_stream":true,"editor_history":true,"editor_hex_stream":true,)"
        R"("command_templates":[],"command_tasks":true,"task_output_paged":true,"task_events_v1":true})";
    check(expected==json_object_to_json_string_ext(result.get(),JSON_C_TO_STRING_PLAIN|JSON_C_TO_STRING_NOSLASHESCAPE),
          "ordered capability data");
    check(!json_object_object_get(limited.get(),"mux_window_bytes") &&
          json_object_get_boolean(json_object_object_get(limited.get(),"probe_timeout")) &&
          json_object_is_type(json_object_object_get(limited.get(),"log_sources"),json_type_array) &&
          json_object_get_uint64(json_object_object_get(limited.get(),"max_core_download_bytes"))==cores.downloadLimit,
          "optional capability data");
}
struct SocketPair {
    int fd[2];
    SocketPair() {
        check(socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,fd)==0,"socketpair");
    }
    ~SocketPair() { for(int value:fd) if(value>=0) close(value); }
    bool disconnected() const {
        char member=0;
        return recv(fd[1],&member,1,MSG_DONTWAIT)==0;
    }
};
struct Signal {
    int fd=eventfd(0,EFD_NONBLOCK|EFD_CLOEXEC);
    Signal() { check(fd>=0,"eventfd"); }
    ~Signal() { close(fd); }
};
void sessions() {
    SocketPair control,firstData,secondData,replacement;
    Signal oldWake,newWake;
    Sessions active;
    Sessions::Replaced previous;
    const std::uint32_t peer=1,successor=2;
    std::string ticket;
    const auto first=active.claim(control.fd[0],oldWake.fd,peer,false,ticket,&previous);
    check(first && !previous.session && ticket.size()==64,"initial claim");
    check(active.bind(first,firstData.fd[0],peer,ticket),"first binding");
    check(!active.bind(first,secondData.fd[0],peer,ticket),"one-use ticket");
    const auto renewed=active.renew(first);
    check(renewed!=ticket && active.bind(first,secondData.fd[0],peer,renewed),"new binding");
    check(firstData.disconnected() && !active.live(first,firstData.fd[0]),"retired data");
    active.close(first,firstData.fd[0],false);
    check(active.live(first,secondData.fd[0]),"delayed close of retired data");
    bool busy=false;
    try { active.claim(replacement.fd[0],newWake.fd,successor,false,ticket); }
    catch(const SessionBusy&) { busy=true; }
    check(busy && active.live(first,control.fd[0]),"explicit takeover only");

    // Single-worker scheduling: no second thread can release the old owner
    // until the authenticated candidate yields to the reactor.
    check(!active.claim(replacement.fd[0],newWake.fd,successor,true,ticket,&previous) &&
          ticket.empty(),"candidate yielded without early ticket");
    pollfd wake{oldWake.fd,POLLIN,0};
    check(poll(&wake,1,0)==1 && (wake.revents&POLLIN),"old owner notice");
    check(active.replacementPeer(first)==successor,"correct successor address");
    check(!active.complete(replacement.fd[0],ticket,previous),"no early claim");
    Sessions::Counts counts;
    counts.available=true;
    counts.activeTasks=2;
    counts.terminals=1;
    active.summarize(first,counts);
    active.quiesce(first,control.fd[0]);
    check(!active.live(first) && secondData.disconnected(),"data retired before cleanup");
    check(!active.complete(replacement.fd[0],ticket,previous),"cleanup before replacement");
    active.close(first,control.fd[0],true);
    pollfd receipt{newWake.fd,POLLIN,0};
    check(poll(&receipt,1,0)==1 && (receipt.revents&POLLIN),"completion receipt");
    const auto second=active.complete(replacement.fd[0],ticket,previous);
    check(second && ticket.size()==64 && !poll(&receipt,1,0),"fresh control anchor");
    check(previous.session==first && previous.address==peer,"takeover peers");
    studio::JsonPacket summary(takeoverCounts(previous.counts),json_object_put);
    check(json_object_object_length(summary.get())==4 &&
          json_object_get_boolean(json_object_object_get(summary.get(),"available")) &&
          json_object_get_int(json_object_object_get(summary.get(),"active_tasks"))==2 &&
          json_object_get_int(json_object_object_get(summary.get(),"terminals"))==1 &&
          !json_object_get_int(json_object_object_get(summary.get(),"network_transactions")),
          "aggregate counts only");
    studio::JsonPacket absent(takeoverCounts(Sessions::Counts{}),json_object_put);
    check(json_object_object_length(absent.get())==1 &&
          !json_object_get_boolean(json_object_object_get(absent.get(),"available")),"no guessed inventory");
    check(second!=first && !active.live(first) && secondData.disconnected(),"control is sole anchor");
    check(!active.replacementPeer(first) && !active.replacementPeer(second),"notification lifetime");
    active.quiesce(first,control.fd[0]);
    active.close(first,control.fd[0],true);
    check(active.live(second,replacement.fd[0]),"late owner close");
    active.close(second,replacement.fd[0],true);
    check(!active.live(second),"owner close");
}
void transport() {
    SocketPair paths;
    std::unique_ptr<SSL_CTX,decltype(&SSL_CTX_free)> context(SSL_CTX_new(TLS_server_method()),SSL_CTX_free);
    check(bool(context),"TLS context");
    studio::TlsTransport tls(paths.fd[0],context.get());
    paths.fd[0]=-1;
    check((fcntl(tls.nativeHandle(),F_GETFL)&O_NONBLOCK)!=0,"nonblocking transport");
    check(!tls.acceptReady() && !tls.isSecure() && tls.waitEvents()==POLLIN,"pending TLS handshake");
    std::uint8_t byte=1;
    std::size_t count=1;
    using R=studio::TransportResult;
    check(tls.write(&byte,1,count)==R::Fatal && !count,"no application traffic before TLS");
    tls.close();
    tls.close();
    check(tls.read(&byte,1,count)==R::Closed && !count,"read after close");
    check(tls.write(&byte,1,count)==R::Closed && !count,"write after close");
}
void guard() {
    struct State {
        char dir[64]="/tmp/ers-session-XXXXXX";
        std::string file;
        State() {
            check(mkdtemp(dir)!=nullptr,"private temporary state");
            file=std::string(dir)+"/counts.json";
        }
        ~State() { unlink(file.c_str()); rmdir(dir); }
    } state;
    {
        AuthGuard limits(state.file);
        for(unsigned i=0;i<5;++i) check(!limits.failure(1),"no early global alert");
        check(limits.locked(1) && !limits.locked(2),"peer lock isolation");
    }
    {
        AuthGuard limits(state.file);
        check(limits.locked(1),"peer lock persistence");
        for(unsigned i=2;i<=45;++i) check(!limits.failure(i),"global window");
        check(limits.failure(46) && limits.locked(47),"single global transition");
        check(!limits.failure(47),"no duplicate global alert");
    }
    AuthGuard restored(state.file);
    check(restored.locked(48),"global lock persistence");
}
void packets() {
    std::string nested="true";
    for(unsigned i=0;i<16;++i) nested="{\"nested\":"+nested+"}";
    check(bool(studio::parseObject(nested.data(),nested.size())),"valid depth-16 object");
    const std::string literal=u8R"({"路径":"中文\\对象🙂/é{\"档案\"}.txt"})";
    const std::string escaped=R"({"\u8def\u5f84":"\u4e2d\u6587\\\u5bf9\u8c61\ud83d\ude42/e\u0301{\"\u6863\u6848\"}.txt"})";
    for(const auto& wire:{literal,escaped,literal+" \n\t\r"}) {
        auto obj=studio::parseObject(wire.data(),wire.size(),wire.size());
        check(bool(obj),"literal and escaped Unicode");
        auto value=json_object_object_get(obj.get(),u8"路径");
        check(json_object_is_type(value,json_type_string) &&
            std::string(json_object_get_string(value))==u8"中文\\对象🙂/é{\"档案\"}.txt","exact path spelling");
        check(!studio::parseObject(wire.data(),wire.size(),wire.size()-1),"packet byte budget");
    }
    const std::string prefix="{\"path\":\"",suffix="\"}";
    std::string path(studio::maxControl-prefix.size()-suffix.size()-7,'a');
    path+=u8"中🙂";
    const auto full=prefix+path+suffix;
    auto max=studio::parseObject(full.data(),full.size());
    check(full.size()==studio::maxControl && bool(max),"maximum control frame");
    auto value=json_object_object_get(max.get(),"path");
    check(value && std::string(json_object_get_string(value))==path,"maximum frame round trip");
    for(std::size_t margin=0;margin<16;++margin) {
        const auto padding=std::string(4066+margin,'a');
        const auto text=prefix+padding+R"(\ud83d\ude42)"+u8"中文"+suffix;
        auto obj=studio::parseObject(text.data(),text.size());
        check(bool(obj),"escaped supplementary character across chunks");
        const auto field=json_object_object_get(obj.get(),"path");
        check(field && std::string(json_object_get_string(field))==padding+u8"🙂中文","chunked Unicode fidelity");
    }
    const std::string query=R"({"studio_discover":1,"nonce":"01020304","proto_min":3,"proto_max":3,"future":1})";
    DiscoveryAdvertisement ad;
    ad.control=19000;
    ad.identity="fixture";
    ad.name="fixture";
    ad.fingerprint=std::string(64,'a');
    ad.interfaceName="lo";
    ad.address="127.0.0.1";
    ad.processManager=true;
    const auto reply=ad.reply(query.data(),query.size(),123);
    check(!reply.empty() && reply.size()<=1400,"announcement size");
    auto json=studio::parseObject(reply.data(),reply.size());
    check(json && json_object_get_int(json_object_object_get(json.get(),"uptime_s"))==123,"uptime");
    auto addresses=json_object_object_get(json.get(),"addresses");
    check(json_object_is_type(addresses,json_type_array) && json_object_array_length(addresses)==1,"bound address");
    auto endpoint=json_object_array_get_idx(addresses,0);
    auto ip=json_object_object_get(endpoint,"addr");
    check(json_object_is_type(ip,json_type_string) && ad.address==json_object_get_string(ip),"endpoint");
    auto capabilities=json_object_object_get(json.get(),"capabilities");
    check(json_object_get_boolean(json_object_object_get(capabilities,"process_manager")) &&
          !json_object_get_boolean(json_object_object_get(capabilities,"network_manager")),"capability flags");
    check(!json_object_get_int(json_object_object_get(json.get(),"data_port")),"single channel announcement");
    ad.needsAttention=true;
    const auto warning=ad.reply(query.data(),query.size(),124);
    auto state=studio::parseObject(warning.data(),warning.size());
    check(state && json_object_get_boolean(json_object_object_get(state.get(),"needs_attention")) &&
          json_object_object_length(state.get())==json_object_object_length(json.get())+1,
          "minimal rollback warning");
}
void streams() {
    studio::ReceiveWindow rx;
    for(unsigned i=1;i<=studio::kAckInterval;++i) {
        check(rx.accept(i,{1}).empty(),"buffer out of order");
        check(rx.accept(i,{1}).empty(),"duplicate is not a new arrival");
        if(i==3) check(!rx.due(),"no early ACK for duplicates");
    }
    check(rx.due(),"ACK interval with a gap");
    auto ack=rx.acknowledge();
    check(!ack.credit && !ack.cursor && ack.missing[0]==1,"gap before first block");
    check(rx.accept(0,{1}).size()==studio::kAckInterval+1,"contiguous release");
    check(rx.acknowledge().credit==studio::kAckInterval+1,"exact credit after gap");
}
void serial() {
    const std::string body(studio::SerialFrames::payloadLimit,'x');
    studio::Header header;
    header.length=body.size();
    header.request=1;
    auto bytes=studio::encode(header,body.data());
    std::string wire="boot: ERS3..."; // console tail, then two valid adjacent frames
    for(unsigned i=0;i<2;++i) {
        wire.append(reinterpret_cast<const char*>(bytes.data()),bytes.size());
        wire+=body;
    }
    studio::SerialFrames reader;
    std::string output;
    unsigned count=0;
    for(auto byte:wire) {
        std::size_t remaining=1;
        auto cursor=reinterpret_cast<const std::uint8_t*>(&byte);
        while(reader.next(cursor,remaining,header,output)) {
            check(output==body && header.request==1,"aligned serial payload");
            ++count;
        }
    }
    check(count==2,"serial frame count");
}
}

int main() {
    try {
        capabilityPayload();
        sessions();
        transport();
        guard();
        packets();
        streams();
        serial();
    } catch(const std::exception& error) {
        std::cerr<<error.what()<<'\n';
        return 1;
    }
    return 0;
}
