#include <algorithm>
#include <cstring>
#include <sys/stat.h>
#include "redact.hpp"
#include "protocol.hpp"
#include "errors.hpp"
#include "directory.hpp"
#include "download.hpp"
#include "upload.hpp"
#include "stage.hpp"
#include "checkpoint.hpp"
#include "transport.hpp"
#include "client_loop.hpp"
#include "session.hpp"
#include "takeover.hpp"
#include "auth_guard.hpp"
#include "control_json.hpp"
#include "config.hpp"
#include "network.hpp"
#include "network_txn.hpp"
#include "audit.hpp"
#include "dispatch/audit.hpp"
#include "dispatch/debug.hpp"
#include "dispatch/capabilities.hpp"
#include "file_ops.hpp"
#include "file_policy.hpp"
#include "terminal.hpp"
#include "discovery.hpp"
#include "extensions.hpp"
#include "extension/RequestScope.hpp"
#include "capability.hpp"
#include "resources.hpp"
#include "diagnostics.hpp"
#include "coredump.hpp"
#include "confirmation.hpp"
#include "children.hpp"
#include "serial.hpp"
#include <sys/eventfd.h>
#include <netinet/tcp.h>
#include "services.hpp"
#include "tasks.hpp"
#include "task_receipt.hpp"
#include "editor.hpp"
#include <openssl/ssl.h>
#include <openssl/rand.h>
#include <json-c/json.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <poll.h>
#include <signal.h>
#include <atomic>
#include <thread>
#include <mutex>
#include <map>
#include <fstream>
#include <ctime>
#include <chrono>
#include <cerrno>
#include <iomanip>
#include <iostream>
#include <memory>
#include <stdexcept>

namespace {
using Json = std::unique_ptr<json_object,decltype(&json_object_put)>;
Json parseRequest(const std::string& payload) {
    auto request=studio::parseObject(payload.data(),payload.size());
    json_object* params=nullptr;
    if(request && json_object_object_get_ex(request.get(),"params",&params) &&
       !json_object_is_type(params,json_type_object)) request.reset();
    return request;
}

Sessions sessions;
std::mutex logGuard;

void log(const char* level, const std::string& message) {
    auto time = std::time(nullptr);
    std::tm utc{};
    gmtime_r(&time, &utc);
    std::lock_guard<std::mutex> lock(logGuard);
    std::cerr << std::put_time(&utc, "%FT%TZ") << " [" << level << "] " << redact(message) << '\n';
}

using agent_dispatch::errorReply;
using agent_dispatch::field;

studio::ErrorCode fileErrorCode(const std::runtime_error& error) {
    if(auto system=dynamic_cast<const std::system_error*>(&error)) {
        if(system->code().value()==EPERM || system->code().value()==EACCES) return studio::ErrorCode::PermissionDenied;
    }
    if(dynamic_cast<const xfer::ChecksumMismatch*>(&error)) return studio::ErrorCode::FileChecksumFailed;
    if(dynamic_cast<const EditorFileTooLarge*>(&error)) return studio::ErrorCode::FileTooLarge;
    if(dynamic_cast<const FilePolicyError*>(&error)) return studio::ErrorCode::PathOutOfWhitelist;
    if(dynamic_cast<const FileLinkRejected*>(&error)) return studio::ErrorCode::SymlinkRejected;
    if(dynamic_cast<const studio::WindowError*>(&error)) return studio::ErrorCode::WindowExceeded;
    if(dynamic_cast<const ResourceLimitExceeded*>(&error)) return studio::ErrorCode::ResourceLimit;
    return dynamic_cast<const FileStorageFull*>(&error)?studio::ErrorCode::FileStorageFull:
        studio::ErrorCode::FileAccessFailed;
}

void readBytes(studio::TlsTransport& wire,void* data,std::size_t size) { studio::readExact(wire,data,size); }
void writeBytes(studio::TlsTransport& wire,const void* data,std::size_t size) { studio::writeExact(wire,data,size); }

void sendReply(studio::TlsTransport& wire, studio::Header header, json_object* reply) {
    const bool failed=json_object_object_get(reply,"error")!=nullptr;
    json_object_object_add(reply,"status",json_object_new_string(failed?"error":"success"));
    const std::string body=json_object_to_json_string_ext(reply,JSON_C_TO_STRING_PLAIN|JSON_C_TO_STRING_NOSLASHESCAPE);
    header.type=studio::Response;
    if(failed) header.flags|=studio::Failed;
    header.length=body.size();
    const auto encoded=studio::encode(header,body.data());
    writeBytes(wire,encoded.data(),encoded.size());
    writeBytes(wire,body.data(),body.size());
}

void check(bool ok,const char* message) { if(!ok) throw std::runtime_error(message); }

bool client(ClientState& peer,const std::string& token,const std::string& deviceId,int checkpoints,AuthGuard& authGuard,NetworkTransactions& networkChanges,AuditLog& audit,const CoreSettings& cores,const LogPaths& logs,Supervisor& programs,Terminals& terminals,const Extensions& extensions,bool followEditLinks,const std::vector<std::string>& blockDevices,Resources& resources,CommandTasks& tasks) {
    const auto fd=peer.fd;
    const auto data=peer.data;
    const auto address=peer.address;
    auto& session=peer.session;
    auto& owner=peer.owner;
    auto& wake=peer.wake;
    auto& directory=peer.directory;
    auto& confirmation=peer.confirmation;
    auto& monitor=peer.monitor;
    auto& samples=peer.samples;
    auto& sampleDue=peer.sampleDue;
    auto& sampleInterval=peer.sampleInterval;
    auto& sampleSequence=peer.sampleSequence;
    auto& lastRequest=peer.lastRequest;
    auto& wire=peer.wire;
    using Clock=ClientState::Clock;
    auto controlReady=[&](json_object* reply,const std::string& ticket,const Sessions::Replaced& previous) {
        owner=true;
        wire.watch(wake);
        json_object_object_add(reply,"ticket",json_object_new_string(ticket.c_str()));
        json_object_object_add(reply,"single_channel",json_object_new_boolean(peer.singleChannel));
        if(!previous.session) return;
        char ip[INET_ADDRSTRLEN]{};
        if(inet_ntop(AF_INET,&previous.address,ip,sizeof(ip)))
            json_object_object_add(reply,"previous_peer",json_object_new_string(ip));
        json_object_object_add(reply,"inherited",takeoverCounts(previous.counts));
        log("INFO","Explicit control takeover accepted");
        audit.append(previous.address,"TAKEOVER_FROM",true,{previous.session,studio::Auth});
        audit.append(address,"TAKEOVER",true,{session,studio::Auth});
    };
    try {
        if(Clock::now()-lastRequest>=std::chrono::seconds(15)) throw studio::TransportError{};
        if(!peer.networkTransaction.empty()) {
            pollfd checkSocket{fd,0,0};
            if(poll(&checkSocket,1,0)>0 && (checkSocket.revents&(POLLERR|POLLHUP))) {
                networkChanges.socketReset(peer.networkTransaction);
                throw studio::TransportError{};
            }
        }
        if(!wire.acceptReady()) return true;
        if(peer.pendingLogin) {
            std::string ticket;
            Sessions::Replaced previous;
            session=sessions.complete(fd,ticket,previous);
            if(!session) return true;
            peer.pendingLogin=false;
            Json reply(json_object_new_object(),json_object_put);
            controlReady(reply.get(),ticket,previous);
            lastRequest=Clock::now();
            audit.append(address,"LOGIN",true,{session,studio::Auth});
            peer.loginHeader.session=session;
            sendReply(wire,peer.loginHeader,reply.get());
        }
        for(unsigned handled=0;;++handled) {
            // TLS may have more decrypted data even when the socket is no longer readable.
            if(handled==8) {
                peer.reschedule=true;
                return true;
            }
            if(wake>=0) {
                pollfd signal{wake,POLLIN,0};
                if(poll(&signal,1,0)>0 && (signal.revents&POLLIN)) throw studio::SessionWake{};
            }
            if(peer.terminalWake && peer.terminalWake->take()) {
                check(!data && owner && sessions.live(session,fd),"Session expired");
                peer.pushTerminals(terminals);
            }
            if(peer.tasksReady() && Clock::now()>=peer.taskDue) {
                check(!data && owner && sessions.live(session,fd),"Session expired");
                peer.pushTasks(tasks,programs,networkChanges);
            }
            if(peer.programReady() && Clock::now()>=peer.programDue) {
                check(sessions.live(session,fd),"Session expired");
                peer.pushProgram(programs);
            }
            if(peer.logReady() && Clock::now()>=peer.logStream->next) {
                check(sessions.live(session,fd),"Session expired");
                studio::Header frame;
                frame.type=studio::Chunk;
                frame.module=studio::Debug;
                frame.stream=4;
                frame.session=session;
                frame.flags=peer.followLog?studio::More:studio::Fin;
                std::string output;
                try {
                    if(peer.pendingLog.empty()) output=peer.logStream->read(peer.followLog);
                    else output.swap(peer.pendingLog);
                    if(peer.logWindow && output.size()>studio::chunkSize) {
                        peer.pendingLog=output.substr(studio::chunkSize);
                        output.resize(studio::chunkSize);
                    }
                    if(peer.logWindow && !output.empty()) peer.logWindow->push(output.data(),output.size());
                } catch(const LogFailure& error) {
                    frame.flags=studio::Fin|studio::Failed;
                    output=std::to_string(static_cast<unsigned>(error.code))+" "+error.what();
                }
                if(!output.empty() || (frame.flags&studio::Fin)) {
                    frame.sequence=peer.logStream->sequence++;
                    frame.length=output.size();
                    const auto raw=studio::encode(frame,output.data());
                    writeBytes(wire,raw.data(),raw.size());
                    writeBytes(wire,output.data(),output.size());
                }
                if(frame.flags&studio::Fin) { peer.logStream.reset(); peer.logWindow.reset(); }
            }
            if(peer.monitorReady()) {
                auto now=Clock::now();
                if(now-lastRequest>=std::chrono::seconds(15)) throw studio::TransportError{};
                if(now>=sampleDue) {
                    check(sessions.live(session,fd),"Session expired");
                    auto bytes=studio::encodeSample(samples.sample());
                    if(peer.monitorWindow) peer.monitorWindow->push(bytes.data(),bytes.size());
                    studio::Header sample;
                    sample.type=studio::Chunk;
                    sample.module=studio::System;
                    sample.flags=studio::More;
                    sample.session=session;
                    sample.stream=2;
                    sample.sequence=sampleSequence++;
                    sample.length=bytes.size();
                    const auto raw=studio::encode(sample,bytes.data());
                    writeBytes(wire,raw.data(),raw.size());
                    writeBytes(wire,bytes.data(),bytes.size());
                    sampleDue=now+std::chrono::milliseconds(sampleInterval);
                }
            }
            studio::Header h;
            std::string payload;
            if(!peer.frame(h,payload,resources.limits().connRecvQueueBytes)) return true;
            lastRequest=Clock::now();
            if(const auto error=studio::semanticError(h)) {
                Json response(json_object_new_object(),json_object_put);
                json_object_object_add(response.get(),"code",json_object_new_int(h.flags&~(studio::Fin|studio::Failed|
                    studio::More|studio::NoReply|studio::AckRequested)?static_cast<int>(studio::ErrorCode::UnknownFlag):
                    static_cast<int>(studio::ErrorCode::ProtocolError)));
                json_object_object_add(response.get(),"error",json_object_new_string(error));
                const std::string body=json_object_to_json_string_ext(response.get(),JSON_C_TO_STRING_PLAIN);
                studio::Header reply;
                reply.type=studio::Error;
                reply.session=session;
                reply.request=h.request;
                reply.length=body.size();
                auto encoded=studio::encode(reply,body.data());
                writeBytes(wire,encoded.data(),encoded.size());
                writeBytes(wire,body.data(),body.size());
                continue;
            }
            // A page is committed only on its final authenticated frame. A
            // disconnect destroys both the uncommitted bytes and stream lease.
            std::unique_ptr<EditorInput> completedEdit;
            if(peer.editorInput && Clock::now()>=peer.editorInput->deadline)
                peer.editorInput.reset();
            if(h.type==studio::Chunk && h.module==studio::File) {
                check(!data && owner && session && h.session==session && sessions.live(session,fd) &&
                      peer.editorInput,"Unexpected editor content");
                if(!peer.editorInput->consume(h,payload)) continue;
                completedEdit=std::move(peer.editorInput);
                h=completedEdit->request;
            }
            if(h.type==studio::Chunk && h.module==studio::Command) {
                check(!data && owner && session && h.session==session && sessions.live(session,fd),
                      "Terminal session expired");
                check(h.flags==studio::More && !h.request && h.stream>=8 && !(h.stream%2),
                      "Invalid terminal frame");
                peer.receiveKeys(terminals,h,payload);
                continue;
            }
            check((h.type==studio::Request || h.type==studio::Ping) && h.request && !h.flags &&
                !h.sequence && (!h.stream || (session && h.module==studio::Xfer && h.stream%2)),"Unexpected frame");
            if(h.type==studio::Ping) {
                check(h.module==studio::Auth && session && h.session==session && !h.stream,"Invalid heartbeat");
                check(sessions.live(session,fd),"Session expired");
                h.type=studio::Pong;
                auto encoded=studio::encode(h,payload.data());
                writeBytes(wire,encoded.data(),encoded.size());
                writeBytes(wire,payload.data(),payload.size());
                continue;
            }
            auto request=completedEdit?std::move(completedEdit->params):parseRequest(payload);
            Json reply(json_object_new_object(),json_object_put);
            std::string op;
            try {
                op=field(request.get(),"operation");
                if(h.module==studio::File) {
                    if(op=="HEX_READ") op="READ_HEX";
                    else if(op=="HEX_WRITE") op="SAVE_HEX";
                    else if(op=="HEX_SEARCH") op="FIND_HEX";
                }
            } catch(const std::runtime_error&) {
                errorReply(reply.get(),studio::ErrorCode::InvalidRequest,"Expected a JSON object with a string operation");
                sendReply(wire,h,reply.get());
                if(!session) break;
                continue;
            }
            TaskReceipt receipt(tasks);
            if(!session) {
                if(authGuard.locked(address)) {
                    audit.append(address,"AUTH_LOCKED",false,
                        {0,studio::Auth,static_cast<std::uint16_t>(studio::ErrorCode::AuthLocked)});
                    errorReply(reply.get(),studio::ErrorCode::AuthenticationFailed,"Authentication failed");
                    h.session=0;
                    sendReply(wire,h,reply.get());
                    break;
                }
                try {
                    check(h.module==studio::Auth,"Authentication required");
                    if(!data) {
                        check(op=="LOGIN" && !h.session,"Expected login");
                        auto supplied=field(request.get(),"token");
                        check(supplied.size()==token.size() && !CRYPTO_memcmp(token.data(),supplied.data(),token.size()),"Authentication failed");
                        const auto requested=json_object_object_get(request.get(),"takeover");
                        const bool takeover=requested && json_object_get_type(requested)==json_type_boolean &&
                            json_object_get_boolean(requested);
                        wake=eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK);
                        check(wake>=0,"Cannot allocate session notification");
                        std::string ticket;
                        Sessions::Replaced previous;
                        session=sessions.claim(fd,wake,address,takeover,ticket,&previous);
                        if(!session) {
                            peer.pendingLogin=true;
                            peer.loginHeader=h;
                            peer.loginDeadline=Clock::now()+std::chrono::seconds(2);
                            return true; // let the same worker service the old control link
                        }
                        controlReady(reply.get(),ticket,previous);
                    } else {
                        check(op=="BIND","Expected data binding");
                        check(sessions.bind(h.session,fd,address,field(request.get(),"ticket")),"Invalid ticket");
                        session=h.session;
                    }
                } catch(const SessionBusy& error) {
                    errorReply(reply.get(),studio::ErrorCode::InvalidState,error.what());
                    sendReply(wire,h,reply.get());
                    break;
                } catch(const std::runtime_error& error) {
                    if(authGuard.failure(address)) {
                        log("WARN","Global authentication failure limit reached");
                        audit.append(address,"AUTH_GLOBAL_LOCK",false,
                            {0,studio::Auth,static_cast<std::uint16_t>(studio::ErrorCode::AuthLocked)});
                    }
                    log("WARN","Authentication rejected");
                    const auto code=data?studio::ErrorCode::TicketInvalid:studio::ErrorCode::AuthenticationFailed;
                    audit.append(address,"AUTH_REJECTED",false,{0,studio::Auth,static_cast<std::uint16_t>(code)});
                    errorReply(reply.get(),code,"Authentication failed");
                    h.session=0;
                    sendReply(wire,h,reply.get());
                    break;
                }
                log("INFO",data?"Data channel bound":"Control channel authenticated");
                audit.append(address,data?"BIND":"LOGIN",true,{session,studio::Auth});
            } else {
                if(h.session!=session) {
                    errorReply(reply.get(),studio::ErrorCode::InvalidSession,"Session mismatch");
                    h.session=session;
                    sendReply(wire,h,reply.get());
                    break;
                }
                check(sessions.live(session,fd),"Session expired");
                // OPEN_STREAM is metadata on stream zero. Bind the data
                // frames to this authenticated connection and an odd XFER id.
                const auto kind=json_object_object_get(request.get(),"kind");
                const bool openDownload=h.module==studio::Mux && op=="OPEN_STREAM" &&
                    json_object_is_type(kind,json_type_string) && field(request.get(),"kind")=="FILE_DOWNLOAD";
                if(!resources.limits().fileService && (h.module==studio::File || openDownload ||
                   (h.module==studio::Xfer && op!="DOWNLOAD_CORE"))) {
                    errorReply(reply.get(),studio::ErrorCode::PermissionDenied,"File service disabled by device policy");
                    sendReply(wire,h,reply.get());
                    continue;
                }
                if(openDownload) {
                    h.module=studio::Xfer;
                    h.stream=1;
                    op="FILE_DOWNLOAD";
                    auto params=json_object_object_get(request.get(),"params");
                    if(params) {
                        auto window=json_object_object_get(request.get(),"window_bytes");
                        if(window) json_object_object_add(params,"window_bytes",json_object_get(window));
                        request.reset(json_object_get(params));
                    }
                }
                const bool createUpload=h.module==studio::Xfer && op=="CREATE_UPLOAD";
                if(createUpload && !h.stream) h.stream=3;
                // An editor READY is just a bounded credit grant. The original
                // request comes through here again on authenticated FIN. Only
                // the latter can publish bytes and own a mutation receipt.
                const auto streamRequest=json_object_object_get(request.get(),"content_stream");
                const bool editorGrant=h.module==studio::File && !completedEdit &&
                    (op=="SAVE_TEXT" || op=="SAVE_HEX") &&
                    json_object_is_type(streamRequest,json_type_boolean) && json_object_get_boolean(streamRequest);
                if(!editorGrant && ((!data && owner) || (data && h.module==studio::Xfer && h.stream)))
                    receipt.start(h,op,request.get());
                if(h.module==studio::Xfer && h.stream && (openDownload || createUpload ||
                   op=="DOWNLOAD" || op=="DOWNLOAD_CORE" || op=="UPLOAD" || op=="UPLOAD_RESUMABLE")) {
                    xfer::Plan plan;
                    ResourceLease transfer(resources,ResourceKind::FileTransfer);
                    ResourceLease streamLease(resources,ResourceKind::Stream);
                    if(!transfer || !streamLease) {
                        receipt.transfer(studio::ErrorCode::ResourceLimit);
                        errorReply(reply.get(),studio::ErrorCode::ResourceLimit,"File transfer limit reached");
                        h.flags=studio::Fin;
                        sendReply(wire,h,reply.get());
                        audit.append(address,op,false,
                            {session,h.module,static_cast<std::uint16_t>(studio::ErrorCode::ResourceLimit)},request.get());
                        continue;
                    }
                    auto send = [&](studio::Header frame, const void* bytes, std::size_t size) {
                        if(!sessions.live(session,fd)) throw studio::TransportError{};
                        frame.length=size;
                        auto encoded=studio::encode(frame,bytes);
                        // Keep a small MUX receipt in a single TLS write: the Host
                        // needs both the header and credit to resume its producer.
                        if(frame.module==studio::Mux && size && size<=512) {
                            std::array<std::uint8_t,studio::headerSize+512> receipt;
                            std::copy(encoded.begin(),encoded.end(),receipt.begin());
                            std::memcpy(receipt.data()+encoded.size(),bytes,size);
                            writeBytes(wire,receipt.data(),encoded.size()+size);
                            return;
                        }
                        writeBytes(wire,encoded.data(),encoded.size());
                        writeBytes(wire,bytes,size);
                    };
                    try {
                        auto path=field(request.get(),"path");
                        auto windowValue=json_object_object_get(request.get(),"window_bytes");
                        const auto maxWindow=std::min(resources.limits().fileWindowBytes,std::min(resources.limits().connSendQueueBytes,
                            resources.limits().connRecvQueueBytes));
                        check(!windowValue || (json_object_is_type(windowValue,json_type_int) &&
                              json_object_get_int64(windowValue)>=static_cast<std::int64_t>(studio::chunkSize) &&
                              json_object_get_uint64(windowValue)<=maxWindow),"Invalid stream window");
                        const bool contract=createUpload || openDownload;
                        const std::size_t windowBytes=windowValue?json_object_get_uint64(windowValue):(contract?maxWindow:0);
                        if(contract) {
                            check(windowBytes>=studio::chunkSize,"Insufficient transfer credit");
                            plan.attempt=plan.id=xfer::taskId(receipt.id());
                        }
                        auto feedback=[&] {
                            std::array<std::uint8_t,studio::headerSize> raw;
                            readBytes(wire,raw.data(),raw.size());
                            const auto ack=studio::decodeHeader(raw.data(),raw.size());
                            if(ack.type!=studio::Event || ack.module!=studio::Mux || ack.flags ||
                               ack.stream!=h.stream || ack.request!=h.request || ack.session!=session ||
                               !ack.length || ack.length>4096 || !sessions.live(session,fd)) throw studio::TransportError{};
                            std::string body(ack.length,' ');
                            readBytes(wire,&body[0],body.size());
                            studio::verifyChecksum(raw.data(),ack,body.data());
                            auto doc=parseRequest(body);
                            check(doc && field(doc.get(),"operation")=="ACK","Expected MUX ACK");
                            auto update=json_object_object_get(doc.get(),"window_update");
                            auto number=[](json_object* parent,const char* key) {
                                auto value=json_object_object_get(parent,key);
                                check(json_object_is_type(value,json_type_int) && json_object_get_int64(value)>=0 &&
                                      json_object_get_uint64(value)<=UINT32_MAX,"Invalid MUX integer");
                                return static_cast<std::uint32_t>(json_object_get_uint64(value));
                            };
                            check(number(doc.get(),"stream_id")==h.stream && number(doc.get(),"cumulative_seq")==ack.sequence &&
                                  json_object_is_type(update,json_type_object) && field(update,"operation")=="WINDOW_UPDATE" &&
                                  number(update,"sequence")==ack.sequence,"Mismatched stream credit");
                            studio::StreamAck result;
                            result.cursor=ack.sequence;
                            result.credit=number(update,"credit_bytes");
                            result.parseBitmap(field(doc.get(),"nack_bitmap"));
                            return result;
                        };
                        if(openDownload || op=="DOWNLOAD" || op=="DOWNLOAD_CORE") {
                            auto value=json_object_object_get(request.get(),"offset");
                            check(!value || (json_object_get_type(value)==json_type_int && json_object_get_int64(value)>=0),
                                  "Invalid download checkpoint");
                            auto offset=value?json_object_get_uint64(value):0;
                            if(openDownload) {
                                auto length=json_object_object_get(request.get(),"length");
                                if(length) {
                                    check(json_object_is_type(length,json_type_int) && json_object_get_int64(length)>=0,
                                          "Invalid download range length");
                                    plan.length=json_object_get_uint64(length);
                                }
                            }
                            const bool prefix=openDownload?json_object_object_get(request.get(),"prefix_sha256")!=nullptr:offset!=0;
                            downloadFile(path,h,send,offset,prefix?field(request.get(),"prefix_sha256"):std::string{},
                                         op=="DOWNLOAD_CORE"?&cores:nullptr,windowBytes,feedback,openDownload?&plan:nullptr);
                        } else {
                            auto size=json_object_object_get(request.get(),"size");
                            check(size && json_object_get_type(size)==json_type_int && json_object_get_int64(size)>=0,
                                  "Invalid upload size");
                            auto receive = [&](Clock::time_point deadline,const std::function<void()>& ack) {
                                studio::ReadTimer timer{deadline,ack};
                                std::array<uint8_t,studio::headerSize> encoded;
                                studio::readExact(wire,encoded.data(),encoded.size(),&timer);
                                studio::Frame frame;
                                frame.header=studio::decodeHeader(encoded.data(),encoded.size());
                                const bool finalize=createUpload && frame.header.type==studio::Request &&
                                    frame.header.module==studio::Xfer;
                                if(!finalize && frame.header.type!=studio::Chunk &&
                                   (frame.header.type!=studio::Request || frame.header.module!=studio::Task))
                                    throw studio::TransportError{};
                                if(finalize && (frame.header.length>4096 || frame.header.session!=session ||
                                   frame.header.request<=h.request || frame.header.flags || frame.header.sequence ||
                                   (frame.header.stream && frame.header.stream!=h.stream))) throw studio::TransportError{};
                                if(frame.header.length>resources.limits().connRecvQueueBytes) throw studio::TransportError{};
                                frame.payload.resize(frame.header.length);
                                studio::readExact(wire,frame.payload.data(),frame.payload.size(),&timer);
                                studio::verifyChecksum(encoded.data(),frame.header,frame.payload.data());
                                if(studio::semanticError(frame.header)) throw studio::TransportError{};
                                if(!sessions.live(session,fd)) throw studio::TransportError{};
                                if(finalize) {
                                    h.request=frame.header.request; // final response belongs to this RPC, even on failure
                                    auto commit=studio::parseObject(reinterpret_cast<const char*>(frame.payload.data()),
                                                                    frame.payload.size());
                                    check(commit && field(commit.get(),"operation")=="FINALIZE_UPLOAD","Expected FINALIZE_UPLOAD");
                                    const auto id=json_object_object_get(commit.get(),"stream_id");
                                    check(json_object_is_type(id,json_type_int) && json_object_get_int64(id)==h.stream,
                                          "Unexpected upload stream");
                                    if(json_object_object_get(commit.get(),"task_id"))
                                        check(field(commit.get(),"task_id")==plan.id,"Unexpected upload task");
                                    frame.header.stream=h.stream;
                                }
                                return frame;
                            };
                            const bool resumable=op=="UPLOAD_RESUMABLE";
                            check(!resumable || checkpoints>=0,"Resumable upload is disabled");
                            const auto window=json_object_object_get(request.get(),"window");
                            check(!window || (json_object_is_type(window,json_type_int) &&
                                  json_object_get_int64(window)>=1 && json_object_get_int64(window)<=8 &&
                                  (windowBytes || json_object_get_uint64(window)<=resources.limits().fileWindowBytes/studio::chunkSize)),
                                  "Invalid upload window");
                            auto resumeToken=resumable?field(request.get(),"upload_token"):std::string{};
                            check(!resumable || !resumeToken.empty(),"Missing upload token");
                            if(createUpload) {
                                plan.digest=field(request.get(),"sha256");
                                check(xfer::isDigest(plan.digest),"Expected a full SHA-256 digest");
                                plan.resume=json_object_object_get(request.get(),"resume_token")!=nullptr;
                                if(plan.resume) {
                                    resumeToken=field(request.get(),"resume_token");
                                    check(checkpoints>=0 && xfer::isDigest(resumeToken),"Invalid upload resume token");
                                } else if(checkpoints>=0) resumeToken=xfer::randomToken();
                            }
                            uploadFile(path,json_object_get_uint64(size),h,receive,send,checkpoints,resumeToken,
                                       window?json_object_get_int(window):1,resources.limits().maxStagingBytes,windowBytes,
                                       createUpload?&plan:nullptr);
                        }
                        receipt.transfer();
                        audit.append(address,op,true,{session,h.module,0,static_cast<std::uint64_t>(
                            std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now()-lastRequest).count())},request.get());
                    } catch(const studio::TransportError&) {
                        throw;
                    } catch(const std::runtime_error& error) {
                        const auto code=fileErrorCode(error);
                        if(plan.mayHavePublished)
                            json_object_object_add(reply.get(),"unconfirmed",json_object_new_boolean(true));
                        receipt.transfer(plan.mayHavePublished?studio::ErrorCode::FileAccessFailed:code,
                                         std::strcmp(error.what(),"Upload checkpoint cancelled")==0);
                        audit.append(address,op,false,{session,h.module,static_cast<std::uint16_t>(code)},request.get());
                        json_object_object_add(reply.get(),"status",json_object_new_string("error"));
                        errorReply(reply.get(),code,error.what());
                        std::string body=json_object_to_json_string_ext(reply.get(),JSON_C_TO_STRING_PLAIN);
                        h.type=studio::Response;
                        h.flags=studio::Fin | studio::Failed;
                        send(h,body.data(),body.size());
                    }
                    lastRequest=Clock::now();
                    continue;
                }
                if(!data && h.module==studio::Mux) {
                    try {
                        peer.streamControl(op,request.get(),reply.get(),resources,logs,cores.enabled,terminals);
                    } catch(const LogFailure& failure) {
                        errorReply(reply.get(),failure.code,failure.what());
                    } catch(const studio::WindowError& failure) {
                        errorReply(reply.get(),studio::ErrorCode::WindowExceeded,failure.what());
                    }
                }
                else if(!data && h.module==studio::System && (op=="SUBSCRIBE" || op=="UNSUBSCRIBE")) {
                    if(op=="UNSUBSCRIBE") {
                        peer.monitorWindow.reset();
                        sampleInterval=0;
                        peer.monitorStream.reset();
                    } else {
                        auto params=json_object_object_get(request.get(),"params");
                        if(!params) params=request.get();
                        auto interval=json_object_object_get(params,"interval_ms");
                        auto milliseconds=json_object_get_int64(interval);
                        SystemMonitor pending;
                        pending.options=monitor.options;
                        if(!pending.options.enabled) {
                            errorReply(reply.get(),studio::ErrorCode::UnsupportedOperation,"Monitoring disabled");
                        } else if(!interval || !json_object_is_type(interval,json_type_int) ||
                           milliseconds<pending.options.minInterval || milliseconds>30000 ||
                           !pending.subscribe(params)) {
                            errorReply(reply.get(),studio::ErrorCode::InvalidRequest,"Invalid monitor subscription");
                        } else {
                            if(!peer.monitorStream) {
                                peer.monitorStream.reset(new ResourceLease(resources,ResourceKind::Stream));
                                if(!*peer.monitorStream) {
                                    peer.monitorStream.reset();
                                    errorReply(reply.get(),studio::ErrorCode::ResourceLimit,"Stream limit reached");
                                    sendReply(wire,h,reply.get());
                                    continue;
                                }
                            }
                            peer.monitorWindow.reset();
                            sampleInterval=milliseconds;
                            sampleSequence=0;
                            samples=std::move(pending);
                            sampleDue=Clock::now();
                            auto details=json_object_new_object();
                            json_object_object_add(details,"stream_id",json_object_new_int(2));
                            json_object_object_add(details,"interval_ms",json_object_new_int(sampleInterval));
                            json_object_object_add(details,"format",json_object_new_string("sample_v1"));
                            samples.describe(details);
                            json_object_object_add(reply.get(),"data",details);
                        }
                    }
                }
                else if(!data && h.module==studio::System && op=="GET_SYSTEM_INFO") {
                    try {
                        if(!monitor.options.enabled)
                            errorReply(reply.get(),studio::ErrorCode::UnsupportedOperation,"Monitoring disabled");
                        else json_object_object_add(reply.get(),"data",monitor.snapshot());
                    } catch(const std::runtime_error& error) {
                        errorReply(reply.get(),studio::ErrorCode::InvalidState,error.what());
                    }
                }
                else if(!data && h.module==studio::Command && op.compare(0,4,"PTY_")==0) {
                    auto dimension=[&](const char* key,int fallback,int minimum,int maximum) {
                        auto value=json_object_object_get(request.get(),key);
                        if(!value) return fallback;
                        check(json_object_is_type(value,json_type_int) && json_object_get_int64(value)>=minimum &&
                              json_object_get_int64(value)<=maximum,"Invalid terminal dimension");
                        return json_object_get_int(value);
                    };
                    try {
                        if(json_object_object_get(request.get(),"idempotency_key"))
                            throw std::runtime_error("PTY operations must not use idempotency keys");
                        auto binary=json_object_object_get(request.get(),"binary");
                        check(!binary || json_object_is_type(binary,json_type_boolean),"Invalid PTY mode");
                        if((op=="PTY_OPEN" || op=="PTY_ATTACH") && binary && json_object_get_boolean(binary)) {
                            auto result=peer.openTerminal(terminals,resources,request.get(),op=="PTY_ATTACH",
                                dimension("cols",80,20,500),dimension("rows",24,5,250));
                            json_object_object_add(reply.get(),"data",result);
                        } else if(op=="PTY_LIST") {
                            json_object_object_add(reply.get(),"data",terminals.takeoverInventory(session));
                        } else if(op=="PTY_OPEN") {
                            auto result=terminals.start(session,dimension("cols",80,20,500),dimension("rows",24,5,250));
                            json_object_object_add(reply.get(),"data",result);
                        } else if(op=="PTY_ATTACH") terminals.attach(session,field(request.get(),"pty_id"),
                                                                     field(request.get(),"reattach_token"),
                                                                     json_object_object_get(request.get(),"last_seq"));
                        else if(op=="PTY_CLOSE") {
                            const auto id=field(request.get(),"pty_id");
                            terminals.close(session,id);
                            peer.forgetTerminal(id);
                        }
                        else if(op=="PTY_RESIZE") terminals.resize(session,field(request.get(),"pty_id"),
                            dimension("cols",80,20,500),dimension("rows",24,5,250));
                        else if(op=="PTY_POLL") {
                            auto offset=json_object_object_get(request.get(),"offset");
                            check(offset && json_object_is_type(offset,json_type_int) && json_object_get_int64(offset)>=0,
                                  "Invalid terminal output offset");
                            auto result=terminals.exchange(session,field(request.get(),"pty_id"),
                                json_object_get_uint64(offset),field(request.get(),"input_base64"));
                            json_object_object_add(reply.get(),"data",result);
                        } else errorReply(reply.get(),studio::ErrorCode::UnsupportedOperation,"Unsupported terminal operation");
                        if(op=="PTY_OPEN" || op=="PTY_ATTACH" || op=="PTY_CLOSE")
                            audit.append(address,op,true,{session,h.module});
                    } catch(const ResourceLimitExceeded& error) {
                        errorReply(reply.get(),studio::ErrorCode::ResourceLimit,error.what());
                    } catch(const std::runtime_error& error) {
                        errorReply(reply.get(),op=="PTY_ATTACH"?studio::ErrorCode::PtyReattachFailed:
                                   studio::ErrorCode::PtyUnavailable,error.what());
                    }
                }
                else if(!data && (h.module==studio::Task || h.module==studio::Command)) {
                    try {
                        auto optionalString=[&](const char* name,std::string& target) {
                            auto value=json_object_object_get(request.get(),name);
                            if(!value) return true;
                            if(!json_object_is_type(value,json_type_string)) return false;
                            target.assign(json_object_get_string(value),json_object_get_string_len(value));
                            return true;
                        };
                        std::string key;
                        if(!optionalString("idempotency_key",key)) throw std::runtime_error("Invalid idempotency key");
                        if(h.module==studio::Task && op=="SUBSCRIBE_TASKS")
                            peer.subscribeTasks(tasks,resources,request.get(),reply.get());
                        else if(h.module==studio::Command && op=="RUN_DIAGNOSTIC") {
                            json_object_object_add(reply.get(),"data",tasks.start(field(request.get(),"command"),key,
                                json_object_object_get(request.get(),"arguments"),session,address,h.request));
                        }
                        else if((h.module==studio::Command && op=="EXECUTE") ||
                                (h.module==studio::Task && op=="CREATE_TASK")) {
                            const auto& policy=tasks.shellPolicy();
                            json_object *timeout=nullptr,*stream=nullptr;
                            const bool specified=json_object_object_get_ex(request.get(),"timeout_ms",&timeout);
                            const bool streaming=json_object_object_get_ex(request.get(),"stream_id",&stream);
                            if(!policy.enabled)
                                errorReply(reply.get(),studio::ErrorCode::PermissionDenied,"Shell disabled by device policy");
                            else if(specified && (!json_object_is_type(timeout,json_type_int) ||
                                    json_object_get_int64(timeout)<1000 || json_object_get_int64(timeout)>3600000))
                                errorReply(reply.get(),studio::ErrorCode::InvalidRequest,"Expected integer timeout 1000..3600000 ms");
                            else if(streaming && (!json_object_is_type(stream,json_type_int) ||
                                    json_object_get_int64(stream)<0 || json_object_get_int64(stream)>0x7fffffff))
                                errorReply(reply.get(),studio::ErrorCode::InvalidRequest,"Invalid stream id");
                            else
                                json_object_object_add(reply.get(),"data",tasks.startShell(field(request.get(),"command"),
                                    specified?json_object_get_uint64(timeout):policy.timeoutMs,key,"Command","EXECUTE",
                                    streaming?static_cast<std::uint32_t>(json_object_get_int(stream)):0u,session,address,h.request));
                        }
                        else if(h.module==studio::Task && op=="QUERY_TASK") {
                            std::unique_ptr<json_object,decltype(&json_object_put)> info(
                                tasks.query(field(request.get(),"task_id"),session),json_object_put);
                            if(!info) errorReply(reply.get(),studio::ErrorCode::TaskNotFound,"Unknown task");
                            else json_object_object_add(reply.get(),"data",info.release());
                        }
                        else if(h.module==studio::Task && op=="READ_TASK_OUTPUT") {
                            auto offset=json_object_object_get(request.get(),"offset");
                            auto limit=json_object_object_get(request.get(),"limit");
                            check(!offset || (json_object_is_type(offset,json_type_int) &&
                                json_object_get_int64(offset)>=0),"Invalid task output offset");
                            check(!limit || (json_object_is_type(limit,json_type_int) &&
                                json_object_get_int64(limit)>0 && json_object_get_int64(limit)<=65536),
                                "Invalid task output limit");
                            auto body=tasks.readOutput(field(request.get(),"task_id"),offset?
                                json_object_get_uint64(offset):0,limit?json_object_get_int(limit):65536,session);
                            if(!body) errorReply(reply.get(),studio::ErrorCode::TaskNotFound,"Unknown task");
                            else json_object_object_add(reply.get(),"data",body);
                        }
                        else if(h.module==studio::Task && op=="LIST_TASKS")
                            json_object_object_add(reply.get(),"data",tasks.list(request.get(),session));
                        else if(h.module==studio::Task && op=="CLEAR_TASK_HISTORY") {
                            auto before=json_object_object_get(request.get(),"before_ms");
                            check(!before || (json_object_is_type(before,json_type_int) &&
                                json_object_get_int64(before)>=0),"Invalid before_ms");
                            json_object_object_add(reply.get(),"data",
                                tasks.clear(before?json_object_get_uint64(before):0,session));
                        }
                        else if(h.module==studio::Task && op=="RESUME_SESSION") {
                            // 重连恢复（design.md §6.7）：只回 rev 更大的任务，并补报 Host 已知但已丢失的。
                            auto lastRev=json_object_object_get(request.get(),"last_seen_rev");
                            check(!lastRev || (json_object_is_type(lastRev,json_type_int) &&
                                json_object_get_int64(lastRev)>=0),"Invalid last_seen_rev");
                            json_object_object_add(reply.get(),"data",tasks.resume(
                                lastRev?json_object_get_uint64(lastRev):0,
                                json_object_object_get(request.get(),"known_task_ids"),session));
                        }
                        else if(h.module==studio::Task && op=="GET_RESOURCE_STATS")
                            json_object_object_add(reply.get(),"data",resources.stats());
                        else if(h.module==studio::Task && op=="CANCEL_TASK")
                            tasks.cancel(field(request.get(),"task_id"),session);
                        else
                            errorReply(reply.get(),studio::ErrorCode::UnsupportedOperation,"Unsupported task operation");
                    } catch(const ResourceLimitExceeded& error) {
                        errorReply(reply.get(),studio::ErrorCode::ResourceLimit,error.what());
                    } catch(const LogFailure& error) {
                        errorReply(reply.get(),error.code,error.what());
                    } catch(const IdempotencyConflict& error) {
                        errorReply(reply.get(),studio::ErrorCode::IdempotencyConflict,error.what());
                    } catch(const std::runtime_error& error) {
                        errorReply(reply.get(),h.module==studio::Command?studio::ErrorCode::CommandFailed:
                            (op=="CANCEL_TASK"?studio::ErrorCode::TaskCancelFailed:studio::ErrorCode::InvalidRequest),error.what());
                    }
                }
                else if(!data && h.module==studio::Auth && op=="NEW_TICKET") {
                    const auto ticket=sessions.renew(session);
                    json_object_object_add(reply.get(),"ticket",json_object_new_string(ticket.c_str()));
                }
                else if(!data && h.module==studio::Auth && op=="CAPABILITIES") {
                    const agent_dispatch::CapabilityContext context{
                        deviceId,checkpoints,cores,logs,monitor.options,extensions,terminals,
                        programs,audit,networkChanges,resources,blockDevices,tasks};
                    json_object_object_add(reply.get(),"data",agent_dispatch::capabilities(context));
                }
                else if(!data && h.module==studio::Extension && extensions.supports(op)) {
                    ExtensionRequest scope(sessions,audit,op,address,session);
                    std::uint16_t code=0;
                    try {
                        ResourceLease worker(resources,ResourceKind::Worker);
                        if(!worker) code=static_cast<std::uint16_t>(studio::ErrorCode::ResourceLimit);
                        else {
                            auto result=extensions.invoke(scope.context,op,json_object_object_get(request.get(),"params"),code);
                            if(result) json_object_object_add(reply.get(),"data",result);
                        }
                    } catch(const std::exception&) {
                        code=static_cast<std::uint16_t>(studio::ErrorCode::InvalidState);
                    }
                    if(code) {
                        scope.record(false,code);
                        errorReply(reply.get(),static_cast<studio::ErrorCode>(code),"Device extension request failed");
                    } else scope.record(true,0);
                }
                else if(!data && h.module==studio::Process) {
                    try {
                        if(op=="SUBSCRIBE_LOG") peer.subscribeProgram(programs,resources,request.get(),reply.get());
                        else if(op=="PROCESS_LIST") json_object_object_add(reply.get(),"data",programs.query());
                        else if(op=="PROCESS_START" || op=="PROCESS_STOP" || op=="PROCESS_RESTART" || op=="PROCESS_KILL") {
                            const auto id=field(request.get(),"id");
                            const auto token=json_object_object_get(request.get(),"confirm_token")?
                                field(request.get(),"confirm_token"):std::string{};
                            const auto challenge=programs.operate(id,op,confirmation,token);
                            if(!challenge.empty()) {
                                errorReply(reply.get(),studio::ErrorCode::ConfirmRequired,"Confirm process termination");
                                json_object_object_add(reply.get(),"id",json_object_new_string(id.c_str()));
                                json_object_object_add(reply.get(),"token",json_object_new_string(challenge.c_str()));
                            } else json_object_object_add(reply.get(),"data",programs.query());
                        } else errorReply(reply.get(),studio::ErrorCode::UnsupportedOperation,"Unsupported program request");
                    } catch(const LogFailure& error) {
                        errorReply(reply.get(),error.code,error.what());
                    } catch(const std::runtime_error& error) {
                        errorReply(reply.get(),op=="PROCESS_START" || op=="PROCESS_RESTART"?
                                   studio::ErrorCode::ProcessStartFailed:studio::ErrorCode::ProcessStopFailed,error.what());
                    }
                }
                else if(!data && h.module==studio::Debug) {
                    agent_dispatch::handleDebug({op,request.get(),reply.get()},
                        {cores,logs,resources,confirmation,peer.logStream,peer.logWindow,peer.pendingLog,peer.followLog});
                }
                else if(!data && h.module==studio::Audit) {
                    agent_dispatch::handleAudit({op,request.get(),reply.get()},{audit,resources,peer.auditExport});
                }
                else if(!data && h.module==studio::Network && op=="GET_NETWORK_DETAILS") {
                    try {
                        json_object_object_add(reply.get(),"data",networkDetails(fd));
                    } catch(const std::runtime_error& error) {
                        errorReply(reply.get(),studio::ErrorCode::InvalidState,error.what());
                    }
                }
                else if(!data && h.module==studio::Network &&
                        (op=="PREVIEW_TOPOLOGY_MEMBERS" || op=="SET_MTU" || op=="CHANGE_TOPOLOGY" || op=="SET_DHCP" || op=="CHANGE_ADDRESS" || op=="CHANGE_ROUTE" || op=="SET_DNS" || op=="SET_LINK_SETTINGS" || op=="NETWORK_TXN_STATUS" || op=="NETWORK_TXN_CONFIRM" || op=="NETWORK_TXN_CANCEL")) {
                    try {
                        json_object* result;
                        if(op=="PREVIEW_TOPOLOGY_MEMBERS") {
                            result=networkChanges.previewMembers(request.get(),fd);
                        } else if(op=="SET_MTU" || op=="CHANGE_TOPOLOGY" || op=="SET_DHCP" || op=="CHANGE_ADDRESS" || op=="CHANGE_ROUTE" || op=="SET_DNS" || op=="SET_LINK_SETTINGS") {
                            const auto plan=networkPlanOptions(request.get());
                            auto mtu=json_object_object_get(request.get(),"mtu");
                            check(op!="SET_MTU" || (mtu && json_object_is_type(mtu,json_type_int) && json_object_get_int64(mtu)<=65536 &&
                                json_object_get_int64(mtu)>=1280),"MTU must be an integer between 1280 and 65536");
                            auto seconds=json_object_object_get(request.get(),"timeout_seconds");
                            check(!seconds || (json_object_is_type(seconds,json_type_int) &&
                                json_object_get_int64(seconds)>=30 && json_object_get_int64(seconds)<=300),
                                "Confirmation timeout must be 30 to 300 seconds");
                            const int window=seconds?json_object_get_int(seconds):networkChanges.defaultWindow();
                            const auto iface=field(request.get(),"iface");
                            if(op=="SET_MTU") result=networkChanges.begin(iface,json_object_get_int(mtu),window,address,plan);
                            else if(op=="CHANGE_TOPOLOGY") result=networkChanges.beginTopology(iface,request.get(),
                                window,address,networkControlPath(fd),plan);
                            else if(op=="SET_DHCP") result=networkChanges.beginDhcp(iface,window,address,plan);
                            else if(op=="SET_LINK_SETTINGS") {
                                auto automatic=json_object_object_get(request.get(),"autoneg");
                                auto full=json_object_object_get(request.get(),"full_duplex");
                                auto speed=json_object_object_get(request.get(),"speed");
                                check(automatic && full && speed && json_object_is_type(automatic,json_type_boolean) &&
                                    json_object_is_type(full,json_type_boolean) && json_object_is_type(speed,json_type_int) &&
                                    json_object_get_int64(speed)>=0 && json_object_get_int64(speed)<=10000,
                                    "Invalid link mode parameters");
                                result=networkChanges.beginLinkSettings(iface,json_object_get_int(speed),
                                    json_object_get_boolean(full),json_object_get_boolean(automatic),window,address,networkControlPath(fd),plan);
                            } else if(op=="SET_DNS") {
                                auto inputs=json_object_object_get(request.get(),"servers");
                                check(inputs && json_object_is_type(inputs,json_type_array) &&
                                    json_object_array_length(inputs)<=3,"Expected up to three DNS servers");
                                std::vector<std::string> servers;
                                for(std::size_t i=0;i<json_object_array_length(inputs);++i) {
                                    auto host=json_object_array_get_idx(inputs,i);
                                    check(json_object_is_type(host,json_type_string),"Expected a DNS server address");
                                    servers.emplace_back(json_object_get_string(host),json_object_get_string_len(host));
                                }
                                result=networkChanges.beginDns(iface,servers,window,address,plan);
                            } else {
                                auto prefix=json_object_object_get(request.get(),"prefix");
                                const auto action=field(request.get(),"action");
                                check(prefix && json_object_is_type(prefix,json_type_int) &&
                                      json_object_get_int64(prefix)>=(op=="CHANGE_ROUTE"?0:1) && json_object_get_int64(prefix)<=128 &&
                                      (action=="add" || action=="remove"),"Invalid address prefix or action");
                                if(op=="CHANGE_ADDRESS") result=networkChanges.beginAddress(iface,field(request.get(),"address"),
                                    json_object_get_int(prefix),action=="add",window,address,plan);
                                else {
                                    auto metric=json_object_object_get(request.get(),"metric");
                                    check(!metric || (json_object_is_type(metric,json_type_int) && json_object_get_int64(metric)>=0 &&
                                        json_object_get_int64(metric)<=1000000),"Invalid route metric");
                                    result=networkChanges.beginRoute(iface,field(request.get(),"destination"),
                                        field(request.get(),"gateway"),json_object_get_int(prefix),
                                        metric?json_object_get_int(metric):0,action=="add",window,address,plan);
                                }
                            }
                            if(plan.preview) log("INFO","Network transaction preview");
                            else {
                                peer.networkTransaction=field(result,"id");
                                log("INFO","Network transaction started");
                            }
                        } else if(op=="NETWORK_TXN_STATUS") {
                            result=networkChanges.status();
                        } else {
                            result=networkChanges.decide(field(request.get(),"txn_id"),op=="NETWORK_TXN_CONFIRM");
                            log("INFO",op=="NETWORK_TXN_CONFIRM"?"Network transaction confirmed":"Network rollback requested");
                        }
                        json_object_object_del(result,"native_config");
                        json_object_object_del(result,"network_snapshot");
                        json_object_object_del(result,"vendor_script");
                        json_object_object_del(result,"old_dns");
                        json_object_object_del(result,"new_dns");
                        json_object_object_del(result,"resolver");
                        json_object_object_add(reply.get(),"data",result);
                    } catch(const NetworkBackendConflict& error) {
                        errorReply(reply.get(),studio::ErrorCode::NetworkBackendConflict,error.what());
                    } catch(const NetworkRollbackFailed& error) {
                        errorReply(reply.get(),studio::ErrorCode::NetworkRollbackFailed,error.what());
                    } catch(const NetworkBusy& error) {
                        errorReply(reply.get(),studio::ErrorCode::NetworkBusy,error.what());
                    } catch(const std::runtime_error& error) {
                        errorReply(reply.get(),studio::ErrorCode::NetworkConfigFailed,error.what());
                    }
                }
                else if(!data && h.module==studio::Network &&
                        (op=="PING" || op=="TRACEROUTE" || op=="DNS_LOOKUP" || op=="NEIGHBORS" ||
                         op=="SOCKET_LIST" || op=="TCP_INFO" || op=="ROUTE_LOOKUP")) {
                    // 网络诊断（design.md §9.8.5）：每项独立可用性，缺失不影响其它。
                    std::unique_ptr<json_object,decltype(&json_object_put)> result(
                        runDiagnostic(op,json_object_object_get(request.get(),"params")),json_object_put);
                    auto error=json_object_object_get(result.get(),"error");
                    if(error) errorReply(reply.get(),studio::ErrorCode::InvalidRequest,json_object_get_string(error));
                    else json_object_object_add(reply.get(),"data",result.release());
                }
                else if(!data && h.module==studio::Network && op=="LIST_INTERFACES")
                    json_object_object_add(reply.get(),"data",networkInterfaces());
                else if(!data && h.module==studio::File &&
                        (op=="READ_TEXT" || op=="OPEN_TEXT" || op=="DETECT_ENCODING" || op=="SAVE_TEXT" ||
                         op=="LIST_TEXT_BACKUPS" || op=="PREVIEW_TEXT_BACKUP" || op=="RESTORE_TEXT_BACKUP" ||
                         op=="READ_HEX" || op=="SAVE_HEX" || op=="FIND_HEX" || op=="HEX_DIFF" || op=="DIFF")) {
                    try {
                        const bool diff=op=="HEX_DIFF" || op=="DIFF";
                        const auto path=field(request.get(),diff?"path_a":"path");
                        const auto resolved=resolveEditorPath(path,followEditLinks);
                        auto number=[&](const char* key,std::uint64_t fallback,std::uint64_t maximum) {
                            json_object* value=nullptr;
                            if(!json_object_object_get_ex(request.get(),key,&value)) return fallback;
                            check(json_object_is_type(value,json_type_int) && json_object_get_int64(value)>=0 &&
                                  json_object_get_uint64(value)<=maximum,"Invalid editor numeric field");
                            return json_object_get_uint64(value);
                        };
                        auto optional=[&](const char* key) {
                            return json_object_object_get(request.get(),key)?field(request.get(),key):std::string{};
                        };
                        const auto position=number("offset",0,INT64_MAX);
                        const auto expected=optional("expected_version");
                        auto content=json_object_object_get(request.get(),"content_stream");
                        const bool streaming=json_object_is_type(content,json_type_boolean) && json_object_get_boolean(content);
                        check(!peer.editorInput,"Finish the active editor stream first");
                        std::unique_ptr<ResourceLease> outputLease;
                        std::string rawHex;
                        if(streaming) {
                            check(EditorInput::supported(resources),"Editor stream queue too small");
                            if(op=="SAVE_TEXT" || op=="SAVE_HEX") {
                                const bool binary=op=="SAVE_HEX";
                                const auto bytes=number("content_bytes",UINT64_MAX,EditorInput::window());
                                const auto oldBytes=binary?number("length",UINT64_MAX,studio::chunkSize):
                                    number("page_bytes",UINT64_MAX,studio::maxEditorBytes);
                                const auto token=binary && expected.empty()?optional("version"):expected;
                                check(bytes<=EditorInput::window() && oldBytes<=studio::maxEditorBytes &&
                                      !token.empty() && !json_object_object_get(request.get(),binary?"hex":"text"),
                                      "Missing editor range, version or content length");
                                if(binary) check(bytes>0 && bytes==oldBytes && json_object_object_get(request.get(),"offset"),
                                                 "Expected an exact fixed-length HEX write");
                                if(!completedEdit) {
                                    // Only grant upload credit for an accessible, version-matched source.
                                    if(binary) {
                                        Json probe(readHexPage(resolved,position,oldBytes,token,&rawHex),json_object_put);
                                        check(oldBytes==rawHex.size() && json_object_get_boolean(
                                            json_object_object_get(probe.get(),"editable")),"Not an editable regular range");
                                    } else {
                                        Json probe(readTextFile(resolved,position,oldBytes?oldBytes:studio::maxEditorBytes,
                                                               optional("encoding"),token),json_object_put);
                                        check(!oldBytes || oldBytes==json_object_get_uint64(
                                            json_object_object_get(probe.get(),"page_bytes")),"Invalid editor range");
                                    }
                                    peer.editorInput.reset(new EditorInput(resources,h,request.get(),resolved,bytes));
                                    auto grant=json_object_new_object();
                                    json_object_object_add(grant,"ready",json_object_new_boolean(true));
                                    json_object_object_add(grant,"stream_id",json_object_new_int(5));
                                    json_object_object_add(grant,"window_bytes",json_object_new_uint64(EditorInput::window()));
                                    json_object_object_add(reply.get(),"data",grant);
                                    h.flags=studio::More;
                                    sendReply(wire,h,reply.get());
                                    continue;
                                }
                                if(completedEdit->path!=resolved) throw EditConflict{};
                            } else {
                                check(op=="OPEN_TEXT" || op=="READ_TEXT" || op=="PREVIEW_TEXT_BACKUP" || op=="READ_HEX",
                                      "Operation has no editor content");
                                outputLease.reset(new ResourceLease(resources,ResourceKind::Stream));
                                if(!*outputLease) throw ResourceLimitExceeded("Editor stream limit reached");
                            }
                        }
                        json_object* result=nullptr;
                        if(op=="LIST_TEXT_BACKUPS") {
                            result=listTextBackups(resolved,expected);
                        } else if(op=="PREVIEW_TEXT_BACKUP") {
                            check(streaming,"Use the bounded content stream for backup previews");
                            result=previewTextBackup(resolved,expected,field(request.get(),"backup_id"),position,
                                number("max_bytes",96u*1024,studio::maxEditorBytes),peer.editorConfirmation);
                        } else if(op=="RESTORE_TEXT_BACKUP") {
                            result=restoreTextBackup(resolved,expected,field(request.get(),"backup_id"),
                                optional("confirm_token"),peer.editorConfirmation);
                        } else if(diff) {
                            const auto second=resolveEditorPath(field(request.get(),"path_b"),followEditLinks);
                            if(op=="HEX_DIFF") result=hexDiff(resolved,second,position,number("length",256*1024,8u*1024*1024));
                            else result=textDiff(resolved,second,number("offset_a",0,INT64_MAX),number("offset_b",0,INT64_MAX),number("line",1,INT64_MAX));
                        } else if(op=="READ_TEXT" || op=="OPEN_TEXT" || op=="DETECT_ENCODING") {
                            const auto count=number("max_bytes",studio::maxEditorBytes,8u*1024*1024);
                            result=readTextFile(resolved,position,count,optional("encoding"),expected,op=="DETECT_ENCODING");
                        } else if(op=="SAVE_TEXT") {
                            result=saveTextFile(resolved,expected.empty()?field(request.get(),"version"):expected,
                                completedEdit?completedEdit->bytes:field(request.get(),"text"),position,
                                number("page_bytes",UINT64_MAX,studio::maxEditorBytes),
                                optional("encoding"));
                        } else {
                            check(json_object_object_get(request.get(),"offset"),"Missing HEX offset");
                            struct stat entry{};
                            if(!lstat(resolved.c_str(),&entry) && S_ISBLK(entry.st_mode)) {
                                // Only the original explicitly opted-in block workflow may access a device.
                                if(streaming || field(request.get(),"operation")!=op || path!=resolved ||
                                   std::find(blockDevices.begin(),blockDevices.end(),path)==blockDevices.end())
                                    throw BlockPathError{};
                                auto danger=json_object_object_get(request.get(),"danger_mode");
                                const bool write=op=="SAVE_HEX";
                                check(op=="READ_HEX" || write,"Block search unavailable");
                                result=blockHexPage(path,position,write,json_object_is_type(danger,json_type_boolean) &&
                                    json_object_get_boolean(danger),write?field(request.get(),"version"):"",
                                    write?field(request.get(),"hex"):"");
                            } else if(op=="READ_HEX") {
                                result=readHexPage(resolved,position,number("length",studio::hexPageBytes,studio::chunkSize),
                                    expected,streaming?&rawHex:nullptr);
                            } else if(op=="FIND_HEX") {
                                result=findHex(resolved,field(request.get(),"pattern"),position,number("max_hits",100,100));
                            } else {
                                const auto size=number("length",0,studio::chunkSize);
                                if(json_object_object_get(request.get(),"length")) check(size!=0,"Empty HEX range");
                                const auto token=expected.empty()?field(request.get(),"version"):expected;
                                if(completedEdit)
                                    result=saveHexBytes(resolved,token,position,completedEdit->bytes,true,size);
                                else result=saveHexPage(resolved,token,position,field(request.get(),"hex"),size!=0,size);
                            }
                        }
                        Json owned(result,json_object_put);
                        if(path!=resolved)
                            json_object_object_add(result,"resolved_path",json_object_new_string(resolved.c_str()));
                        if(outputLease) sendEditorContent(h,result,op=="READ_HEX"?&rawHex:nullptr,[&](const studio::Header& frame,const char* bytes){
                            const auto encoded=studio::encode(frame,bytes);
                            writeBytes(wire,encoded.data(),encoded.size());
                            if(frame.length) writeBytes(wire,bytes,frame.length);
                        });
                        json_object_object_add(reply.get(),"data",owned.release());
                    } catch(const studio::TransportError&) {
                        throw;
                    } catch(const EditorConfirmationRequired& error) {
                        errorReply(reply.get(),studio::ErrorCode::ConfirmRequired,error.what());
                    } catch(const BlockAlignmentError& error) {
                        errorReply(reply.get(),studio::ErrorCode::BlockDeviceAlignment,error.what());
                    } catch(const BlockPathError& error) {
                        errorReply(reply.get(),studio::ErrorCode::PathOutOfWhitelist,error.what());
                    } catch(const EditConflict& error) {
                        errorReply(reply.get(),studio::ErrorCode::VersionConflict,error.what());
                        if(!error.currentVersion.empty())
                            json_object_object_add(reply.get(),"version_token",json_object_new_string(error.currentVersion.c_str()));
                    } catch(const std::runtime_error& error) {
                        errorReply(reply.get(),fileErrorCode(error),error.what());
                    }
                }
                else if(!data && h.module==studio::File &&
                        (op=="CREATE_DIRECTORY" || op=="CREATE_FILE" || op=="REMOVE_ENTRY" || op=="RENAME_ENTRY" || op=="COPY_FILE" || op=="CHOWN" || op=="CHMOD" || op=="UTIME")) {
                    try {
                        const auto path=field(request.get(),"path");
                        if(op=="CREATE_DIRECTORY") createDirectory(path);
                        else if(op=="CREATE_FILE") createFile(path);
                        else if(op=="REMOVE_ENTRY") removeEntry(path);
                        else if(op=="RENAME_ENTRY") renameEntry(path,field(request.get(),"destination"));
                        else if(op=="COPY_FILE") copyFileAtomic(path,field(request.get(),"destination"),false);
                        else if(op=="UTIME") {
                            auto mtime=json_object_object_get(request.get(),"mtime_ms");
                            auto atime=json_object_object_get(request.get(),"atime_ms");
                            auto valid=[](json_object* time){
                                return json_object_is_type(time,json_type_int) && json_object_get_int64(time)>=0 &&
                                       json_object_get_uint64(time)<=INT64_MAX;
                            };
                            check(valid(mtime) && (!atime || valid(atime)),"Invalid millisecond timestamp");
                            changeTimes(path,json_object_get_uint64(mtime),atime!=nullptr,atime?json_object_get_uint64(atime):0);
                        } else if(op=="CHOWN") {
                            auto owner=json_object_object_get(request.get(),"uid");
                            auto group=json_object_object_get(request.get(),"gid");
                            auto valid=[](json_object* value){
                                return value && json_object_is_type(value,json_type_int) &&
                                    json_object_get_int64(value)>=0 && json_object_get_uint64(value)<0xffffffffu;
                            };
                            check(valid(owner) && valid(group),"Invalid numeric owner or group");
                            changeOwner(path,json_object_get_uint64(owner),json_object_get_uint64(group));
                        } else {
                            auto mode=json_object_object_get(request.get(),"mode");
                            check(mode && json_object_is_type(mode,json_type_int) && json_object_get_int64(mode)>=0 &&
                                  json_object_get_int64(mode)<=0777,"Invalid mode");
                            changeMode(path,json_object_get_int(mode));
                        }
                    } catch(const std::runtime_error& error) {
                        errorReply(reply.get(),fileErrorCode(error),error.what());
                    }
                }
                else if(!data && h.module==studio::File && (op=="LIST_DIRECTORY" || op=="LIST_DIR" ||
                        op=="NEXT_DIRECTORY_PAGE" || op=="STAT" || op=="READLINK" || op=="SEARCH_NAME")) {
                    try {
                        json_object* result=nullptr;
                        if(op=="STAT") result=statPaths(json_object_object_get(request.get(),"paths"));
                        else if(op=="READLINK") result=readLinkTarget(field(request.get(),"path"));
                        else if(op=="SEARCH_NAME") result=searchNames(field(request.get(),"root"),field(request.get(),"pattern"),request.get());
                        else result=directory.page(field(request.get(),"path"),op=="NEXT_DIRECTORY_PAGE",request.get());
                        json_object_object_add(reply.get(),"data",result);
                    } catch(const std::runtime_error& error) {
                        errorReply(reply.get(),fileErrorCode(error),error.what());
                    }
                }
                else if(h.module!=studio::Auth || op!="PING")
                    errorReply(reply.get(),studio::ErrorCode::UnsupportedOperation,"Unsupported operation");
            }
            if(op=="OPEN_STREAM" || op=="SUBSCRIBE_LOG" || op=="AUDIT_EXPORT_START" || op=="EXPORT_AUDIT" || op=="LOG_STREAM" ||
               op=="CORE_DELETE" || op=="PREVIEW_TOPOLOGY_MEMBERS" ||
               op=="SAVE_TEXT" || op=="RESTORE_TEXT_BACKUP" || op=="SAVE_HEX" || op=="SET_MTU" || op=="CHANGE_TOPOLOGY" || op=="SET_DHCP" || op=="CHANGE_ADDRESS" || op=="CHANGE_ROUTE" || op=="SET_DNS" || op=="SET_LINK_SETTINGS" || op=="NETWORK_TXN_CONFIRM" ||
               op=="NETWORK_TXN_CANCEL" || op=="RUN_DIAGNOSTIC" || op=="EXECUTE" || op=="CREATE_TASK" || op=="CANCEL_TASK" ||
               op=="PROCESS_START" || op=="PROCESS_STOP" || op=="PROCESS_RESTART" || op=="PROCESS_KILL" ||
               op=="CREATE_DIRECTORY" || op=="CREATE_FILE" || op=="REMOVE_ENTRY" || op=="RENAME_ENTRY" || op=="COPY_FILE" || op=="CHOWN" || op=="CHMOD" || op=="UTIME") {
                const auto program=h.module==studio::Process?json_object_object_get(request.get(),"id"):nullptr;
                const auto responseData=json_object_object_get(reply.get(),"data");
                const bool success=!json_object_object_get(reply.get(),"error");
                const auto taskId=responseData?json_object_object_get(responseData,"task_id"):
                    op=="CANCEL_TASK" && success?json_object_object_get(request.get(),"task_id"):nullptr;
                const auto elapsed=std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now()-lastRequest).count();
                const auto dry=h.module==studio::Network?json_object_object_get(request.get(),"dry_run"):nullptr;
                const bool preview=json_object_is_type(dry,json_type_boolean) && json_object_get_boolean(dry) &&
                    (op=="SET_MTU" || op=="CHANGE_TOPOLOGY" || op=="SET_DHCP" || op=="SET_DNS" || op=="SET_LINK_SETTINGS" ||
                     op=="CHANGE_ADDRESS" || op=="CHANGE_ROUTE");
                audit.append(address,preview?"PREVIEW_"+op:op,success,
                    {session,h.module,static_cast<std::uint16_t>(json_object_get_int(json_object_object_get(reply.get(),"code"))),
                     static_cast<std::uint64_t>(elapsed),json_object_is_type(taskId,json_type_string)?
                        std::string(json_object_get_string(taskId),json_object_get_string_len(taskId)):std::string(),
                     json_object_is_type(program,json_type_string)?json_object_get_string(program):""},request.get());
            }
            receipt.resolve(h.module,request.get(),reply.get());
            h.session=session;
            sendReply(wire,h,reply.get());
            if(!peer.retries.empty()) peer.retryChunks();
        }
    } catch(const studio::SessionWake&) {
        wire.watch(-1);
        try {
            const auto replacement=sessions.replacementPeer(session);
            if(replacement && owner) {
                try {
                    Json taskIds(tasks.activeIds(session),json_object_put);
                    Json inventory(terminals.takeoverInventory(session),json_object_put);
                    Sessions::Counts counts;
                    counts.activeTasks=json_object_array_length(taskIds.get());
                    for(std::size_t i=0;i<json_object_array_length(inventory.get());++i) {
                        auto terminal=json_object_array_get_idx(inventory.get(),i);
                        if(json_object_get_boolean(json_object_object_get(terminal,"survive_disconnect")) &&
                           json_object_get_boolean(json_object_object_get(terminal,"running"))) ++counts.terminals;
                    }
                    counts.networkTransactions=!peer.networkTransaction.empty() &&
                        peer.networkTransaction==networkChanges.pendingId()?1:0;
                    counts.available=true;
                    sessions.summarize(session,counts);
                } catch(const std::exception&) {
                    log("WARN","Takeover summary unavailable");
                }
            }
            char ip[INET_ADDRSTRLEN]{};
            Json notice(json_object_new_object(),json_object_put);
            json_object_object_add(notice.get(),"event",json_object_new_string("SESSION_TAKEOVER"));
            if(replacement && inet_ntop(AF_INET,&replacement,ip,sizeof(ip)))
                json_object_object_add(notice.get(),"new_peer",json_object_new_string(ip));
            const std::string body=json_object_to_json_string_ext(notice.get(),JSON_C_TO_STRING_PLAIN);
            studio::Header event;
            event.type=studio::Event;
            event.session=session;
            event.length=body.size();
            auto encoded=studio::encode(event,body.data());
            studio::Bytes packet(encoded.begin(),encoded.end());
            packet.insert(packet.end(),body.begin(),body.end());
            // A stalled old link must not consume a normal 15 s transfer wait
            // on the only worker while the replacement waits for its receipt.
            studio::writeNotice(wire,packet.data(),packet.size());
        } catch(const studio::TransportError&) {}
    } catch(const studio::TransportError&) { log("INFO","Peer disconnected"); }
      catch(const std::exception& e) { log("WARN",e.what()); }
    if(owner) {
        sessions.quiesce(session,fd);
        tasks.disconnect(session);
        terminals.detach(session);
        audit.append(address,"LOGOUT",true,{session,studio::Auth});
    }
    sessions.close(session,fd,owner);
    return false;
}
int listener(const std::string& address,int port,int backlog) {
    check(port>0 && port<=65535,"Invalid port");
    sockaddr_in addr{};
    addr.sin_family=AF_INET;
    addr.sin_port=htons(port);
    check(inet_pton(AF_INET,address.c_str(),&addr.sin_addr)==1 && addr.sin_addr.s_addr!=INADDR_ANY,"Specify management address");
    int fd=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    int reuse=1;
    setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&reuse,sizeof(reuse));
    check(bind(fd,reinterpret_cast<sockaddr*>(&addr),sizeof(addr))==0 && listen(fd,backlog)==0,"Cannot open listener");
    return fd;
}
}
int main(int argc,char** argv) {
    if((argc>=5 && argc<=7) && std::string(argv[1])=="network-guard") {
        Lifecycle::restoreSignals();
        try { return runNetworkGuard(argv[2],std::stoi(argv[3]),std::string(argv[4])=="recover",argc>=6?argv[5]:"",argc==7?argv[6]:""); }
        catch(const std::exception& error) { log("ERROR",error.what()); return 1; }
    }
    if(argc==4 && std::string(argv[1])=="serial-info") {
        try {
            auto config=readAgentConfig(argv[2]);
            return serveSerialInfo(argv[3],config.token);
        } catch(const std::exception& error) { log("ERROR",error.what()); return 1; }
    }
    const bool checkOnly=argc==3 && std::string(argv[1])=="config-check";
    const bool start=argc==3 && std::string(argv[1])=="start";
    if(argc==2 && std::string(argv[1])=="version") {
        std::cout << "Device Agent 2.0.0 (protocol " << studio::version << ")\n";
        return 0;
    }
    try {
        // 首次使用者最常见的错误就是没带配置文件启动；把"需要什么、去哪拿"说清楚。
        check(argc==2 || checkOnly || start || (argc==3 && (std::string(argv[1])=="status" || std::string(argv[1])=="stop")),
            "Usage: device-agent start|status|stop agent.json   (or: device-agent config-check agent.json)\n"
            "agent.json 是配置文件（网络、TLS、认证），样例见 share/device-agent/agent.json。\n"
            "相关文件（证书/密钥/Token）须与配置同目录。");
        if(std::string(argv[1])=="status" || std::string(argv[1])=="stop")
            return Lifecycle::command(argc==3?argv[2]:"agent.json",argv[1]);
        bool reload=false;
        {
        std::unique_ptr<Lifecycle> lifecycle;
        if(!checkOnly) lifecycle.reset(new Lifecycle(argv[argc-1]));
        auto config=readAgentConfig(argv[argc-1]);
        configureFilePolicy(config.fileRoots,config.deniedPaths);
        configureEditorBackups(config.tasksStateFile,config.backupMaxTotalBytes,
                               config.backupKeepPerFile,config.backupBeforeSave);
        if(checkOnly) {
            std::cout << "Agent configuration valid\n";
            return 0;
        }
        lifecycle->validateStartup(config);
        signal(SIGPIPE,SIG_IGN);
        enableSubreaper();
        const ResourceLimits& resourceLimits=config.resources;
        Resources resources(resourceLimits);
        AuthGuard authGuard(config.authStateFile);
        NetworkTransactions networkChanges(config.networkJournal,config.resolverPath,config.vendorScript,config.networkManager,config.networkWindow,config.requireNetworkPreflight);
        networkChanges.recover();
        AuditLog audit(config.auditLog,config.auditMaximum,config.deviceId);
        Supervisor programs(config.programs,config.programJournal,audit,config.cgroupRoot);
        Terminals terminals(config.terminal,resources);
        CommandTasks tasks(resources,terminals,programs,&audit);
        tasks.recover(config.tasksStateFile,config.commands,resourceLimits.maxTaskOutput,config.shell);
        const auto& extensions=*config.extensions;
        const int checkpoints=config.checkpointDirectory.empty()?-1:openUploadCheckpoints(config.checkpointDirectory);
        const auto stageReport=recoverStaging(config.tasksStateFile,resourceLimits.maxStagingBytes,config.token,recoveredUploadBytes(checkpoints));
        if(stageReport.removed || stageReport.retained || stageReport.incomplete)
            log(stageReport.incomplete?"WARN":"INFO",stageReport.summary());
        Discovery discovery(config);
        bool attention=false;
        auto publishRecoveryState=[&] {
            const bool next=networkChanges.needsAttention();
            if(discovery.descriptor()>=0) discovery.setNeedsAttention(next);
            if(next && !attention)
                audit.append(0,"NETWORK_ROLLBACK_FAILED",false,
                    {0,studio::Network,static_cast<std::uint16_t>(studio::ErrorCode::NetworkRollbackFailed)});
            attention=next;
        };
        publishRecoveryState();
        const auto control=listener(config.address,config.controlPort,config.backlog);
        const auto data=config.single?-1:listener(config.address,config.dataPort,config.backlog);
        log("INFO",config.single?"Single TLS listener ready":"Control and data TLS listeners ready");
        serveClients(control,data,discovery.descriptor(),config.tls.get(),resourceLimits.maxConnections,resourceLimits.blockingIoThreads,*lifecycle,
            [&]{discovery.receive();},
            [&]{reapAdoptedChildren(); networkChanges.maintenance(); publishRecoveryState();},
            [&](ClientState& peer){
                peer.samples.options=peer.monitor.options=config.monitor;
                return client(peer,config.token,config.deviceId,checkpoints,authGuard,networkChanges,audit,config.cores,config.logs,
                              programs,terminals,extensions,config.followEditLinks,config.blockDevices,resources,tasks);
            });
        close(control);
        if(data>=0) close(data);
        if(checkpoints>=0) close(checkpoints);
        reload=lifecycle->reload;
        }
        if(reload) {
            execv("/proc/self/exe",argv);
            throw std::runtime_error("Cannot restart Agent after reload");
        }
    } catch(const std::exception& e) { log("ERROR",e.what()); return checkOnly?2:1; }
}
