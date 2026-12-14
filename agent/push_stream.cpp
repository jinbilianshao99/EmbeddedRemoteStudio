#include "client_loop.hpp"
#include "supervisor.hpp"
#include "tasks.hpp"
#include "network_txn.hpp"
#include <algorithm>
#include <limits>

namespace {
using Code=studio::ErrorCode;
void require(bool ok,const char* message) {
    if(!ok) throw LogFailure(Code::InvalidRequest,message);
}
std::uint32_t integer(json_object* object,const char* name) {
    auto item=json_object_object_get(object,name);
    require(json_object_is_type(item,json_type_int) && json_object_get_int64(item)>=0 &&
            json_object_get_uint64(item)<=std::numeric_limits<std::uint32_t>::max(),"Invalid stream integer");
    return json_object_get_uint64(item);
}
std::string stringValue(json_object* object,const char* name) {
    auto item=json_object_object_get(object,name);
    require(json_object_is_type(item,json_type_string),"Expected stream string");
    return std::string(json_object_get_string(item),json_object_get_string_len(item));
}
json_object* describe(unsigned id,const studio::SendWindow* window,unsigned sequence) {
    auto row=json_object_new_object();
    json_object_object_add(row,"stream_id",json_object_new_int(id));
    json_object_object_add(row,"kind",json_object_new_string(id==2?"MONITOR":"LOG_STREAM"));
    json_object_object_add(row,"sequence",json_object_new_uint64(sequence));
    json_object_object_add(row,"in_flight",json_object_new_uint64(window?window->inFlight():0));
    return row;
}
}

void ClientState::subscribeTasks(CommandTasks& tasks,Resources& resources,json_object* request,json_object* reply) {
    if(!session || !owner || data) throw LogFailure(Code::InvalidSession,"Expected task owner");
    if(taskStream) throw LogFailure(Code::InvalidState,"Task event stream already open");
    const auto limit=std::min(studio::kStreamWindow,resources.limits().connSendQueueBytes);
    json_object* explicitWindow=nullptr;
    const auto bytes=json_object_object_get_ex(request,"window_bytes",&explicitWindow)?
        integer(request,"window_bytes"):studio::chunkSize;
    require(limit>=studio::chunkSize && bytes>=1024 && bytes<=limit,"Invalid task event window");
    std::unique_ptr<ResourceLease> lease(new ResourceLease(resources,ResourceKind::Stream));
    if(!*lease) throw LogFailure(Code::ResourceLimit,"Stream limit reached");
    std::unique_ptr<studio::SendWindow> window(new studio::SendWindow(bytes));
    auto result=tasks.subscribe(session,request,taskCursor);
    json_object_object_add(result,"stream_id",json_object_new_uint64(taskStreamId));
    json_object_object_add(result,"window_bytes",json_object_new_uint64(bytes));
    json_object_object_add(result,"sequence",json_object_new_int(0));
    json_object_object_add(reply,"data",result);
    taskWindow=std::move(window);
    taskStream=std::move(lease);
    taskDue=Clock::now()+std::chrono::milliseconds(100);
}

void ClientState::pushTasks(CommandTasks& tasks,Supervisor& programs,NetworkTransactions& transactions) {
    // Never perform I/O under the task lock. Read-only evidence only; probes
    // do not launch or retry work and cannot confirm a transaction themselves.
    const auto probes=tasks.pendingProbes(session);
    if(probes) {
        using Json=std::unique_ptr<json_object,decltype(&json_object_put)>;
        Json process(nullptr,json_object_put),network(nullptr,json_object_put);
        if(probes&CommandTasks::Programs) process.reset(programs.query(false));
        if(probes&CommandTasks::Transaction) {
            try { network.reset(transactions.status()); }
            catch(const std::runtime_error&) { network.reset(json_object_new_object()); }
        }
        tasks.probeReceipts(session,process.get(),network.get());
    }
    std::vector<CommandTasks::Update> batch;
    const bool current=tasks.updates(session,taskCursor,batch);
    studio::Header frame;
    frame.type=studio::Event;
    frame.module=studio::Task;
    frame.session=session;
    frame.stream=taskStreamId;
    if(!current) {
        frame.flags=studio::Fin|studio::Failed;
        frame.sequence=taskWindow->next();
        batch.clear();
        batch.push_back({0,"{\"event\":\"TASK_RESET\",\"code\":28678}"});
        taskWindow.reset();
        taskStream.reset();
    }
    for(const auto& update:batch) {
        const auto& bytes=update.payload;
        if(current) {
            if(!taskWindow->available(bytes.size())) break;
            frame.sequence=taskWindow->push(bytes.data(),bytes.size());
        }
        frame.length=bytes.size();
        const auto raw=studio::encode(frame,bytes.data());
        studio::writeExact(wire,raw.data(),raw.size());
        studio::writeExact(wire,bytes.data(),bytes.size());
        taskCursor=update.rev;
    }
    // One coalesced latest value per task per tick, at most 10 Hz (§6.6).
    taskDue=Clock::now()+std::chrono::milliseconds(100);
}

void ClientState::subscribeProgram(Supervisor& programs,Resources& resources,json_object* request,json_object* reply) {
    if(programStream) throw LogFailure(Code::InvalidState,"Program stream already open");
    auto id=stringValue(request,"profile_id");
    auto which=stringValue(request,"which");
    require(which=="stdout" || which=="stderr","Expected stdout or stderr");
    const auto limit=std::min(studio::kStreamWindow,resources.limits().connSendQueueBytes);
    const auto bytes=json_object_object_get(request,"window_bytes")?integer(request,"window_bytes"):limit;
    require(bytes>=studio::chunkSize && bytes<=limit,"Invalid program window");
    const auto snap=programs.logSlice(id,which=="stderr");
    if(snap.epoch.empty()) throw LogFailure(Code::ProcessNotFound,"Unknown program profile");
    auto offset=json_object_object_get(request,"offset");
    auto tail=json_object_object_get(request,"tail_bytes");
    std::uint64_t start=0;
    if(offset || json_object_object_get(request,"epoch")) {
        require(!tail && json_object_is_type(offset,json_type_int) && json_object_get_int64(offset)>=0,
                "Resume requires epoch and offset without tail_bytes");
        start=json_object_get_uint64(offset);
        if(stringValue(request,"epoch")!=snap.epoch || start>snap.end || snap.end-start>snap.bytes.size())
            throw LogFailure(Code::StreamReset,"Program log cursor expired");
    } else {
        const auto count=tail?integer(request,"tail_bytes"):24u*1024;
        require(count<=24u*1024,"Program tail limit is 24576 bytes");
        start=snap.end-std::min<std::size_t>(count,snap.bytes.size());
    }
    std::unique_ptr<ResourceLease> lease(new ResourceLease(resources,ResourceKind::Stream));
    if(!*lease) throw LogFailure(Code::ResourceLimit,"Stream limit reached");
    profile=id;
    stderrLog=which=="stderr";
    logEpoch=snap.epoch;
    logCursor=start;
    programWindow.reset(new studio::SendWindow(bytes));
    programStream=std::move(lease);
    programDue=Clock::now();
    auto result=describe(6,programWindow.get(),0);
    json_object_object_add(result,"window_bytes",json_object_new_uint64(bytes));
    json_object_object_add(result,"epoch",json_object_new_string(logEpoch.c_str()));
    json_object_object_add(result,"offset",json_object_new_uint64(start));
    json_object_object_add(reply,"data",result);
}

void ClientState::pushProgram(Supervisor& programs) {
    programDue=Clock::now()+std::chrono::milliseconds(100);
    auto snap=programs.logSlice(profile,stderrLog);
    studio::Header frame;
    frame.type=studio::Chunk;
    frame.module=studio::Process;
    frame.stream=6;
    frame.session=session;
    if(snap.epoch!=logEpoch || logCursor>snap.end || snap.end-logCursor>snap.bytes.size()) {
        frame.flags=studio::Fin|studio::Failed;
        frame.sequence=programWindow->next();
        snap.bytes=std::to_string(static_cast<unsigned>(Code::StreamReset))+" Program log cursor expired";
        programWindow.reset();
        programStream.reset();
    } else {
        if(logCursor==snap.end) return;
        snap.bytes.erase(0,snap.bytes.size()-(snap.end-logCursor));
        frame.flags=studio::More;
        frame.sequence=programWindow->push(snap.bytes.data(),snap.bytes.size());
        logCursor=snap.end;
    }
    frame.length=snap.bytes.size();
    const auto raw=studio::encode(frame,snap.bytes.data());
    studio::writeExact(wire,raw.data(),raw.size());
    studio::writeExact(wire,snap.bytes.data(),snap.bytes.size());
}

namespace {
void terminalFrame(ClientState& peer,std::uint32_t id,std::uint32_t seq,std::uint32_t flags,
                   const std::string& data) {
    studio::Header frame;
    frame.type=studio::Chunk;
    frame.module=studio::Command;
    frame.flags=flags;
    frame.stream=id;
    frame.session=peer.session;
    frame.sequence=seq;
    frame.length=data.size();
    const auto raw=studio::encode(frame,data.data());
    studio::writeExact(peer.wire,raw.data(),raw.size());
    if(!data.empty()) studio::writeExact(peer.wire,data.data(),data.size());
}

// Advance credit only after writing to the PTY master, not when queueing.
void inputCredit(ClientState& peer,std::uint32_t id,std::uint32_t sequence,std::size_t released) {
    const auto body="{\"operation\":\"WINDOW_UPDATE\",\"stream_id\":"+std::to_string(id)+
                    ",\"sequence\":"+std::to_string(sequence)+",\"credit_bytes\":"+std::to_string(released)+"}";
    studio::Header event;
    event.type=studio::Event;
    event.module=studio::Mux;
    event.session=peer.session;
    event.length=body.size();
    const auto raw=studio::encode(event,body.data());
    studio::writeExact(peer.wire,raw.data(),raw.size());
    studio::writeExact(peer.wire,body.data(),body.size());
}
}

json_object* ClientState::openTerminal(Terminals& terminals,Resources& resources,json_object* request,
                                      bool attach,int cols,int rows) {
    if(!terminalSupported(resources) || nextTerminal>=taskStreamId)
        throw ResourceLimitExceeded("PTY stream unavailable");
    if(!terminalWake) terminalWake.reset(new TerminalWake);
    std::unique_ptr<TerminalLink> link(new TerminalLink(resources));
    json_object* result;
    if(attach) {
        link->id=stringValue(request,"pty_id");
        link->cursor=terminals.attach(session,link->id,stringValue(request,"reattach_token"),
                                     json_object_object_get(request,"last_seq"),terminalWake);
        result=json_object_new_object();
        json_object_object_add(result,"pty_id",json_object_new_string(link->id.c_str()));
    } else {
        result=terminals.start(session,cols,rows,terminalWake);
        link->id=stringValue(result,"pty_id");
    }
    json_object_object_add(result,"stream_id",json_object_new_uint64(nextTerminal));
    json_object_object_add(result,"window_bytes",json_object_new_uint64(studio::chunkSize));
    json_object_object_add(result,"offset",json_object_new_uint64(link->cursor));
    json_object_object_add(result,"input_credit",json_object_new_uint64(link->inputCredit));
    terminalLinks.emplace(nextTerminal,std::move(link));
    nextTerminal+=2; // Never reuse stale stream ids within this session.
    terminalWake->notify();
    return result;
}

void ClientState::forgetTerminal(const std::string& id) {
    for(auto it=terminalLinks.begin();it!=terminalLinks.end();++it)
        if(it->second->id==id) { terminalLinks.erase(it); return; }
}

void ClientState::receiveKeys(Terminals& terminals,const studio::Header& header,const std::string& bytes) {
    auto it=terminalLinks.find(header.stream);
    if(it==terminalLinks.end()) {
        terminalFrame(*this,header.stream,0,studio::Fin|studio::Failed,
                      std::to_string(static_cast<unsigned>(Code::StreamNotFound))+" PTY stream not open");
        return;
    }
    auto& link=*it->second;
    // Input is never retried, even for an apparently duplicate sequence.
    if(!bytes.empty() && bytes.size()<=link.inputCredit && link.inputSeq==header.sequence &&
       link.inputSeq!=std::numeric_limits<std::uint32_t>::max()) {
        try {
            terminals.acceptInput(session,link.id,bytes);
            ++link.inputSeq;
            link.inputCredit-=bytes.size();
            return;
        } catch(const std::runtime_error&) {}
    }
    terminals.detach(session,link.id);
    terminalFrame(*this,header.stream,link.output.next(),studio::Fin|studio::Failed,
                  std::to_string(static_cast<unsigned>(Code::StreamReset))+" PTY input rejected; no replay");
    terminalLinks.erase(it);
}

void ClientState::pushTerminals(Terminals& terminals) {
    // One bounded slice per terminal per round, without holding any terminal
    // lock while sending a frame or returning credit to the peer.
    for(auto it=terminalLinks.begin();it!=terminalLinks.end();) {
        auto& link=*it->second;
        const auto room=std::min<std::size_t>(8192,studio::chunkSize-link.output.inFlight());
        const auto update=terminals.inspect(session,link.id,link.cursor,link.output.available(room)?room:0);
        if(update.exited) {
            terminalFrame(*this,it->first,link.output.next(),studio::Fin,{});
            terminals.close(session,link.id);
            it=terminalLinks.erase(it);
            continue;
        }
        if(update.credit>link.inputCredit) {
            inputCredit(*this,it->first,link.inputSeq,update.credit-link.inputCredit);
            link.inputCredit=update.credit;
        }
        if(!update.bytes.empty()) {
            const auto sequence=link.output.push(update.bytes.data(),update.bytes.size());
            link.cursor+=update.bytes.size();
            terminalFrame(*this,it->first,sequence,studio::More,update.bytes);
            if(update.bytes.size()==room && link.output.available(1)) terminalWake->notify();
        }
        ++it;
    }
}

void ClientState::streamControl(const std::string& op,json_object* request,json_object* reply,
                                Resources& resources,const LogPaths& logs,bool debugEnabled,Terminals& terminals) {
    if(op=="LIST_STREAMS") {
        auto rows=json_object_new_array();
        if(monitorStream) json_object_array_add(rows,describe(2,monitorWindow.get(),sampleSequence));
        if(logStream) json_object_array_add(rows,describe(4,logWindow.get(),logStream->sequence));
        if(programStream) json_object_array_add(rows,describe(6,programWindow.get(),programWindow->next()));
        if(editorInput) {
            auto row=describe(5,nullptr,editorInput->sequence);
            json_object_object_add(row,"kind",json_object_new_string("EDITOR"));
            json_object_object_add(row,"in_flight",json_object_new_uint64(editorInput->bytes.size()));
            json_object_array_add(rows,row);
        }
        if(taskStream) {
            auto row=describe(taskStreamId,taskWindow.get(),taskWindow->next());
            json_object_object_add(row,"kind",json_object_new_string("TASK_UPDATED"));
            json_object_array_add(rows,row);
        }
        for(const auto& entry:terminalLinks) {
            const auto& link=*entry.second;
            auto row=describe(entry.first,&link.output,link.output.next());
            json_object_object_add(row,"kind",json_object_new_string("PTY"));
            json_object_object_add(row,"pty_id",json_object_new_string(link.id.c_str()));
            json_object_array_add(rows,row);
        }
        json_object_object_add(reply,"data",rows);
        return;
    }
    if(op=="OPEN_STREAM") {
        auto params=json_object_object_get(request,"params");
        require(json_object_is_type(params,json_type_object),"Expected stream parameters");
        auto kind=stringValue(request,"kind");
        const auto limit=std::min(studio::kStreamWindow,resources.limits().connSendQueueBytes);
        const auto bytes=json_object_object_get(request,"window_bytes")?integer(request,"window_bytes"):limit;
        require(bytes>=studio::chunkSize && bytes<=limit,"Invalid stream window");
        std::unique_ptr<studio::SendWindow> window(new studio::SendWindow(bytes));
        if(kind=="MONITOR") {
            if(monitorStream) throw LogFailure(Code::InvalidState,"Monitor already open");
            const auto interval=integer(params,"interval_ms");
            if(!monitor.options.enabled) throw LogFailure(Code::UnsupportedOperation,"Monitoring disabled");
            SystemMonitor pending;
            pending.options=monitor.options;
            require(interval>=pending.options.minInterval && interval<=30000 && pending.subscribe(params),
                    "Invalid monitor subscription");
            std::unique_ptr<ResourceLease> lease(new ResourceLease(resources,ResourceKind::Stream));
            if(!*lease) throw LogFailure(Code::ResourceLimit,"Stream limit reached");
            samples=std::move(pending);
            sampleInterval=interval;
            sampleSequence=0;
            sampleDue=Clock::now();
            monitorStream=std::move(lease);
            monitorWindow=std::move(window);
        } else if(kind=="LOG_STREAM") {
            if(!debugEnabled || logStream) throw LogFailure(Code::InvalidState,"Logging disabled or already open");
            logStream.reset(new SystemLog(resources,logs,params));
            logWindow=std::move(window);
            followLog=true;
        } else throw LogFailure(Code::UnsupportedOperation,"Unsupported push stream kind");
        auto row=describe(kind=="MONITOR"?2:4,nullptr,0);
        if(kind=="MONITOR") {
            samples.describe(row);
            json_object_object_add(row,"format",json_object_new_string("sample_v1"));
            json_object_object_add(row,"interval_ms",json_object_new_int(sampleInterval));
        }
        json_object_object_add(row,"window_bytes",json_object_new_uint64(bytes));
        json_object_object_add(reply,"data",row);
        return;
    }
    const auto id=integer(request,"stream_id");
    if(id==5 && editorInput) {
        require(op=="CLOSE_STREAM" || op=="RESET_STREAM","Editor pages have one fixed credit");
        editorInput.reset(); // no FIN, no commit
        return;
    }
    if(id==taskStreamId && taskStream) {
        if(op=="CLOSE_STREAM" || op=="RESET_STREAM") {
            taskWindow.reset();
            taskStream.reset();
            return;
        }
        // TLS control events are ordered; do not replay task frames on NACK.
        // A client with a gap closes the stream and requests a fresh snapshot.
        require(op=="WINDOW_UPDATE","Expected task stream credit");
        studio::StreamAck ack;
        ack.cursor=integer(request,"sequence");
        ack.credit=integer(request,"credit_bytes");
        taskWindow->acknowledge(ack);
        return;
    }
    auto terminal=terminalLinks.find(id);
    if(terminal!=terminalLinks.end()) {
        auto& link=*terminal->second;
        if(op=="CLOSE_STREAM" || op=="RESET_STREAM") {
            terminals.detach(session,link.id);
            terminalLinks.erase(terminal);
            return;
        }
        require(op=="ACK" || op=="WINDOW_UPDATE","Expected PTY stream credit");
        studio::StreamAck ack;
        ack.cursor=integer(request,op=="ACK"?"cumulative_seq":"sequence");
        ack.credit=integer(request,"credit_bytes");
        if(op=="ACK") ack.parseBitmap(stringValue(request,"nack_bitmap"));
        const auto before=link.output.inFlight();
        retries=link.output.acknowledge(ack);
        retryStream=id;
        if(link.output.inFlight()<before) {
            terminals.consume(session,link.id,link.cursor-link.output.inFlight());
            terminalWake->notify();
        }
        return;
    }
    if(!((id==2 && monitorStream) || (id==4 && logStream) || (id==6 && programStream)))
        throw LogFailure(Code::StreamNotFound,"Stream is not open");
    auto& window=id==2?monitorWindow:id==6?programWindow:logWindow;
    if(op=="CLOSE_STREAM" || op=="RESET_STREAM") {
        window.reset();
        if(id==2) { sampleInterval=0; monitorStream.reset(); }
        else if(id==6) programStream.reset();
        else { logStream.reset(); pendingLog.clear(); }
        return;
    }
    require(window && (op=="ACK" || op=="WINDOW_UPDATE"),"Expected a windowed stream");
    studio::StreamAck ack;
    ack.cursor=integer(request,op=="ACK"?"cumulative_seq":"sequence");
    ack.credit=integer(request,"credit_bytes");
    if(op=="ACK") ack.parseBitmap(stringValue(request,"nack_bitmap"));
    retries=window->acknowledge(ack);
    retryStream=id;
}

void ClientState::retryChunks() {
    for(auto sequence:retries) {
        const auto terminal=terminalLinks.find(retryStream);
        if(terminal!=terminalLinks.end()) {
            const auto& bytes=terminal->second->output.block(sequence);
            terminalFrame(*this,retryStream,sequence,studio::More,std::string(bytes.begin(),bytes.end()));
            continue;
        }
        const auto& bytes=(retryStream==2?monitorWindow:retryStream==6?programWindow:logWindow)->block(sequence);
        studio::Header frame;
        frame.type=studio::Chunk;
        frame.module=retryStream==2?studio::System:retryStream==6?studio::Process:studio::Debug;
        frame.flags=studio::More;
        frame.stream=retryStream;
        frame.session=session;
        frame.sequence=sequence;
        frame.length=bytes.size();
        const auto raw=studio::encode(frame,bytes.data());
        studio::writeExact(wire,raw.data(),raw.size());
        studio::writeExact(wire,bytes.data(),bytes.size());
    }
    retries.clear();
}
