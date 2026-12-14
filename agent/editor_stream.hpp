#pragma once
#include "resources.hpp"
#include "protocol.hpp"
#include <algorithm>
#include <chrono>
#include <memory>
#include <string>

// A single non-resumable, explicitly credited page per authenticated control
// connection. The reactor keeps incomplete input, never a blocked peer reader.
struct EditorInput {
    ResourceLease lease;
    studio::Header request;
    std::unique_ptr<json_object,decltype(&json_object_put)> params;
    std::string path,bytes;
    std::size_t size;
    std::uint32_t sequence=0;
    using Clock=std::chrono::steady_clock;
    Clock::time_point deadline=Clock::now()+std::chrono::seconds(15);
    static std::size_t window() { return studio::maxEditorBytes*3; }
    static bool supported(const Resources& resources) {
        return resources.limits().connSendQueueBytes>=studio::chunkSize &&
               resources.limits().connRecvQueueBytes>=studio::chunkSize;
    }
    EditorInput(Resources& resources,const studio::Header& h,json_object* body,
                const std::string& resolved,std::size_t length)
        :lease(resources,ResourceKind::Stream),request(h),params(json_object_get(body),json_object_put),
         path(resolved),size(length) {
        if(!lease) throw ResourceLimitExceeded("Editor stream limit reached");
        if(size>window()) throw std::runtime_error("Editor page exceeds credit");
        bytes.reserve(size);
    }
    bool consume(const studio::Header& frame,const std::string& data) {
        if(Clock::now()>=deadline || frame.stream!=5 || frame.request!=request.request ||
           frame.session!=request.session || frame.sequence!=sequence || sequence>=64 ||
           data.size()>studio::chunkSize || data.size()>size-bytes.size() ||
           (data.empty() && size) ||
           frame.flags!=(bytes.size()+data.size()==size?studio::Fin:studio::More))
            throw std::runtime_error("Editor content does not match the granted page");
        ++sequence;
        bytes+=data;
        return frame.flags==studio::Fin;
    }
};

template<typename Send>
inline void sendEditorContent(studio::Header frame,json_object* result,const std::string* raw,Send send) {
    auto value=json_object_object_get(result,"text");
    if(!raw && !json_object_is_type(value,json_type_string)) throw std::runtime_error("Missing editor page");
    const auto length=raw?raw->size():std::size_t(json_object_get_string_len(value));
    const auto bytes=raw?raw->data():json_object_get_string(value);
    if(length>EditorInput::window()) throw std::runtime_error("Editor page exceeds credit");
    frame.type=studio::Chunk;
    frame.stream=5;
    std::size_t offset=0;
    do {
        frame.length=std::min(studio::chunkSize,length-offset);
        frame.flags=offset+frame.length==length?studio::Fin:studio::More;
        send(frame,bytes+offset);
        offset+=frame.length;
        ++frame.sequence;
    } while(offset<length);
    json_object_object_del(result,"text");
    json_object_object_add(result,"content_bytes",json_object_new_uint64(length));
    json_object_object_add(result,"stream_id",json_object_new_int(5));
}
