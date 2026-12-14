#pragma once
#include "protocol.hpp"
#include <json-c/json.h>
#include <memory>

namespace studio {
using JsonPacket=std::unique_ptr<json_object,decltype(&json_object_put)>;

namespace packet_detail {
// json-c 0.18 on signed-char platforms treats non-ASCII string bytes as control
// characters in strict mode. Encode only literal UTF-8 as equivalent JSON escapes;
// existing escapes and path spelling pass through untouched. Never retry lax JSON.
inline bool escapeScalar(const char* bytes,std::size_t length,std::size_t& i,char* out,std::size_t& n) {
    const auto lead=static_cast<unsigned char>(bytes[i]);
    if(lead<0xc2 || lead>0xf4) return false;
    const unsigned extra=lead<0xe0?1:lead<0xf0?2:3;
    if(length-i<=extra) return false;
    std::uint32_t code=lead&(0x7f>>(extra+1));
    for(unsigned k=0;k<extra;++k) {
        const auto next=static_cast<unsigned char>(bytes[++i]);
        if((next&0xc0)!=0x80) return false;
        code=(code<<6)|(next&0x3f);
    }
    if((extra==2 && code<0x800) || (extra==3 && code<0x10000) ||
       (code>=0xd800 && code<=0xdfff) || code>0x10ffff) return false;
    auto emit=[&](unsigned unit) {
        out[n++]='\\';
        out[n++]='u';
        for(int shift=12;shift>=0;shift-=4) out[n++]="0123456789abcdef"[(unit>>shift)&15];
    };
    if(code<=0xffff) emit(code);
    else {
        code-=0x10000;
        emit(0xd800+(code>>10));
        emit(0xdc00+(code&0x3ff));
    }
    return true;
}
}

// Packet input only. Enforce the wire budget before parsing; bounded scratch
// keeps a non-ASCII message from expanding into a second large allocation.
inline JsonPacket parsePacket(const char* bytes,std::size_t length,std::size_t maximum=maxControl) {
    JsonPacket invalid(nullptr,json_object_put);
    if(!bytes || !length || length>maximum || length>maxControl) return invalid;
    while(length && (bytes[length-1]==' ' || bytes[length-1]=='\t' ||
          bytes[length-1]=='\r' || bytes[length-1]=='\n')) --length;
    if(!length) return invalid;
    // The parser also needs one stack slot for the scalar in the last container.
    std::unique_ptr<json_tokener,decltype(&json_tokener_free)> parser(json_tokener_new_ex(17),json_tokener_free);
    if(!parser) throw std::bad_alloc();
    json_tokener_set_flags(parser.get(),JSON_TOKENER_STRICT|JSON_TOKENER_VALIDATE_UTF8);
    char buffer[4096];
    std::size_t n=0;
    unsigned depth=0;
    bool quoted=false,escaped=false;
    for(std::size_t i=0;i<length;++i) {
        if(n>sizeof(buffer)-12) {
            JsonPacket part(json_tokener_parse_ex(parser.get(),buffer,static_cast<int>(n)),json_object_put);
            if(part || json_tokener_get_error(parser.get())!=json_tokener_continue ||
               json_tokener_get_parse_end(parser.get())!=n) return invalid;
            n=0;
        }
        const auto c=static_cast<unsigned char>(bytes[i]);
        if(c>=0x80) {
            if(!quoted || escaped || !packet_detail::escapeScalar(bytes,length,i,buffer,n)) return invalid;
            continue;
        }
        if(escaped) escaped=false;
        else if(quoted && c=='\\') escaped=true;
        else if(c=='"') quoted=!quoted;
        else if(!quoted && (c=='{' || c=='[')) {
            if(++depth>16) return invalid;
        } else if(!quoted && (c=='}' || c==']')) {
            if(!depth) return invalid;
            --depth;
        }
        buffer[n++]=static_cast<char>(c);
    }
    JsonPacket result(json_tokener_parse_ex(parser.get(),buffer,static_cast<int>(n)),json_object_put);
    if(json_tokener_get_error(parser.get())!=json_tokener_success ||
       json_tokener_get_parse_end(parser.get())!=n || quoted || depth) return invalid;
    return result;
}

inline JsonPacket parseObject(const char* bytes,std::size_t length,std::size_t maximum=maxControl) {
    auto result=parsePacket(bytes,length,maximum);
    if(!json_object_is_type(result.get(),json_type_object)) result.reset();
    return result;
}
}
