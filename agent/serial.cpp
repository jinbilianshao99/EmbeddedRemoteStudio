#include "serial.hpp"
#include "serial_frames.hpp"
#include "control_json.hpp"
#include "services.hpp"

#include <fcntl.h>
#include <poll.h>
#include <termios.h>
#include <unistd.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <memory>
#include <stdexcept>

namespace {
void require(bool valid,const char* error) { if(!valid) throw std::runtime_error(error); }
studio::TransportResult serialResult(ssize_t size,std::size_t& count) {
    count=0;
    if(size>0) { count=size; return studio::TransportResult::Ok; }
    if(!size || errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR) return studio::TransportResult::WouldBlock;
    if(errno==EIO || errno==ENXIO) return studio::TransportResult::Closed;
    return studio::TransportResult::Fatal;
}
}

namespace studio {
SerialTransport::SerialTransport(const std::string& device) {
    require(device.compare(0,5,"/dev/")==0 && device.find('\0')==std::string::npos,"Serial device must be under /dev");
    fd_=open(device.c_str(),O_RDWR|O_NOCTTY|O_NONBLOCK|O_CLOEXEC);
    require(fd_>=0,"Cannot open serial transport");
    termios settings{};
    if(tcgetattr(fd_,&settings)!=0) { close(); throw std::runtime_error("Cannot read serial settings"); }
    cfmakeraw(&settings);
    cfsetispeed(&settings,B115200);
    cfsetospeed(&settings,B115200);
    settings.c_cflag|=CLOCAL|CREAD;
#ifdef CRTSCTS
    settings.c_cflag&=~CRTSCTS;
#endif
    if(tcsetattr(fd_,TCSANOW,&settings)!=0) { close(); throw std::runtime_error("Cannot configure serial transport"); }
}
TransportResult SerialTransport::write(const std::uint8_t* data,std::size_t size,std::size_t& count) {
    return serialResult(::write(fd_,data,size),count);
}
TransportResult SerialTransport::read(std::uint8_t* data,std::size_t size,std::size_t& count) {
    return serialResult(::read(fd_,data,size),count);
}
void SerialTransport::close() { if(fd_>=0) ::close(fd_); fd_=-1; }
}

int serveSerialInfo(const std::string& device,const std::string& token) {
    using Clock=std::chrono::steady_clock;
    using Json=std::unique_ptr<json_object,decltype(&json_object_put)>;
    studio::SerialTransport wire(device);
    SystemMonitor monitor;
    std::array<unsigned char,32> nonce{};
    studio::SerialFrames frames;
    bool challenged=false, authenticated=false;
    auto expires=Clock::now()+std::chrono::seconds(30);
    auto respond=[&](studio::Header header,const std::string& body) {
        header.length=body.size();
        header.type=studio::Response;
        auto raw=studio::encode(header,body.data());
        auto send=[&](const std::uint8_t* bytes,std::size_t size) {
            const auto due=Clock::now()+std::chrono::seconds(10);
            while(size && Clock::now()<due) {
                std::size_t sent=0;
                const auto result=wire.write(bytes,size,sent);
                if(result==studio::TransportResult::Ok) { bytes+=sent; size-=sent; continue; }
                require(result==studio::TransportResult::WouldBlock,"Serial transport closed");
                pollfd descriptor{int(wire.nativeHandle()),POLLOUT,0};
                poll(&descriptor,1,50);
            }
            require(!size,"Serial response timed out");
        };
        send(raw.data(),raw.size());
        send(reinterpret_cast<const std::uint8_t*>(body.data()),body.size());
    };
    std::array<std::uint8_t,4096> incoming{};
    while(Clock::now()<expires) {
        pollfd descriptor{int(wire.nativeHandle()),POLLIN,0};
        if(poll(&descriptor,1,100)<=0) continue;
        std::size_t count=0;
        const auto received=wire.read(incoming.data(),incoming.size(),count);
        if(received==studio::TransportResult::WouldBlock) continue;
        require(received==studio::TransportResult::Ok,"Serial connection closed");
        const std::uint8_t* cursor=incoming.data();
        studio::Header header;
        std::string payload;
        while(frames.next(cursor,count,header,payload)) {
            require(header.type==studio::Request && header.request && !header.stream && !header.sequence &&
                    !header.flags && !header.session,"Unsupported UART request");
            auto json=studio::parseObject(payload.data(),payload.size(),studio::SerialFrames::payloadLimit);
            require(bool(json),"Invalid UART request");
            auto operation=json_object_object_get(json.get(),"operation");
            require(json_object_is_type(operation,json_type_string),"Invalid UART operation");
            const std::string op(json_object_get_string(operation),json_object_get_string_len(operation));
            if(!challenged && !authenticated && header.module==studio::Auth && op=="SERIAL_CHALLENGE") {
                require(RAND_bytes(nonce.data(),nonce.size())==1,"Cannot generate UART nonce");
                const char digits[]="0123456789abcdef";
                std::string hex;
                for(auto byte:nonce) { hex+=digits[byte>>4]; hex+=digits[byte&15]; }
                challenged=true;
                respond(header,"{\"status\":\"success\",\"nonce\":\""+hex+"\"}");
            } else if(challenged && !authenticated && header.module==studio::Auth && op=="SERIAL_PROVE") {
                auto supplied=json_object_object_get(json.get(),"proof");
                unsigned char digest[32];
                unsigned bytes=0;
                require(HMAC(EVP_sha256(),token.data(),token.size(),nonce.data(),nonce.size(),digest,&bytes) &&
                        bytes==sizeof(digest),"Cannot verify UART proof");
                const char digits[]="0123456789abcdef";
                std::string expected;
                for(auto byte:digest) { expected+=digits[byte>>4]; expected+=digits[byte&15]; }
                if(!json_object_is_type(supplied,json_type_string) || json_object_get_string_len(supplied)!=64 ||
                   CRYPTO_memcmp(expected.data(),json_object_get_string(supplied),64)!=0) {
                    header.flags=studio::Failed;
                    respond(header,"{\"status\":\"error\",\"code\":8198,\"error\":\"Authentication failed\"}");
                    return 1;
                }
                authenticated=true;
                respond(header,"{\"status\":\"success\"}");
            } else if(authenticated && header.module==studio::System && op=="GET_SYSTEM_INFO") {
                Json response(json_object_new_object(),json_object_put);
                json_object_object_add(response.get(),"status",json_object_new_string("success"));
                json_object_object_add(response.get(),"data",monitor.snapshot());
                respond(header,json_object_to_json_string_ext(response.get(),JSON_C_TO_STRING_PLAIN));
                return 0;
            } else throw std::runtime_error("UART operation not permitted");
        }
    }
    throw std::runtime_error("UART query timed out");
}
