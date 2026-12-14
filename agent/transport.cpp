#include "transport.hpp"
#include <openssl/err.h>
#include <poll.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cerrno>
#include <chrono>
#include <climits>

namespace studio {
namespace {
using Clock=std::chrono::steady_clock;
constexpr auto transferTimeout=std::chrono::seconds(15);

TransportResult socketResult(ssize_t result,std::size_t& count) {
    count=0;
    if(result>0) { count=result; return TransportResult::Ok; }
    if(result==0) return TransportResult::Closed;
    if(errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK) return TransportResult::WouldBlock;
    return TransportResult::Fatal;
}

void await(int fd,short events,Clock::time_point deadline,int wake,ReadTimer* timer) {
    for(;;) {
        const auto now=Clock::now();
        if(now>=deadline) throw TransportError{};
        if(timer && timer->deadline<=now) {
            timer->deadline=Clock::time_point::max();
            timer->callback();
            continue;
        }
        const auto until=timer && timer->deadline<deadline?timer->deadline:deadline;
        const auto remaining=1+std::chrono::duration_cast<std::chrono::milliseconds>(until-now).count();
        pollfd items[]={{fd,events,0},{wake,POLLIN,0}};
        auto ready=poll(items,2,remaining);
        if(items[1].revents&POLLIN) throw SessionWake{};
        if(ready>0 && (items[0].revents&(events|POLLERR|POLLHUP))) return;
        if(!ready || (ready<0 && errno==EINTR)) continue;
        throw TransportError{};
    }
}

void exact(TlsTransport& transport,std::uint8_t* output,const std::uint8_t* input,std::size_t size,
           ReadTimer* timer=nullptr,Clock::duration budget=transferTimeout) {
    const auto deadline=Clock::now()+budget;
    while(size) {
        if(Clock::now()>=deadline) throw TransportError{};
        std::size_t count=0;
        const auto result=input?transport.write(input,size,count):transport.read(output,size,count);
        if(result==TransportResult::WouldBlock) {
            await(transport.nativeHandle(),transport.waitEvents(),deadline,transport.wake(),timer);
            continue;
        }
        if(result!=TransportResult::Ok || count==0) throw TransportError{};
        if(input) input+=count;
        else output+=count;
        size-=count;
    }
}
}

void TcpTransport::close() {
    if(fd_>=0) ::close(fd_);
    fd_=-1;
}

TransportResult TcpTransport::write(const std::uint8_t* data,std::size_t size,std::size_t& count) {
    return socketResult(::send(fd_,data,size,MSG_NOSIGNAL),count);
}
TransportResult TcpTransport::read(std::uint8_t* data,std::size_t size,std::size_t& count) {
    return socketResult(::recv(fd_,data,size,0),count);
}

TlsTransport::TlsTransport(int fd,SSL_CTX* context) : tcp_(fd),ssl_(context?SSL_new(context):nullptr,SSL_free) {
    const int flags=fcntl(fd,F_GETFL);
    if(!ssl_ || flags<0 || (!(flags&O_NONBLOCK) && fcntl(fd,F_SETFL,flags|O_NONBLOCK)<0) ||
       SSL_set_fd(ssl_.get(),fd)!=1)
        throw TransportError{};
}

TransportResult TlsTransport::result(int value,std::size_t& transferred) {
    transferred=0;
    if(value>0) {
        transferred=value;
        return TransportResult::Ok;
    }
    switch(SSL_get_error(ssl_.get(),value)) {
    case SSL_ERROR_WANT_READ: waitEvents_=POLLIN; return TransportResult::WouldBlock;
    case SSL_ERROR_WANT_WRITE: waitEvents_=POLLOUT; return TransportResult::WouldBlock;
    case SSL_ERROR_ZERO_RETURN: return TransportResult::Closed;
    default: return TransportResult::Fatal;
    }
}

bool TlsTransport::acceptReady() {
    if(secure_) return true;
    if(!ssl_) throw TransportError{};
    ERR_clear_error();
    std::size_t ignored;
    const auto status=result(SSL_accept(ssl_.get()),ignored);
    if(status==TransportResult::WouldBlock) return false;
    if(status!=TransportResult::Ok) throw TransportError{};
    // TLS-only until close. Let OpenSSL read across record boundaries
    // into its existing record buffer, including short record headers.
    // The service loop drains SSL_read until it returns WANT_READ/WRITE.
    SSL_set_mode(ssl_.get(),SSL_MODE_AUTO_RETRY);
    SSL_set_read_ahead(ssl_.get(),1);
    secure_=true;
    return true;
}

TransportResult TlsTransport::read(std::uint8_t* data,std::size_t size,std::size_t& count) {
    count=0;
    if(!ssl_) return TransportResult::Closed;
    if(!secure_) return TransportResult::Fatal;
    ERR_clear_error();
    return result(SSL_read(ssl_.get(),data,size>INT_MAX?INT_MAX:size),count);
}
TransportResult TlsTransport::write(const std::uint8_t* data,std::size_t size,std::size_t& count) {
    count=0;
    if(!ssl_) return TransportResult::Closed;
    if(!secure_) return TransportResult::Fatal;
    ERR_clear_error();
    return result(SSL_write(ssl_.get(),data,size>INT_MAX?INT_MAX:size),count);
}

void TlsTransport::close() {
    secure_=false;
    ssl_.reset();
    tcp_.close();
}

void readExact(TlsTransport& transport,void* data,std::size_t size,ReadTimer* timer) {
    exact(transport,static_cast<std::uint8_t*>(data),nullptr,size,timer);
}
void writeNotice(TlsTransport& transport,const void* data,std::size_t size) {
    exact(transport,nullptr,static_cast<const std::uint8_t*>(data),size,nullptr,std::chrono::milliseconds(200));
}
void writeExact(TlsTransport& transport,const void* data,std::size_t size) {
    exact(transport,nullptr,static_cast<const std::uint8_t*>(data),size);
}
}
