#include "client_loop.hpp"
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <unistd.h>
#include <algorithm>
#include <cerrno>
#include <mutex>
#include <condition_variable>
#include <deque>
#include <map>
#include <thread>
#include <vector>

ClientState::~ClientState() { if(wake>=0) close(wake); }

ClientState::Clock::time_point ClientState::due() const {
    if(pendingLogin) return loginDeadline;
    const auto expiry=lastRequest+std::chrono::seconds(15);
    auto next=monitorReady()?std::min(sampleDue,expiry):expiry;
    if(programReady()) next=std::min(programDue,next);
    if(tasksReady()) next=std::min(taskDue,next);
    return logReady()?std::min(logStream->next,next):next;
}

bool ClientState::fill(void* buffer,std::size_t size,std::size_t& used) {
    while(used<size) {
        std::size_t count=0;
        const auto status=wire.read(static_cast<std::uint8_t*>(buffer)+used,size-used,count);
        if(status==studio::TransportResult::WouldBlock) return false;
        if(status!=studio::TransportResult::Ok || !count) throw studio::TransportError{};
        used+=count;
    }
    return true;
}

bool ClientState::frame(studio::Header& header,std::string& payload,std::size_t limit) {
    if(!fill(header_.data(),header_.size(),headerUsed_)) return false;
    header=studio::decodeHeader(header_.data(),header_.size());
    if(header.length>limit) throw studio::TransportError{};
    body_.resize(header.length);
    if(header.length && !fill(&body_[0],body_.size(),bodyUsed_)) return false;
    studio::verifyChecksum(header_.data(),header,body_.data());
    headerUsed_=bodyUsed_=0;
    payload.swap(body_);
    return true;
}

namespace {
using Clock=ClientState::Clock;
struct Handle {
    int fd;
    explicit Handle(int value):fd(value) { if(fd<0) throw std::runtime_error("Cannot initialize socket reactor"); }
    ~Handle() { close(fd); }
};
struct Peer {
    ClientState state;
    bool busy=false,alive=true;
    Peer(int fd,bool data,std::uint32_t address,SSL_CTX* context):state(fd,data,address,context) {}
};

class Dispatch {
    std::mutex mutex_;
    std::condition_variable ready_;
    std::deque<Peer*> pending_,completed_;
    std::vector<std::thread> pool_;
    bool stopping_=false;
    const std::function<bool(ClientState&)>& service_;
    void worker() {
        for(;;) {
            Peer* peer;
            {
                std::unique_lock<std::mutex> lock(mutex_);
                ready_.wait(lock,[this]{return stopping_ || !pending_.empty();});
                if(stopping_) return;
                peer=pending_.front();
                pending_.pop_front();
            }
            peer->alive=service_(peer->state);
            {
                std::lock_guard<std::mutex> lock(mutex_);
                completed_.push_back(peer);
            }
            const std::uint64_t one=1;
            while(write(wake.fd,&one,sizeof(one))<0 && errno==EINTR) {}
        }
    }
public:
    Handle wake;
    explicit Dispatch(const std::function<bool(ClientState&)>& service)
        :service_(service),wake(eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK)) {}
    void start(unsigned count) {
        pool_.reserve(count);
        for(unsigned i=0;i<count;++i) pool_.emplace_back(&Dispatch::worker,this);
    }
    ~Dispatch() {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            stopping_=true;
        }
        ready_.notify_all();
        for(auto& worker:pool_) worker.join();
    }
    void submit(Peer& peer) {
        peer.busy=true;
        std::lock_guard<std::mutex> lock(mutex_);
        pending_.push_back(&peer);
        ready_.notify_one();
    }
    std::deque<Peer*> completed() {
        std::uint64_t count;
        while(read(wake.fd,&count,sizeof(count))<0 && errno==EINTR) {}
        std::deque<Peer*> peers;
        std::lock_guard<std::mutex> lock(mutex_);
        peers.swap(completed_);
        return peers;
    }
};
}

void serveClients(int control,int data,int discovery,SSL_CTX* context,unsigned maximum,unsigned workers,Lifecycle& lifecycle,
                  const std::function<void()>& discover,const std::function<void()>& maintain,
                  const std::function<bool(ClientState&)>& service) {
    Handle loop(epoll_create1(EPOLL_CLOEXEC));
    std::map<int,std::unique_ptr<Peer>> peers;
    Dispatch dispatch(service);
    auto add=[&](int fd,int key,std::uint32_t events) {
        if(fd<0) return;
        epoll_event event{};
        event.events=events;
        event.data.fd=key;
        if(epoll_ctl(loop.fd,EPOLL_CTL_ADD,fd,&event)!=0) throw std::runtime_error("Cannot register socket");
    };
    auto watch=[&](Peer& peer) {
        auto& state=peer.state;
        // During takeover wait only on the previous owner's receipt or the deadline.
        // Do not dispatch application input from the candidate before activation.
        if(!state.pendingLogin) add(state.fd,state.fd,state.wire.waitEvents()==POLLOUT?EPOLLOUT:EPOLLIN);
        add(state.wake,state.fd,EPOLLIN);
        if(state.terminalWake) add(state.terminalWake->fd(),state.fd,EPOLLIN);
    };
    auto schedule=[&](Peer& peer) {
        if(peer.busy) return;
        epoll_ctl(loop.fd,EPOLL_CTL_DEL,peer.state.fd,nullptr);
        if(peer.state.wake>=0) epoll_ctl(loop.fd,EPOLL_CTL_DEL,peer.state.wake,nullptr);
        if(peer.state.terminalWake) epoll_ctl(loop.fd,EPOLL_CTL_DEL,peer.state.terminalWake->fd(),nullptr);
        dispatch.submit(peer);
    };
    add(control,-1,EPOLLIN);
    add(data,-2,EPOLLIN);
    add(discovery,-3,EPOLLIN);
    add(dispatch.wake.fd,-4,EPOLLIN);
    add(lifecycle.signals(),-5,EPOLLIN);
    add(lifecycle.local(),-6,EPOLLIN);
    dispatch.start(workers);
    auto maintenance=Clock::now()+std::chrono::seconds(1);
    for(;;) {
        auto deadline=maintenance;
        for(auto& item:peers)
            if(!item.second->busy) deadline=std::min(deadline,item.second->state.due());
        const auto wait=std::chrono::duration_cast<std::chrono::milliseconds>(deadline-Clock::now()).count();
        epoll_event events[32];
        const auto count=epoll_wait(loop.fd,events,32,wait<0?0:int(wait)+1);
        if(count<0 && errno==EINTR) continue;
        if(count<0) throw std::runtime_error("Socket reactor failed");
        bool completed=false;
        for(int i=0;i<count;++i) {
            const int key=events[i].data.fd;
            if(key==-5 || key==-6) {
                if(!lifecycle.requested(key==-5?lifecycle.signals():lifecycle.local())) continue;
                for(auto& item:peers) {
                    auto& peer=*item.second;
                    if(peer.busy) {
                        shutdown(item.first,SHUT_RDWR);
                        continue;
                    }
                    if(!peer.state.owner) continue;
                    const std::string message="{\"event\":\"SERVER_SHUTDOWN\"}";
                    studio::Header event;
                    event.type=studio::Event;
                    event.session=peer.state.session;
                    event.length=message.size();
                    const auto header=studio::encode(event,message.data());
                    studio::Bytes bytes(header.begin(),header.end());
                    bytes.insert(bytes.end(),message.begin(),message.end());
                    std::size_t written=0;
                    peer.state.wire.write(bytes.data(),bytes.size(),written);
                }
                return;
            }
            if(key==-4) { completed=true; continue; }
            if(key==-3) { discover(); continue; }
            if(key>=0) {
                const auto item=peers.find(key);
                if(item!=peers.end()) schedule(*item->second);
                continue;
            }
            sockaddr_in remote{};
            socklen_t size=sizeof(remote);
            const int fd=accept4(key==-1?control:data,reinterpret_cast<sockaddr*>(&remote),&size,
                                 SOCK_CLOEXEC|SOCK_NONBLOCK);
            if(fd<0) continue;
            if(peers.size()>=maximum) { close(fd); continue; }
            const int noDelay=1;
            setsockopt(fd,IPPROTO_TCP,TCP_NODELAY,&noDelay,sizeof(noDelay));
            try {
                std::unique_ptr<Peer> peer(new Peer(fd,key==-2,remote.sin_addr.s_addr,context));
                peer->state.singleChannel=data<0;
                watch(*peer);
                peers[fd]=std::move(peer);
            } catch(const studio::TransportError&) {}
        }
        if(completed) {
            for(auto peer:dispatch.completed()) {
                if(!peer->alive) {
                    const auto fd=peer->state.fd;
                    peers.erase(fd);
                    continue;
                }
                if(peer->state.reschedule) {
                    peer->state.reschedule=false;
                    dispatch.submit(*peer);
                    continue;
                }
                peer->busy=false;
                watch(*peer);
            }
        }
        const auto now=Clock::now();
        for(auto& item:peers)
            if(!item.second->busy && item.second->state.due()<=now) schedule(*item.second);
        if(now>=maintenance) {
            maintain();
            maintenance=now+std::chrono::seconds(1);
        }
    }
}
