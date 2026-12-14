#include "lifecycle.hpp"
#include "config.hpp"

#include <cerrno>
#include <iostream>
#include <pthread.h>
#include <signal.h>
#include <sys/signalfd.h>
#include <system_error>
#include <unistd.h>

namespace {
sigset_t controlSignals() {
    sigset_t set;
    sigemptyset(&set);
    for(auto signal:{SIGINT,SIGTERM,SIGHUP}) sigaddset(&set,signal);
    return set;
}
}

void Lifecycle::restoreSignals() {
    const auto mask=controlSignals();
    sigprocmask(SIG_UNBLOCK,&mask,nullptr);
}

// Both front ends use the same signal path. Only the production constructor
// creates the local endpoint and requires kernel peer credentials.
void Lifecycle::installSignals() {
    const auto mask=controlSignals();
    sigset_t previous;
    const int blocked=pthread_sigmask(SIG_BLOCK,&mask,&previous);
    if(blocked) throw std::system_error(blocked,std::generic_category(),"Cannot block Agent signals");
    const int registered=pthread_atfork(nullptr,nullptr,restoreSignals);
    if(!registered) signals_=signalfd(-1,&mask,SFD_NONBLOCK|SFD_CLOEXEC);
    if(registered || signals_<0) {
        const auto error=registered?registered:errno;
        pthread_sigmask(SIG_SETMASK,&previous,nullptr);
        throw std::system_error(error,std::generic_category(),
            registered?"Cannot register child signal handler":"Cannot open Agent signalfd");
    }
}

Lifecycle::~Lifecycle() {
    if(signals_>=0) close(signals_);
    if(local_>=0) close(local_);
}

bool Lifecycle::signalRequested() {
    signalfd_siginfo event{};
    if(read(signals_,&event,sizeof(event))!=sizeof(event)) return false;
    if(event.ssi_signo==SIGTERM || event.ssi_signo==SIGINT) return true;
    if(event.ssi_signo!=SIGHUP) return false;
    try {
        validateStartup(readAgentConfig(path_));
        reload=true;
        return true;
    } catch(const std::exception& error) {
        std::cerr<<"Configuration reload rejected: "<<error.what()<<"\n";
        return false;
    }
}
