#pragma once
#include <string>

struct AgentConfig;

class Lifecycle {
    int signals_=-1,local_=-1;
    const char* path_;
    void installSignals();
    bool signalRequested();
public:
    explicit Lifecycle(const char* config);
    ~Lifecycle();
    Lifecycle(const Lifecycle&)=delete;
    Lifecycle& operator=(const Lifecycle&)=delete;
    int signals() const { return signals_; }
    int local() const { return local_; }
    void validateStartup(const AgentConfig& config) const;
    bool requested(int fd);
    bool reload=false;
    static int command(const char* config,const std::string& operation);
    static void restoreSignals();
};
