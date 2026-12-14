#pragma once

#include <mutex>
#include <sys/types.h>

class ChildRegistration {
    std::unique_lock<std::mutex> lock_;
public:
    ChildRegistration();
    void track(pid_t pid);
};

void forgetChild(pid_t pid);
void enableSubreaper();
void reapAdoptedChildren();
