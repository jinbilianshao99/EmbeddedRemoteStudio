#include "children.hpp"
#include <sys/prctl.h>
#include <sys/wait.h>
#include <dirent.h>
#include <fstream>
#include <set>
#include <stdexcept>
#include <string>

namespace {
std::mutex mutex;
std::set<pid_t> tracked;
}

ChildRegistration::ChildRegistration() : lock_(mutex) {}
void ChildRegistration::track(pid_t pid) {
    if(pid>0) tracked.insert(pid);
}
void forgetChild(pid_t pid) {
    std::lock_guard<std::mutex> lock(mutex);
    tracked.erase(pid);
}
void enableSubreaper() {
    if(prctl(PR_SET_CHILD_SUBREAPER,1,0,0,0)!=0)
        throw std::runtime_error("Cannot enable Linux child subreaper");
}

void reapAdoptedChildren() {
    std::lock_guard<std::mutex> lock(mutex);
    auto tasks=opendir("/proc/self/task");
    if(!tasks) return;
    while(auto task=readdir(tasks)) {
        if(task->d_name[0]=='.') continue;
        std::ifstream children(std::string("/proc/self/task/")+task->d_name+"/children");
        for(pid_t child; children>>child;) {
            if(child>1 && !tracked.count(child)) waitpid(child,nullptr,WNOHANG);
        }
    }
    closedir(tasks);
}
