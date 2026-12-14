// §9.3.3/F19. Private ordinary-file fixtures only; _exit deliberately
// bypasses a test payload's destructor. Never target a deployed Agent.
#include "stage.hpp"
#include "file_policy.hpp"
#include <sys/wait.h>
#include <sys/stat.h>
#include <cerrno>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {
void expect(bool condition,const char* message) {
    if(!condition) throw std::runtime_error(message);
}

bool exists(const std::string& path) {
    struct stat st{};
    return lstat(path.c_str(),&st)==0;
}

void create(const std::string& path) {
    int fd=open(path.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    expect(fd>=0 && write(fd,"fixture",7)==7 && close(fd)==0,"fixture file");
}

void done(pid_t child) {
    int result=0;
    expect(child>0 && waitpid(child,&result,0)==child && WIFEXITED(result) && WEXITSTATUS(result)==0,
           "synthetic child did not finish");
}

std::string orphan(int directory,const std::string& prefix,std::size_t bytes) {
    int channel[2];
    expect(pipe(channel)==0,"fixture pipe");
    const auto pid=fork();
    expect(pid>=0,"fork");
    if(!pid) {
        close(channel[0]);
        try {
            StagedPayload stage(directory,prefix);
            const std::string body(bytes,'x');
            expect(write(stage.fd(),body.data(),body.size())==static_cast<ssize_t>(bytes),"stage write");
            expect(write(channel[1],stage.name().data(),stage.name().size())>0,"name write");
            _exit(0); // private process only; skip cleanup to model a crash
        } catch(...) { _exit(17); }
    }
    close(channel[1]);
    done(pid);
    char leaf[80];
    const auto length=read(channel[0],leaf,sizeof(leaf));
    close(channel[0]);
    expect(length==static_cast<ssize_t>(prefix.size()+32),"stage name size");
    return std::string(leaf,length);
}
}

int main() try {
    char pattern[]="/tmp/ers-stage-test-XXXXXX";
    expect(mkdtemp(pattern)!=nullptr,"fixture directory");
    const std::string root=pattern, state=root+"/tasks", records=state+".staging", secret(32,'k');
    configureFilePolicy({root},{});
    const int directory=open(root.c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    expect(directory>=0,"fixture parent");
    const auto initial=recoverStaging(state,100,secret);
    expect(!initial.incomplete && !initial.removed && !initial.retained,"fresh start");
    expect(!file_policy::policy().permits(records),"registry exposed");
    const auto future=std::time(nullptr)+86500;

    std::string live;
    {
        StagedPayload stage(directory,".ers-edit-");
        live=root+"/"+stage.name();
        expect(write(stage.fd(),"abc",3)==3,"active payload write");
        const auto child=fork();
        if(!child) {
            try {
                const auto report=recoverStaging(state,0,secret,0,future);
                _exit(report.busy==1 && !report.removed && report.bytes==0?0:21);
            } catch(...) { _exit(22); }
        }
        done(child);
        expect(exists(live+"/payload"),"leased stage removed");
    }
    expect(!exists(live) && !recoverStaging(state,100,secret).retained,"regular cleanup");

    const auto first=orphan(directory,".ers-upload-",11);
    usleep(3000);
    const auto second=orphan(directory,".ers-copy-",5);
    const auto decoy=root+"/.ers-upload-"+std::string(32,'a');
    expect(!mkdir(decoy.c_str(),0700),"lookalike directory");
    create(decoy+"/payload");
    auto report=recoverStaging(state,100,secret);
    expect(report.retained==2 && !report.removed && report.bytes==16 && retainedStagingBytes()==16,
           "fresh orphan accounting");
    report=recoverStaging(state,0,std::string(32,'z'),0,future);
    expect(report.unverified==2 && !report.removed,"credential rotation must not evict");
    configureFilePolicy({root},{root+"/"+first});
    report=recoverStaging(state,100,secret);
    expect(report.unverified==1 && report.bytes==5 && !report.removed,"tightened policy");
    configureFilePolicy({root},{});
    report=recoverStaging(state,20,secret,15);
    expect(report.removed==1 && report.retained==1 && report.bytes==5 &&
           !exists(root+"/"+first) && exists(root+"/"+second+"/payload"),"oldest first combined budget");
    report=recoverStaging(state,100,secret,0,future);
    expect(report.removed==1 && !report.retained && !retainedStagingBytes() &&
           exists(decoy+"/payload"),"expired authenticated orphan only");

    const auto changed=root+"/"+orphan(directory,".ers-backup-",7);
    const auto payload=changed+"/payload";
    expect(chmod(payload.c_str(),0644)==0,"fixture metadata");
    report=recoverStaging(state,0,secret,0,future);
    expect(report.unverified==1 && exists(payload),"changed metadata retained");
    expect(!chmod(payload.c_str(),0600) && !mkdir((changed+"/extra").c_str(),0700),"extra ordinary directory");
    report=recoverStaging(state,0,secret,0,future);
    expect(report.unverified==1 && exists(changed+"/extra") && exists(payload),"unexpected child retained");
    expect(!rmdir((changed+"/extra").c_str()),"fixture directory cleanup");
    expect(!link(payload.c_str(),(root+"/published").c_str()),"fixture published file");
    report=recoverStaging(state,0,secret,0,future);
    expect(report.unverified==1 && exists(payload) && exists(root+"/published"),"published hardlink retained");
    expect(!unlink((root+"/published").c_str()),"fixture published cleanup");

    const auto original=changed+"/original";
    expect(!rename(payload.c_str(),original.c_str()),"preserve original");
    create(payload);
    expect(!rename(original.c_str(),(root+"/parked").c_str()),"park original");
    report=recoverStaging(state,0,secret,0,future);
    expect(report.unverified==1 && exists(payload),"different inode retained");
    expect(!unlink(payload.c_str()) && !rename((root+"/parked").c_str(),payload.c_str()),"restore fixture");

    for(int i=0;i<129;++i) create(records+"/note-"+std::to_string(i));
    report=recoverStaging(state,40,secret,0,future);
    expect(report.incomplete && !report.removed && exists(payload) && retainedStagingBytes()==40,
           "bounded scan must not evict partial inventory or grant unverified headroom");
    for(int i=0;i<129;++i)
        expect(!unlink((records+"/note-"+std::to_string(i)).c_str()),"unrelated private note preserved");
    report=recoverStaging(state,0,secret,0,future);
    expect(!report.incomplete && report.removed==1 && !exists(changed),"valid residue can be reclaimed");
    expect(!unlink((decoy+"/payload").c_str()) && !rmdir(decoy.c_str()),"unregistered file survived");
    close(directory);
    expect(!rmdir(records.c_str()) && !rmdir(root.c_str()),"no synthetic leftovers");
    std::cout<<"Stage recovery: TTL, leases, ownership, bounded inventory and shared budget passed\n";
    return 0;
} catch(const std::exception& error) {
    std::cerr<<error.what()<<'\n';
    return 1;
}
