// A disposable WAL ONLY: no sockets, adapters, NICs, helpers or live targets.
// Invoked once per scenario by recovery_faults.py in a new private directory.
#include "txn.hpp"
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <limits.h>
#include <memory>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>

namespace {
using Row=std::unique_ptr<json_object,decltype(&json_object_put)>;
void check(bool condition,const char* reason) {
    if(!condition) throw std::runtime_error(reason);
}
void phase(json_object* row,const char* name) {
    json_object_object_add(row,"state",json_object_new_string(name));
}
void verify(json_object* row,const char* state) {
    const auto value=row?json_object_object_get(row,"state"):nullptr;
    check(json_object_is_type(value,json_type_string) && !std::strcmp(json_object_get_string(value),state),
          "Unexpected recovered WAL phase");
}

void run(char mode) {
    char cwd[PATH_MAX];
    struct stat info{};
    const auto root=std::getenv("STUDIO_TEST_FILE_FAULT_ROOT");
    check(root && getcwd(cwd,sizeof(cwd)) && !std::strcmp(cwd,root) &&
          std::strrchr(cwd,'/') && !std::strcmp(std::strrchr(cwd,'/'),"/file-faults") &&
          !lstat(cwd,&info) && S_ISDIR(info.st_mode) && info.st_uid==geteuid() && !(info.st_mode&077),
          "Expected a private disposable fixture");
    for(const char* path:{"journal","journal.d","journal.preparing","inject"})
        check(lstat(path,&info)!=0 && errno==ENOENT,"Fixture not fresh");
    TransactionStore store("journal");
    Row row(json_object_new_object(),json_object_put);
    json_object_object_add(row.get(),"id",json_object_new_string("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
    json_object_object_add(row.get(),"backend",json_object_new_string("file-only"));
    phase(row.get(),"INTENT");
    if(mode>'2') {
        store.start(row.get());
        phase(row.get(),"AWAIT_CONFIRM");
        store.transition(row.get());
    }
    const int marker=open("inject",O_CREAT|O_EXCL|O_WRONLY|O_NOFOLLOW|O_CLOEXEC,0600);
    check(marker>=0 && write(marker,&mode,1)==1 && close(marker)==0,"Cannot arm one-shot fixture");
    unsigned callbacks=0;
    bool failed=false;
    try {
        if(mode<='2') store.start(row.get());
        else if(mode=='3' || mode=='6') store.rollback(row.get(),[&]{++callbacks;});
        else {
            phase(row.get(),"COMMITTED");
            store.transition(row.get());
        }
    } catch(const std::runtime_error&) { failed=true; }
    check(failed && access("inject",F_OK)!=0 && errno==ENOENT,"Expected exactly one consumed fault");
    TransactionStore restarted("journal");
    restarted.reconcilePreparation();
    restarted.recoverIndex();
    Row current(restarted.current(),json_object_put);
    if(mode<='2') {
        check(!current && access("journal.preparing",F_OK)!=0,"Failed intent armed a transaction");
        restarted.start(row.get());
        Row retried(restarted.current(),json_object_put);
        verify(retried.get(),"INTENT");
    } else if(mode=='3' || mode=='6') {
        verify(current.get(),mode=='3'?"ROLLBACK_INTENT":"ROLLBACK_STARTED");
        check(callbacks==(mode=='3'?0u:1u),"Incorrect callback order");
        const auto prior=callbacks;
        restarted.rollback(current.get(),[&] {
            Row intent(restarted.current(),json_object_put);
            verify(intent.get(),"ROLLBACK_STARTED");
            check(json_object_get_uint64(json_object_object_get(intent.get(),"rollback_attempts"))==prior+1,
                  "Lost durable rollback attempt");
            ++callbacks;
        });
        Row complete(restarted.current(),json_object_put);
        verify(complete.get(),"ROLLED_BACK");
        check(callbacks==prior+1,"Incorrect callback count after recovery");
    } else if(mode=='4') {
        verify(current.get(),"AWAIT_CONFIRM");
        phase(current.get(),"COMMITTED");
        restarted.transition(current.get());
        Row complete(restarted.current(),json_object_put);
        verify(complete.get(),"COMMITTED");
    } else {
        // committed.json is durable; an index-only error cannot re-arm rollback.
        verify(current.get(),"COMMITTED");
    }
}
}

int main(int argc,char** argv) {
    try {
        check(argc==2 && std::strlen(argv[1])==1 && argv[1][0]>='1' && argv[1][0]<='6',
              "Expected a known private WAL test case");
        run(argv[1][0]);
    } catch(const std::exception& error) {
        std::cerr<<error.what()<<'\n';
        return 1;
    }
    return 0;
}
