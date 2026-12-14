#pragma once
#include "transport.hpp"
#include "lifecycle.hpp"
#include "protocol.hpp"
#include "mux.hpp"
#include "directory.hpp"
#include "confirmation.hpp"
#include "editor_stream.hpp"
#include "services.hpp"
#include "resources.hpp"
#include "terminal.hpp"
#include "system_log.hpp"
#include "audit.hpp"
#include <chrono>
#include <functional>
#include <string>

class Supervisor;
class CommandTasks;
class NetworkTransactions;

// Only one worker can own a peer. Partial headers and payloads survive readiness edges.
struct ClientState {
    using Clock=std::chrono::steady_clock;
    const int fd;
    const bool data;
    const std::uint32_t address;
    studio::TlsTransport wire;
    int wake=-1;
    std::uint64_t session=0;
    bool owner=false,reschedule=false,pendingLogin=false,singleChannel=false;
    studio::Header loginHeader;
    Clock::time_point loginDeadline{};
    std::string networkTransaction;
    DirectoryReader directory;
    Confirmation confirmation,editorConfirmation;
    std::unique_ptr<EditorInput> editorInput;
    SystemMonitor monitor,samples;
    Clock::time_point sampleDue{},lastRequest=Clock::now();
    unsigned sampleInterval=0;
    std::unique_ptr<ResourceLease> monitorStream;
    std::unique_ptr<SystemLog> logStream;
    bool followLog=false;
    std::unique_ptr<studio::SendWindow> monitorWindow,logWindow;
    std::string pendingLog;
    std::unique_ptr<ResourceLease> programStream;
    std::unique_ptr<studio::SendWindow> programWindow;
    std::string profile,logEpoch;
    bool stderrLog=false;
    std::uint64_t logCursor=0;
    Clock::time_point programDue{};
    bool programReady() const { return programWindow && programWindow->available(studio::chunkSize); }
    void subscribeProgram(Supervisor&,Resources&,json_object*,json_object*);
    void pushProgram(Supervisor&);
    enum : std::uint32_t { taskStreamId=0x7ffffffeu };
    std::unique_ptr<ResourceLease> taskStream;
    std::unique_ptr<studio::SendWindow> taskWindow;
    std::uint64_t taskCursor=0;
    Clock::time_point taskDue{};
    bool tasksReady() const { return taskWindow && taskWindow->available(1024); }
    void subscribeTasks(CommandTasks&,Resources&,json_object*,json_object*);
    void pushTasks(CommandTasks&,Supervisor&,NetworkTransactions&);
    struct TerminalLink {
        ResourceLease lease;
        std::string id;
        studio::SendWindow output{studio::chunkSize};
        std::uint64_t cursor=0;
        std::uint32_t inputSeq=0;
        std::size_t inputCredit=8192;
        explicit TerminalLink(Resources& resources):lease(resources,ResourceKind::Stream) {
            if(!lease) throw ResourceLimitExceeded("Stream limit reached");
        }
    };
    std::map<std::uint32_t,std::unique_ptr<TerminalLink>> terminalLinks;
    std::shared_ptr<TerminalWake> terminalWake;
    std::uint32_t nextTerminal=8;
    static bool terminalSupported(const Resources& resources) {
        return resources.limits().connSendQueueBytes>=studio::chunkSize &&
               resources.limits().connRecvQueueBytes>=8192;
    }
    json_object* openTerminal(Terminals&,Resources&,json_object*,bool,int,int);
    void forgetTerminal(const std::string&);
    void receiveKeys(Terminals&,const studio::Header&,const std::string&);
    void pushTerminals(Terminals&);
    std::uint32_t retryStream=0;
    std::vector<std::uint32_t> retries;
    void streamControl(const std::string&,json_object*,json_object*,Resources&,const LogPaths&,bool,Terminals&);
    void retryChunks();
    bool logReady() const { return logStream && (!logWindow || logWindow->available(studio::chunkSize)); }
    bool monitorReady() const { return sampleInterval && (!monitorWindow || monitorWindow->available(studio::chunkSize)); }
    std::unique_ptr<AuditExport> auditExport;
    std::uint32_t sampleSequence=0;

    ClientState(int socket,bool channel,std::uint32_t peer,SSL_CTX* context)
        :fd(socket),data(channel),address(peer),wire(socket,context) {}
    ~ClientState();
    Clock::time_point due() const;
    bool frame(studio::Header& header,std::string& payload,std::size_t limit);
private:
    std::array<std::uint8_t,studio::headerSize> header_{};
    std::size_t headerUsed_=0,bodyUsed_=0;
    std::string body_;
    bool fill(void* buffer,std::size_t size,std::size_t& used);
};

void serveClients(int control,int data,int discovery,SSL_CTX* context,unsigned maximum,unsigned workers,Lifecycle& lifecycle,
                  const std::function<void()>& discover,const std::function<void()>& maintain,
                  const std::function<bool(ClientState&)>& service);
