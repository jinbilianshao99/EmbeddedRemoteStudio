#include "diagnostics.hpp"

#include <netinet/in.h>
#include <netinet/ip_icmp.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <linux/neighbour.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netdb.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

const std::size_t maxCommandOutput=64*1024;
const std::size_t maxHostLength=255;
const std::size_t maxProcFile=1024*1024;
const unsigned maxPingCount=20;
const unsigned maxPingTimeout=10;
const unsigned maxTraceHops=30;
const unsigned maxTraceTimeout=10;
const unsigned maxSocketRows=2000;
const unsigned maxNeighbourRows=512;
const unsigned maxDnsAddresses=32;
const unsigned defaultDnsTimeout=5;

// 参数非法 → available:true + error（调用方转 1001）；能力缺失 → available:false + reason。
struct InvalidParams : std::runtime_error {
    explicit InvalidParams(const std::string& message) : std::runtime_error(message) {}
};
struct Unavailable : std::runtime_error {
    explicit Unavailable(const std::string& message) : std::runtime_error(message) {}
};

void addString(json_object* object,const char* key,const std::string& value) {
    json_object_object_add(object,key,json_object_new_string_len(value.data(),static_cast<int>(value.size())));
}

// 与 agent/debug.cpp readKernelLog 一致：不可打印字节替换为 '?'。
std::string sanitize(const std::string& raw) {
    std::string clean;
    clean.reserve(raw.size());
    for(std::size_t i=0;i<raw.size();++i) {
        const unsigned char ch=static_cast<unsigned char>(raw[i]);
        clean+=ch=='\n' || ch=='\t' || (ch>=32 && ch<=126)?static_cast<char>(ch):'?';
    }
    return clean;
}

std::string firstLine(const std::string& text) {
    const auto end=text.find('\n');
    std::string line=sanitize(text.substr(0,end==std::string::npos?text.size():end));
    while(!line.empty() && (line.back()==' ' || line.back()=='\r')) line.erase(line.size()-1);
    if(line.size()>240) line.resize(240);
    return line;
}

std::string trim(const std::string& text) {
    std::size_t begin=0,end=text.size();
    while(begin<end && (text[begin]==' ' || text[begin]=='\t' || text[begin]=='\r')) ++begin;
    while(end>begin && (text[end-1]==' ' || text[end-1]=='\t' || text[end-1]=='\r')) --end;
    return text.substr(begin,end-begin);
}

void validateHost(const std::string& host,const char* name) {
    if(host.empty()) throw InvalidParams(std::string(name)+" must not be empty");
    if(host.size()>maxHostLength) throw InvalidParams(std::string(name)+" is longer than 255 bytes");
    // 以 '-' 开头的值会被 ping/traceroute 当成选项（参数注入）。
    if(host[0]=='-') throw InvalidParams(std::string(name)+" must not start with '-'");
    for(std::size_t i=0;i<host.size();++i) {
        const unsigned char ch=static_cast<unsigned char>(host[i]);
        const bool allowed=(ch>='0' && ch<='9') || (ch>='a' && ch<='z') || (ch>='A' && ch<='Z') ||
            ch=='.' || ch=='-' || ch=='_' || ch==':' || ch=='%';
        if(!allowed) throw InvalidParams(std::string(name)+" contains an invalid character");
    }
}

std::string stringParam(json_object* params,const char* key) {
    json_object* value=params?json_object_object_get(params,key):nullptr;
    if(!value || json_object_is_type(value,json_type_null)) return {};
    if(!json_object_is_type(value,json_type_string))
        throw InvalidParams(std::string("Parameter '")+key+"' must be a string");
    return std::string(json_object_get_string(value),static_cast<std::size_t>(json_object_get_string_len(value)));
}

unsigned numberParam(json_object* params,const char* key,unsigned fallback,unsigned minimum,unsigned maximum) {
    json_object* value=params?json_object_object_get(params,key):nullptr;
    if(!value || json_object_is_type(value,json_type_null)) return fallback;
    if(!json_object_is_type(value,json_type_int))
        throw InvalidParams(std::string("Parameter '")+key+"' must be an integer");
    const long long number=json_object_get_int64(value);
    if(number<static_cast<long long>(minimum) || number>static_cast<long long>(maximum))
        throw InvalidParams(std::string("Parameter '")+key+"' must be "+std::to_string(minimum)+
                            " to "+std::to_string(maximum));
    return static_cast<unsigned>(number);
}

std::string resolveExecutable(const std::string& name) {
    if(name.empty() || name.find('/')!=std::string::npos) return {};
    const char* path=std::getenv("PATH");
    if(!path) return {};
    const std::string list=path;
    std::size_t start=0;
    for(;;) {
        const std::size_t end=list.find(':',start);
        std::string directory=list.substr(start,end==std::string::npos?std::string::npos:end-start);
        if(directory.empty()) directory=".";
        const std::string candidate=directory+"/"+name;
        struct stat info {};
        if(stat(candidate.c_str(),&info)==0 && S_ISREG(info.st_mode) && access(candidate.c_str(),X_OK)==0)
            return candidate;
        if(end==std::string::npos) break;
        start=end+1;
    }
    return {};
}

struct CommandResult {
    bool exited=false;
    bool timedOut=false;
    bool truncated=false;
    int status=0;
    std::string output;
};

int exitCode(const CommandResult& result) {
    if(WIFEXITED(result.status)) return WEXITSTATUS(result.status);
    if(WIFSIGNALED(result.status)) return 128+WTERMSIG(result.status);
    return -1;
}

// 只走 fork+execve：参数逐个进 argv，子进程独占进程组，超时杀整组。
CommandResult runCommand(const std::vector<std::string>& arguments,unsigned timeoutSeconds) {
    if(arguments.empty()) throw std::runtime_error("Empty diagnostic command");
    int pipes[2];
    if(pipe2(pipes,O_CLOEXEC)!=0) throw std::runtime_error("Cannot create diagnostic pipe");
    std::vector<char*> argv;
    for(std::size_t i=0;i<arguments.size();++i) argv.push_back(const_cast<char*>(arguments[i].c_str()));
    argv.push_back(nullptr);
    // 解析依赖英文关键词，必须锁定 LC_ALL=C；PATH 保留，工具自身可能需要找辅助程序。
    std::vector<std::string> environment;
    environment.push_back("LC_ALL=C");
    const char* inheritedPath=std::getenv("PATH");
    environment.push_back(std::string("PATH=")+(inheritedPath?inheritedPath:"/bin:/usr/bin:/sbin:/usr/sbin"));
    std::vector<char*> envp;
    for(std::size_t i=0;i<environment.size();++i) envp.push_back(const_cast<char*>(environment[i].c_str()));
    envp.push_back(nullptr);
    const pid_t pid=fork();
    if(pid<0) {
        close(pipes[0]);
        close(pipes[1]);
        throw std::runtime_error("Cannot fork diagnostic command");
    }
    if(pid==0) {
        setpgid(0,0);
        const int null=open("/dev/null",O_RDONLY);
        if(null>=0) {
            dup2(null,STDIN_FILENO);
            close(null);
        }
        dup2(pipes[1],STDOUT_FILENO);
        dup2(pipes[1],STDERR_FILENO);
        close(pipes[0]);
        close(pipes[1]);
        execve(argv[0],argv.data(),envp.data());
        _exit(127);
    }
    close(pipes[1]);
    const int flags=fcntl(pipes[0],F_GETFL,0);
    if(flags>=0) fcntl(pipes[0],F_SETFL,flags|O_NONBLOCK);

    CommandResult result;
    auto append=[&](const char* data,std::size_t size) {
        if(result.output.size()>=maxCommandOutput) {
            result.truncated=true;
            return;
        }
        const std::size_t keep=std::min(size,maxCommandOutput-result.output.size());
        result.output.append(data,keep);
        if(keep<size) result.truncated=true;
    };
    // 返回 true 表示读到 EOF。
    auto drain=[&]{
        char buffer[8192];
        for(;;) {
            const ssize_t got=read(pipes[0],buffer,sizeof(buffer));
            if(got>0) {
                append(buffer,static_cast<std::size_t>(got));
                continue;
            }
            if(got<0 && errno==EINTR) continue;
            if(got<0 && (errno==EAGAIN || errno==EWOULDBLOCK)) return false;
            return true;
        }
    };
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(timeoutSeconds);
    bool eof=false;
    for(;;) {
        if(!eof) eof=drain();
        int status=0;
        const pid_t done=waitpid(pid,&status,WNOHANG);
        if(done==pid) {
            result.exited=true;
            result.status=status;
            drain();
            break;
        }
        if(done<0 && errno!=EINTR) break;
        if(std::chrono::steady_clock::now()>=deadline) {
            result.timedOut=true;
            kill(-pid,SIGKILL);
            int killed=0;
            while(waitpid(pid,&killed,0)<0 && errno==EINTR) {}
            result.exited=true;
            result.status=killed;
            break;
        }
        // 管道已 EOF 但子进程尚未回收：继续短等，避免留下僵尸。
        if(eof) {
            usleep(10000);
            continue;
        }
        pollfd waiting{pipes[0],POLLIN,0};
        poll(&waiting,1,50);
    }
    close(pipes[0]);
    return result;
}

const char* tcpStateName(int state) {
    switch(state) {
    case TCP_ESTABLISHED: return "ESTABLISHED";
    case TCP_SYN_SENT: return "SYN_SENT";
    case TCP_SYN_RECV: return "SYN_RECV";
    case TCP_FIN_WAIT1: return "FIN_WAIT1";
    case TCP_FIN_WAIT2: return "FIN_WAIT2";
    case TCP_TIME_WAIT: return "TIME_WAIT";
    case TCP_CLOSE: return "CLOSE";
    case TCP_CLOSE_WAIT: return "CLOSE_WAIT";
    case TCP_LAST_ACK: return "LAST_ACK";
    case TCP_LISTEN: return "LISTEN";
    case TCP_CLOSING: return "CLOSING";
#ifdef TCP_NEW_SYN_RECV
    case TCP_NEW_SYN_RECV: return "NEW_SYN_RECV";
#endif
    default: return "UNKNOWN";
    }
}

std::string decodeIpv4(const std::string& hex) {
    if(hex.size()!=8) return {};
    char* end=nullptr;
    const unsigned long value=std::strtoul(hex.c_str(),&end,16);
    if(!end || end!=hex.c_str()+hex.size()) return {};
    in_addr address {};
    address.s_addr=static_cast<in_addr_t>(value);
    char text[INET_ADDRSTRLEN] {};
    if(!inet_ntop(AF_INET,&address,text,sizeof(text))) return {};
    return text;
}

// /proc/net/tcp6 每 4 字节按主机序打印，需逐组小端还原。
std::string decodeIpv6(const std::string& hex) {
    if(hex.size()!=32) return {};
    unsigned char bytes[16] {};
    for(unsigned group=0;group<4;++group) {
        const std::string part=hex.substr(group*8,8);
        char* end=nullptr;
        const unsigned long value=std::strtoul(part.c_str(),&end,16);
        if(!end || end!=part.c_str()+part.size()) return {};
        for(unsigned byte=0;byte<4;++byte)
            bytes[group*4+byte]=static_cast<unsigned char>((value>>(8*byte))&0xff);
    }
    in6_addr address {};
    std::memcpy(&address,bytes,sizeof(bytes));
    char text[INET6_ADDRSTRLEN] {};
    if(!inet_ntop(AF_INET6,&address,text,sizeof(text))) return {};
    return text;
}

bool readLimited(const std::string& path,std::string& content) {
    const int fd=open(path.c_str(),O_RDONLY|O_CLOEXEC);
    if(fd<0) return false;
    content.clear();
    char buffer[8192];
    for(;;) {
        const ssize_t got=read(fd,buffer,sizeof(buffer));
        if(got>0) {
            const std::size_t keep=std::min(static_cast<std::size_t>(got),maxProcFile-content.size());
            content.append(buffer,keep);
            if(content.size()>=maxProcFile) break;
            continue;
        }
        if(got<0 && errno==EINTR) continue;
        break;
    }
    close(fd);
    return true;
}

// ---------------------------------------------------------------- PING

struct PingStats {
    bool parsed=false;
    int sent=0;
    int received=0;
    bool hasLoss=false;
    double loss=0;
    bool hasRtt=false;
    double minimum=0, average=0, maximum=0;
};

// 反查 "<digits> packet loss" 里的数字：iputils/busybox 格式有差异，只依赖关键词。
bool lossFromLine(const std::string& line,double& loss) {
    const std::size_t marker=line.find("packet loss");
    if(marker==std::string::npos) return false;
    std::size_t end=marker;
    while(end>0 && line[end-1]==' ') --end;
    std::size_t begin=end;
    while(begin>0 && line[begin-1]>='0' && line[begin-1]<='9') --begin;
    if(begin==end) return false;
    loss=std::strtod(line.substr(begin,end-begin).c_str(),nullptr);
    return true;
}

PingStats parsePing(const std::string& output) {
    PingStats stats;
    std::istringstream stream(output);
    std::string line;
    while(std::getline(stream,line)) {
        const std::string text=trim(line);
        if(text.find("packets transmitted")!=std::string::npos) {
            int sent=0,received=0;
            if(std::sscanf(text.c_str(),"%d packets transmitted, %d received",&sent,&received)==2 ||
               std::sscanf(text.c_str(),"%d packets transmitted, %d packets received",&sent,&received)==2) {
                stats.sent=sent;
                stats.received=received;
                stats.parsed=true;
            }
        }
        double loss=0;
        if(lossFromLine(text,loss)) {
            stats.hasLoss=true;
            stats.loss=loss;
        }
        const std::size_t marker=text.find("min/avg/max");
        if(marker!=std::string::npos && !stats.hasRtt) {
            const std::size_t equals=text.find('=',marker);
            if(equals!=std::string::npos) {
                double minimum=0,average=0,maximum=0;
                if(std::sscanf(text.c_str()+equals+1,"%lf/%lf/%lf",&minimum,&average,&maximum)==3) {
                    stats.hasRtt=true;
                    stats.minimum=minimum;
                    stats.average=average;
                    stats.maximum=maximum;
                }
            }
        }
    }
    return stats;
}

json_object* pingData(const std::string& host,const PingStats& stats) {
    auto data=json_object_new_object();
    addString(data,"host",host);
    json_object_object_add(data,"sent",json_object_new_int(stats.sent));
    json_object_object_add(data,"received",json_object_new_int(stats.received));
    const double loss=stats.hasLoss?stats.loss:(stats.sent>0?
        100.0*static_cast<double>(stats.sent-stats.received)/static_cast<double>(stats.sent):0.0);
    json_object_object_add(data,"loss_pct",json_object_new_double(loss));
    auto rtt=json_object_new_array();
    json_object_object_add(data,"rtt_ms",rtt);
    json_object_array_add(rtt,json_object_new_double(stats.minimum));
    json_object_array_add(rtt,json_object_new_double(stats.average));
    json_object_array_add(rtt,json_object_new_double(stats.maximum));
    return data;
}

unsigned short icmpChecksum(const void* data,std::size_t length) {
    const unsigned short* words=static_cast<const unsigned short*>(data);
    unsigned long sum=0;
    while(length>1) {
        sum+=*words++;
        length-=2;
    }
    if(length) sum+=*reinterpret_cast<const unsigned char*>(words);
    while(sum>>16) sum=(sum&0xffff)+(sum>>16);
    return static_cast<unsigned short>(~sum);
}

// 无 ping 可执行文件时的回退：ICMP raw socket，需 root。
json_object* pingRawSocket(const std::string& host,unsigned count,unsigned timeoutSeconds) {
    addrinfo hints {};
    hints.ai_family=AF_INET;
    hints.ai_socktype=SOCK_DGRAM;
    addrinfo* head=nullptr;
    const int resolved=getaddrinfo(host.c_str(),nullptr,&hints,&head);
    if(resolved!=0 || !head)
        throw Unavailable("Cannot resolve "+host+" for the ICMP probe: "+(resolved?gai_strerror(resolved):"no address"));
    sockaddr_in target {};
    std::memcpy(&target,head->ai_addr,sizeof(target));
    freeaddrinfo(head);

    const int fd=socket(AF_INET,SOCK_RAW|SOCK_CLOEXEC,IPPROTO_ICMP);
    if(fd<0)
        throw Unavailable(std::string("No ping executable and the ICMP raw socket is unavailable: ")+std::strerror(errno));
    const unsigned identifier=static_cast<unsigned>(getpid())&0xffff;
    unsigned sent=0,received=0;
    std::vector<double> samples;
    const auto start=std::chrono::steady_clock::now();
    const auto overallDeadline=start+std::chrono::seconds(std::min<unsigned>(count*timeoutSeconds,30));
    for(unsigned sequence=1;sequence<=count;++sequence) {
        if(std::chrono::steady_clock::now()>=overallDeadline) break;
        unsigned char packet[64] {};
        icmphdr* header=reinterpret_cast<icmphdr*>(packet);
        header->type=ICMP_ECHO;
        header->code=0;
        header->un.echo.id=htons(static_cast<unsigned short>(identifier));
        header->un.echo.sequence=htons(static_cast<unsigned short>(sequence));
        std::memset(packet+sizeof(icmphdr),'e',sizeof(packet)-sizeof(icmphdr));
        header->checksum=0;
        header->checksum=icmpChecksum(packet,sizeof(packet));
        const auto issued=std::chrono::steady_clock::now();
        if(sendto(fd,packet,sizeof(packet),0,reinterpret_cast<sockaddr*>(&target),sizeof(target))<0) continue;
        ++sent;
        const auto deadline=issued+std::chrono::seconds(timeoutSeconds);
        for(;;) {
            const auto now=std::chrono::steady_clock::now();
            if(now>=deadline) break;
            const long long remaining=
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline-now).count();
            pollfd waiting{fd,POLLIN,0};
            const int ready=poll(&waiting,1,static_cast<int>(std::max<long long>(remaining,1)));
            if(ready<=0) continue;
            sockaddr_in from {};
            socklen_t fromLength=sizeof(from);
            unsigned char reply[512];
            const ssize_t got=recvfrom(fd,reply,sizeof(reply),0,reinterpret_cast<sockaddr*>(&from),&fromLength);
            if(got<=0) continue;
            if(from.sin_addr.s_addr!=target.sin_addr.s_addr) continue;
            const std::size_t offset=static_cast<std::size_t>(reply[0]&0x0f)*4;
            if(static_cast<std::size_t>(got)<offset+sizeof(icmphdr)) continue;
            const icmphdr* answer=reinterpret_cast<const icmphdr*>(reply+offset);
            if(answer->type!=ICMP_ECHOREPLY || ntohs(answer->un.echo.id)!=identifier ||
               ntohs(answer->un.echo.sequence)!=sequence) continue;
            samples.push_back(std::chrono::duration<double,std::milli>(
                std::chrono::steady_clock::now()-issued).count());
            ++received;
            break;
        }
    }
    close(fd);
    PingStats stats;
    stats.parsed=sent>0;
    stats.sent=static_cast<int>(sent);
    stats.received=static_cast<int>(received);
    if(!samples.empty()) {
        stats.hasRtt=true;
        stats.minimum=*std::min_element(samples.begin(),samples.end());
        stats.maximum=*std::max_element(samples.begin(),samples.end());
        double total=0;
        for(std::size_t i=0;i<samples.size();++i) total+=samples[i];
        stats.average=total/static_cast<double>(samples.size());
    }
    return pingData(host,stats);
}

json_object* pingOperation(json_object* params) {
    const std::string host=stringParam(params,"host");
    validateHost(host,"Parameter 'host'");
    const unsigned count=numberParam(params,"count",4,1,maxPingCount);
    const unsigned timeout=numberParam(params,"timeout_s",2,1,maxPingTimeout);
    const std::string path=resolveExecutable("ping");
    if(path.empty()) return pingRawSocket(host,count,timeout);
    std::vector<std::string> arguments;
    arguments.push_back(path);
    arguments.push_back("-n");
    arguments.push_back("-c");
    arguments.push_back(std::to_string(count));
    arguments.push_back("-W");
    arguments.push_back(std::to_string(timeout));
    arguments.push_back(host);
    const CommandResult result=runCommand(arguments,count*timeout+5);
    const std::string output=sanitize(result.output);
    if(result.timedOut)
        throw std::runtime_error("ping did not finish within "+std::to_string(count*timeout+5)+"s");
    if(exitCode(result)>=2) {
        const std::string reason=firstLine(output);
        throw std::runtime_error(reason.empty()?"ping failed with exit code "+std::to_string(exitCode(result)):reason);
    }
    const PingStats stats=parsePing(output);
    if(!stats.parsed) {
        const std::string reason=firstLine(output);
        throw std::runtime_error(reason.empty()?"Cannot parse ping output":reason);
    }
    return pingData(host,stats);
}

// ----------------------------------------------------------- TRACEROUTE

bool isNumericToken(const std::string& token) {
    if(token.empty()) return false;
    bool digit=false;
    for(std::size_t i=0;i<token.size();++i) {
        const char ch=token[i];
        if(ch>='0' && ch<='9') { digit=true; continue; }
        if(ch=='.') continue;
        return false;
    }
    return digit;
}

bool addressToken(const std::string& token,std::string& address) {
    if(token.empty()) return false;
    bool digits=false;
    for(std::size_t i=0;i<token.size();++i) {
        const char ch=token[i];
        if(ch>='0' && ch<='9') { digits=true; continue; }
        if(ch=='.' || ch==':' || ch=='%' || ch=='/') continue;
        if((ch>='a' && ch<='f') || (ch>='A' && ch<='F')) continue;
        return false;
    }
    if(!digits) return false;
    if(token.find('.')==std::string::npos && token.find(':')==std::string::npos) return false;
    std::string value=token;
    const std::size_t slash=value.find('/');
    if(slash!=std::string::npos) value.resize(slash);
    address=value;
    return true;
}

// tracepath 与 traceroute 的跳行都形如 " 3: host 1.2ms" / " 3  host (1.2.3.4)  1.2 ms"。
void parseHops(const std::string& output,unsigned maxHops,json_object* hops) {
    std::istringstream stream(output);
    std::string line;
    unsigned lastTtl=0;
    while(std::getline(stream,line)) {
        if(line.empty() || line[0]!=' ') continue;
        const std::string text=trim(line);
        if(text.empty() || text[0]<'0' || text[0]>'9') continue;
        std::size_t cursor=0;
        unsigned ttl=0;
        while(cursor<text.size() && text[cursor]>='0' && text[cursor]<='9') {
            ttl=ttl*10+static_cast<unsigned>(text[cursor]-'0');
            ++cursor;
            if(ttl>1000) break;
        }
        if(!ttl || ttl>maxHops) continue;
        if(cursor>=text.size()) continue;
        const char separator=text[cursor];
        if(separator!=':' && separator!='?' && separator!=' ') continue;
        if(ttl<=lastTtl) continue;
        ++cursor;
        std::string address;
        double rtt=0;
        bool hasRtt=false;
        double pending=0;
        bool hasPending=false;
        while(cursor<text.size()) {
            while(cursor<text.size() && text[cursor]==' ') ++cursor;
            const std::size_t begin=cursor;
            while(cursor<text.size() && text[cursor]!=' ') ++cursor;
            if(begin==cursor) break;
            std::string token=text.substr(begin,cursor-begin);
            if(!token.empty() && token[0]=='(' && token.size()>2) token=token.substr(1,token.size()-2);
            std::string candidate;
            if(address.empty() && addressToken(token,candidate)) {
                address=candidate;
                continue;
            }
            if(hasRtt) continue;
            if(isNumericToken(token)) {
                pending=std::strtod(token.c_str(),nullptr);
                hasPending=true;
                continue;
            }
            if(token=="ms" || token=="s" || token=="us") {
                if(hasPending) {
                    rtt=pending;
                    hasRtt=true;
                }
                continue;
            }
            if(token.size()>2 && token[token.size()-1]=='s' && isNumericToken(token.substr(0,token.size()-2))) {
                rtt=std::strtod(token.c_str(),nullptr);
                hasRtt=true;
            }
        }
        if(address.empty()) continue;
        auto row=json_object_new_object();
        json_object_object_add(row,"ttl",json_object_new_int(static_cast<int>(ttl)));
        addString(row,"addr",address);
        json_object_object_add(row,"rtt_ms",json_object_new_double(hasRtt?rtt:0));
        json_object_array_add(hops,row);
        lastTtl=ttl;
    }
}

json_object* tracerouteOperation(json_object* params) {
    const std::string host=stringParam(params,"host");
    validateHost(host,"Parameter 'host'");
    const unsigned maxHops=numberParam(params,"max_hops",15,1,maxTraceHops);
    const unsigned timeout=numberParam(params,"timeout_s",3,1,maxTraceTimeout);
    std::vector<std::string> arguments;
    const std::string tracepath=resolveExecutable("tracepath");
    if(!tracepath.empty()) {
        arguments.push_back(tracepath);
        arguments.push_back("-n");
        arguments.push_back("-m");
        arguments.push_back(std::to_string(maxHops));
        arguments.push_back(host);
    } else {
        const std::string traceroute=resolveExecutable("traceroute");
        if(traceroute.empty())
            throw Unavailable("Neither tracepath nor traceroute is available on this device");
        arguments.push_back(traceroute);
        arguments.push_back("-n");
        arguments.push_back("-m");
        arguments.push_back(std::to_string(maxHops));
        arguments.push_back("-w");
        arguments.push_back(std::to_string(timeout));
        arguments.push_back("-q");
        arguments.push_back("1");
        arguments.push_back(host);
    }
    const unsigned budget=std::min<unsigned>(maxHops*(timeout+1)+10,180);
    const CommandResult result=runCommand(arguments,budget);
    if(result.timedOut)
        throw std::runtime_error("traceroute did not finish within "+std::to_string(budget)+"s");
    auto data=json_object_new_object();
    addString(data,"host",host);
    auto hops=json_object_new_array();
    json_object_object_add(data,"hops",hops);
    parseHops(sanitize(result.output),maxHops,hops);
    if(!json_object_array_length(hops)) {
        const std::string reason=firstLine(sanitize(result.output));
        throw std::runtime_error(reason.empty()?"No route to "+host+" was discovered":reason);
    }
    return data;
}

// ------------------------------------------------------------ DNS_LOOKUP

// getaddrinfo 无超时参数：放进子进程写管道，父进程按 deadline 收，超时杀子进程。
json_object* dnsLookupOperation(json_object* params) {
    const std::string name=stringParam(params,"name");
    validateHost(name,"Parameter 'name'");
    const std::string familyText=stringParam(params,"family");
    int family=AF_UNSPEC;
    if(!familyText.empty() && familyText!="any") {
        if(familyText=="ipv4") family=AF_INET;
        else if(familyText=="ipv6") family=AF_INET6;
        else throw InvalidParams("Parameter 'family' must be ipv4, ipv6 or any");
    }
    int pipes[2];
    if(pipe2(pipes,O_CLOEXEC)!=0) throw std::runtime_error("Cannot create DNS lookup pipe");
    const pid_t pid=fork();
    if(pid<0) {
        close(pipes[0]);
        close(pipes[1]);
        throw std::runtime_error("Cannot fork DNS lookup");
    }
    if(pid==0) {
        close(pipes[0]);
        addrinfo hints {};
        hints.ai_family=family;
        hints.ai_socktype=SOCK_STREAM;
        addrinfo* head=nullptr;
        const int resolved=getaddrinfo(name.c_str(),nullptr,&hints,&head);
        if(resolved!=0) {
            char text[64];
            const int length=std::snprintf(text,sizeof(text),"E%d\n",resolved);
            if(length>0) {
                ssize_t ignored=write(pipes[1],text,static_cast<std::size_t>(length));
                (void)ignored;
            }
            _exit(0);
        }
        unsigned written=0;
        for(addrinfo* item=head;item && written<maxDnsAddresses;item=item->ai_next) {
            char text[INET6_ADDRSTRLEN+16];
            const void* source=nullptr;
            if(item->ai_family==AF_INET) source=&reinterpret_cast<sockaddr_in*>(item->ai_addr)->sin_addr;
            else if(item->ai_family==AF_INET6) source=&reinterpret_cast<sockaddr_in6*>(item->ai_addr)->sin6_addr;
            else continue;
            char address[INET6_ADDRSTRLEN] {};
            if(!inet_ntop(item->ai_family,source,address,sizeof(address))) continue;
            const int length=std::snprintf(text,sizeof(text),"%s\n",address);
            if(length<=0) continue;
            if(write(pipes[1],text,static_cast<std::size_t>(length))<0) break;
            ++written;
        }
        freeaddrinfo(head);
        _exit(0);
    }
    close(pipes[1]);
    const int flags=fcntl(pipes[0],F_GETFL,0);
    if(flags>=0) fcntl(pipes[0],F_SETFL,flags|O_NONBLOCK);
    std::string output;
    bool timedOut=false;
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(defaultDnsTimeout);
    for(;;) {
        char buffer[1024];
        const ssize_t got=read(pipes[0],buffer,sizeof(buffer));
        if(got>0) {
            const std::size_t keep=std::min(static_cast<std::size_t>(got),std::size_t(8192)-output.size());
            output.append(buffer,keep);
            continue;
        }
        if(got<0 && errno==EINTR) continue;
        if(got==0) break;
        if(std::chrono::steady_clock::now()>=deadline) {
            timedOut=true;
            kill(pid,SIGKILL);
            break;
        }
        pollfd waiting{pipes[0],POLLIN,0};
        poll(&waiting,1,50);
    }
    close(pipes[0]);
    int status=0;
    while(waitpid(pid,&status,0)<0 && errno==EINTR) {}
    if(timedOut)
        throw std::runtime_error("DNS lookup for "+name+" timed out after "+
                                 std::to_string(defaultDnsTimeout)+"s");
    auto data=json_object_new_object();
    addString(data,"name",name);
    auto addresses=json_object_new_array();
    json_object_object_add(data,"addresses",addresses);
    std::istringstream stream(sanitize(output));
    std::string line;
    std::vector<std::string> seen;
    std::string failure;
    while(std::getline(stream,line)) {
        const std::string text=trim(line);
        if(text.empty()) continue;
        if(text[0]=='E') {
            failure=text.substr(1);
            continue;
        }
        if(std::find(seen.begin(),seen.end(),text)!=seen.end()) continue;
        seen.push_back(text);
        json_object_array_add(addresses,json_object_new_string(text.c_str()));
    }
    if(!failure.empty())
        throw std::runtime_error("Cannot resolve "+name+": "+gai_strerror(std::atoi(failure.c_str())));
    if(seen.empty()) throw std::runtime_error("Cannot resolve "+name+": no address returned");
    return data;
}

// ------------------------------------------------------------ NEIGHBORS

int openNetlink() {
    const int fd=socket(AF_NETLINK,SOCK_RAW|SOCK_CLOEXEC,NETLINK_ROUTE);
    if(fd<0) return -1;
    timeval timeout{2,0};
    if(setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))!=0) {
        close(fd);
        return -1;
    }
    return fd;
}

bool sendNetlink(int fd,nlmsghdr* header) {
    sockaddr_nl kernel {};
    kernel.nl_family=AF_NETLINK;
    return sendto(fd,header,header->nlmsg_len,0,reinterpret_cast<sockaddr*>(&kernel),sizeof(kernel))>=0;
}

const char* neighbourState(unsigned state) {
    if(state&NUD_PERMANENT) return "permanent";
    if(state&NUD_NOARP) return "noarp";
    if(state&NUD_REACHABLE) return "reachable";
    if(state&NUD_STALE) return "stale";
    if(state&NUD_DELAY) return "delay";
    if(state&NUD_PROBE) return "probe";
    if(state&NUD_FAILED) return "failed";
    if(state&NUD_INCOMPLETE) return "incomplete";
    return "unknown";
}

json_object* neighboursOperation(json_object* params) {
    const std::string iface=stringParam(params,"iface");
    unsigned index=0;
    if(!iface.empty()) {
        if(iface.size()>IFNAMSIZ-1) throw InvalidParams("Parameter 'iface' is too long");
        index=if_nametoindex(iface.c_str());
        if(!index) throw InvalidParams("Unknown interface: "+iface);
    }
    const int fd=openNetlink();
    if(fd<0) throw Unavailable("Netlink neighbour dump is unavailable on this device");
    struct {
        nlmsghdr header;
        ndmsg message;
    } request {};
    request.header.nlmsg_len=NLMSG_LENGTH(sizeof(ndmsg));
    request.header.nlmsg_type=RTM_GETNEIGH;
    request.header.nlmsg_flags=NLM_F_REQUEST|NLM_F_DUMP;
    request.header.nlmsg_seq=1;
    request.message.ndm_family=AF_UNSPEC;
    if(!sendNetlink(fd,&request.header)) {
        close(fd);
        throw Unavailable("Cannot send the netlink neighbour request");
    }
    auto data=json_object_new_object();
    auto entries=json_object_new_array();
    json_object_object_add(data,"entries",entries);
    bool truncated=false;
    alignas(nlmsghdr) char buffer[32768];
    bool done=false;
    for(unsigned batch=0;batch<128 && !done;++batch) {
        sockaddr_nl sender {};
        iovec bytes{buffer,sizeof(buffer)};
        msghdr packet {};
        packet.msg_name=&sender;
        packet.msg_namelen=sizeof(sender);
        packet.msg_iov=&bytes;
        packet.msg_iovlen=1;
        const ssize_t count=recvmsg(fd,&packet,0);
        if(count<0 && errno==EINTR) continue;
        if(count<=0 || (packet.msg_flags&MSG_TRUNC)) break;
        if(sender.nl_pid!=0) continue;
        int remaining=static_cast<int>(count);
        for(nlmsghdr* message=reinterpret_cast<nlmsghdr*>(buffer);NLMSG_OK(message,remaining);
            message=NLMSG_NEXT(message,remaining)) {
            if(message->nlmsg_seq!=1) continue;
            if(message->nlmsg_flags&NLM_F_DUMP_INTR) { done=true; break; }
            if(message->nlmsg_type==NLMSG_DONE) { done=true; break; }
            if(message->nlmsg_type==NLMSG_ERROR) { done=true; break; }
            if(message->nlmsg_type!=RTM_NEWNEIGH || message->nlmsg_len<NLMSG_LENGTH(sizeof(ndmsg))) continue;
            const ndmsg* entry=reinterpret_cast<const ndmsg*>(NLMSG_DATA(message));
            if(index && entry->ndm_ifindex!=static_cast<int>(index)) continue;
            std::string address,mac;
            int family=entry->ndm_family;
            int attributes=static_cast<int>(message->nlmsg_len)-static_cast<int>(NLMSG_LENGTH(sizeof(ndmsg)));
            for(rtattr* attribute=RTM_RTA(const_cast<ndmsg*>(entry));RTA_OK(attribute,attributes);
                attribute=RTA_NEXT(attribute,attributes)) {
                const std::size_t size=RTA_PAYLOAD(attribute);
                const void* payload=RTA_DATA(attribute);
                if(attribute->rta_type==NDA_DST) {
                    char text[INET6_ADDRSTRLEN] {};
                    if(family==AF_INET && size==4) {
                        if(inet_ntop(AF_INET,payload,text,sizeof(text))) address=text;
                    } else if(family==AF_INET6 && size==16) {
                        if(inet_ntop(AF_INET6,payload,text,sizeof(text))) address=text;
                    }
                } else if(attribute->rta_type==NDA_LLADDR && size>=6) {
                    const unsigned char* bytes6=static_cast<const unsigned char*>(payload);
                    char text[18];
                    std::snprintf(text,sizeof(text),"%02x:%02x:%02x:%02x:%02x:%02x",
                        bytes6[0],bytes6[1],bytes6[2],bytes6[3],bytes6[4],bytes6[5]);
                    mac=text;
                }
            }
            if(address.empty()) continue;
            if(json_object_array_length(entries)>=maxNeighbourRows) { truncated=true; done=true; break; }
            char name[IFNAMSIZ] {};
            const char* ifaceName=if_indextoname(static_cast<unsigned>(entry->ndm_ifindex),name)?name:"";
            auto row=json_object_new_object();
            addString(row,"iface",ifaceName);
            addString(row,"addr",address);
            addString(row,"family",family==AF_INET?"ipv4":family==AF_INET6?"ipv6":"other");
            addString(row,"mac",mac);
            addString(row,"state",neighbourState(entry->ndm_state));
            json_object_array_add(entries,row);
        }
    }
    close(fd);
    if(truncated) json_object_object_add(data,"truncated",json_object_new_boolean(true));
    return data;
}

// ---------------------------------------------------------- SOCKET_LIST

std::string socketAddress(const std::string& field,bool ipv6) {
    const std::size_t colon=field.find(':');
    if(colon==std::string::npos) return {};
    std::string address=ipv6?decodeIpv6(field.substr(0,colon)):decodeIpv4(field.substr(0,colon));
    if(address.empty()) return {};
    const std::string portText=field.substr(colon+1);
    char* end=nullptr;
    const unsigned long port=std::strtoul(portText.c_str(),&end,16);
    if(!end || end!=portText.c_str()+portText.size() || port>65535) return {};
    return (ipv6?"[":"")+address+(ipv6?"]":"")+":"+std::to_string(port);
}

json_object* socketListOperation(json_object* params) {
    std::string protocol=stringParam(params,"protocol");
    if(protocol.empty()) protocol="tcp";
    if(protocol!="tcp" && protocol!="tcp6" && protocol!="udp" && protocol!="udp6")
        throw InvalidParams("Parameter 'protocol' must be tcp, tcp6, udp or udp6");
    const unsigned limit=numberParam(params,"limit",200,1,maxSocketRows);
    const bool ipv6=protocol=="tcp6" || protocol=="udp6";
    const std::string path="/proc/net/"+protocol;
    std::string content;
    if(!readLimited(path,content))
        throw Unavailable("Cannot read "+path+" on this device");
    auto data=json_object_new_object();
    auto sockets=json_object_new_array();
    json_object_object_add(data,"sockets",sockets);
    std::istringstream stream(content);
    std::string line;
    bool truncated=content.size()>=maxProcFile;
    while(std::getline(stream,line)) {
        const std::string text=trim(line);
        if(text.empty() || text[0]<'0' || text[0]>'9') continue;
        std::istringstream fields(text);
        std::vector<std::string> columns;
        std::string token;
        while(fields>>token && columns.size()<10) columns.push_back(token);
        if(columns.size()<10) continue;
        if(json_object_array_length(sockets)>=limit) {
            truncated=true;
            break;
        }
        char* end=nullptr;
        const unsigned long state=std::strtoul(columns[3].c_str(),&end,16);
        if(!end || *end) continue;
        auto row=json_object_new_object();
        addString(row,"local",socketAddress(columns[1],ipv6));
        addString(row,"remote",socketAddress(columns[2],ipv6));
        const bool udp=protocol=="udp" || protocol=="udp6";
        addString(row,"state",udp && state==TCP_CLOSE?"UNCONN":tcpStateName(static_cast<int>(state)));
        addString(row,"inode",columns[9]);
        addString(row,"uid",columns[7]);
        json_object_array_add(sockets,row);
    }
    if(truncated) json_object_object_add(data,"truncated",json_object_new_boolean(true));
    return data;
}

// ------------------------------------------------------------- TCP_INFO

bool splitEndpoint(const std::string& text,sockaddr_storage& address,socklen_t& length) {
    std::string host,port;
    if(!text.empty() && text[0]=='[') {
        const std::size_t closing=text.find(']');
        if(closing==std::string::npos || closing+1>=text.size() || text[closing+1]!=':') return false;
        host=text.substr(1,closing-1);
        port=text.substr(closing+2);
    } else {
        const std::size_t colon=text.rfind(':');
        if(colon==std::string::npos) return false;
        host=text.substr(0,colon);
        port=text.substr(colon+1);
    }
    if(host.empty() || port.empty()) return false;
    char* end=nullptr;
    const unsigned long number=std::strtoul(port.c_str(),&end,10);
    if(!end || *end || number>65535) return false;
    std::memset(&address,0,sizeof(address));
    sockaddr_in* v4=reinterpret_cast<sockaddr_in*>(&address);
    if(inet_pton(AF_INET,host.c_str(),&v4->sin_addr)==1) {
        v4->sin_family=AF_INET;
        v4->sin_port=htons(static_cast<unsigned short>(number));
        length=sizeof(sockaddr_in);
        return true;
    }
    sockaddr_in6* v6=reinterpret_cast<sockaddr_in6*>(&address);
    if(inet_pton(AF_INET6,host.c_str(),&v6->sin6_addr)==1) {
        v6->sin6_family=AF_INET6;
        v6->sin6_port=htons(static_cast<unsigned short>(number));
        length=sizeof(sockaddr_in6);
        return true;
    }
    return false;
}

json_object* tcpInfoOperation(json_object* params) {
    const std::string localText=stringParam(params,"local");
    const std::string remoteText=stringParam(params,"remote");
    if(localText.empty()) throw InvalidParams("Parameter 'local' is required");
    if(remoteText.empty()) throw InvalidParams("Parameter 'remote' is required");
    sockaddr_storage local {},remote {};
    socklen_t localLength=0,remoteLength=0;
    if(!splitEndpoint(localText,local,localLength))
        throw InvalidParams("Parameter 'local' must be an ip:port endpoint");
    if(!splitEndpoint(remoteText,remote,remoteLength))
        throw InvalidParams("Parameter 'remote' must be an ip:port endpoint");
    if(local.ss_family!=remote.ss_family)
        throw InvalidParams("Parameter 'local' and 'remote' must use the same address family");
    const int fd=socket(remote.ss_family,SOCK_STREAM|SOCK_CLOEXEC,0);
    if(fd<0) throw Unavailable(std::string("Cannot create a TCP socket: ")+std::strerror(errno));
    if(bind(fd,reinterpret_cast<sockaddr*>(&local),localLength)!=0) {
        const int error=errno;
        close(fd);
        throw Unavailable(std::string("Cannot bind the probe socket to ")+localText+": "+std::strerror(error));
    }
    const int flags=fcntl(fd,F_GETFL,0);
    if(flags<0 || fcntl(fd,F_SETFL,flags|O_NONBLOCK)<0) {
        close(fd);
        throw std::runtime_error("Cannot switch the probe socket to non-blocking mode");
    }
    int connected=connect(fd,reinterpret_cast<sockaddr*>(&remote),remoteLength);
    if(connected!=0 && errno!=EINPROGRESS) {
        const int error=errno;
        close(fd);
        throw Unavailable(std::string("Cannot connect to ")+remoteText+": "+std::strerror(error));
    }
    if(connected!=0) {
        pollfd waiting{fd,POLLOUT,0};
        const int ready=poll(&waiting,1,3000);
        if(ready<=0) {
            close(fd);
            throw Unavailable("Connection to "+remoteText+" timed out after 3s");
        }
        int error=0;
        socklen_t errorLength=sizeof(error);
        if(getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&errorLength)!=0 || error) {
            close(fd);
            throw Unavailable(std::string("Cannot connect to ")+remoteText+": "+
                              std::strerror(error?error:errno));
        }
    }
    tcp_info info {};
    socklen_t infoLength=sizeof(info);
    if(getsockopt(fd,IPPROTO_TCP,TCP_INFO,&info,&infoLength)!=0) {
        const int error=errno;
        close(fd);
        throw Unavailable(std::string("TCP_INFO is unavailable: ")+std::strerror(error));
    }
    close(fd);
    auto data=json_object_new_object();
    addString(data,"state",tcpStateName(info.tcpi_state));
    json_object_object_add(data,"rtt_us",json_object_new_uint64(info.tcpi_rtt));
    json_object_object_add(data,"rttvar_us",json_object_new_uint64(info.tcpi_rttvar));
    json_object_object_add(data,"snd_cwnd",json_object_new_uint64(info.tcpi_snd_cwnd));
    json_object_object_add(data,"retransmits",json_object_new_uint64(info.tcpi_total_retrans));
    json_object_object_add(data,"unacked",json_object_new_uint64(info.tcpi_unacked));
    return data;
}

// ---------------------------------------------------------- ROUTE_LOOKUP

json_object* routeLookupOperation(json_object* params) {
    const std::string destination=stringParam(params,"destination");
    validateHost(destination,"Parameter 'destination'");
    const std::string familyText=stringParam(params,"family");
    unsigned char address[16] {};
    int family=0;
    if(inet_pton(AF_INET,destination.c_str(),address)==1) family=AF_INET;
    else if(inet_pton(AF_INET6,destination.c_str(),address)==1) family=AF_INET6;
    else throw InvalidParams("Parameter 'destination' must be a numeric IP address");
    if(!familyText.empty() && familyText!="any") {
        if(familyText=="ipv4" && family!=AF_INET)
            throw InvalidParams("Parameter 'family' does not match the destination address");
        if(familyText=="ipv6" && family!=AF_INET6)
            throw InvalidParams("Parameter 'family' does not match the destination address");
        if(familyText!="ipv4" && familyText!="ipv6")
            throw InvalidParams("Parameter 'family' must be ipv4, ipv6 or any");
    }
    const int fd=openNetlink();
    if(fd<0) throw Unavailable("Netlink route lookup is unavailable on this device");
    struct {
        nlmsghdr header;
        rtmsg message;
        char attributes[64];
    } request {};
    request.header.nlmsg_len=NLMSG_LENGTH(sizeof(rtmsg));
    request.header.nlmsg_type=RTM_GETROUTE;
    request.header.nlmsg_flags=NLM_F_REQUEST;
    request.header.nlmsg_seq=1;
    request.message.rtm_family=static_cast<unsigned char>(family);
    request.message.rtm_dst_len=family==AF_INET?32:128;
    const std::size_t addressSize=family==AF_INET?4:16;
    rtattr* attribute=reinterpret_cast<rtattr*>(request.attributes);
    attribute->rta_type=RTA_DST;
    attribute->rta_len=static_cast<unsigned short>(RTA_LENGTH(addressSize));
    std::memcpy(RTA_DATA(attribute),address,addressSize);
    request.header.nlmsg_len=NLMSG_ALIGN(request.header.nlmsg_len)+RTA_ALIGN(attribute->rta_len);
    if(!sendNetlink(fd,&request.header)) {
        close(fd);
        throw Unavailable("Cannot send the netlink route request");
    }
    alignas(nlmsghdr) char buffer[8192];
    bool answered=false;
    bool failed=false;
    std::string iface,gateway,prefSource;
    unsigned table=0,metric=0;
    for(unsigned batch=0;batch<8 && !answered && !failed;++batch) {
        sockaddr_nl sender {};
        iovec bytes{buffer,sizeof(buffer)};
        msghdr packet {};
        packet.msg_name=&sender;
        packet.msg_namelen=sizeof(sender);
        packet.msg_iov=&bytes;
        packet.msg_iovlen=1;
        const ssize_t count=recvmsg(fd,&packet,0);
        if(count<0 && errno==EINTR) continue;
        if(count<=0) break;
        if(sender.nl_pid!=0) continue;
        int remaining=static_cast<int>(count);
        for(nlmsghdr* message=reinterpret_cast<nlmsghdr*>(buffer);NLMSG_OK(message,remaining);
            message=NLMSG_NEXT(message,remaining)) {
            if(message->nlmsg_seq!=1) continue;
            if(message->nlmsg_type==NLMSG_ERROR) {
                const nlmsgerr* error=reinterpret_cast<const nlmsgerr*>(NLMSG_DATA(message));
                if(error->error) failed=true;
                answered=true;
                break;
            }
            if(message->nlmsg_type!=RTM_NEWROUTE || message->nlmsg_len<NLMSG_LENGTH(sizeof(rtmsg)))
                continue;
            const rtmsg* route=reinterpret_cast<const rtmsg*>(NLMSG_DATA(message));
            table=route->rtm_table;
            int attributes=static_cast<int>(message->nlmsg_len)-static_cast<int>(NLMSG_LENGTH(sizeof(rtmsg)));
            for(rtattr* item=RTM_RTA(const_cast<rtmsg*>(route));RTA_OK(item,attributes);
                item=RTA_NEXT(item,attributes)) {
                const std::size_t size=RTA_PAYLOAD(item);
                const void* payload=RTA_DATA(item);
                char text[INET6_ADDRSTRLEN] {};
                switch(item->rta_type) {
                case RTA_OIF: {
                    unsigned index=0;
                    if(size==sizeof(index)) {
                        std::memcpy(&index,payload,sizeof(index));
                        char name[IFNAMSIZ] {};
                        if(index && if_indextoname(index,name)) iface=name;
                    }
                    break;
                }
                case RTA_GATEWAY:
                    if(size==4 && inet_ntop(AF_INET,payload,text,sizeof(text))) gateway=text;
                    else if(size==16 && inet_ntop(AF_INET6,payload,text,sizeof(text))) gateway=text;
                    break;
                case RTA_PREFSRC:
                    if(size==4 && inet_ntop(AF_INET,payload,text,sizeof(text))) prefSource=text;
                    else if(size==16 && inet_ntop(AF_INET6,payload,text,sizeof(text))) prefSource=text;
                    break;
                case RTA_TABLE:
                    if(size==sizeof(table)) std::memcpy(&table,payload,sizeof(table));
                    break;
                case RTA_PRIORITY:
                    if(size==sizeof(metric)) std::memcpy(&metric,payload,sizeof(metric));
                    break;
                default: break;
                }
            }
            answered=true;
            break;
        }
    }
    close(fd);
    if(failed || !answered)
        throw std::runtime_error("No route to "+destination+" is known to this device");
    auto data=json_object_new_object();
    addString(data,"destination",destination);
    addString(data,"iface",iface);
    addString(data,"gateway",gateway);
    addString(data,"pref_src",prefSource);
    json_object_object_add(data,"table",json_object_new_uint64(table));
    json_object_object_add(data,"metric",json_object_new_uint64(metric));
    return data;
}

bool probeRawIcmp() {
    const int fd=socket(AF_INET,SOCK_RAW|SOCK_CLOEXEC,IPPROTO_ICMP);
    if(fd<0) return false;
    close(fd);
    return true;
}

json_object* catalogEntry(bool available,const std::string& path,const std::string& reason) {
    auto entry=json_object_new_object();
    json_object_object_add(entry,"available",json_object_new_boolean(available));
    if(!path.empty()) addString(entry,"path",path);
    if(!reason.empty()) addString(entry,"reason",reason);
    return entry;
}
}

json_object* runDiagnostic(const std::string& operation,json_object* params) {
    auto envelope=[&](bool available,const char* key,const std::string& text) {
        auto result=json_object_new_object();
        json_object_object_add(result,"available",json_object_new_boolean(available));
        addString(result,key,sanitize(text));
        return result;
    };
    try {
        if(params && !json_object_is_type(params,json_type_object))
            throw InvalidParams("Diagnostic parameters must be a JSON object");
        json_object* data=nullptr;
        if(operation=="PING") data=pingOperation(params);
        else if(operation=="TRACEROUTE") data=tracerouteOperation(params);
        else if(operation=="DNS_LOOKUP") data=dnsLookupOperation(params);
        else if(operation=="NEIGHBORS") data=neighboursOperation(params);
        else if(operation=="SOCKET_LIST") data=socketListOperation(params);
        else if(operation=="TCP_INFO") data=tcpInfoOperation(params);
        else if(operation=="ROUTE_LOOKUP") data=routeLookupOperation(params);
        else throw InvalidParams("Unsupported diagnostic operation: "+operation);
        auto result=json_object_new_object();
        json_object_object_add(result,"available",json_object_new_boolean(true));
        json_object_object_add(result,"data",data);
        return result;
    } catch(const Unavailable& error) {
        return envelope(false,"reason",error.what());
    } catch(const std::exception& error) {
        return envelope(true,"error",error.what());
    } catch(...) {
        return envelope(true,"error","Unexpected diagnostic failure");
    }
}

json_object* diagnosticCatalog() {
    auto catalog=json_object_new_object();
    try {
        const std::string ping=resolveExecutable("ping");
        if(!ping.empty()) {
            auto entry=catalogEntry(true,ping,std::string());
            addString(entry,"via","command");
            json_object_object_add(catalog,"ping",entry);
        } else if(probeRawIcmp()) {
            auto entry=catalogEntry(true,std::string(),std::string());
            addString(entry,"via","icmp_raw");
            json_object_object_add(catalog,"ping",entry);
        } else {
            json_object_object_add(catalog,"ping",
                catalogEntry(false,std::string(),"No ping executable and the ICMP raw socket requires root"));
        }
    } catch(...) {
        json_object_object_add(catalog,"ping",catalogEntry(false,std::string(),"Probe failed"));
    }
    try {
        std::string trace=resolveExecutable("tracepath");
        if(trace.empty()) trace=resolveExecutable("traceroute");
        json_object_object_add(catalog,"traceroute",trace.empty()
            ? catalogEntry(false,std::string(),"Neither tracepath nor traceroute is available")
            : catalogEntry(true,trace,std::string()));
    } catch(...) {
        json_object_object_add(catalog,"traceroute",catalogEntry(false,std::string(),"Probe failed"));
    }
    // getaddrinfo 始终可用，无需探测。
    json_object_object_add(catalog,"dns_lookup",catalogEntry(true,std::string(),std::string()));
    const int netlinkProbe=openNetlink();
    const bool netlink=netlinkProbe>=0;
    if(netlink) close(netlinkProbe);
    if(netlink) {
        json_object_object_add(catalog,"neighbors",catalogEntry(true,std::string(),std::string()));
        json_object_object_add(catalog,"route_lookup",catalogEntry(true,std::string(),std::string()));
    } else {
        json_object_object_add(catalog,"neighbors",
            catalogEntry(false,std::string(),"Netlink route socket is unavailable"));
        json_object_object_add(catalog,"route_lookup",
            catalogEntry(false,std::string(),"Netlink route socket is unavailable"));
    }
    {
        const int probe=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);
        const bool socketOk=probe>=0;
        if(socketOk) close(probe);
        json_object_object_add(catalog,"tcp_info",socketOk
            ? catalogEntry(true,std::string(),std::string())
            : catalogEntry(false,std::string(),"Cannot create an AF_INET socket"));
    }
    {
        std::vector<std::string> available;
        const char* tables[]={"/proc/net/tcp","/proc/net/tcp6","/proc/net/udp","/proc/net/udp6"};
        for(std::size_t i=0;i<sizeof(tables)/sizeof(tables[0]);++i)
            if(access(tables[i],R_OK)==0) available.push_back(tables[i]);
        json_object_object_add(catalog,"socket_list",available.empty()
            ? catalogEntry(false,std::string(),"Cannot read /proc/net/{tcp,tcp6,udp,udp6}")
            : catalogEntry(true,available.front(),std::string()));
    }
    return catalog;
}
