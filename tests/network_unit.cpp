// Offline-only fixtures. No sockets, service managers or privileged mutations.
#include "config_paths.hpp"
#include "network_probe.hpp"
#include "network_view.hpp"
#include "network_plan.hpp"
#include "network_link.hpp"
#include "network_lab.hpp"
#include "network_members.hpp"
#include "network_ethtool.hpp"
#include "network_eth_runner.hpp"
#include "network_fallback.hpp"
#include "state_file.hpp"
#include "txn.hpp"
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <memory>
#include <sys/stat.h>
#include <unistd.h>

namespace {
using Json=std::unique_ptr<json_object,decltype(&json_object_put)>;
unsigned checks=0;
void expect(bool ok,const char* reason) {
    if(!ok) throw std::runtime_error(reason);
    ++checks;
}
template<class Callback> void reject(Callback call) {
    try {call();} catch(const std::runtime_error&) { ++checks; return; }
    throw std::runtime_error("Expected rejection");
}
void removeTree(const std::string& path) {
    struct stat info{};
    if(lstat(path.c_str(),&info)) return;
    if(!S_ISDIR(info.st_mode)) { unlink(path.c_str()); return; }
    if(auto directory=opendir(path.c_str())) {
        while(auto entry=readdir(directory)) {
            const std::string name=entry->d_name;
            if(name!="." && name!="..") removeTree(path+"/"+name);
        }
        closedir(directory);
    }
    rmdir(path.c_str());
}
struct Fixture {
    std::string root;
    Fixture() {
        char path[]="/tmp/ers-network-unit-XXXXXX";
        if(!mkdtemp(path)) throw std::runtime_error("Cannot create fixture");
        root=path;
    }
    ~Fixture() { removeTree(root); }
    void folder(const std::string& path) const {
        if(mkdir((root+path).c_str(),0700)) throw std::runtime_error("Cannot create fixture directory");
    }
    void file(const std::string& path,const std::string& value) const {
        std::ofstream out(root+path);
        out<<value;
        if(!out || chmod((root+path).c_str(),0600)) throw std::runtime_error("Cannot create fixture file");
    }
};
void set(json_object* row,const char* key,const std::string& value) {
    json_object_object_add(row,key,json_object_new_string(value.c_str()));
}
Json record(char identifier) {
    Json row(json_object_new_object(),json_object_put);
    set(row.get(),"id",std::string(32,identifier));
    set(row.get(),"state","INTENT");
    set(row.get(),"backend","fixture");
    return row;
}
void phase(const TransactionStore& store,json_object* row,const char* state) {
    set(row,"state",state);
    store.transition(row);
}
void verify(const TransactionStore& store,const char* state) {
    Json current(store.current(),json_object_put);
    expect(current && std::string(json_object_get_string(json_object_object_get(current.get(),"state")))==state,
           "Wrong durable transaction phase");
}
void config() {
    expect(validBindAddress("127.0.0.1") && validBindAddress("192.0.2.1"),"Specific IPv4 address rejected");
    for(auto bad:{"","::","0.0.0.0","255.255.255.255","224.0.0.1","127.1"}) expect(!validBindAddress(bad),"Invalid bind accepted");
    const auto window=NetworkWindow::fromMilliseconds(30000,300000,90000);
    expect(window.seconds==90 && window.minimum==30 && window.maximum==300,"Incorrect rollback defaults");
    reject([&]{window.validate(301);});
    reject([&]{window.validate(29);});
    reject([]{NetworkWindow::fromMilliseconds(40000,50000,30000);});
    reject([]{NetworkWindow::fromMilliseconds(30000,300000,31001);});
    expect(remainingNetworkLease(50200,50000,30)==200 && remainingNetworkLease(99,100,90)==0 &&
           remainingNetworkLease(90000,0,30)==30000,"Host countdown must match agent lease");
    expect(policyPaths(nullptr,"root_whitelist",true)==std::vector<std::string>{"/"},"Wrong file policy default");
    Json files(json_tokener_parse(R"({"roots":["/srv/app/","/srv/app","/mnt"]})"),json_object_put);
    expect(policyPaths(files.get(),"roots",true)==std::vector<std::string>({"/srv/app","/mnt"}),"Bad path normalization");
    for(auto raw:{R"({"p":null})",R"({"p":false})",R"({"p":[]})",R"({"p":[null]})",R"({"p":[""]})",
                  R"({"p":["usr"]})",R"({"p":["/a/.."]})",R"({"p":["/./b"]})",R"({"p":["/abc\u0000def"]})"}) {
        Json bad(json_tokener_parse(raw),json_object_put);
        reject([&]{policyPaths(bad.get(),"p",true);});
    }
    Fixture f;
    f.file("/config","{}\n{}");
    reject([&]{Json doc(readConfiguration(f.root+"/config"),json_object_put);});
    f.file("/config","{ \"item\" : \""+std::string(8179,'x')+"𐍈中文\" }\n");
    Json doc(readConfiguration(f.root+"/config"),json_object_put);
    expect(doc!=nullptr,"Valid UTF-8 crossing reader boundary rejected");
    f.file("/config","{}"+std::string(8200,' ')+"0");
    reject([&]{Json data(readState(f.root+"/config",9000),json_object_put);});
    reject([&]{Json data(readState(f.root+"/config",8192),json_object_put);});
}
void probe() {
    Fixture f;
    auto choose=[&](const std::string& manager,bool adapter) {
        return selectNetworkBackend(probeNetworkManagers(f.root),manager,adapter);
    };
    expect(choose("",false)=="netlink" && choose("",true)=="vendor","Incorrect unmanaged choice");
    reject([&]{choose("NetworkManager",true);});
    f.folder("/run"); f.folder("/run/systemd"); f.folder("/run/systemd/netif");
    f.folder("/run/systemd/netif/links");
    f.file("/run/systemd/netif/links/1","ADMIN_STATE=unmanaged\n");
    expect(choose("",false)=="netlink","Unmanaged link recognized as active");
    f.file("/run/systemd/netif/links/1","NETWORK_FILE=/fixture.network\n");
    reject([&]{choose("",false);});
    reject([&]{choose("systemd-networkd",false);});
    expect(choose("systemd-networkd",true)=="systemd-networkd","Matching manager adapter rejected");
    f.folder("/run/NetworkManager"); f.file("/run/NetworkManager/NetworkManager.pid","1");
    reject([&]{choose("systemd-networkd",true);});
    expect(probeNetworkManagers(f.root).size()==2,"Conflicting managers not both reported");
    f.folder("/run/connman");
    expect(probeNetworkManagers(f.root).size()==3,"ConnMan not reported");
    f.file("/run/systemd/netif/links/1","");
    reject([&]{choose("",false);});
}
void view() {
    Json data(json_tokener_parse(R"({
        "routes":[
            {"iface":"test","table":254,"destination":"0.0.0.0/0","gateway":"192.0.2.3","metric":30},
            {"iface":"test","table":254,"destination":"0.0.0.0/0","gateway":"192.0.2.2","metric":10},
            {"iface":"test","table":254,"destination":"::/0"},
            {"iface":"test","table":253,"destination":"::/0","gateway":"2001:db8::1"}],
        "address_details":[
            {"iface":"other","family":6,"address":"2001:db8::2","prefix":64},
            {"iface":"test","family":4,"local":"192.0.2.4","address":"192.0.2.5","prefix":31,"scope":0}]})"),json_object_put);
    Json row(json_object_new_object(),json_object_put);
    networkView::defaults(row.get(),4,true);
    expect(networkView::string(row.get(),"carrier")=="Unknown","Missing carrier must not imply DOWN");
    json_object* missing=nullptr;
    expect(json_object_object_get_ex(row.get(),"speed",&missing) && !missing,"Missing speed must be null");
    expect(networkView::gateways(data.get(),"test",row.get())==3,"Did not track dual-stack defaults");
    expect(networkView::string(row.get(),"gateway4")=="192.0.2.2" &&
           !json_object_object_get(row.get(),"gateway6"),"Incorrect gateway selection");
    networkView::addresses(data.get(),"test",row.get());
    auto v4=json_object_object_get(row.get(),"ipv4");
    auto v6=json_object_object_get(row.get(),"ipv6");
    expect(json_object_array_length(v4)==1 && !json_object_array_length(v6),"Addresses assigned to wrong interface");
    const auto address=json_object_array_get_idx(v4,0);
    expect(networkView::string(address,"address")=="192.0.2.4" && networkView::string(address,"peer")=="192.0.2.5" &&
           json_object_get_int(json_object_object_get(address,"prefixlen"))==31,"Point-to-point address metadata lost");
    json_object_array_add(json_object_object_get(data.get(),"routes"),json_tokener_parse(
        R"({"iface":"test","table":254,"destination":"0.0.0.0/0","gateway":"192.0.2.1","metric":10})"));
    networkView::gateways(data.get(),"test",row.get());
    expect(!json_object_object_get(row.get(),"gateway4"),"Ambiguous gateway guessed");
    json_object_object_add(data.get(),"routes_truncated",json_object_new_boolean(true));
    expect(!networkView::gateways(data.get(),"test"),"Incomplete route dump considered conclusive");
}
void fallback() {
    Fixture f;
    f.folder("/sys"); f.folder("/sys/class"); f.folder("/sys/class/net"); f.folder("/sys/class/net/lan0");
    f.file("/sys/class/net/lan0/ifindex","15");
    f.file("/sys/class/net/lan0/flags","0x1003");
    f.folder("/proc"); f.folder("/proc/net");
    f.file("/proc/net/dev"," x0: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16\n bad0: 1 2\n");
    auto items=networkFallback::enumerate(f.root);
    expect(items.size()==2 && items.at("lan0").flagsKnown && items.at("lan0").index==15,
           "sysfs fallback did not preserve identity");
    expect(items.at("x0").countersKnown && items.at("x0").counters[1]==9 && items.at("x0").counters[5]==12 &&
           !items.at("x0").flagsKnown,"proc fallback fields incorrect");
    networkFallback::Counters values;
    values.sample("lan0",15,0,0xfffffff0ULL);
    expect(values.sample("lan0",15,0,12)==0x10000000cULL,"32-bit counter wrap lost");
    expect(values.sample("lan0",16,0,12)==12 && values.sample("lan0",15,1,12)==12,
           "Counter extension leaked across interface or direction");
    expect(values.sample("lan0",15,0,3)==3,"Interface reset treated as counter wrap");
}
void advancedEthtool() {
    using namespace networkEth;
    unsigned calls=0;
    Json data(advanced([](Group group) {
        return group==Pause?Values{{2,1},{3,0},{4,1}}:Values{};
    },[&](void* request) {
        ++calls;
        std::uint32_t command;
        std::memcpy(&command,request,sizeof(command));
        if(command==ETHTOOL_GRINGPARAM) {
            static_cast<ethtool_ringparam*>(request)->rx_pending=512;
            return 0;
        }
        if(command==ETHTOOL_GEEE) return EACCES;
        return EOPNOTSUPP;
    }),json_object_put);
    const auto pause=json_object_object_get(data.get(),"pause");
    expect(calls==4 && networkView::string(pause,"source")=="netlink","Netlink did not take precedence");
    expect(json_object_get_int(json_object_object_get(pause,"tx_pause"))==1,"Pause data lost");
    const auto ring=json_object_object_get(data.get(),"ring");
    expect(networkView::string(ring,"source")=="ioctl" && json_object_get_int(json_object_object_get(ring,"rx_pending"))==512,
           "Ring ioctl fallback failed");
    expect(networkView::string(json_object_object_get(data.get(),"eee"),"reason")=="permission denied",
           "EEE failure not isolated");
    expect(networkView::string(json_object_object_get(data.get(),"channels"),"reason")=="not supported by driver",
           "Missing driver capability not reported");
    struct Scalar { nlattr header; std::uint32_t value; } item{{8,5},2500};
    const auto bytes=reinterpret_cast<unsigned char*>(&item);
    expect(Family::decode(bytes,sizeof(item)).at(5)==2500,"Link speed decode failed");
    expect(Family::decode(bytes,sizeof(item)-1).empty(),"Truncated response accepted");
}
void cliQueries() {
    using namespace networkEth;
    using networkCli::parse;
    const std::string name="lab0";
    const std::string settings="Settings for lab0:\n\tSupported link modes: 10baseT/Half\n"
        "\t\t1000baseT/Full\n\tSpeed: 1000Mb/s\n\tDuplex: Full\n\tAuto-negotiation: on\n\tLink detected: yes\n";
    const auto modes=parse(Link,name,settings);
    expect(modes.size()==3 && modes.at("speed")==1000 && modes.at("duplex")==1 && modes.at("autoneg")==1,
           "CLI link units or mode missing");
    const auto disabled=parse(Link,name,"Settings for lab0:\nSpeed: Unknown!\nDuplex: Unknown! (255)\nAuto-negotiation: off\n");
    expect(disabled.size()==1 && !disabled.at("autoneg"),"Unknown speed presented as a measured value");
    const auto pause=parse(Pause,name,"Pause parameters for lab0:\nAutonegotiate:\ton\nRX: off\nTX: on\n");
    expect(pause.size()==3 && pause.at("tx_pause")==1 && pause.at("rx_pause")==0,"Pause mode misreported");
    const auto eee=parse(Eee,name,"EEE settings for lab0:\n EEE status: enabled - inactive\n Tx LPI: 27 (us)\n");
    expect(eee.size()==4 && !eee.at("active") && eee.at("enabled") && eee.at("tx_lpi_timer")==27,"EEE mode misreported");
    const auto rings=parse(Ring,name,"Ring parameters for lab0:\nPre-set maximums:\nRX: 256\nTX: 256\n"
        "Current hardware settings:\nRX: 128\nTX: 64\nRX Mini: n/a\n");
    expect(rings.size()==4 && rings.at("rx_pending")==128 && rings.at("rx_max_pending")==256,
           "Preset mistaken for active ring size");
    const auto channels=parse(Channels,name,"Channel parameters for lab0:\nPre-set maximums:\nCombined: 8\nOther: 0\n"
        "Current hardware settings:\nCombined: 4\nOther: 0\n");
    expect(channels.at("max_combined")==8 && channels.at("combined_count")==4 && !channels.at("other_count"),
           "Missing or mislabelled combined-channel count");
    const auto coal=parse(Coalesce,name,"Coalesce parameters for lab0:\nAdaptive RX: on  TX: off\nrx-usecs: 12\n"
                          "tx-frames: 0\nrx-frames-low: n/a\n");
    expect(coal.size()==4 && coal.at("rx_coalesce_usecs")==12 && !coal.at("tx_max_coalesced_frames") &&
           !coal.at("use_adaptive_tx_coalesce") && coal.at("use_adaptive_rx_coalesce"),"Coalesce fields misreported");

    for(const auto& malformed:{std::string(),settings+"Speed: 10Mb/s\n",settings+"Duplex: Half\n",
            settings.substr(0,settings.size()-1),settings+std::string(520,'x')+"\n",
            settings+std::string(17000,'x')+"\n",settings+std::string(1,'\0')+"\n",
            settings+"Settings for lab1:\n",settings+"netlink error: Operation not permitted\n"})
        expect(parse(Link,name,malformed).empty(),"Malformed CLI output accepted");
    for(auto raw:{"Speed: 0Mb/s","Speed: 2500 Mbps","Speed: -1Mb/s","Speed: 50000000Mb/s","Speed: 4294967296Mb/s",
                  "Duplex: maybe","Auto-negotiation: unknown","Link detected: yes","Speed: 1000Mb/s\r"})
        expect(parse(Link,name,std::string("Settings for lab0:\n")+raw+"\n").empty(),"Invalid scalar accepted");
    expect(parse(Link,"lab1",settings).empty(),"Other interface response accepted");
    expect(parse(Eee,name,"EEE settings for lab0:\nEEE status: not supported\n").empty(),"Unsupported EEE exposed");
    expect(parse(Pause,name,"Pause parameters for lab0:\nRX: on\nRX: off\n").empty(),"Duplicate pause accepted");
    expect(parse(Coalesce,name,"Coalesce parameters for lab0:\nAdaptive RX: off\n").empty(),"Incomplete pair accepted");
    for(auto tail:{"RX: 42\n","Pre-set maximums:\nRX: 64\n","Current hardware settings:\nTX: 5\n",
                   "Pre-set maximums:\nRX: 64\nCurrent hardware settings:\nRX: 65\n",
                   "Pre-set maximums:\nRX: 64\nCurrent hardware settings:\nRX: n/a\nRX: 4\n"})
        expect(parse(Ring,name,std::string("Ring parameters for lab0:\n")+tail).empty(),"Ambiguous ring sections accepted");
    for(auto bad:{"","-s","--help","lab0/other","a b","eth0:1","lo","ethernet0123456789","."})
        expect(!networkCli::validName(bad),"Invalid interface operand accepted");
    std::set<std::string> allowed{"","-a","-c","-g","-l","--show-eee"};
    for(auto group:{Link,Pause,Eee,Ring,Channels,Coalesce})
        expect(allowed.erase(networkCli::option(group))==1,"Unreviewed query option");

    Json doc(json_tokener_parse(R"({"iface":"lab0","address":"1:020000000001","ethtool_queries":true})"),json_object_put);
    expect(networkCli::matchesPolicy(doc.get(),name,"02:00:00:00:00:01"),"Authorized inventory was refused");
    expect(!networkCli::matchesPolicy(doc.get(),"lab2","02:00:00:00:00:01") &&
           !networkCli::matchesPolicy(doc.get(),name,"02:00:00:00:00:02"),"Wrong port or address accepted");
    set(doc.get(),"ethtool_queries","true");
    expect(!networkCli::eligible(doc.get()) && !networkCli::eligible(nullptr),"Policy did not fail closed");
    struct stat info{};
    info.st_mode=S_IFREG|0755; info.st_size=100;
    expect(networkCli::trusted(info,false),"Incorrect executable ownership policy");
    for(auto permissions:{S_IFREG|0775,S_IFREG|04755,S_IFREG|02755,S_IFLNK|0777,S_IFREG|0644}) {
        info.st_mode=permissions;
        expect(!networkCli::trusted(info,false),"Untrusted binary accepted");
    }
    info.st_mode=S_IFDIR|0755; info.st_uid=1000;
    expect(!networkCli::trusted(info,true),"Non-system directory accepted");

    Json row(json_object_new_object(),json_object_put);
    long speed=100;
    std::string duplex;
    networkCli::completeLink(row.get(),speed,duplex,modes);
    expect(speed==100 && duplex.empty(),"Conflicting CLI response overrode native data");
    speed=0;
    networkCli::completeLink(row.get(),speed,duplex,modes);
    expect(speed==1000 && duplex=="full" && networkView::string(row.get(),"speed_source")=="ethtool_cmd",
           "Basic fallback lost source metadata");
    std::vector<Group> requests;
    Json data(advanced([](Group group){return group==Pause?Values{{2,1}}:Values{};},
        [](void* command) {
            unsigned op=0;
            std::memcpy(&op,command,sizeof(op));
            if(op==ETHTOOL_GEEE) return EPERM;
            if(op==ETHTOOL_GRINGPARAM) return 0;
            return EOPNOTSUPP;
        }),json_object_put);
    networkCli::completeGroups(data.get(),[&](Group g){
        requests.push_back(g);
        return g==Channels?channels:networkCli::Fields{};
    });
    expect(requests==std::vector<Group>({Channels,Coalesce}),"CLI queried denied or already reported features");
    expect(networkView::string(json_object_object_get(data.get(),"channels"),"source")=="ethtool_cmd" &&
           !json_object_object_get(json_object_object_get(data.get(),"channels"),"reason"),
           "CLI success did not replace stale unsupported reason");
    expect(networkView::string(json_object_object_get(data.get(),"coalesce"),"reason")=="not supported by driver" &&
           networkView::string(json_object_object_get(data.get(),"eee"),"reason")=="permission denied",
           "Failed query claimed support");
    for(auto denied:{EPERM,EACCES,ENODEV,EBADF,EINVAL,EIO})
        expect(!networkCli::unsupported(denied),"Retry of a denied or ambiguous read was allowed");

    networkCli::Budget cap,slow;
    const auto start=networkCli::Clock::now();
    for(int i=0;i<6;++i)
        expect(cap.reserve(start)==start+std::chrono::milliseconds(100),"Invalid individual query deadline");
    expect(cap.reserve(start)==start,"Command count exceeded the bounded allowance");
    slow.reserve(start);
    expect(slow.reserve(start+std::chrono::milliseconds(260))==start+std::chrono::milliseconds(300) &&
           slow.reserve(start+std::chrono::milliseconds(301))==start+std::chrono::milliseconds(301),
           "Aggregate command budget exceeded");
    // In-process pipe fixtures only: no real command or device is opened.
    networkCli::Capture out,error;
    expect(out.init() && error.init(),"Cannot prepare output fixture");
    std::string text;
    expect(write(out.writer.fd,settings.data(),settings.size())==ssize_t(settings.size()) &&
           out.receive(&text) && text==settings,"Bounded command read lost output");
    text.resize(networkCli::maxBytes);
    expect(write(out.writer.fd,"x",1)==1 && !out.receive(&text),"Over-limit output was not rejected");
    expect(write(error.writer.fd,"!",1)==1 && !error.receive(nullptr),"stderr was silently accepted");
    out.writer.reset();
    expect(out.receive(&text) && out.eof,"EOF not detected");
}
void preview() {
    NetworkPlans plans;
    const auto row=[] {
        return Json(json_tokener_parse(R"({"iface":"fixture","kind":"mtu","index":1,"old_mtu":1500,"new_mtu":1400,
            "seconds":90,"native_config":{"profile":"synthetic"},"vendor_script":"/fixture",
            "network_snapshot":{"transient":true},"state":"INTENT","id":"unused"})"),json_object_put);
    };
    Json request(json_tokener_parse(R"({"dry_run":true})"),json_object_put);
    auto draft=row();
    auto now=std::chrono::steady_clock::now();
    expect(!plans.check(draft.get(),networkPlanOptions(request.get()),now),"Preview reached execution");
    expect(networkView::string(draft.get(),"state")=="PREVIEW" &&
           !json_object_object_get(draft.get(),"native_config") && !json_object_object_get(draft.get(),"vendor_script") &&
           !json_object_object_get(draft.get(),"network_snapshot") && !json_object_object_get(draft.get(),"id"),
           "Preview disclosed private data or fake transaction id");
    expect(networkView::string(json_object_object_get(draft.get(),"diff"),"before")=="MTU 1500","Missing plan diff");
    auto confirmation=networkPlanOptions(draft.get());
    expect(confirmation.id.size()==64,"Expected opaque network plan id");
    auto modified=row();
    json_object_object_add(modified.get(),"new_mtu",json_object_new_int(1300));
    reject([&]{plans.check(modified.get(),confirmation,now);});
    auto profile=row();
    set(json_object_object_get(profile.get(),"native_config"),"profile","changed");
    reject([&]{plans.check(profile.get(),confirmation,now);});
    auto apply=row();
    expect(plans.check(apply.get(),confirmation,now),"Fresh confirmed plan not accepted");
    reject([&]{plans.check(apply.get(),confirmation,now);});
    auto dhcp=row();
    set(dhcp.get(),"kind","dhcp");
    reject([&]{plans.check(dhcp.get(),NetworkPlanOptions{},now);});
    draft=row();
    plans.check(draft.get(),networkPlanOptions(request.get()),now);
    reject([&]{plans.check(apply.get(),networkPlanOptions(draft.get()),now+std::chrono::seconds(61));});
    for(auto raw:{R"({"dry_run":1})",R"({"plan_id":null})",R"({"plan_id":"bad"})"}) {
        Json invalid(json_tokener_parse(raw),json_object_put);
        reject([&]{networkPlanOptions(invalid.get());});
    }
}
void labPort() {
    Fixture f;
    f.folder("/lan0"); f.folder("/lan0/device");
    f.file("/lan0/ifindex","7"); f.file("/lan0/iflink","7"); f.file("/lan0/type","1");
    networkLab::plainPort("lan0","",f.root);
    f.file("/lan0/upper_ers-test","");
    reject([&]{networkLab::plainPort("lan0","",f.root);});
    networkLab::plainPort("lan0","ers-test",f.root);
    f.file("/lan0/master","");
    reject([&]{networkLab::plainPort("lan0","ers-test",f.root);});
    Json p(json_tokener_parse(R"({"iface":"lan0","control":"mgmt0","address":"1:001122334455","link_settings":true})"),json_object_put);
    Json row(json_tokener_parse(R"({"kind":"link_settings","iface":"lan0","control_iface":"mgmt0","address":"1:001122334455"})"),json_object_put);
    Json snapshot(json_tokener_parse(R"({"address_details":[],"routes":[{"iface":"mgmt0"}]})"),json_object_put);
    networkLab::check(row.get(),p.get(),snapshot.get());
    reject([&]{networkLab::check(row.get(),nullptr,snapshot.get());});
    for(auto bad:{"lan0","Unknown","","other"}) {
        set(row.get(),"control_iface",bad);
        reject([&]{networkLab::check(row.get(),p.get(),snapshot.get());});
    }
    set(row.get(),"control_iface","mgmt0");
    for(auto raw:{R"({"address_details":[{"iface":"lan0"}],"routes":[]})",R"({"address_details":[],"routes":[{}]})",
                  R"({"address_details":[],"routes":[{"iface":"lan0"}]})",R"({"routes":[]})",
                  R"({"address_details":[],"routes":[],"routes_truncated":true})"}) {
        Json bad(json_tokener_parse(raw),json_object_put);
        reject([&]{networkLab::check(row.get(),p.get(),bad.get());});
    }
    set(p.get(),"link_settings","true");
    reject([&]{networkLab::check(row.get(),p.get(),snapshot.get());});
    NetworkPlans plans;
    reject([&]{plans.check(row.get(),{});});
}
void topology() {
    const char* command=R"({"operation":"CHANGE_TOPOLOGY","action":"add","iface":"lan0","target":"ers-lab","link_type":"vlan","vlan_id":42})";
    Json policy(json_tokener_parse(R"({"iface":"lan0","control":"mgmt0","address":"1:001122334455","topology":true,"target":"ers-lab","link_type":"vlan","vlan_id":42})"),json_object_put);
    Json state(json_tokener_parse(R"({"address_details":[],"routes":[]})"),json_object_put);
    const auto make=[&] {
        Json request(json_tokener_parse(command),json_object_put);
        auto row=record('c');
        set(row.get(),"address","1:001122334455");
        set(row.get(),"control_iface","mgmt0");
        set(row.get(),"iface","lan0");
        set(row.get(),"backend","NetworkManager");
        networkLab::topology(request.get(),row.get());
        networkLab::check(row.get(),policy.get(),state.get());
        return row;
    };
    for(auto bad:{R"({"action":"remove","target":"ers-lab","link_type":"bond","vlan_id":null})",
                  R"({"action":"remove","target":"ers-lab","link_type":"vlan","vlan_id":"7"})",
                  R"({"action":"remove","target":"ers-lab","link_type":"vlan","vlan_id":4095})",
                  R"({"action":"remove","target":"ers-lab","link_type":"vlan","vlan_id":true})",
                  R"({"action":"remove","target":"ers-lab","link_type":"vlan","vlan_id":0})",
                  R"({"action":"add","target":"ers-lab","link_type":"bridge","ports":["mgmt0"]})",
                  R"({"action":"add","target":"ers-lab\u0000x","link_type":"bridge"})",
                  R"({"action":"add","target":"ers-lab","link_type":"bridge\u0000x"})",
                  R"({"action":"add","target":"../lan0","link_type":"bridge"})",
                  R"({"action":"replace","target":"ers-lab","link_type":"bridge"})"}) {
        Json request(json_tokener_parse(bad),json_object_put);
        auto row=record('d');
        reject([&]{networkLab::topology(request.get(),row.get());});
    }
    NetworkPlans plans;
    auto row=make();
    reject([&]{plans.check(row.get(),{});});
    NetworkPlanOptions options;
    options.preview=true;
    expect(!plans.check(row.get(),options),"Topology preview applied a write");
    auto diff=json_object_object_get(row.get(),"diff");
    expect(networkView::string(diff,"after")=="present: vlan ers-lab id=42 parent=lan0","Incorrect topology preview");
    const auto accept=networkPlanOptions(row.get());
    for(auto key:{"control_iface","target","link_type","vlan_id","new_present"}) {
        auto changed=make();
        set(changed.get(),key,"unexpected");
        reject([&]{plans.check(changed.get(),accept);});
        reject([&]{networkLab::check(changed.get(),policy.get(),state.get());});
    }
    auto apply=make();
    expect(plans.check(apply.get(),accept),"Topology plan refused without a change");
    reject([&]{plans.check(apply.get(),accept);});
    Fixture f;
    TransactionStore store(f.root+"/journal");
    store.start(apply.get());
    set(apply.get(),"target","ers-other");
    reject([&]{phase(store,apply.get(),"AWAIT_CONFIRM");});
    verify(store,"INTENT");
    json_object_array_add(json_object_object_get(state.get(),"address_details"),json_tokener_parse(R"({"iface":"ers-lab"})"));
    reject([&]{make();});
}
// The fixture mutates a model in a private temporary directory. It is not
// linked to a live interface, Python adapter or command runner.
struct MemberLab {
    Json command{json_tokener_parse(R"({"operation":"PREVIEW_TOPOLOGY_MEMBERS","iface":"lan0","members":["lan0","lan1"],
        "target":"ers-lab","link_type":"bridge","dry_run":true})"),json_object_put};
    Json policy{json_tokener_parse(R"({"member_preview":true,"iface":"lan0","address":"1:020000000001","control":"mgmt0",
        "target":"ers-lab","link_type":"bridge","lab_members":[
        {"iface":"lan0","address":"1:020000000001","profile":"abcdef01-abcd-1234-5678-abcdef012345"},
        {"iface":"lan1","address":"1:020000000002","profile":"abcdef01-abcd-1234-5678-abcdef012346"}]})"),json_object_put};
    Json snapshot{json_tokener_parse(R"({"routes":[{"iface":"mgmt0"}],"address_details":[{"iface":"mgmt0"}]})"),json_object_put};
    struct Link { std::string address; int index,mtu; };
    Link second{"1:020000000002",8,1500};
    networkMembers::Plan plan(const std::string& control="mgmt0") const {
        return networkMembers::validate(command.get(),policy.get(),control,snapshot.get(),[&](const std::string& iface) {
            return iface=="lan0"?Link{"1:020000000001",7,1500}:second;
        });
    }
    void update(const networkMembers::Plan& plan,const std::string& path,std::size_t index,bool reverse) {
        Json inventory(readState(path,4096),json_object_put);
        const auto before=plan.position(inventory.get());
        expect(before==index+(reverse?1:0),"Membership operation out of order");
        auto item=plan.step(index,reverse);
        const auto action=networkView::string(item.get(),"action"), iface=networkView::string(item.get(),"iface");
        if(action=="create" || action=="remove") {
            expect(iface==plan.target,"Wrong controller");
            json_object_object_add(inventory.get(),"present",json_object_new_boolean(action=="create"));
            if(action=="remove") json_object_object_del(inventory.get(),"mode");
            else if(plan.kind=="bond") set(inventory.get(),"mode","active-backup");
        } else {
            auto ports=json_object_object_get(inventory.get(),"ports");
            auto port=json_object_array_get_idx(ports,index-1);
            expect(iface==networkView::string(port,"iface"),"Wrong port order");
            set(port,"controller",action=="attach"?plan.target:"");
        }
        writeState(path,inventory.get());
        Json readback(readState(path,4096),json_object_put);
        expect(plan.position(readback.get())==index+(reverse?0:1),"Readback mismatch");
    }
};
void memberPlans() {
    Fixture legacy;
    networkMembers::exclusive(legacy.root);
    legacy.folder("/run");
    legacy.folder("/run/network");
    legacy.file("/run/network/ifstate","lan1=lan1");
    reject([&]{networkMembers::exclusive(legacy.root);});
    MemberLab fixture;
    const auto plan=fixture.plan();
    auto preview=plan.preview();
    expect(networkView::string(preview.get(),"state")=="PREVIEW_ONLY" &&
           !json_object_object_get(preview.get(),"id") && !json_object_object_get(preview.get(),"plan_id"),
           "Member preview exposed a confirmation route");
    auto approved=json_object_object_get(preview.get(),"apply_allowed");
    expect(json_object_is_type(approved,json_type_boolean) && !json_object_get_boolean(approved),
           "Plan must explicitly deny apply");
    reject([&]{fixture.plan("lan1");});
    reject([&]{fixture.plan("");});
    reject([&]{fixture.plan("Unknown");});
    for(auto field:{"plan_id","ports","vlan_id","action","timeout_seconds","id"}) {
        set(fixture.command.get(),field,"x");
        reject([&]{fixture.plan();});
        json_object_object_del(fixture.command.get(),field);
    }
    for(auto key:{"link_type","target","iface","members","operation","dry_run"}) {
        MemberLab lab;
        set(lab.command.get(),key,"other");
        reject([&]{lab.plan();});
    }
    for(auto key:{"profile","address","iface"}) {
        MemberLab lab;
        auto list=json_object_object_get(lab.policy.get(),"lab_members");
        auto first=json_object_array_get_idx(list,0), second=json_object_array_get_idx(list,1);
        set(second,key,networkView::string(first,key));
        reject([&]{lab.plan();});
    }
    for(auto bad:{R"(["lan1","lan0"])",R"(["lan0","lan0"])",R"(["lan0","mgmt0"])",R"(["lan0"])",
                  R"(["lan0","lan1","lan2","lan3","lan4"])",R"(["lan0","lan1\u0000other"])",R"(["lan0",null])"}) {
        MemberLab lab;
        json_object_object_add(lab.command.get(),"members",json_tokener_parse(bad));
        reject([&]{lab.plan();});
    }
    for(auto mode:{0,1,2,3,4}) {
        MemberLab lab;
        if(mode==0) lab.second.mtu=9000;
        if(mode==1) lab.second.index=7;
        if(mode==2) lab.second.address="1:020000000003";
        if(mode==3) json_object_object_del(lab.policy.get(),"member_preview");
        if(mode==4) json_object_array_add(json_object_object_get(lab.snapshot.get(),"routes"),
                                         json_tokener_parse(R"({"iface":"lan1"})"));
        reject([&]{lab.plan();});
    }
    MemberLab expanded;
    for(int n=2;n<=4;++n) {
        const auto name="lan"+std::to_string(n);
        auto port=json_object_new_object();
        set(port,"iface",name);
        set(port,"address","1:02000000000"+std::to_string(n+1));
        set(port,"profile","abcdef01-abcd-1234-5678-abcdef01234"+std::to_string(n+5));
        json_object_array_add(json_object_object_get(expanded.policy.get(),"lab_members"),port);
        json_object_array_add(json_object_object_get(expanded.command.get(),"members"),json_object_new_string(name.c_str()));
        const auto create=[&] {
            return networkMembers::validate(expanded.command.get(),expanded.policy.get(),"mgmt0",expanded.snapshot.get(),
                [](const std::string& iface) {
                    const auto index=iface.back()-'0';
                    return MemberLab::Link{"1:02000000000"+std::to_string(index+1),7+index,1500};
                });
        };
        if(n==4) reject([&]{create();});
        else {
            const auto group=create();
            expect(group.steps()==std::size_t(n+2) && group.position(group.expected(group.steps()).get())==group.steps(),
                   "Invalid bounded aggregate");
        }
    }
    auto partial=plan.expected(1);
    auto ports=json_object_object_get(partial.get(),"ports");
    set(json_object_array_get_idx(ports,1),"controller","ers-lab");
    reject([&]{plan.position(partial.get());}); // Not a prefix: second member alone.
    Fixture f;
    TransactionStore wal(f.root+"/state");
    auto row=record('c');
    set(row.get(),"kind","membership_fixture");
    json_object_object_add(row.get(),"native_config",plan.expected(0).release());
    wal.start(row.get());
    set(json_object_object_get(row.get(),"native_config"),"target","ers-foreign");
    reject([&]{phase(wal,row.get(),"AWAIT_CONFIRM");});
}
void memberRecovery() {
    for(auto kind:{"bridge","bond"}) for(unsigned cut=0;cut<=4;++cut) {
        Fixture f;
        auto path=f.root+"/journal", inventory=f.root+"/model.json";
        {
            MemberLab lab;
            set(lab.command.get(),"link_type",kind);
            set(lab.policy.get(),"link_type",kind);
            const auto plan=lab.plan();
            auto row=record('a');
            set(row.get(),"kind","membership_fixture");
            auto native=json_object_new_object();
            json_object_object_add(row.get(),"native_config",native);
            networkView::copy(native,"request",lab.command.get());
            networkView::copy(native,"policy",lab.policy.get());
            TransactionStore wal(path);
            writeState(inventory,plan.expected(0).get());
            wal.start(row.get());
            for(std::size_t i=0;i<cut && i<plan.steps();++i) lab.update(plan,inventory,i,false);
            if(cut>=plan.steps()) phase(wal,row.get(),"AWAIT_CONFIRM");
            if(cut==4) {
                phase(wal,row.get(),"ROLLBACK_INTENT");
                phase(wal,row.get(),"ROLLBACK_STARTED");
                lab.update(plan,inventory,plan.steps()-1,true); // interrupted undo
            }
        }
        expect(!unlink(path.c_str()),"Cannot drop membership fixture index");
        TransactionStore restarted(path);
        restarted.recoverIndex();
        Json intent(restarted.current(),json_object_put);
        auto saved=json_object_object_get(intent.get(),"native_config");
        MemberLab lab;
        lab.command.reset(json_object_get(json_object_object_get(saved,"request")));
        lab.policy.reset(json_object_get(json_object_object_get(saved,"policy")));
        const auto plan=lab.plan();
        auto restore=[&] {
            Json state(readState(inventory,4096),json_object_put);
            for(auto at=plan.position(state.get());at>0;--at) lab.update(plan,inventory,at-1,true);
            Json restored(readState(inventory,4096),json_object_put);
            expect(plan.position(restored.get())==0,"Incomplete fixture restore");
        };
        restarted.rollback(intent.get(),restore);
        verify(restarted,"ROLLED_BACK");
        restore(); // already restored: no additional writes
    }
}
void driverWrites() {
    ethtool_cmd device{};
    device.supported=SUPPORTED_100baseT_Full|SUPPORTED_Autoneg;
    device.advertising=ADVERTISED_100baseT_Full|ADVERTISED_Autoneg;
    device.autoneg=AUTONEG_ENABLE;
    const auto initial=networkLink::snapshot(device);
    networkLink::Mode forced{false,100,true,device.advertising};
    int reads=0,writes=0,vendors=0;
    auto read=[&]{++reads; return device;};
    auto write=[&](ethtool_cmd s){++writes; device=s;};
    auto vendor=[&]{++vendors;};
    const auto actual=networkLink::apply(initial,forced,false,false,read,write,vendor);
    expect(forced.matches(actual) && reads==2 && writes==1 && !vendors,"Forced settings not read back");
    const auto restored=networkLink::apply(initial,forced,true,false,read,write,vendor);
    expect(initial.matches(restored) && reads==4 && writes==2,"Autonegotiation not restored");
    networkLink::apply(initial,forced,true,false,read,write,vendor);
    expect(writes==2,"Repeated restoration changed settings");
    reject([&]{networkLink::apply(initial,forced,false,false,read,[](ethtool_cmd){},vendor);});
    reject([&]{networkLink::apply(initial,forced,false,true,read,write,vendor);});
    expect(vendors==1 && writes==2,"Managed adapter fell back to ioctl");
    auto pass=[&]{device=actual; ++vendors;};
    networkLink::apply(initial,forced,false,true,read,write,pass);
    expect(vendors==2 && writes==2,"Managed application not checked");
    reject([&]{networkLink::apply(initial,forced,false,false,read,write,vendor);});
    device.duplex=DUPLEX_HALF;
    reject([&]{networkLink::apply(initial,forced,true,false,read,write,vendor);});
    reject([&]{networkLink::snapshot(device);});
    expect(writes==2,"External change overwritten");
    for(auto bad:{networkLink::Mode{false,1000,false,1},networkLink::Mode{false,10,true,1},
                  networkLink::Mode{true,0,false,0},networkLink::Mode{true,100,true,1}})
        reject([&]{bad.supportedBy(device);});
    device.autoneg=7;
    reject([&]{networkLink::snapshot(device);});
}
void recovery() {
    Fixture f;
    const auto path=f.root+"/journal";
    TransactionStore store(path);
    const auto dir=path+".d/"+std::string(32,'a');
    auto row=record('a');
    f.folder("/journal.d");
    f.folder("/journal.d/"+std::string(32,'a'));
    writeState(path+".preparing",row.get());
    writeState(dir+"/snapshot.json",row.get());
    store.reconcilePreparation();
    expect(!store.current() && access(dir.c_str(),F_OK)!=0,"Unpublished snapshot not reclaimed");
    f.folder("/journal.d/"+std::string(32,'a'));
    writeState(path+".preparing",row.get());
    writeState(dir+"/snapshot.json",row.get());
    writeState(dir+"/intent.json",row.get());
    auto other=record('b');
    reject([&]{store.start(other.get());});
    verify(store,"INTENT");
    reject([&]{phase(store,other.get(),"AWAIT_CONFIRM");});
    // Crash after a marker was fsynced, before the compatibility index changed.
    set(row.get(),"state","AWAIT_CONFIRM");
    writeState(dir+"/applied.json",row.get());
    verify(store,"AWAIT_CONFIRM");
    set(row.get(),"reason","timeout");
    phase(store,row.get(),"ROLLBACK_INTENT");
    phase(store,row.get(),"COMMITTED");
    set(row.get(),"state","ROLLBACK_INTENT");
    writeState(path,row.get());
    verify(store,"COMMITTED");
    reject([&]{phase(store,row.get(),"ROLLBACK_STARTED");});
    other=record('b');
    store.start(other.get());
    verify(store,"INTENT");
    phase(store,other.get(),"AWAIT_CONFIRM");
    phase(store,other.get(),"ROLLBACK_INTENT");
    reject([&]{phase(store,other.get(),"COMMITTED");});
    set(other.get(),"state","ROLLBACK_INTENT");
    int attempts=0;
    store.rollback(other.get(),[&]{
        verify(store,"ROLLBACK_STARTED");
        if(++attempts<3) throw std::runtime_error("Simulated transient fixture failure");
    });
    expect(attempts==3,"Transient restore not retried");
    verify(store,"ROLLED_BACK");
    auto third=record('c');
    store.start(third.get());
    phase(store,third.get(),"ROLLBACK_INTENT");
    json_object_object_add(third.get(),"rollback_attempts",json_object_new_int(2));
    phase(store,third.get(),"ROLLBACK_STARTED");
    reject([&]{phase(store,third.get(),"COMMITTED");});
    Json resumed(store.current(),json_object_put);
    attempts=0;
    store.rollback(resumed.get(),[&]{++attempts; throw std::runtime_error("Simulated permanent failure");});
    verify(store,"ROLLBACK_FAILED");
    expect(attempts==1 && json_object_get_int(json_object_object_get(resumed.get(),"error_code"))==0x4003 &&
           json_object_get_boolean(json_object_object_get(resumed.get(),"needs_attention")),"Crash reset retry budget");
    reject([&]{store.start(row.get());});
}
void lostIndex() {
    for(const std::string state:{"INTENT","AWAIT_CONFIRM","ROLLBACK_INTENT","ROLLBACK_STARTED","ROLLED_BACK","COMMITTED","ROLLBACK_FAILED"}) {
        Fixture fixture;
        const auto path=fixture.root+"/journal";
        TransactionStore store(path);
        auto row=record('d');
        store.start(row.get());
        if(state!="INTENT") phase(store,row.get(),"AWAIT_CONFIRM");
        if(state=="COMMITTED") phase(store,row.get(),"COMMITTED");
        else if(state!="INTENT" && state!="AWAIT_CONFIRM") {
            phase(store,row.get(),"ROLLBACK_INTENT");
            if(state!="ROLLBACK_INTENT") phase(store,row.get(),"ROLLBACK_STARTED");
            if(state=="ROLLBACK_FAILED" || state=="ROLLED_BACK") phase(store,row.get(),state.c_str());
        }
        expect(!unlink(path.c_str()),"Could not simulate missing index");
        store.recoverIndex();
        if(state=="COMMITTED" || state=="ROLLED_BACK") {
            Json data(store.current(),json_object_put);
            expect(!data,"A completed operation was rearmed");
        } else verify(store,state.c_str());
    }
    Fixture fixture;
    const auto path=fixture.root+"/journal";
    TransactionStore store(path);
    auto row=record('e');
    store.start(row.get());
    set(row.get(),"backend","different");
    reject([&]{phase(store,row.get(),"AWAIT_CONFIRM");});
    verify(store,"INTENT");
    expect(!unlink(path.c_str()),"Cannot drop fixture index");
    const auto other=record('f');
    const auto suffix=std::string("/journal.d/")+std::string(32,'f');
    fixture.folder(suffix);
    for(auto file:{"/snapshot.json","/intent.json"}) writeState(fixture.root+suffix+file,other.get());
    reject([&]{store.recoverIndex();});
    expect(access(path.c_str(),F_OK)!=0,"Competing journals were silently selected");
}
void corruption() {
    Fixture f;
    const auto path=f.root+"/txn";
    TransactionStore store(path);
    auto row=record('a');
    reject([&]{store.transition(row.get());});
    set(row.get(),"large",std::string(250000,'x'));
    reject([&]{store.start(row.get());});
    json_object_object_del(row.get(),"large");
    store.start(row.get());
    set(row.get(),"large",std::string(262144,'x'));
    reject([&]{phase(store,row.get(),"AWAIT_CONFIRM");});
    verify(store,"INTENT");
    auto wrong=record('f');
    set(wrong.get(),"state","COMMITTED");
    writeState(path+".d/"+std::string(32,'a')+"/committed.json",wrong.get());
    reject([&]{Json data(store.current(),json_object_put);});
}
}
int main() {
    try {
        config(); probe(); view(); fallback(); advancedEthtool(); cliQueries(); labPort(); topology(); memberPlans(); memberRecovery(); driverWrites(); preview(); recovery(); lostIndex(); corruption();
        std::cout<<"Offline network transaction checks passed: "<<checks<<"\n";
        return 0;
    } catch(const std::exception& error) {
        std::cerr<<"After "<<checks<<" checks: "<<error.what()<<"\n";
        return 1;
    }
}
