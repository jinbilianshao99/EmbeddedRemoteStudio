#define STUDIO_HOST_TEST
#include "../host/workspace.hpp"
#include <stdexcept>

namespace {
#define CHECK(condition) do { if(!(condition)) throw std::runtime_error("check failed: " #condition); } while(false)

const QByteArray publicPem=R"pem(-----BEGIN CERTIFICATE-----
MIIBgDCCASegAwIBAgIUEUUOpx020dfQKSxMZSx7rObiZbUwCgYIKoZIzj0EAwIw
FjEUMBIGA1UEAwwLU3R1ZGlvLnRlc3QwHhcNMjYxMjEzMTAzOTUyWhcNMjYxMjE0
MTAzOTUyWjAWMRQwEgYDVQQDDAtTdHVkaW8udGVzdDBZMBMGByqGSM49AgEGCCqG
SM49AwEHA0IABFy2Be8jnV+ksVyHnWx3qOTvc5NAaOAhyS+HAH2Gn39o/PTF//Ae
VT8ex6Hsx0IZ3ClM8JPxVtFu+PwA3iRt0qSjUzBRMB0GA1UdDgQWBBStiBitxbzP
zo4FYuWz/EUhqvbD1zAfBgNVHSMEGDAWgBStiBitxbzPzo4FYuWz/EUhqvbD1zAP
BgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0cAMEQCIAzra/+y0ldW4bxz0EQH
n7BOXs4vb61iHmBfLSnZ7MA7AiAaLGVSe2iPxuhfPcnWCx1q71lYUQtKwcUfe3Bp
taz7Rg==
-----END CERTIFICATE-----
)pem";
const QByteArray marker="DO-NOT-STORE-THIS-MARKER";
const QByteArray fakePrivateBlock="-----BEGIN PRIVATE KEY-----\n"+marker+"\n-----END PRIVATE KEY-----\n";
const QByteArray pin(32,'p');

class FixtureDatabase {
    QString name=QUuid::createUuid().toString();
public:
    QSqlDatabase db=QSqlDatabase::addDatabase("QSQLITE",name);
    explicit FixtureDatabase(const QString& path) {
        db.setDatabaseName(path);
        CHECK(db.open());
    }
    ~FixtureDatabase() {
        db.close();
        db=QSqlDatabase();
        QSqlDatabase::removeDatabase(name);
    }
    void sql(const QString& statement) { workspace_db::execute(db,statement); }
    QVariant value(const QString& statement) { return workspace_db::scalar(db,statement); }
};

void legacy(const QString& path) {
    FixtureDatabase old(path);
    old.sql("CREATE TABLE devices(endpoint TEXT PRIMARY KEY,cert_fingerprint BLOB NOT NULL)");
    old.sql("CREATE TABLE profiles(id TEXT PRIMARY KEY,name TEXT NOT NULL,data BLOB NOT NULL,position INTEGER NOT NULL)");
    QSqlQuery query(old.db);
    CHECK(query.prepare("INSERT INTO devices VALUES('board|19000',?)"));
    query.addBindValue(pin);
    CHECK(query.exec());
    QJsonObject p{{"address","board"},{"control_port",19000},{"data_port",19001},
        {"ca_pem",QString::fromLatin1((publicPem+fakePrivateBlock).toBase64())},
        {"discovery_pin",QString::fromLatin1(pin.toHex())},{"token",QString::fromLatin1(marker)},
        {"nested",QJsonObject{{"password",QString::fromLatin1(marker)}}}};
    CHECK(query.prepare("INSERT INTO profiles VALUES('alpha','设备甲',?,0)"));
    query.addBindValue(QJsonDocument(p).toJson(QJsonDocument::Compact));
    CHECK(query.exec());
}

void checkClean(const QString& path) {
    QFile file(path);
    CHECK(file.open(QIODevice::ReadOnly));
    const auto bytes=file.readAll();
    CHECK(!bytes.contains(marker));
    CHECK(!bytes.contains((publicPem+fakePrivateBlock).toBase64()));
    CHECK(!bytes.contains("BEGIN PRIVATE KEY"));
}

void checkMigration(const QDir& directory) {
    const auto path=directory.filePath("devices.sqlite");
    legacy(path);
    {
        DeviceIdentity store;
        const auto profiles=store.profiles();
        CHECK(profiles.size()==1 && profiles.first().id=="alpha" && profiles.first().name=="设备甲");
        const auto data=profiles.first().data;
        CHECK(data["address"]=="board" && data["control_port"]==19000 && data["data_port"]==19001);
        CHECK(!data.contains("token") && !data.contains("nested"));
        CHECK(QByteArray::fromBase64(data["ca_pem"].toString().toLatin1())==publicPem);
        CHECK(data["discovery_pin"].toString().toLatin1()==pin.toHex());
        CHECK(store.saved("board|19000")==pin);
        const auto db=store.historyDatabase();
        CHECK(workspace_db::scalar(db,"PRAGMA user_version").toInt()==1);
        CHECK(workspace_db::scalar(db,"PRAGMA journal_mode").toString()=="wal");
        CHECK(workspace_db::scalar(db,"PRAGMA foreign_keys").toInt()==1);
        CHECK(db.tables().contains("task_history"));
        bool refused=false;
        try { store.saveProfiles({profiles.first(),profiles.first()}); }
        catch(const std::exception&) { refused=true; }
        CHECK(refused && store.profiles().size()==1);
    }
    checkClean(path);
    const auto files=directory.entryList({"devices.sqlite.v0-*.sqlite"},QDir::Files);
    CHECK(files.size()==1);
    const auto backup=directory.filePath(files.first());
    checkClean(backup);
#ifdef Q_OS_UNIX
    CHECK(!(QFileInfo(backup).permissions()&(QFile::ReadGroup|QFile::ReadOther)));
#endif
    {
        FixtureDatabase old(backup);
        CHECK(old.value("PRAGMA user_version").toInt()==0);
        CHECK(old.value("SELECT cert_fingerprint FROM devices").toByteArray()==pin);
        CHECK(old.value("SELECT name FROM profiles").toString()=="设备甲");
    }
    QTemporaryDir restore;
    CHECK(restore.isValid());
    const auto copy=restore.filePath("restored.sqlite");
    CHECK(QFile::copy(backup,copy));
    {
        FixtureDatabase restored(copy);
        workspace_db::initialize(restored.db);
        CHECK(restored.value("SELECT cert_fingerprint FROM device_pins").toByteArray()==pin);
        CHECK(restored.value("SELECT address FROM connection_profiles").toString()=="board");
    }
    {
        DeviceIdentity reopen;
        CHECK(reopen.profiles().size()==1 && reopen.saved("board|19000")==pin);
        reopen.saveProfiles({{"bravo","设备乙",{{"token",QString::fromLatin1(marker)}}},{"alpha","设备甲",{}}});
        CHECK(reopen.profiles().first().id=="bravo");
        CHECK(reopen.saved("board|19000")==pin);
    }
    CHECK(directory.entryList({"devices.sqlite.v0-*.sqlite"},QDir::Files).size()==1);
    checkClean(path);
    {
        FixtureDatabase newer(restore.filePath("future.sqlite"));
        newer.sql("CREATE TABLE future_only(data TEXT)");
        newer.sql("INSERT INTO future_only VALUES('preserved')");
        newer.sql("PRAGMA user_version=12");
        bool refused=false;
        try { workspace_db::initialize(newer.db); } catch(const std::exception&) { refused=true; }
        CHECK(refused && newer.value("PRAGMA user_version").toInt()==12);
        CHECK(newer.value("SELECT data FROM future_only").toString()=="preserved");
    }
    {
        FixtureDatabase broken(restore.filePath("invalid.sqlite"));
        broken.sql("CREATE TABLE profiles(id TEXT PRIMARY KEY,name TEXT NOT NULL,data BLOB NOT NULL,position INTEGER NOT NULL)");
        broken.sql("INSERT INTO profiles VALUES('z','bad','not-json',0)");
        bool refused=false;
        try { workspace_db::initialize(broken.db); } catch(const std::exception&) { refused=true; }
        CHECK(refused && broken.value("PRAGMA user_version").toInt()==0);
        CHECK(broken.value("SELECT data FROM profiles").toString()=="not-json");
    }
}

// The mock is this very test binary; no desktop keyring or external service.
// Its transport contract rejects secrets in argv or extra stdin bytes.
int mockHelper(int argc,char** argv) {
    const auto verb=QByteArray(argv[1]);
    if(argc!=(verb=="store"?7:6)) return 10;
    for(int i=1;i<argc;++i) if(QByteArray(argv[i]).contains(marker)) return 11;
    if(!CredentialStore::validTarget(QString::fromUtf8(argv[argc-1]))) return 12;
    QFile input,output;
    if(!input.open(stdin,QIODevice::ReadOnly) || !output.open(stdout,QIODevice::WriteOnly)) return 13;
    const auto payload=input.readAll();
    if(verb=="store") return payload==marker?0:14;
    if(!payload.isEmpty()) return 15;
    if(verb=="lookup") return output.write(marker+"\n")==marker.size()+1?0:16;
    return verb=="clear"?0:17;
}

void checkVault() {
    const auto key=CredentialStore::target("alpha","board|19000",pin);
    CHECK(CredentialStore::validTarget(key));
    const auto target=TaskOwner::target("alpha","board|19000",pin,"board-a");
    CHECK(TaskOwner::validTarget(target) && !CredentialStore::validTarget(target));
    CHECK(!TaskOwner::validTarget(key));
    CHECK(workspace_db::publicData({{"credential_ref",target}})["credential_ref"].toString().isEmpty());
    CHECK(!CredentialStore::mock(CredentialStore::Action::Save,target,marker).ok);
    CHECK(CredentialStore::target("beta","board|19000",pin)!=key);
    CHECK(CredentialStore::target("alpha","board|19001",pin)!=key);
    CHECK(CredentialStore::target("alpha","board|19000",QByteArray(32,'q'))!=key);
    CHECK(CredentialStore::target("alpha","board|19000",{}).isEmpty());
    CHECK(!CredentialStore::validTarget(key+"\n"));
    CHECK(!CredentialStore::validSecret(QByteArray("bad\0data",8)));
    CHECK(!CredentialStore::validSecret(QByteArray(2049,'a')));
    CHECK(!workspace_db::publicData({{"credential_ref",QString::fromLatin1(marker)}})["credential_ref"].toString().size());
    CHECK(workspace_db::publicData({{"credential_ref",key}})["credential_ref"]==key);
    using Action=CredentialStore::Action;
    CHECK(CredentialStore::mock(Action::Save,key,marker).ok);
    CHECK(CredentialStore::mock(Action::Read,key).secret==marker);
    CHECK(CredentialStore::mock(Action::Remove,key).ok);
    CHECK(!CredentialStore::mock(Action::Save,key,"rejected").ok);
    CHECK(!CredentialStore::mock(Action::Save,"invalid",marker).ok);
    {
        DeviceIdentity store;
        auto profiles=store.profiles();
        profiles[0].data["credential_ref"]=key;
        store.saveProfiles(profiles);
        CHECK(store.profiles().at(0).data["credential_ref"]==key);
    }
}

void checkCapabilities() {
    ExtensionPanel panel;
    QJsonObject gpio{{"read_only",true},{"operations",QJsonArray{"GPIO_READ","OTHER"}},{"abi_version",1}};
    QJsonObject modules{{"gpio",gpio},{"unreviewed",gpio}};
    CHECK(panel.configure({{"extensions",modules}}));
    auto catalog=panel.findChild<QTreeWidget*>("extensionCatalog");
    auto read=panel.findChild<QPushButton*>("readExtension");
    CHECK(catalog->topLevelItemCount()==2 && read->isEnabled() && !panel.pending());
    read->click();
    CHECK(panel.pending() && panel.request()["operation"]=="GPIO_READ" && !read->isEnabled());
    panel.reply("GPIO_READ",{{"status","success"},{"data",QJsonArray{QJsonObject{{"pin",10},{"value",1},{"available",true}}}}});
    CHECK(panel.findChild<QTreeWidget*>("extensionReadings")->topLevelItemCount()==1);
    catalog->setCurrentItem(catalog->topLevelItem(1)->child(0));
    CHECK(!read->isEnabled() && panel.request().isEmpty());
    for(const auto& unsupported:QList<QJsonObject>{{{"read_only",false},{"operations",QJsonArray{"GPIO_READ"}},{"abi_version",1}},
          {{"read_only",true},{"operations",QJsonArray{"GPIO_READ"}},{"abi_version",2}}}) {
        CHECK(panel.configure({{"extensions",QJsonObject{{"gpio",unsupported}}}}));
        CHECK(!read->isEnabled() && panel.request().isEmpty());
    }
    CHECK(!panel.configure({}));
    DeviceSettings settings;
    settings.connected("board",1,2,pin,{{"enabled",true},{"token",QString::fromLatin1(marker)},{"ticket",42}});
    auto features=settings.findChild<QTreeWidget*>("capabilityList");
    CHECK(features->topLevelItemCount()==1);
    QJsonObject probes{{"epoll",QJsonObject{{"available",true}}},
                       {"pidfd",QJsonObject{{"available",false},{"reason","EPERM"}}},
                       {"readelf",QJsonObject{{"available",true}}},
                       {"readelf_cmd",QJsonObject{{"available",false},{"status","unknown"},
                           {"reason","version_not_verified"},{"path",QString::fromLatin1(marker)}}},
                       {"ss",QJsonObject{{"available",false},{"reason",QString::fromLatin1(marker)}}},
                       {"token",QJsonObject{{"available",true}}}};
    settings.connected("board",1,2,pin,{{"probe",probes}});
    auto group=features->topLevelItem(0);
    CHECK(group->childCount()==4 && group->isExpanded());
    CHECK(group->child(0)->text(1)=="可用" && group->child(1)->text(1).contains("权限不足"));
    CHECK(group->child(2)->text(1).contains("未确认") && group->child(2)->text(1).contains("未验证工具版本"));
    CHECK(group->child(3)->text(0)=="ss_cmd" && !group->child(3)->text(1).contains(QString::fromLatin1(marker)));

    DeviceIdentity store;
    DeviceSession first(store),other(store);
    first.phase=other.phase=DeviceSession::State::Online;
    first.session=1;
    other.session=2;
    other.channels[0].pending=9;
    first.takeoverRequested=true;
    const auto generation=first.generation;
    first.shutdown("done");
    CHECK(generation!=first.generation && !first.takeoverRequested && !first.session && !first.online());
    CHECK(other.online() && other.session==2 && other.channels[0].pending==9);
}

void checkPreview() {
    NetworkPreview preview;
    const auto token=QString(64,'a');
    QJsonObject reply{{"state","PREVIEW"},{"iface","test0"},{"plan_id",token},{"seconds",90},
        {"diff",QJsonObject{{"before","MTU 1500"},{"after","MTU 1400"}}}};
    const QJsonObject original{{"operation","SET_MTU"},{"iface","test0"},{"mtu",1400}};
    for(int trial=0;trial<5;++trial) {
        auto request=original;
        CHECK(preview.begin(request,100) && request["dry_run"].toBool());
        auto response=reply;
        response["operation"]="IGNORED";
        if(trial==1) response["iface"]="test1";
        if(trial==2) response["plan_ttl_ms"]=0;
        const auto text=preview.describe(response,100,1);
        const auto confirmed=preview.take(trial==3?101:100,trial!=4);
        if(!trial) {
            CHECK(!text.isEmpty() && confirmed["operation"]=="SET_MTU" && confirmed["mtu"]==1400);
            CHECK(confirmed["plan_id"]==token && !confirmed.contains("dry_run"));
        } else CHECK(confirmed.isEmpty());
        CHECK(!preview.pending() && preview.take(100,true).isEmpty());
    }
    for(int trial=0;trial<5;++trial) {
        QJsonObject request{{"operation","CHANGE_TOPOLOGY"},{"iface","test0"},{"target","ers-test"},
                            {"action","add"},{"link_type","vlan"},{"vlan_id",42}};
        CHECK(preview.begin(request,100));
        auto result=reply;
        result["kind"]="topology";
        result["target"]=trial==1?"ers-other":"ers-test";
        result["backend"]=trial==2?"vendor":"NetworkManager";
        result["link_type"]="vlan";
        result["new_present"]=trial!=3;
        result["persist"]=true;
        result["vlan_id"]=trial==4?43:42;
        const auto text=preview.describe(result,100,0);
        const auto confirmed=preview.take(100,true);
        if(!trial) {
            CHECK(!text.isEmpty() && confirmed["operation"]=="CHANGE_TOPOLOGY" &&
                  confirmed["target"]=="ers-test" && confirmed["vlan_id"]==42 && confirmed["plan_id"]==token);
        } else CHECK(text.isEmpty() && confirmed.isEmpty());
    }
    MemberPreview members;
    QJsonObject plan{{"operation","PREVIEW_TOPOLOGY_MEMBERS"},{"iface","lan0"},{"target","ers-lab"},
        {"link_type","bridge"},{"members",QJsonArray{"lan0","lan1"}},{"dry_run",true}};
    CHECK(!preview.begin(plan,11)); // the write dialog cannot consume this operation
    QJsonObject response{{"state","PREVIEW_ONLY"},{"kind","member_preview"},{"backend","NetworkManager"},
        {"iface","lan0"},{"target","ers-lab"},{"link_type","bridge"},{"members",QJsonArray{"lan0","lan1"}},
        {"control_iface","mgmt"},{"apply_allowed",false},
        {"steps",QJsonArray{QJsonObject{{"action","create"},{"iface","ers-lab"}},
                           QJsonObject{{"action","attach"},{"iface","lan0"}},QJsonObject{{"action","attach"},{"iface","lan1"}}}},
        {"rollback_steps",QJsonArray{QJsonObject{{"action","detach"},{"iface","lan1"}},
                           QJsonObject{{"action","detach"},{"iface","lan0"}},QJsonObject{{"action","remove"},{"iface","ers-lab"}}}}};
    for(int trial=0; trial<8; ++trial) {
        CHECK(members.begin(plan,11));
        CHECK(!members.begin(plan,11));
        auto result=response;
        if(trial==1) result["apply_allowed"]=true;
        if(trial==2) result["target"]="ers-other";
        if(trial==3) result["plan_id"]=token;
        if(trial==4) result["control_iface"]="lan0";
        if(trial==5) result["rollback_steps"]=QJsonArray{};
        if(trial==6) result["members"]=QJsonArray{"lan1","lan0"};
        const auto message=members.finish(result,trial==7?12:11);
        CHECK(message.isEmpty()==(trial!=0));
        CHECK(!members.pending() && members.finish(result,11).isEmpty());
    }
    plan["members"]=QJsonArray{"lan0","lan0"};
    CHECK(!members.begin(plan,11));

}

void checkMetrics() {
    Telemetry series;
    studio::Sample sample;
    sample.stamp=100000;
    sample.network={{1,100,200},{2,300,400}};
    QJsonObject values{{"ram_bytes",4000},{"ram_used_bytes",1000}};
    series.record(values,&sample,1000);
    CHECK(std::isnan(series.at(0).values[Telemetry::Cpu]));
    CHECK(std::isnan(series.at(0).values[Telemetry::Receive]));
    CHECK(series.at(0).values[Telemetry::Ram]==25);
    sample.stamp+=2000;
    sample.network[0].rx+=100;
    sample.network[1].rx+=300;
    sample.network[1].tx+=800;
    series.record(values,&sample,1000);
    CHECK(series.at(1).values[Telemetry::Receive]==200 && series.at(1).values[Telemetry::Send]==400);
    sample.network[0].rx=0;
    sample.stamp+=1000;
    series.record(values,&sample,1000);
    CHECK(std::isnan(series.at(2).values[Telemetry::Receive]));
    series.pause();
    sample.stamp+=1000;
    series.record(values,&sample,1000);
    CHECK(series.at(3).gap && std::isnan(series.at(3).values[Telemetry::Send]));
    series.clear();
    for(int i=0;i<3700;++i) {
        sample.stamp=1000+1000*i;
        values["cpu_percent"]=i%101;
        series.record(values,&sample,1000);
    }
    CHECK(series.size()==3600 && series.at(0).stamp==101000 && series.at(3599).stamp==3700000);
    MetricChart graph(series);
    graph.resize(graph.sizeHint());
    graph.show();
    for(int metric=0;metric<Telemetry::Count;++metric) {
        graph.select(metric);
        CHECK(!graph.grab().isNull());
    }
    series.clear();
    CHECK(!series.size());
}

void checkWorkspace() {
    Workspace window;
    window.show();
    QApplication::processEvents();
    auto tabs=window.findChild<QTabWidget*>("deviceWorkspaceTabs");
    auto dock=window.findChild<QDockWidget*>("globalTaskDock");
    auto rows=window.findChild<QTreeWidget*>("globalTaskRows");
    CHECK(tabs && dock && rows && tabs->count()==2 && dock->isVisible());
    auto first=static_cast<Monitor*>(tabs->widget(0)),second=static_cast<Monitor*>(tabs->widget(1));
    first->findChild<QLineEdit*>("deviceToken")->setText(QString::fromLatin1(marker));
    studio::Sample sample;
    sample.cores={1200,6500};
    sample.stamp=100000;
    sample.memory[0]=10000;
    sample.memory[1]=6000;
    sample.flags=4;
    sample.disks={{1,1024,512},{0,10000,6000}};
    sample.network={{13,999,444},{99,100,200}};
    first->identityForTest({{"mounts",QJsonArray{QJsonObject{{"index",1},{"path","/media/data"}},
        QJsonObject{{"index",0},{"path","/"}}}},{"interfaces",QJsonArray{QJsonObject{{"index",13},{"name","eth0"}}}},
        {"temperatures",QJsonArray{QJsonObject{{"type","cpu-test"},{"celsius",47.25}}}}});
    first->sampleForTest(sample);
    auto metrics=first->findChild<QTreeWidget*>("systemMetrics");
    for(const auto& label:{"/media/data","/","eth0","ifindex 99","cpu-test","进程采样"})
        CHECK(metrics->findItems(label,Qt::MatchExactly|Qt::MatchRecursive).size()==1);
    CHECK(metrics->findItems("eth0",Qt::MatchExactly|Qt::MatchRecursive).first()->text(1)=="999 / 444");
    CHECK(first->findChild<QTableWidget*>("cpuColumns")->columnCount()==2);
    CHECK(second->findChild<QTableWidget*>("cpuColumns")->columnCount()==0);
    first->taskForTest();
    second->taskForTest();
    window.refreshDockForTest();
    CHECK(rows->topLevelItemCount()==2 && rows->topLevelItem(0)->text(1)==rows->topLevelItem(1)->text(1));
    tabs->tabBar()->moveTab(1,0);
    rows->itemActivated(rows->topLevelItem(0),0);
    CHECK(tabs->currentWidget()==first && first->findChild<QWidget*>("taskCenter")->isVisible());
    dock->toggleViewAction()->trigger();
    CHECK(!dock->isVisible());
    dock->toggleViewAction()->trigger();
    CHECK(dock->isVisible());
    QJsonObject txn{{"id","txn1"},{"state","AWAIT_CONFIRM"},{"remaining_ms",30000}};
    first->txnForTest(txn);
    auto confirm=first->findChild<QPushButton*>("confirmNetwork");
    CHECK(confirm->isEnabled() && !second->findChild<QPushButton*>("confirmNetwork")->isEnabled());
    CHECK(first->findChild<QLabel*>("networkCountdown")->text().contains("剩余"));
    txn["remaining_ms"]=0;
    first->txnForTest(txn);
    CHECK(!confirm->isEnabled());
    txn["remaining_ms"]=30000;
    first->txnForTest(txn);
    CHECK(!confirm->isEnabled()); // stale status must not extend an expired lease
    txn["state"]="ROLLBACK_FAILED";
    first->txnForTest(txn);
    CHECK(first->findChild<QLabel*>("networkTransaction")->text().contains("人工"));
    first->networkForTest({{"interfaces",QJsonArray{QJsonObject{{"name","fixture"},{"speed_mbps",QJsonValue()}}}}});
    auto nets=first->findChild<QTreeWidget*>("networkInterfaces");
    CHECK(nets->topLevelItemCount()==1 && nets->topLevelItem(0)->text(8)=="—");
    CHECK(window.saveWorkspace() && !window.grab().isNull());
    qInfo()<<"Offscreen"<<window.devicePixelRatioF()<<"workspace"<<window.size();
}
}

int main(int argc,char** argv) {
    if(argc>1) return mockHelper(argc,argv);
    QTemporaryDir root;
    if(!root.isValid()) return 1;
    qputenv("XDG_DATA_HOME",root.path().toUtf8());
    qputenv("XDG_CONFIG_HOME",root.path().toUtf8());
    QApplication app(argc,argv);
    app.setApplicationName("ers-workspace-test-"+QUuid::createUuid().toString(QUuid::WithoutBraces));
    const auto directory=QDir(QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation));
    try {
        CHECK(directory.mkpath("."));
        checkMigration(directory);
        checkVault();
        checkCapabilities();
        checkPreview();
        checkMetrics();
        checkWorkspace();
        checkClean(directory.filePath("devices.sqlite"));
        qInfo()<<"Workspace, vault adapter, session isolation, read-only extensions, telemetry and preview checks passed";
        return 0;
    } catch(const std::exception& error) {
        qCritical()<<error.what();
        return 1;
    }
}
