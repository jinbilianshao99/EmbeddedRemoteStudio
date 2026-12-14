// Offline Qt/SQLite tests. No sockets, worker processes or live credentials.
#define STUDIO_HOST_TEST
#include "../host/terminal.hpp"
#include "../host/tasks.hpp"
#include "../host/programs.hpp"
#include <stdexcept>

namespace {
void require(bool ok,const char* message) { if(!ok) throw std::runtime_error(message); }
QVariant value(QSqlDatabase db,const QString& sql) {
    QSqlQuery q(db);
    require(q.exec(sql) && q.next(),"read committed task record");
    return q.value(0);
}
QJsonObject reply(const QJsonValue& data) { return {{"status","success"},{"data",data}}; }
QJsonObject task(const QString& hash,const QString& status,int rev) {
    return {{"task_id","7"},{"operation","RUN_DIAGNOSTIC"},{"module","Command"},{"key_digest",hash},
        {"command","uname"},{"status",status},{"rev",rev},{"output_base64","aGVsbG8="},
        {"output_size",5},{"progress",1000},{"cancelable",false}};
}
QString runTask(QSqlDatabase db,QSqlDatabase inspect) {
    Tasks tasks;
    tasks.bindHistory(db,"trusted-A");
    tasks.setSupported(true);
    auto shell=tasks.findChild<QPushButton*>("runShell");
    auto timeout=tasks.findChild<QSpinBox*>("shellTimeout");
    require(shell && timeout,"shell controls");
    tasks.setShellPolicy(false,1250);
    tasks.setSupported(true);
    require(!shell->isEnabled() && !timeout->isEnabled(),"shell must stay disabled");
    tasks.setShellPolicy(true,1250);
    require(shell->isEnabled() && timeout->value()==0 && timeout->text().contains("1.25"),"device timeout");
    tasks.setShellPolicy(false,1250);
    QString key;
    tasks.wake=[&] {
        key=value(inspect,"SELECT idempotency_key FROM task_history WHERE device_id='trusted-A' AND rev=0").toString();
        require(!key.isEmpty(),"key was not COMMITted before transport wake");
        const auto req=tasks.request();
        require(req["idempotency_key"]==key && req["operation"]=="RUN_DIAGNOSTIC","dispatch key differs from commit");
    };
    auto run=tasks.findChild<QPushButton*>("runDiagnostic");
    require(run && run->isEnabled(),"diagnostic button");
    run->click();
    require(!key.isEmpty(),"no dispatch");
    // Simulate loss of the first acknowledgement by discarding the entire page.
    return key;
}
void reconcile(QSqlDatabase db,const QString& hash) {
    Tasks tasks;
    tasks.bindHistory(db,"trusted-A");
    tasks.setSupported(true);
    tasks.requestResume();
    require(tasks.resumeRequest()["last_seen_rev"].toInteger()==0,"unconfirmed submission has no guessed revision");
    const auto done=task(hash,"SUCCEEDED",9);
    tasks.showReply(reply(QJsonObject{{"tasks",QJsonArray{done}}}),"RESUME_SESSION");
    require(value(db,"SELECT rev FROM task_history WHERE task_id='7'").toInt()==9,"lost ACK reconciliation");
    require(value(db,"SELECT retry_safe FROM task_history WHERE task_id='7'").toInt()==0,"key still replayable");
    auto stale=task(hash,"RUNNING",5);
    tasks.showReply(reply(QJsonArray{stale}),"LIST_TASKS");
    stale["rev"]=9;
    tasks.showReply(reply(QJsonObject{{"tasks",QJsonArray{stale}}}),"RESUME_SESSION");
    const auto summary=tasks.summary().at(0).toObject();
    require(summary["status"]=="SUCCEEDED" && !summary.contains("key_digest") && !summary.contains("output_base64") &&
            !summary.contains("command") && !summary["cancelable"].toBool(),"revision regression or summary leak");
    require(value(db,"SELECT status FROM task_history WHERE task_id='7'").toInt()==3,"durable revision regression");
    tasks.transferStarted("UPLOAD","private-local-path");
    const auto local=tasks.summary().last().toObject();
    require(local["operation"]=="UPLOAD" && !local.contains("detail") && !local["cancelable"].toBool(),"local summary");
    tasks.reset(true);
    tasks.bindHistory(db,"trusted-B");
    require(tasks.summary().isEmpty(),"peer data crossed identities");
}
void restart(QSqlDatabase db,const QString& hash) {
    Tasks tasks;
    tasks.bindHistory(db,"trusted-A");
    tasks.setSupported(true);
    auto request=tasks.resumeRequest();
    require(request["last_seen_rev"].toInteger()==9 && request["known_task_ids"].toArray().contains("7"),"resume after Host restart");
    tasks.showReply(reply(QJsonArray{task(hash,"SUCCEEDED",9)}),"LIST_TASKS");
    auto preview=tasks.findChild<QPlainTextEdit*>("diagnosticOutput");
    require(preview && preview->toPlainText()=="hello","hydrate equal revision from metadata-only cache");
    tasks.showReply(reply(QJsonObject{{"missing_ids",QJsonArray{"7"}}}),"RESUME_SESSION");
    tasks.showReply(reply(QJsonArray{}),"LIST_TASKS");
    require(tasks.summary().at(0).toObject()["status"]=="UNKNOWN" && !preview->toPlainText().contains("hello"),
            "missing task is still actionable");
    tasks.showReply(reply(QJsonArray{task(hash,"SUCCEEDED",10)}),"LIST_TASKS");
    require(tasks.summary().at(0).toObject()["status"]=="SUCCEEDED","newer confirmation not accepted");
}
void failClosed(QSqlDatabase db) {
    Tasks tasks;
    tasks.bindHistory(db,"trusted-A");
    tasks.setSupported(true);
    bool sent=false;
    tasks.wake=[&] { sent=true; };
    QSqlQuery q(db);
    require(q.exec("PRAGMA query_only=ON"),"read only");
    tasks.findChild<QPushButton*>("runDiagnostic")->click();
    require(!sent && !tasks.hasPending(),"diagnostic sent despite write failure");
    require(q.exec("PRAGMA query_only=OFF"),"restore write");
    TaskHistory history;
    QJsonArray rows;
    require(history.bind(db,"trusted-B",rows),"bind profile");
    bool reused=false;
    QString key,again;
    const QJsonObject args{{"argument","private-value-fixture"}};
    require(history.prepare("echo",args,key,reused) && !reused,"new key");
    require(history.prepare("echo",args,again,reused) && reused && key==again,"explicit retry key");
    require(!value(db,"SELECT params FROM task_history WHERE device_id='trusted-B'").toString().contains("private-value-fixture"),
            "raw argument persisted");
    require(history.reject(key,5001) && history.prepare("echo",args,again,reused) && !reused && key!=again,"failed request reused");
}
void terminalUi() {
    TerminalCenter center;
    center.useEndpoint(true,"host-A+key-A");
    center.findChild<QPushButton*>("openPty")->click();
    auto req=center.nextRequest();
    require(req["operation"]=="PTY_OPEN","terminal open");
    center.reply(req,reply(QJsonObject{{"pty_id","id-1"},{"reattach_token","ephemeral"}}));
    const auto tabs=center.findChild<QTabWidget*>("ptyTabs");
    require(tabs && tabs->count()==1,"terminal view");
    auto console=static_cast<TerminalConsole*>(tabs->currentWidget());
    const QByteArray red="\033[31mRED\033[0m";
    req=center.nextRequest();
    center.reply(req,reply(QJsonObject{{"output_base64",QString::fromLatin1(red.toBase64())},
                                       {"next_offset",red.size()},{"input_credit",4}}));
    require(console->hasRedCell() && console->visibleText().contains("RED"),"ANSI foreground color");
    QKeyEvent ctrl(QEvent::KeyPress,Qt::Key_C,Qt::ControlModifier);
    QKeyEvent up(QEvent::KeyPress,Qt::Key_Up,Qt::NoModifier);
    QApplication::sendEvent(console,&ctrl);
    QApplication::sendEvent(console,&up);
    req=center.nextRequest();
    require(QByteArray::fromBase64(req["input_base64"].toString().toLatin1())==QByteArray::fromHex("031b5b41"),
            "Ctrl+C or Up encoding");
    center.reply(req,reply(QJsonObject{{"output_base64",""},{"next_offset",red.size()}}));
    center.findChild<QPushButton*>("resizePty")->click();
    req=center.nextRequest();
    require(req["operation"]=="PTY_RESIZE" && req["cols"].toInt()>=20,"resize");
    center.reply(req,reply(QJsonObject{}));
    center.disconnected();
    auto restore=center.findChild<QPushButton*>("restorePty");
    center.useEndpoint(true,"host-B+key-B");
    require(!restore->isEnabled() && !center.needsPulse() && center.nextRequest().isEmpty(),"identity isolation");
    center.useEndpoint(true,"host-A+key-A");
    require(restore->isEnabled() && center.nextRequest().isEmpty(),"must explicitly restore");
    restore->click();
    req=center.nextRequest();
    require(req["operation"]=="PTY_ATTACH" && req["reattach_token"]=="ephemeral" &&
            req["last_seq"].toInteger()==red.size(),"explicit resume cursor");
    center.reply(req,reply(QJsonObject{}));
    center.findChild<QPushButton*>("listPty")->click();
    req=center.nextRequest();
    require(req["operation"]=="PTY_LIST","session inventory");
    center.reply(req,reply(QJsonArray{QJsonObject{{"read_paused",true}}}));
    require(center.findChild<QLabel*>("ptyStatus")->text().contains("1"),"PTY backpressure status");
    req=center.nextRequest();
    center.reply(req,reply(QJsonObject{{"output_base64","YQ=="},{"next_offset",99999}}));
    require(!center.needsPulse() && restore->isEnabled(),"invalid cursor not paused");
}
void binaryTerminalUi() {
    auto rejected=[](auto callback) {
        try { callback(); }
        catch(const std::runtime_error&) { return true; }
        return false;
    };
    TerminalCenter center;
    center.useEndpoint(true,"device-A|spki",true);
    auto open=center.findChild<QPushButton*>("openPty");
    auto restore=center.findChild<QPushButton*>("restorePty");
    auto tabs=center.findChild<QTabWidget*>("ptyTabs");
    auto status=center.findChild<QLabel*>("ptyStatus");
    open->click();
    auto request=center.nextRequest();
    require(request["operation"]=="PTY_OPEN" && request["binary"]==true && !open->isEnabled(),
            "binary negotiation requires explicit open");
    QJsonObject data{{"pty_id","alpha"},{"reattach_token","only-in-memory"},{"stream_id",8},
                     {"offset",0},{"window_bytes",65536},{"input_credit",8192}};
    center.reply(request,reply(data));
    require(!center.needsPulse() && center.nextRequest().isEmpty(),"no polling in binary mode");
    auto view=static_cast<TerminalConsole*>(tabs->currentWidget());
    view->input(QByteArray(8193,'x'));
    require(!center.pending() && status->text().contains("已满"),"input cap is all or nothing");
    view->input(QByteArray(8192,'A'));
    const auto sent=center.takeInput();
    require(sent.stream==8 && sent.sequence==0 && sent.bytes.size()==8192,"initial credit");
    view->input("abcd");
    require(center.takeInput().bytes.isEmpty(),"withhold data without credit");
    QJsonObject credit{{"operation","WINDOW_UPDATE"},{"stream_id",8},{"sequence",1},{"credit_bytes",2}};
    center.grant(credit);
    const auto partial=center.takeInput();
    require(partial.sequence==1 && partial.bytes=="ab","partial input release");
    credit["credit_bytes"]=8190;
    center.grant(credit);
    const auto suffix=center.takeInput();
    require(suffix.sequence==2 && suffix.bytes=="cd","partial grant sharing sequence");
    credit["credit_bytes"]=5;
    require(rejected([&]{center.grant(credit);}),"over-credit rejected");
    credit["sequence"]=3;
    credit["credit_bytes"]=4;
    center.grant(credit);
    require(!center.pending(),"input not retried");
    const QByteArray marker="unit";
    center.output(8,0,studio::More,marker);
    center.output(8,1,studio::More,marker);
    const auto ack=center.nextRequest();
    require(ack["operation"]=="WINDOW_UPDATE" && ack["stream_id"]==8 && ack["credit_bytes"]==8 &&
            ack["sequence"]==2 && view->visibleText().contains("unitunit"),"rendered output credit");
    center.reply(ack,reply(QJsonObject{}));
    require(rejected([&]{center.output(8,3,studio::More,"skip");}),"output gap rejected");
    require(rejected([&]{center.output(10,2,studio::More,"cross");}),"wrong stream rejected");
    view->input("not-replayed");
    require(center.takeInput().sequence==3,"uncertain frame offered");
    view->input("discard");
    center.disconnected();
    center.useEndpoint(true,"device-B|spki",true);
    require(!restore->isEnabled() && !center.pending(),"new peer cannot claim tab");
    center.useEndpoint(true,"device-A|spki",false);
    require(!restore->isEnabled() && center.nextRequest().isEmpty(),"no silent downgrade to polling");
    center.useEndpoint(true,"device-A|spki",true);
    require(restore->isEnabled() && tabs->tabText(0).contains("未知") && !center.pending(),"uncertainty visible");
    restore->click();
    request=center.nextRequest();
    require(request["operation"]=="PTY_ATTACH" && request["binary"]==true && request["last_seq"]==8 &&
            request["reattach_token"]=="only-in-memory","explicit restore with byte cursor");
    data.remove("reattach_token");
    data["offset"]=8;
    data["stream_id"]=10;
    center.reply(request,reply(data));
    require(center.takeInput().bytes.isEmpty() && center.nextRequest().isEmpty(),"reattach replayed input");
    center.output(10,0,studio::Fin|studio::Failed,"28678 terminal stream reset");
    require(status->text().contains("中断") && restore->isEnabled(),"stream reset surfaced");
    restore->click();
    request=center.nextRequest();
    data["stream_id"]=12;
    center.reply(request,reply(data));
    center.output(12,0,studio::Fin,{});
    require(!restore->isEnabled() && !center.hasSessions(),"clean terminal exit");

    PtyStream window;
    window.open(data,8);
    for(quint32 i=0;i<8;++i) {
        window.validate(i,studio::More,8192,qint64(i)*8192);
        window.rendered(8192);
    }
    require(rejected([&]{window.validate(8,studio::More,1,65536);}),"render window bounded");
    window.acknowledge();
    require(rejected([&]{window.validate(8,studio::More,1,65536);}),"outstanding ACK still occupies window");
    window.acknowledged();
    window.validate(8,studio::More,1,65536);
    require(rejected([&]{window.open(data,7);}),"resume offset mismatch");
}
void templateUi(QSqlDatabase db) {
    Tasks tasks;
    tasks.bindHistory(db,"test-form");
    tasks.setSupported(true);
    tasks.setTemplates(QJsonArray{QJsonObject{{"label","Test"},{"id","safe"},{"parameters",QJsonArray{
        QJsonObject{{"name","label"},{"type","string"},{"pattern","^[A-Z]+$"}},
        QJsonObject{{"name","count"},{"type","integer"},{"min",1},{"max",3},{"required",false}},
        QJsonObject{{"name","dry"},{"type","boolean"},{"required",false}}}}}});
    bool observed=false;
    QTimer::singleShot(1,&tasks,[&] {
        auto dialog=tasks.findChild<QDialog*>();
        if(!dialog) return;
        auto label=dialog->findChild<QLineEdit*>("diagnostic_label");
        auto count=dialog->findChild<QCheckBox*>("include_count");
        auto dry=dialog->findChild<QCheckBox*>("include_dry");
        if(!label || !count || !dry || !label->placeholderText().contains("^[A-Z]+$") || dry->isEnabled()) {
            dialog->reject(); return;
        }
        count->setChecked(true);
        observed=dry->isEnabled();
        label->setText("ABC");
        dialog->findChild<QDialogButtonBox*>()->button(QDialogButtonBox::Ok)->click();
    });
    tasks.findChild<QPushButton*>("runDiagnostic")->click();
    const auto args=tasks.request()["arguments"].toObject();
    require(observed && args["label"]=="ABC" && args["count"]==1 && !args.contains("dry"),"optional form suffix");
}


void programLogUi() {
    Programs programs;
    const auto profiles=reply(QJsonArray{QJsonObject{{"id","mock"},{"stdout_base64","c25hcA=="}}});
    auto& log=programs.live;
    auto follow=log.findChild<QPushButton*>("programLogFollow");
    auto resume=log.findChild<QPushButton*>("programLogResume");
    auto text=log.findChild<QPlainTextEdit*>("programLogText");
    auto state=log.findChild<QLabel*>("programLogState");
    programs.setSupported(true);
    programs.showReply(profiles);
    require(!follow->isEnabled() && state->text().contains("快照"),"unsupported must not claim live");
    programs.setSupported(true,false,true,"peer");
    programs.showReply(profiles);
    follow->click();
    const auto start=log.request();
    require(start["operation"]=="SUBSCRIBE_LOG" && start["which"]=="stdout" &&
            start["profile_id"]=="mock" && start["tail_bytes"]==24576,"profile and channel");
    QJsonObject details{{"kind","LOG_STREAM"},{"stream_id",6},{"sequence",0},{"window_bytes",65536},
                        {"offset",10},{"epoch","generation"}};
    log.reply("SUBSCRIBE_LOG",reply(details));
    for(int n=0;n<4;++n) {
        const QByteArray payload(24576,'A'+n);
        log.chunk(n,studio::More,payload);
        const auto ack=log.request();
        require(ack["operation"]=="WINDOW_UPDATE" && ack["sequence"]==n+1 &&
                ack["stream_id"]==6 && ack["credit_bytes"]==payload.size(),"ordered byte credit");
        log.reply("WINDOW_UPDATE",reply(QJsonObject{}));
    }
    programs.reset(true);
    programs.setSupported(true,false,true,"peer");
    programs.showReply(profiles);
    require(text->isReadOnly() && text->toPlainText().size()==65536 &&
            text->toPlainText().endsWith('D') && resume->isEnabled(),"bounded log and resume");
    resume->click();
    const auto cursor=log.request();
    require(cursor["epoch"]=="generation" && cursor["offset"]==98314 && !cursor.contains("tail_bytes"),"resume offset");
    details["offset"]=98314;
    log.reply("SUBSCRIBE_LOG",reply(details));
    log.chunk(0,studio::Fin|studio::Failed,"expired");
    programs.showReply(profiles);
    require(!resume->isEnabled() && state->text().contains("缺口") && follow->isEnabled(),"explicit gap");
    follow->click();
    log.request();
    log.reply("SUBSCRIBE_LOG",reply(details));
    log.suspend();
    require(log.request()["operation"]=="CLOSE_STREAM","close on pause");
    log.reply("CLOSE_STREAM",reply(QJsonObject{}));
    require(resume->isEnabled(),"resume paused stream");
    programs.reset(true);
    programs.setSupported(true,false,true,"other peer");
    programs.showReply(profiles);
    require(!resume->isEnabled() && text->toPlainText().isEmpty(),"no cross-device cursor");
}

void durableTaskOwner(QSqlDatabase db) {
    const QByteArray pin(32,'P');
    const auto target=TaskOwner::target("alpha","board|19000",pin,"board-a");
    require(TaskOwner::validTarget(target),"valid authenticated task binding");
    require(TaskOwner::target("alpha","board|19000",pin,"device-agent").isEmpty() &&
            TaskOwner::target("alpha","board|19000",pin,{}).isEmpty() &&
            TaskOwner::target("alpha","board|19000",{},"board-a").isEmpty() &&
            TaskOwner::target({},"board|19000",pin,"board-a").isEmpty(),"no generic, unpinned or anonymous owner");
    const auto snapshot=reply(QJsonObject{{"stream_id",2147483646},{"window_bytes",65536},
        {"sequence",0},{"rev",0},{"tasks",QJsonArray{}},{"missing_ids",QJsonArray{}}});
    QByteArray protectedRecord;
    QString key,scope;
    {
        TaskEvents before;
        before.configure(true,target);
        require(before.vaultRecord(target).isEmpty(),"only live owners can be stored");
        key=before.request()["owner_key"].toString();
        before.reply("SUBSCRIBE_TASKS",snapshot);
        protectedRecord=before.vaultRecord(target);
        scope=before.historyScope();
        require(TaskOwner::validRecord(target,protectedRecord) && !scope.isEmpty() &&
                !scope.contains(key) && before.vaultRecord(target+"x").isEmpty(),"public identity and secret separated");
    }
    // No command is dispatched. Only reconstruct an unconfirmed diagnostic
    // metadata record and verify explicit retry key continuity and isolation.
    QString pending;
    bool reused=false;
    QJsonArray ignored;
    {
        TaskHistory prior;
        require(prior.bind(db,scope,ignored) && prior.prepare("fixture-status",{},pending,reused) &&
                !reused,"commit private idempotency scope");
    }
    TaskEvents after;
    after.configure(true,target,protectedRecord);
    require(after.request()["owner_key"]==key && after.historyScope()==scope,"restore owner after restart");
    TaskHistory restored;
    QString retry;
    require(restored.bind(db,after.historyScope(),ignored) && restored.prepare("fixture-status",{},retry,reused) &&
            reused && retry==pending,"same owner must recover unconfirmed idempotency key");
    const auto encoded=value(db,"SELECT device_id FROM task_history WHERE operation='RUN_DIAGNOSTIC' LIMIT 1").toString();
    require(encoded==scope && !encoded.contains(key) &&
            !encoded.contains(QString::fromLatin1(QCryptographicHash::hash(key.toUtf8(),QCryptographicHash::Sha256).toHex())),
            "credential material leaked into task history");
    after.reply("SUBSCRIBE_TASKS",{{"status","error"},{"code",0x1003}});
    require(!after.ready() && !after.legacy(),"no downgrade of selected identity");
    after.reset(false);
    after.configure(true,target);
    require(after.request()["owner_key"]!=key && after.historyScope()!=scope,"new session is private by default");
    require(restored.bind(db,after.historyScope(),ignored) && restored.prepare("fixture-status",{},retry,reused) &&
            !reused && retry!=pending,"fresh identity unexpectedly reused a previous diagnostic key");
    for(const auto& other:{TaskOwner::target("beta","board|19000",pin,"board-a"),
                           TaskOwner::target("alpha","board|19001",pin,"board-a"),
                           TaskOwner::target("alpha","board|19000",QByteArray(32,'X'),"board-a"),
                           TaskOwner::target("alpha","board|19000",pin,"board-b")}) {
        require(!TaskOwner::validRecord(other,protectedRecord),"mismatched binding");
        TaskEvents wrong;
        bool refused=false;
        try { wrong.configure(true,other,protectedRecord); }
        catch(const std::exception&) { refused=true; }
        require(refused && !wrong.pending() && wrong.request().isEmpty(),"mismatch must not dispatch");
    }
    require(!TaskOwner::validRecord(target,protectedRecord+"x") &&
            !TaskOwner::validRecord(target,protectedRecord.chopped(1)+"z"),"malformed vault record");
    TaskEvents legacy;
    legacy.configure(false,{});
    require(legacy.legacy() && legacy.vaultRecord(target).isEmpty(),"legacy must not consult saved identity");
}

void eventUi() {
    const auto snapshot=reply(QJsonObject{{"stream_id",2147483646},{"window_bytes",65536},
        {"sequence",0},{"rev",0},{"tasks",QJsonArray{}},{"missing_ids",QJsonArray{}}});
    auto event=[](const QString& state,int rev) {
        return QJsonDocument(QJsonObject{{"event","TASK_UPDATED"},{"task_id","t-110-2"},
            {"module","Network"},{"operation","SET_MTU"},{"receipt",true},{"progress",65535},
            {"status",state},{"rev",rev},{"cancelable",true},{"path","private-data-must-not-appear"},
            {"command","private-data-must-not-appear"}}).toJson(QJsonDocument::Compact);
    };
    Tasks tasks;
    tasks.setSupported(true);
    tasks.configureEvents(true,"endpoint-A:pin");
    require(!tasks.available() && !tasks.polling() && tasks.eventPending(),"subscribe before commands");
    auto request=tasks.eventRequest();
    const auto key=request["owner_key"].toString();
    require(request["operation"]=="SUBSCRIBE_TASKS" && key.size()==64 && request["last_seen_rev"]==0,
            "private owner and full scoped snapshot");
    tasks.eventReply("SUBSCRIBE_TASKS",snapshot);
    require(tasks.available() && !tasks.polling(),"live tasks enabled");
    studio::Header h;
    h.module=studio::Task;
    h.type=studio::Event;
    h.stream=2147483646;
    const auto newer=event("SUCCEEDED",11),older=event("RUNNING",10);
    tasks.eventFrame(h,newer);
    h.sequence++;
    tasks.eventFrame(h,older);
    tasks.render();
    const auto projected=tasks.summary();
    const auto entry=projected.first().toObject();
    auto widget=tasks.findChild<QTreeWidget*>("taskEntries");
    require(projected.size()==1 && entry["status"]=="SUCCEEDED" && !entry["cancelable"].toBool() &&
            !QJsonDocument(projected).toJson().contains("private-data") &&
            !QJsonDocument(projected).toJson().contains(key.toUtf8()) &&
            widget->topLevelItem(0)->text(1)=="Network · SET_MTU" &&
            widget->topLevelItem(0)->text(5)=="11","read-only sanitized revision merge");
    request=tasks.eventRequest();
    require(request["operation"]=="WINDOW_UPDATE" && request["sequence"]==2 &&
            request["credit_bytes"].toInteger()==newer.size()+older.size(),"exact byte credit including stale rows");
    h.sequence++;
    h.flags=studio::Fin|studio::Failed;
    tasks.eventFrame(h,R"({"event":"TASK_RESET","code":28678})");
    tasks.eventReply("WINDOW_UPDATE",{{"status","error"},{"code",0x7005}});
    require(tasks.eventPending() && !tasks.available() && !tasks.polling(),"gap reopens without polling");
    request=tasks.eventRequest();
    require(request["owner_key"]==key && request["last_seen_rev"]==0,"resnapshot same scope");
    tasks.eventReply("SUBSCRIBE_TASKS",snapshot);
    require(tasks.summary().isEmpty(),"old receipts survived snapshot");
    auto running=task({},"RUNNING",14);
    running["cancelable"]=true;
    tasks.showReply(reply(QJsonArray{running}),"LIST_TASKS");
    for(auto button:tasks.findChildren<QPushButton*>())
        if(button->text()=="取消选中任务") button->click();
    require(tasks.hasPending(),"synthetic cancellation pending before gap");
    h.sequence=0;
    tasks.eventFrame(h,R"({"event":"TASK_RESET","code":28678})");
    require(tasks.eventRequest()["operation"]=="SUBSCRIBE_TASKS","resnapshot after a second gap");
    tasks.eventReply("SUBSCRIBE_TASKS",{{"status","error"},{"code",0x1003}});
    require(!tasks.hasPending(),"blocked event scope must drop unsent actions");
    require(!tasks.polling() && !tasks.available(),"active owner scope must not downgrade after a gap");
    tasks.reset(true);
    tasks.configureEvents(true,"endpoint-A:pin");
    require(tasks.eventRequest()["owner_key"]==key,"transient same peer continuity");
    tasks.eventReply("SUBSCRIBE_TASKS",{{"status","error"},{"code",0x7003}});
    require(!tasks.polling() && !tasks.available() && !tasks.eventPending(),"failure must not fall back");
    tasks.reset(true);
    tasks.configureEvents(true,"endpoint-B:pin");
    const auto other=tasks.eventRequest()["owner_key"].toString();
    require(other!=key,"owner crossed endpoints");
    tasks.reset();
    tasks.configureEvents(true,"endpoint-B:pin");
    require(tasks.eventRequest()["owner_key"]!=other,"manual disconnect did not revoke owner");
    tasks.eventReply("SUBSCRIBE_TASKS",{{"status","error"},{"code",0x1003}});
    require(tasks.polling(),"explicit compatibility mode");
}

void verify() {
    eventUi();
    programLogUi();
    QTemporaryDir tmp;
    require(tmp.isValid(),"private task directory");
    auto db=QSqlDatabase::addDatabase("QSQLITE","runtime-main");
    db.setDatabaseName(tmp.filePath("tasks.sqlite"));
    require(db.open(),"open SQLite");
    QSqlQuery create(db);
    require(create.exec("CREATE TABLE task_history(id INTEGER PRIMARY KEY, task_id TEXT, device_id TEXT NOT NULL,"
       "idempotency_key TEXT UNIQUE,module INTEGER, operation TEXT, params TEXT,status INTEGER, rev INTEGER,"
       "error_code INTEGER, error_message TEXT,create_ms INTEGER,finish_ms INTEGER,retry_safe INTEGER DEFAULT 0)"),"schema");
    auto other=QSqlDatabase::cloneDatabase(db,"runtime-inspector");
    require(other.open(),"second SQLite connection");
    durableTaskOwner(db);
    const auto key=runTask(db,other);
    const auto hash=QString::fromLatin1(QCryptographicHash::hash(key.toUtf8(),QCryptographicHash::Sha256).toHex());
    reconcile(db,hash);
    restart(db,hash);
    failClosed(db);
    terminalUi();
    binaryTerminalUi();
    templateUi(db);
    other.close();
    db.close();
}
}

int main(int argc,char** argv) {
    QApplication app(argc,argv);
    try { verify(); }
    catch(const std::exception& e) { qCritical("%s",e.what()); return 1; }
    qInfo("Host task fixtures passed: commit order, identity, lost ACK, restart, revision, write failure, owner-scoped task events and binary/legacy PTY");
    return 0;
}
