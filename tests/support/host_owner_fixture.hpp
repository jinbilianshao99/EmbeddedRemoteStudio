#pragma once

// Test-only private vault backed by memory and an anonymous child stdin pipe.
// Neither real keyrings, command-line secrets, logs nor plaintext key files.
#include <atomic>
#include <QSemaphore>

static int verifyTaskOwner(Monitor& host,const QString& mode,const QByteArray& pem) {
    struct Vault {
        QByteArray record;
        QString target;
        QSemaphore releaseRead;
        std::atomic<int> reads{0},writes{0},removes{0};
    };
    const bool save=mode=="save",legacy=mode=="legacy",first=mode=="first-pin";
    const bool tokenCase=mode=="token",lateOwner=mode=="late-owner";
    const bool recovering=mode=="restore" || mode=="locked" || mode=="different-profile" || lateOwner;
    if(!save && !legacy && !first && !recovering && !tokenCase && mode!="fresh") return 1;
    auto vault=std::make_shared<Vault>();
    QByteArray expectedReceipt;
    if(recovering || mode=="fresh") {
        QFile in;
        if(!in.open(stdin,QIODevice::ReadOnly)) return 1;
        expectedReceipt=in.readLine(100).trimmed();
        vault->record=in.read(512);
        if(!expectedReceipt.startsWith("t-") || vault->record.isEmpty()) return 1;
    }
    CredentialStore::testVault=[vault,mode](CredentialStore::Action op,const QString& target,const QByteArray& data) {
        using Result=CredentialStore::Result;
        const bool login=mode=="token";
        if(login?!CredentialStore::validTarget(target):!TaskOwner::validTarget(target)) return Result{};
        if(op==CredentialStore::Action::Save) {
            ++vault->writes;
            if(login?!CredentialStore::validSecret(data):!TaskOwner::validRecord(target,data)) return Result{};
            vault->target=target;
            vault->record=data;
            return Result{true,{}};
        }
        if(login && target!=vault->target) return Result{};
        if(op==CredentialStore::Action::Read) {
            const int read=++vault->reads;
            if(mode=="locked") return Result{};
            // Deliberately return a valid result *after* disconnect. A bounded
            // barrier avoids timing-dependent sleeps or touching a real vault.
            if((mode=="late-owner" || (login && read==1)) && !vault->releaseRead.tryAcquire(1,4000))
                return Result{};
            // A misplaced record must be rejected even if an OS helper reports success.
            return Result{true,vault->record};
        }
        ++vault->removes;
        if(!login && !TaskOwner::validRecord(target,vault->record)) return Result{};
        vault->record.clear();
        return Result{true,{}};
    };
    const auto fail=[&](const char* reason){
        qWarning()<<"Task owner fixture"<<mode<<reason;
        return 1;
    };
    const auto id=mode=="different-profile"?"profile-B":"profile-A";
    host.setProperty("profileId",id);
    host.useProfile(host.profileData());
    host.setTrustForTest(pem);
    host.persistProfile=[&host,id]{
        DeviceIdentity storage;
        storage.saveProfiles({{id,"Fixture",host.profileData()}});
        return true;
    };
    auto restore=host.findChild<QCheckBox*>("restoreTaskOwner");
    auto keep=host.findChild<QPushButton*>("saveTaskOwner");
    auto discard=host.findChild<QPushButton*>("removeTaskOwner");
    auto start=host.findChild<QPushButton*>("connectDevice");
    auto status=host.findChild<QLabel*>("connectionState");
    auto label=host.findChild<QLabel*>("taskOwnerDetails");
    auto events=host.findChild<QLabel*>("taskEventState");
    if(!restore || !restore->isEnabled() || restore->isChecked() || keep->isEnabled()) return fail("defaults");
    auto disconnectDuringRead=[&] {
        auto endpoint=host.findChild<QLineEdit*>("deviceAddress");
        const bool waiting=waitFor([&]{return vault->reads==1;}) && !host.batchReadyForTest() &&
            start->isEnabled() && bool(host.sessionForTest())==lateOwner;
        if(waiting) start->click();
        const bool locked=waiting && !host.sessionForTest() && !start->isEnabled() &&
            endpoint && !endpoint->isEnabled() && !restore->isEnabled();
        vault->releaseRead.release();
        return waitFor([&]{return start->isEnabled() && start->text()=="连接";}) && locked &&
            !host.sessionForTest() && endpoint->isEnabled() && restore->isEnabled() &&
            status->text()=="已断开" && !label->text().contains("已恢复") && host.taskSummary().isEmpty();
    };
    if(recovering || first) restore->setChecked(true);
    start->click();
    if(lateOwner)
        return disconnectDuringRead() && !vault->writes && !vault->removes ? 0 : fail("late owner read");
    if(mode=="locked" || mode=="different-profile" || first) {
        if(!waitFor([&]{return !host.sessionForTest() && start->isEnabled() &&
                    status->text().contains("任务身份") && start->text()=="连接";}) ||
           vault->reads!=(first?0:1) || vault->writes || !host.taskSummary().isEmpty()) return fail("reject unverified access");
        return 0;
    }
    if(!waitFor([&]{return host.batchReadyForTest() && (legacy || events->text().contains("实时任务"));}))
        return fail("authentication and scoped subscription");
    if(legacy) {
        if(vault->reads || vault->writes || keep->isEnabled() || discard->isEnabled()) return fail("legacy must stay temporary");
        start->click();
        return 0;
    }
    if(!keep->isEnabled() || !discard->isEnabled() || restore->isEnabled()) return fail("live controls");
    if(mode=="fresh") {
        if(vault->reads || vault->writes || !host.taskSummary().isEmpty()) return fail("unexpected opt-in");
        start->click();
        return 0;
    }
    auto confirm=[&](QPushButton* action,QMessageBox::StandardButton answer) {
        if(!action || !action->isEnabled()) return false;
        bool defaultNo=false;
        QTimer::singleShot(0,&host,[&]{
            auto dialog=qobject_cast<QMessageBox*>(QApplication::activeModalWidget());
            if(!dialog) return;
            defaultNo=dialog->defaultButton()==dialog->button(QMessageBox::No);
            dialog->button(answer)->click();
        });
        action->click();
        return defaultNo;
    };
    if(tokenCase) {
        auto token=host.findChild<QLineEdit*>("deviceToken");
        auto useSaved=host.findChild<QCheckBox*>("useSavedCredential");
        auto saveToken=host.findChild<QPushButton*>("saveCredential");
        auto removeToken=host.findChild<QPushButton*>("removeCredential");
        if(!token || !useSaved || useSaved->isChecked() ||
           !confirm(saveToken,QMessageBox::No) || vault->writes ||
           !confirm(saveToken,QMessageBox::Yes) ||
           !waitFor([&]{return removeToken && removeToken->isEnabled();}) ||
           vault->writes!=1 || vault->record!=token->text().toUtf8() ||
           host.profileData()["credential_ref"]!=vault->target ||
           QJsonDocument(host.profileData()).toJson().contains(vault->record)) return fail("token consent and binding");
        start->click();
        token->clear();
        useSaved->setChecked(true);
        if(token->isEnabled() || !useSaved->isEnabled()) return fail("saved token controls");
        start->click();
        if(!disconnectDuringRead()) return fail("late login read");
        // Only a new explicit click can authorize another read and log in.
        start->click();
        if(!waitFor([&]{return host.batchReadyForTest() && events->text().contains("实时任务");}) ||
           vault->reads!=2 || !token->text().isEmpty() || !host.taskSummary().isEmpty())
            return fail("fresh login after disconnect");
        if(!confirm(removeToken,QMessageBox::Yes) || !waitFor([&]{return !useSaved->isChecked();}) ||
           vault->removes!=1 || !vault->record.isEmpty() || !host.profileData()["credential_ref"].toString().isEmpty())
            return fail("remove login credential");
        start->click();
        if(!token->isEnabled() || useSaved->isEnabled()) return fail("manual token controls");
        qInfo()<<"Login credential: private mock, consent, disconnect during lookup, fresh login and deletion passed";
        return 0;
    }
    const auto source=QDir::current().filePath("owner-fixture.bin");
    const auto copy=source+".local";
    if(save) {
        if(!confirm(keep,QMessageBox::No) || vault->writes) return fail("consent default");
        if(!confirm(keep,QMessageBox::Yes) ||
           !waitFor([&]{return label->text().contains("任务身份已保存") && keep->isEnabled();}) ||
           vault->writes!=1 || vault->reads || vault->record.isEmpty()) return fail("opt-in save");
        host.downloadForTest(source,copy);
    }
    const auto receipt=[&]{
        QByteArray found;
        for(const auto& item:host.taskSummary()) {
            const auto row=item.toObject();
            const auto id=row["task_id"].toString().toLatin1();
            if(!id.startsWith("t-")) continue;
            if(!found.isEmpty() || row["status"]!="SUCCEEDED" || row["cancelable"].toBool() ||
               (row["operation"]!="DOWNLOAD" && row["operation"]!="FILE_DOWNLOAD")) return QByteArray{};
            found=id;
        }
        return found;
    };
    if(!waitFor([&]{return host.batchReadyForTest() && !receipt().isEmpty();})) return fail("single receipt");
    const auto key=vault->record.right(64);
    if(QJsonDocument(host.profileData()).toJson().contains(key) ||
       QJsonDocument(host.taskSummary()).toJson().contains(key)) return fail("UI or profile contains owner");
    QDir dir(QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation));
    for(const auto& file:dir.entryList(QDir::Files)) {
        QFile persisted(dir.filePath(file));
        if(!persisted.open(QIODevice::ReadOnly)) return fail("private database read");
        const auto data=persisted.readAll();
        if(data.contains(key) || data.contains(QCryptographicHash::hash(key,QCryptographicHash::Sha256).toHex()))
            return fail("secret persisted outside mock vault");
    }
    if(!save) {
        if(receipt()!=expectedReceipt || vault->reads!=1 || vault->writes ||
           !label->text().contains("已恢复") || QFile::exists(copy)) return fail("recovery replay or wrong identity");
        if(!confirm(discard,QMessageBox::Yes) || !waitFor([&]{return label->text().contains("已删除");}) ||
           vault->removes!=1 || !vault->record.isEmpty() || restore->isChecked()) return fail("delete");
        start->click();
        return 0;
    }
    if(!QFile::rename(copy,copy+".complete")) return fail("download missing");
    const auto request=receipt()+"\n"+vault->record;
    start->click();
    for(const auto& scenario:{"fresh","locked","different-profile","late-owner","restore"}) {
        auto args=QCoreApplication::arguments().mid(1);
        args.last()="test-task-owner-"+QString::fromLatin1(scenario);
        QProcess child;
        child.start(QCoreApplication::applicationFilePath(),args);
        if(!child.waitForStarted(3000) || child.write(request)!=request.size()) return fail("start child");
        child.closeWriteChannel();
        if(!child.waitForFinished(12000)) return fail("child timeout");
        const auto output=child.readAllStandardError()+child.readAllStandardOutput();
        if(output.contains(key)) return fail("secret in output");
        if(child.exitStatus()!=QProcess::NormalExit || child.exitCode()) return fail(scenario);
    }
    qInfo()<<"Task owner: independent Host processes, private mock vault, consent, restored receipt, no replay, locked/mismatch, late lookup, deletion passed";
    return 0;
}
