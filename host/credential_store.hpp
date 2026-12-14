#pragma once

#include <QtCore>
#include "task_owner.hpp"
#include <functional>
#include <memory>
#ifdef Q_OS_WIN
#include <qt_windows.h>
#include <wincred.h>
#endif

// No plaintext fallback and no environment/PATH-selected executable.
// Input is sent over stdin. Nothing returned by an OS helper enters the log.
class CredentialStore {
public:
    enum class Action { Save, Read, Remove };
    struct Result { bool ok=false; QByteArray secret; };
    static QString target(const QString& profile,const QString& endpoint,const QByteArray& pin) {
        if(profile.isEmpty() || endpoint.isEmpty() || pin.size()!=32 ||
           profile.contains(QChar()) || endpoint.contains(QChar())) return {};
        return "Studio/device/"+QString::fromLatin1(QCryptographicHash::hash(
            profile.toUtf8()+'\0'+endpoint.toUtf8()+'\0'+pin,QCryptographicHash::Sha256).toHex());
    }
    static bool validTarget(const QString& key) {
        static const QRegularExpression allowed(R"(\AStudio/device/[0-9a-f]{64}\z)");
        return allowed.match(key).hasMatch();
    }
    static bool validSecret(const QByteArray& bytes) {
        return !bytes.isEmpty() && bytes.size()<=2048 && !bytes.contains('\0') &&
            !bytes.contains('\r') && !bytes.contains('\n') && QString::fromUtf8(bytes).toUtf8()==bytes;
    }
#ifdef STUDIO_HOST_TEST
    // Test binaries only. Production never selects a helper via PATH or an environment variable.
    inline static std::function<Result(Action,const QString&,const QByteArray&)> testVault;
#endif
    static bool supported() {
#ifdef STUDIO_HOST_TEST
        if(testVault) return true;
#endif
#ifdef Q_OS_WIN
        return true;
#elif defined(Q_OS_LINUX)
        const QFileInfo tool("/usr/bin/secret-tool");
        return tool.isFile() && tool.isExecutable() && tool.ownerId()==0 &&
            !(tool.permissions()&(QFile::WriteGroup|QFile::WriteOther));
#else
        return false;
#endif
    }
private:
    // Device tokens and task owner records have disjoint namespaces. A
    // task target must never be accepted as a profile's login credential_ref.
    static bool admissible(Action action,const QString& key,const QByteArray& bytes) {
        if(TaskOwner::validTarget(key))
            return action!=Action::Save || TaskOwner::validRecord(key,bytes);
        return validTarget(key) && (action!=Action::Save || validSecret(bytes));
    }
    static Result helper(const QString& binary,Action action,const QString& key,const QByteArray& bytes) {
        if(!admissible(action,key,bytes)) return {};
        QStringList args;
        if(action==Action::Save) args<<"store"<<"--label=Host Studio";
        else args<<(action==Action::Read?"lookup":"clear");
        args<<"application"<<"HostStudio"<<"target"<<key;
        QProcess job;
        job.setStandardErrorFile(QProcess::nullDevice());
        job.start(binary,args);
        if(!job.waitForStarted(2000)) return {};
        if(action==Action::Save && job.write(bytes)!=bytes.size()) return {};
        job.closeWriteChannel();
        if(!job.waitForFinished(15000)) { job.kill(); job.waitForFinished(500); return {}; }
        if(job.exitStatus()!=QProcess::NormalExit || job.exitCode()!=0) return {};
        if(action!=Action::Read) return {true,{}};
        auto value=job.readAllStandardOutput();
        if(value.endsWith('\n')) value.chop(1);
        return validSecret(value)?Result{true,value}:Result{};
    }
    static Result perform(Action action,const QString& key,const QByteArray& bytes) {
        if(!supported() || !admissible(action,key,bytes)) return {};
#ifdef STUDIO_HOST_TEST
        if(testVault) return testVault(action,key,bytes);
#endif
#ifdef Q_OS_WIN
        // Resolve only the Windows system copy, without adding a build dependency.
        const auto library=LoadLibraryExW(L"Advapi32.dll",nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32);
        if(!library) return {};
        const auto release=qScopeGuard([&]{FreeLibrary(library);});
        auto write=reinterpret_cast<decltype(&CredWriteW)>(GetProcAddress(library,"CredWriteW"));
        auto read=reinterpret_cast<decltype(&CredReadW)>(GetProcAddress(library,"CredReadW"));
        auto erase=reinterpret_cast<decltype(&CredDeleteW)>(GetProcAddress(library,"CredDeleteW"));
        auto dispose=reinterpret_cast<decltype(&CredFree)>(GetProcAddress(library,"CredFree"));
        if(!write || !read || !erase || !dispose) return {};
        auto targetName=key.toStdWString();
        if(action==Action::Save) {
            CREDENTIALW c{};
            c.Type=CRED_TYPE_GENERIC;
            c.TargetName=targetName.data();
            c.Persist=CRED_PERSIST_LOCAL_MACHINE;
            c.CredentialBlobSize=static_cast<DWORD>(bytes.size());
            c.CredentialBlob=reinterpret_cast<BYTE*>(const_cast<char*>(bytes.constData()));
            return {write(&c,0)!=FALSE,{}};
        }
        if(action==Action::Remove) return {erase(targetName.c_str(),CRED_TYPE_GENERIC,0)!=FALSE,{}};
        CREDENTIALW* c=nullptr;
        if(!read(targetName.c_str(),CRED_TYPE_GENERIC,0,&c) || !c) return {};
        QByteArray data;
        if(c->CredentialBlob && c->CredentialBlobSize<=2048)
            data=QByteArray(reinterpret_cast<const char*>(c->CredentialBlob),c->CredentialBlobSize);
        if(c->CredentialBlob) SecureZeroMemory(c->CredentialBlob,c->CredentialBlobSize);
        dispose(c);
        return validSecret(data)?Result{true,data}:Result{};
#elif defined(Q_OS_LINUX)
        return helper("/usr/bin/secret-tool",action,key,bytes);
#else
        return {};
#endif
    }
public:
    // All potentially blocking OS calls take place outside Qt's GUI thread.
    static void request(QObject* owner,Action action,const QString& key,QByteArray bytes,
                        std::function<void(const Result&)> complete) {
        auto result=std::make_shared<Result>();
        auto job=QThread::create([result,key,action,bytes=std::move(bytes)]() mutable {
            *result=perform(action,key,bytes);
            if(action==Action::Read && TaskOwner::validTarget(key) &&
               !TaskOwner::validRecord(key,result->secret)) {
                result->secret.fill(0);
                *result={};
            }
            bytes.fill(0);
        });
        QObject::connect(job,&QThread::finished,owner,[result,complete=std::move(complete)]{
            complete(*result);
            result->secret.fill(0);
        },Qt::QueuedConnection);
        QObject::connect(job,&QThread::finished,job,&QObject::deleteLater);
        job->start();
    }
#ifdef STUDIO_HOST_TEST
    static Result mock(Action action,const QString& key,const QByteArray& bytes={}) {
        return helper(QCoreApplication::applicationFilePath(),action,key,bytes);
    }
#endif
};
