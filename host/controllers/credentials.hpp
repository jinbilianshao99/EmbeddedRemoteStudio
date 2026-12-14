#pragma once

#include "../credential_store.hpp"
#include "../device_panels.hpp"
#include "../device_session.hpp"
#include "../tasks.hpp"
#include <functional>
#include <utility>

// One controller per profile. The monitor owns all references; it declares this
// QObject after them so queued vault replies are disconnected before teardown.
// The controller never owns sockets or sends requests other than DeviceSession::login.
class CredentialController final : public QObject {
public:
    struct View {
        QWidget& profilePane;
        QLineEdit& address;
        QSpinBox& controlPort;
        QLineEdit& token;
        QCheckBox& useSaved;
        DeviceSettings& settings;
    };
    struct Hooks {
        std::function<bool()> persistProfile;
        std::function<void(const QString&)> stop;
        std::function<void(bool)> idleEditable;
        std::function<void()> readingOwner;
        // Only an approved public history scope escapes the credential flow.
        std::function<void(const QJsonObject&,const QString&)> ready;
    };

    CredentialController(DeviceIdentity& identity,DeviceSession& link,Tasks& tasks,View view,Hooks hooks)
        : identity(identity),link(link),tasks(tasks),view(view),hooks(std::move(hooks)) {
        connect(&view.useSaved,&QCheckBox::toggled,this,[this](bool saved){
            if(this->link.phase==State::Idle) this->view.token.setEnabled(!saved && !credentialBusy);
        });
        connect(&view.settings.save,&QPushButton::clicked,this,[this]{changeCredential(true);});
        connect(&view.settings.remove,&QPushButton::clicked,this,[this]{changeCredential(false);});
        connect(&view.settings.saveOwner,&QPushButton::clicked,this,[this]{changeTaskOwner(true);});
        connect(&view.settings.removeOwner,&QPushButton::clicked,this,[this]{changeTaskOwner(false);});
    }

    bool busy() const { return credentialBusy; }
    QString reference() const { return credentialRef; }
    void loadReference(const QString& ref) {
        credentialRef=CredentialStore::validTarget(ref)?ref:QString();
        refresh();
    }
    bool protectsPin(const QString& endpointKey) {
        return !credentialRef.isEmpty() &&
            credentialRef==CredentialStore::target(profileId(),endpointKey,identity.saved(endpointKey));
    }
    void resetSession() {
        // shutdown() invalidates the generation. Do not clear busy here: the
        // worker may still be running, so closing/reconnecting must wait.
        knownBeforeLogin=taskEventsEnabled=false;
        authenticatedDevice.clear();
        ownerTarget.clear();
        view.settings.remove.setEnabled(false);
    }
    // Lock immediately on click, before DeviceSession::start() changes the phase.
    void lockEndpoint() {
        view.token.setEnabled(false);
        view.settings.restoreOwner.setEnabled(false);
        view.useSaved.setEnabled(false);
    }
    void refresh() {
        const bool usable=CredentialStore::supported() && !credentialBusy;
        const bool idle=link.phase==State::Idle;
        const auto ownerReady=usable && link.online() && tasks.liveEvents() && !ownerTarget.isEmpty();
        auto& settings=view.settings;
        settings.saveOwner.setEnabled(ownerReady);
        settings.removeOwner.setEnabled(ownerReady);
        settings.save.setEnabled(usable && link.online() && !view.useSaved.isChecked() &&
            !view.token.text().isEmpty() && !verifiedTarget().isEmpty());
        settings.remove.setEnabled(usable && !credentialRef.isEmpty() && (link.online() || idle));
        settings.restoreOwner.setEnabled(idle && usable);
        view.useSaved.setEnabled(idle && usable && !credentialRef.isEmpty());
        view.token.setEnabled(idle && !credentialBusy && !view.useSaved.isChecked());
        if(idle) hooks.idleEditable(!credentialBusy);
    }

    // Login may use a saved token only after DeviceSession reports a pre-existing pin.
    void authorizeLogin(bool knownPin) {
        knownBeforeLogin=knownPin;
        if(!view.useSaved.isChecked()) { link.login(view.token.text()); return; }
        // A newly accepted pin, changed endpoint/profile, stale callback or a
        // different certificate must never cause a vault credential to be sent.
        if(!knownPin || credentialRef.isEmpty() || credentialRef!=verifiedTarget() || credentialBusy) {
            hooks.stop("系统凭据与已验证设备不匹配，请手动输入 Token");
            return;
        }
        credentialBusy=true;
        refresh();
        link.timeout.start(20000);
        CredentialStore::request(this,CredentialStore::Action::Read,credentialRef,{},
            [this,attempt=link.generation,key=credentialRef](const CredentialStore::Result& result){
                credentialBusy=false;
                refresh();
                if(attempt!=link.generation || link.phase!=State::Authenticating) return;
                if(!result.ok || key!=verifiedTarget() || !view.useSaved.isChecked()) {
                    hooks.stop("系统凭据读取失败，请手动输入 Token");
                    return;
                }
                link.timeout.start(10000);
                link.login(QString::fromUtf8(result.secret));
            });
    }

    // Called only upon the authenticated CAPABILITIES reply. Never silently
    // downgrade an explicit restore request to a different task owner.
    void prepareTaskOwner(const QJsonObject& capabilities) {
        const auto supported=capabilities["task_events_v1"];
        if(!supported.isUndefined() && !supported.isBool())
            throw std::runtime_error("任务事件能力无效，未读取系统凭据");
        taskEventsEnabled=supported.toBool();
        authenticatedDevice=capabilities["device_id"].toString();
        ownerTarget=taskTarget();
        if(!view.settings.restoreOwner.isChecked()) { bindTaskOwner(capabilities); return; }
        if(!knownBeforeLogin || ownerTarget.isEmpty() || credentialBusy || !CredentialStore::supported()) {
            hooks.stop("无法验证已保存的任务身份。请核对公钥、设备 ID 及系统凭据库，或取消勾选后使用临时身份。");
            return;
        }
        // A successful TLS pin check AND authenticated device identity are prerequisites.
        // Do not mark the session online or enable transfer dispatch during this lookup.
        credentialBusy=true;
        refresh();
        link.timeout.start(20000);
        hooks.readingOwner();
        CredentialStore::request(this,CredentialStore::Action::Read,ownerTarget,{},
            [this,attempt=link.generation,key=ownerTarget,capabilities](const CredentialStore::Result& result){
                credentialBusy=false;
                refresh();
                if(attempt!=link.generation || link.phase!=State::Capabilities) return;
                if(!result.ok || !TaskOwner::validRecord(key,result.secret) || key!=taskTarget() ||
                   !view.settings.restoreOwner.isChecked()) {
                    hooks.stop("读取任务身份失败。请核对设备与系统凭据库，或取消勾选后使用临时身份。");
                    return;
                }
                try { bindTaskOwner(capabilities,result.secret); }
                catch(const std::exception& error) { hooks.stop(QString::fromUtf8(error.what())); }
            });
    }

    bool subscriptionReady() {
        refresh();
        if(!view.settings.restoreOwner.isChecked()) return true;
        if(!tasks.liveEvents()) {
            hooks.stop("设备拒绝恢复任务身份，未切换到其他任务范围。");
            return false;
        }
        view.settings.ownerDetails.setText("已恢复此设备的任务身份。只同步状态，不自动重放任务。");
        return true;
    }

private:
    using State=DeviceSession::State;
    DeviceIdentity& identity;
    DeviceSession& link;
    Tasks& tasks;
    View view;
    Hooks hooks;
    QString credentialRef,authenticatedDevice,ownerTarget;
    bool credentialBusy=false,knownBeforeLogin=false,taskEventsEnabled=false;

    QString profileId() const { return view.profilePane.property("profileId").toString(); }
    QString verifiedTarget() const {
        return CredentialStore::target(profileId(),
            DeviceSession::identityKey(link.endpoint,link.endpointControl),link.peerIdentity);
    }

    // Token writes are explicit profile operations, not login attempts: their
    // completion updates the opaque reference even if the socket disconnected.
    // A busy controller prevents closing/rebinding via the workspace.
    void changeCredential(bool save) {
        if(credentialBusy || (save && (!link.online() || view.useSaved.isChecked()))) return;
        const auto endpointKey=DeviceSession::identityKey(view.address.text(),view.controlPort.value());
        QString key;
        try { key=CredentialStore::target(profileId(),endpointKey,identity.saved(endpointKey)); }
        catch(const std::exception&) { view.settings.details.setText("读取设备公钥记录失败"); return; }
        if(key.isEmpty() || key!=(save?verifiedTarget():credentialRef)) {
            view.settings.details.setText("地址或设备公钥已更改，未操作系统凭据。");
            return;
        }
        const auto generation=link.generation;
        const auto question=save?"将当前 Token 保存或覆盖至本机系统凭据库？":"从系统凭据库删除此设备的 Token？";
        if(QMessageBox::question(&view.profilePane,"设备凭据",QString("%1:%2\n%3").arg(view.address.text().toHtmlEscaped())
            .arg(view.controlPort.value()).arg(question),QMessageBox::Yes|QMessageBox::No,QMessageBox::No)!=QMessageBox::Yes ||
            generation!=link.generation || credentialBusy) return;
        credentialBusy=true;
        refresh();
        CredentialStore::request(this,save?CredentialStore::Action::Save:CredentialStore::Action::Remove,
            key,save?view.token.text().toUtf8():QByteArray(),[this,key,save](const CredentialStore::Result& result){
                credentialBusy=false;
                if(result.ok) {
                    credentialRef=save?key:QString();
                    if(!save) view.useSaved.setChecked(false);
                    const auto persisted=hooks.persistProfile();
                    view.settings.details.setText(persisted?(save?"已保存。下次连接请勾选使用系统凭据。":"已删除系统凭据。"):
                        "系统凭据已更新，但未保存档案引用。请手动保存档案。");
                } else view.settings.details.setText("系统凭据操作失败，未使用明文存储。");
                refresh();
            });
    }
    QString taskTarget() {
        if(link.endpoint.isEmpty() || link.peerIdentity.size()!=32 || !taskEventsEnabled) return {};
        const auto key=DeviceSession::identityKey(link.endpoint,link.endpointControl);
        try {
            if(identity.saved(key)!=link.peerIdentity) return {};
        } catch(const std::exception&) { return {}; }
        return TaskOwner::target(profileId(),key,link.peerIdentity,authenticatedDevice);
    }
    void changeTaskOwner(bool save) {
        if(!link.online() || credentialBusy || !tasks.liveEvents() || !CredentialStore::supported()) return;
        const auto target=taskTarget();
        if(target.isEmpty() || target!=ownerTarget) {
            view.settings.ownerDetails.setText("设备身份已变化，未操作任务凭据。");
            return;
        }
        const auto generation=link.generation;
        const auto prompt=save?
            "将当前任务身份保存到系统凭据库？这会替换该档案先前保存的任务身份，原有任务可能无法再恢复。不会保存登录 Token，也不会重放操作。":
            "删除此设备保存的任务身份？本次连接不受影响，断开后将无法凭它恢复任务。不会删除设备上的记录或登录 Token。";
        if(QMessageBox::question(&view.profilePane,"任务身份",QString("%1:%2 · %3\n%4")
            .arg(link.endpoint.toHtmlEscaped()).arg(link.endpointControl)
            .arg(authenticatedDevice.toHtmlEscaped(),prompt),QMessageBox::Yes|QMessageBox::No,
            QMessageBox::No)!=QMessageBox::Yes) return;
        if(generation!=link.generation || !link.online() || credentialBusy || !tasks.liveEvents() || taskTarget()!=target)
            return;
        if(save && !hooks.persistProfile()) {
            view.settings.ownerDetails.setText("档案未能保存，未写入任务凭据。");
            return;
        }
        auto payload=save?tasks.vaultRecord(target):QByteArray{};
        if(save && payload.isEmpty()) return;
        credentialBusy=true;
        refresh();
        CredentialStore::request(this,save?CredentialStore::Action::Save:CredentialStore::Action::Remove,
            target,std::move(payload),[this,save,generation,target](const CredentialStore::Result& result){
                credentialBusy=false;
                refresh();
                if(generation!=link.generation || taskTarget()!=target) return;
                if(!result.ok) {
                    view.settings.ownerDetails.setText("任务凭据操作失败。请检查系统凭据库是否已解锁。");
                    return;
                }
                if(!save) view.settings.restoreOwner.setChecked(false);
                view.settings.ownerDetails.setText(save?"任务身份已保存。重启后连接前请勾选“恢复已保存的任务身份”。":
                                                    "已删除保存的任务身份。本次连接仍可使用。");
            });
    }

    void bindTaskOwner(const QJsonObject& capabilities,const QByteArray& record={}) {
        const auto spki=QString::fromLatin1(link.peerIdentity.toHex());
        const auto ephemeral=DeviceSession::identityKey(link.endpoint,link.endpointControl)+":"+spki;
        const auto scope=ownerTarget.isEmpty()?ephemeral:ownerTarget;
        tasks.configureEvents(taskEventsEnabled,scope,record);
        if(!record.isEmpty()) view.settings.ownerDetails.setText("已读取此设备的任务身份，正在同步任务。");
        else if(ownerTarget.isEmpty()) view.settings.ownerDetails.setText(
            "当前设备未提供可绑定的任务身份。沿用兼容模式或临时任务身份，不保存凭据。");
        else view.settings.ownerDetails.setText(CredentialStore::supported()?
            "默认使用临时任务身份。保存后可在重启时恢复记录，不会自动执行任务。":
            "系统凭据库不可用，任务身份仅存于本次连接的内存中。");
        hooks.ready(capabilities,ownerTarget.isEmpty()?spki:tasks.historyScope());
    }
};
