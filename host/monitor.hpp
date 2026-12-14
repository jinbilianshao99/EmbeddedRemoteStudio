#pragma once

#include "protocol.hpp"
#include "sample.hpp"
#include "mux.hpp"
#include "errors.hpp"
#include "files.hpp"
#include "transfer_digest.hpp"
#include "tasks.hpp"
#include "editor.hpp"
#include "editor_stream.hpp"
#include "hex_editor.hpp"
#include "identity.hpp"
#include "telemetry.hpp"
#include "monitor_details.hpp"
#include "task_dock.hpp"
#include "network_lease.hpp"
#include "network_preview.hpp"
#include "audit.hpp"
#include "batch.hpp"
#include "debug.hpp"
#include "diagnostics.hpp"
#include "programs.hpp"
#include "terminal.hpp"
#include "device_session.hpp"
#include "device_panels.hpp"
#include "controllers/credentials.hpp"
#include <QtWidgets>
#include <QtNetwork>
#include <memory>

// One device pane. Owns the widgets and coordinates channel dispatch. TLS
// belongs to DeviceSession, credential policy to CredentialController.
class Monitor : public QWidget {
    QLineEdit address{"localhost"}, token;
    QSpinBox controlPort, dataPort;
    QPushButton connectButton{"连接"}, certificate{"选择信任证书"}, forgetCertificate{"重新信任设备"};
    DeviceIdentity identity;
    DeviceSession link{identity};
    using State=DeviceSession::State;
    QString handoffSummary;
    QCheckBox useSaved{"使用已绑定系统凭据"};
    QLabel state{"未连接"},resourceBar;
    QTimer resourceTimer;
    QTabWidget pages;
    DeviceSettings settings;
    ExtensionPanel extensions;
    QWidget monitorPage, networkPage;
    Dashboard overview;
    Telemetry history;
    MetricChart trend{history};
    QComboBox trendMetric;

    bool monitoring() const {
        return pages.currentWidget()==&monitorPage || pages.currentWidget()==&overview;
    }
    QComboBox monitorInterval;
    QSpinBox processCount;
    int monitorMinimum=1000,subscribedProcesses=-1;
    bool topologyChanged=false;
    QPushButton refreshMetrics{"立即刷新"};
    QJsonObject monitorIdentity;
    bool binaryMonitor=false, monitorSubscribed=false, manualSample=false;
    int subscribedInterval=0;
    quint32 monitorSequence=0;
    QTreeWidget metrics, interfaces, routes, ipDetails, policyRules, neighbors;
    QLabel networkSummary, networkTxnState,networkCountdown;
    QElapsedTimer networkRoundTrip;
    QTimer networkTick;
    NetworkLease lease;
    NetworkPreview preview;
    MemberPreview memberPreview;
    bool canPreviewMembers=false;
    QTreeWidget linkDetails;
    QPushButton setDhcp{"IPv4 DHCP"};
    QPushButton setTopology{"虚拟接口"};
    bool preflight=false,dhcp=false,linkWrites=false,topologyWrites=false;
    QPushButton setMtu{"修改 MTU"}, setAddress{"增删 IP 地址"}, setRoute{"增删路由"}, setDns{"设置 DNS"}, setLink{"链路设置"}, confirmMtu{"立即确认"}, rollbackMtu{"回滚"};
    bool networkWrites=false, dnsWrites=false, pollNetworkTxn=false, sentNetworkTxn=false;
    QString networkTxnId;
    QJsonObject networkRequest;
    Files files;
    Tasks tasks;
    AuditCenter audit;
    DebugCenter debug;
    NetworkDiagnostics diagnostics;
    Programs programs;
    TerminalCenter terminals;
    QJsonObject sentTerminal;
    bool auditAvailable=false;
    TextEditor editor;
    EditorStream editorStream;
    HexEditor hex;
    QJsonObject sentEdit;
    bool pollTaskNext=true;
    QTimer timer, transferTimeout, prefixTimer, terminalPulse, terminalDispatch;
    bool uploadPaused=false,downloadResumeSupported=false;
    QByteArray downloadPeer;
    std::unique_ptr<QSaveFile> output;
    std::unique_ptr<QFile> input;
    QString uploadPath, uploadToken, uploadCancelReason;
    QByteArray uploadPeer, uploadPrefix, uploadDigest;
    bool fileService=true;
    bool canFinalize=false,explicitUpload=false,preparingUpload=false;
    bool canOpenDownload=false,streamDownload=false,awaitingDownload=false;
    QString uploadTask,downloadTask;
    qint64 downloadStart=0,downloadSize=0;
    studio::Header uploadReady;
    qint64 uploadOffset=0;
    bool uploadResumeSupported=false, waitingUploadCheckpoint=false, checkingPrefix=false;
    qint64 uploadSize=0, sent=0;
    quint32 uploadSequence=0;
    int uploadWindow=1,muxBytes=0;
    studio::SendWindow outgoing;
    studio::ReceiveWindow incoming;
    QTimer downloadAckTimer;
    QElapsedTimer transferDisplay;
    studio::Header downloadAckHeader;
    bool uploading=false, uploadFinSent=false;
    TransferDigest hash;
    QString downloadPath;
    quint32 sequence=0;
    qint64 received=0;
    bool downloading=false, downloadFromDebug=false;
    QString batchResult;
    quint64 batchRequest=0;
    bool batchUpload=false;

    // Keep the per-profile controller after the borrowed widgets and services.
    CredentialController::Hooks credentialHooks() {
        CredentialController::Hooks hooks;
        hooks.persistProfile=[this]{return persistProfile && persistProfile();};
        hooks.stop=[this](const QString& reason){stop(reason);};
        hooks.idleEditable=[this](bool editable){
            setEndpointEditable(editable);
            connectButton.setEnabled(editable);
        };
        hooks.readingOwner=[this]{
            pages.setEnabled(false);
            state.setText("正在读取已绑定的任务身份…");
        };
        hooks.ready=[this](const QJsonObject& capabilities,const QString& historyScope){
            finishLogin(capabilities,historyScope);
        };
        return hooks;
    }
    CredentialController credentials{identity,link,tasks,
        {*this,address,controlPort,token,useSaved,settings},credentialHooks()};

    bool online() const { return link.online(); }
    void showDownloadStatus(const QString& status) {
        files.showTransfer(status);
        if(downloadFromDebug) debug.showTransfer(status);
    }

    void stop(const QString& reason,bool retryable=false) {
        if(batchRequest || batchUpload) batchResult="连接中断，结果未确认";
        batchRequest=0;
        if(batchUpload) {
            uploadToken.clear();
            batchUpload=false;
        }
        const bool preserve=retryable && (online() || link.reconnecting);
        link.shutdown(reason);
        handoffSummary.clear();
        credentials.resetSession();
        pages.setEnabled(true);
        uploadPaused=false;
        state.setToolTip({});
        if(output) {
            if(preserve) showDownloadStatus("连接中断，等待续传");
            else {
                showDownloadStatus("下载中止，临时文件已丢弃");
                tasks.transferFinished("FAILED",reason);
                output.reset();
            }
        }
        if(input) {
            if(preserve && !uploadToken.isEmpty() && !uploadFinSent && uploadCancelReason.isEmpty())
                files.showTransfer("连接中断，等待续传上传");
            else {
                files.showTransfer(uploadFinSent?"上传结果未确认，请刷新目录核对":"上传中止");
                tasks.transferFinished(uploadFinSent?"UNKNOWN":"FAILED",reason);
                input.reset();
            }
        }
        prefixTimer.stop();
        preparingUpload=false;
        uploading=false;
        downloadAckTimer.stop();
        downloading=false;
        transferTimeout.stop();
        timer.stop();
        resourceTimer.stop();
        resourceBar.clear();
        metrics.clear();
        history.clear();
        trend.update();
        overview.clear();
        monitorIdentity={};
        binaryMonitor=monitorSubscribed=manualSample=false;
        subscribedInterval=0;
        subscribedProcesses=-1;
        topologyChanged=false;
        monitorSequence=0;
        extensions.configure({});
        settings.reset();
        pages.setTabEnabled(pages.indexOf(&extensions),false);
        interfaces.clear();
        linkDetails.clear();
        for(auto* table:{&routes,&ipDetails,&policyRules,&neighbors}) table->clear();
        networkSummary.clear();
        networkTxnState.clear();
        networkCountdown.clear();
        networkTick.stop();
        lease.clear();
        networkTxnId.clear();
        networkRequest={};
        preflight=dhcp=linkWrites=topologyWrites=canPreviewMembers=false;
        memberPreview.clear();
        preview.clear();
        linkDetails.clear();
        setDhcp.setEnabled(false);
        setTopology.setEnabled(false);
        networkWrites=dnsWrites=pollNetworkTxn=sentNetworkTxn=false;
        setMtu.setEnabled(false);
        setAddress.setEnabled(false);
        setRoute.setEnabled(false);
        setDns.setEnabled(false);
        setLink.setEnabled(false);
        confirmMtu.setEnabled(false);
        rollbackMtu.setEnabled(false);
        files.setEditorSupported(false);
        files.setHexSupported(false);
        files.setDebugSupported(false);
        files.setFileOps(false);
        hex.disconnectSession();
        files.reset();
        editorStream.configure(false);
        editor.disconnectSession();
        sentEdit={};
        tasks.reset(preserve);
        auditAvailable=false;
        pages.setTabEnabled(pages.indexOf(&audit),false);
        audit.reset();
        debug.reset();
        diagnostics.reset();
        programs.reset(preserve);
        terminals.disconnected();
        terminalPulse.stop();
        terminalDispatch.stop();
        sentTerminal={};
        pages.setTabEnabled(pages.indexOf(&programs),false);
        pages.setTabEnabled(pages.indexOf(&debug),false);
        pages.setTabEnabled(pages.indexOf(&diagnostics),false);
        if(preserve) {
            link.scheduleRetry();
            connectButton.setText("取消重连");
        } else {
            connectButton.setText("连接");
            credentials.refresh();
        }
    }

    void setEndpointEditable(bool editable) {
        address.setEnabled(editable);
        controlPort.setEnabled(editable);
        dataPort.setEnabled(editable);
        certificate.setEnabled(editable);
        forgetCertificate.setEnabled(editable);
    }

    void finishLogin(const QJsonObject& capabilities,const QString& historyScope) {
        const auto commands=capabilities["command_tasks"].toBool();
        tasks.setShellPolicy(capabilities["allow_shell"].toBool(true),capabilities["default_timeout_ms"].toInt(60000));
        tasks.setSupported(commands);
        tasks.setTemplates(capabilities["command_templates"].toArray());
        tasks.setPagedOutput(capabilities["task_output_paged"].toBool());
        if(commands) {
            tasks.bindHistory(identity.historyDatabase(),historyScope);
            tasks.requestResume();
        }
        pages.setEnabled(true);
        connectButton.setText("断开");
        link.connected();
        credentials.refresh();
        const auto spki=QString::fromLatin1(link.peerIdentity.toHex());
        const auto agentVersion=capabilities["agent_version"].toString();
        state.setToolTip("Agent "+agentVersion);
        if(!link.previousPeer.isEmpty()) state.setText(state.text()+" · 已接管 "+link.previousPeer+" 的会话");
        overview.showSession(state.text()+" · Agent "+agentVersion+" · SPKI SHA-256: "+spki+" "+handoffSummary);
        timer.start(2000);
        if(capabilities["resource_stats"].toBool()) resourceTimer.start(5000);
        if(tasks.eventPending()) {
            // Install the owner before RESUME_SESSION or any automatic transfer continuation.
            link.timeout.start(10000);
            send(0,studio::Task,tasks.eventRequest());
        } else {
            sendDownload();
            sendUpload();
            refresh();
        }
    }

    void connectEndpoint() {
        setEndpointEditable(false);
        credentials.lockEndpoint();
        connectButton.setText(link.reconnecting?"取消重连":"断开");
        link.start();
    }
    int fileChannel() const { return link.fileChannel(); }
    bool transferring() const { return uploading || downloading; }
    void send(int i,int module,const QJsonObject& body,quint32 stream=0) {
        if(module==studio::Network && sentNetworkTxn) networkRoundTrip.start();
        link.send(i,module,body,stream);
    }
    void resumeDataChannel() {
        uploadPaused=false;
        if(downloading) {
            downloadAckTimer.stop();
            downloading=false;
            transferTimeout.stop();
            if(received && !downloadResumeSupported) {
                output.reset();
                showDownloadStatus("数据连接中断，设备不支持断点下载");
                tasks.transferFinished("FAILED","设备不支持断点下载");
            }
        }
        if(uploading) {
            checkingPrefix=false;
            prefixTimer.stop();
            transferTimeout.stop();
            uploading=false;
            if(!input || uploadToken.isEmpty() || uploadFinSent || !uploadCancelReason.isEmpty() || batchUpload) {
                const auto reason=uploadFinSent?QString("上传结果未确认，请刷新目录核对"):QString("数据连接中断，上传已停止");
                files.showTransfer(reason);
                tasks.transferFinished(uploadFinSent?"UNKNOWN":"FAILED",reason);
                if(batchUpload) { batchResult=reason; batchUpload=false; }
                input.reset();
                uploadToken.clear();
            }
        }
        QTimer::singleShot(150,this,[this,original=link.session]{
            if(online() && link.singleChannel && link.session==original) { sendDownload(); sendUpload(); }
        });
    }
    void startDownload(const QString& source,const QString& target,bool fromDebug=false) {
        if(!online() || output || input) {
            if(fromDebug) debug.showTransfer(!online()?"设备未连接":"已有文件传输正在进行");
            return;
        }
        if(fromDebug && !debug.coreDownloadLimit()) {
            debug.showTransfer("设备不支持 Core 专用下载");
            return;
        }
        downloadFromDebug=fromDebug;
        streamDownload=canOpenDownload && !fromDebug;
        auto file=std::make_unique<QSaveFile>(target);
        if(!file->open(QIODevice::WriteOnly)) {
            showDownloadStatus(file->errorString());
            return;
        }
        output=std::move(file);
        downloadPeer=link.peerIdentity;
        downloadPath=source;
        received=0;
        sequence=0;
        hash.reset();
        transferDisplay.invalidate();
        showDownloadStatus("等待下载");
        tasks.transferStarted("下载",source);
        sendDownload();
    }
    void sendDownload() {
        if(!online() || !output || downloading || link.channels[fileChannel()].pending) return;
        // Recheck on every dispatch, including reconnects. A missing Core
        // capability must never turn a pending transfer into a general read.
        if(downloadFromDebug && (!debug.coreDownloadLimit() || received>debug.coreDownloadLimit())) {
            output.reset();
            showDownloadStatus("Core 下载能力或大小上限已变化，请重新选择文件");
            tasks.transferFinished("FAILED","Core 下载策略不再允许续传");
            return;
        }
        downloading=true;
        sequence=0;
        transferTimeout.start(received?60000:10000);
        QJsonObject request{{"operation",downloadFromDebug?"DOWNLOAD_CORE":"DOWNLOAD"},{"path",downloadPath}};
        if(muxBytes) {
            request["window_bytes"]=muxBytes;
            incoming=studio::ReceiveWindow(muxBytes);
        }
        if(received) {
            request["offset"]=received;
            const auto prefix=hash.result();
            if(prefix.size()!=32) { stop("无法计算下载断点摘要"); return; }
            request["prefix_sha256"]=QString::fromLatin1(prefix.toHex());
        }
        awaitingDownload=streamDownload;
        if(streamDownload) {
            downloadStart=received;
            downloadTask.clear();
            request.remove("operation");
            request.remove("window_bytes");
            send(fileChannel(),studio::Mux,{{"operation","OPEN_STREAM"},{"kind","FILE_DOWNLOAD"},
                {"params",request},{"window_bytes",muxBytes}});
        } else send(fileChannel(),studio::Xfer,request,1);
    }
    void acknowledgeDownload() {
        downloadAckTimer.stop();
        auto ack=downloadAckHeader;
        ack.module=studio::Mux;
        ack.type=studio::Event;
        ack.flags=0;
        ack.sequence=sequence;
        link.writeFrame(fileChannel(),ack,QByteArray::fromStdString(incoming.acknowledge().encode(ack.stream)));
    }
    bool updateProgress() {
        if(transferDisplay.isValid() && transferDisplay.elapsed()<100) return false;
        transferDisplay.start();
        return true;
    }
    void readDownload(const studio::Header& h,const QByteArray& bytes) {
        if(h.session!=link.session || !h.request || h.request!=link.channels[fileChannel()].pending)
            throw std::runtime_error("下载请求标识不匹配");
        if(awaitingDownload && h.type==studio::Response && h.module==studio::Mux && h.flags==studio::More &&
           !h.stream && !h.sequence) {
            const auto grant=QJsonDocument::fromJson(bytes).object();
            const auto details=grant["data"].toObject();
            downloadTask=details["task_id"].toString();
            downloadSize=details["size"].toInteger(-1);
            if(grant["status"]!="success" || downloadTask.isEmpty() || downloadTask.size()>64 ||
               details["stream_id"].toInt()!=1 || details["window_bytes"].toInteger()!=muxBytes ||
               details["chunk_size"].toInteger()!=qint64(studio::chunkSize) || details["digest_scope"]!="file" ||
               downloadSize<downloadStart || downloadSize>qint64(studio::maxTransfer) ||
               details["offset"].toInteger(-1)!=downloadStart || details["length"].toInteger(-1)!=downloadSize-downloadStart)
                throw std::runtime_error("设备返回了无效的下载范围或流标识");
            awaitingDownload=false;
            transferTimeout.start(10000);
            return;
        }
        if(h.module!=studio::Xfer || h.stream!=1 || (awaitingDownload && h.flags!=(studio::Fin|studio::Failed)))
            throw std::runtime_error("下载响应不匹配");
        const auto limit=streamDownload?downloadSize:downloadFromDebug?debug.coreDownloadLimit():qint64(studio::maxTransfer);
        if(muxBytes && h.type==studio::Chunk) {
            if((h.flags!=studio::More && h.flags!=(studio::More|studio::AckRequested)) ||
               bytes.size()>qsizetype(studio::chunkSize)) throw std::runtime_error("下载数据块无效");
            const auto chunks=incoming.accept(h.sequence,studio::Bytes(bytes.begin(),bytes.end()));
            for(const auto& chunk:chunks) {
                if(received+qint64(chunk.size())>limit) throw std::runtime_error("下载超过大小限制");
                auto part=QByteArray::fromRawData(reinterpret_cast<const char*>(chunk.data()),chunk.size());
                if(output->write(part)!=part.size()) throw std::runtime_error(output->errorString().toStdString());
                if(!hash.addData(part)) throw std::runtime_error("无法计算下载摘要");
                received+=part.size();
            }
            sequence=incoming.next();
            downloadAckHeader=h;
            if(incoming.due() || (h.flags&studio::AckRequested)) acknowledgeDownload();
            else if(!downloadAckTimer.isActive() && incoming.deadline()!=std::chrono::steady_clock::time_point::max()) {
                const auto left=incoming.deadline()-std::chrono::steady_clock::now();
                downloadAckTimer.start(std::max(1,int(std::chrono::duration_cast<std::chrono::milliseconds>(left).count())));
            }
            transferTimeout.start(10000);
            if(updateProgress()) showDownloadStatus(QString("已接收 %L1 字节").arg(received));
            return;
        }
        if(!muxBytes && h.type==studio::Chunk && h.flags==studio::More && h.sequence==sequence &&
           !bytes.isEmpty() && bytes.size()<=qsizetype(studio::chunkSize) &&
           received+bytes.size()<=limit) {
            if(output->write(bytes)!=bytes.size())
                throw std::runtime_error(output->errorString().toUtf8().constData());
            if(!hash.addData(bytes)) throw std::runtime_error("无法计算下载摘要");
            received+=bytes.size();
            ++sequence;
            transferTimeout.start(10000);
            if(updateProgress()) showDownloadStatus(QString("已接收 %L1 字节").arg(received));
            return;
        }
        auto body=QJsonDocument::fromJson(bytes).object();
        const auto details=streamDownload?body["data"].toObject():body;
        QString status;
        bool success=false;
        if(h.type==studio::Response && h.flags==(studio::Fin|studio::Failed) && h.sequence==0 && body["status"]=="error")
            status=body["error"].toString("下载失败");
        else if((muxBytes && incoming.buffered()) || h.type!=studio::Response || h.flags!=studio::Fin || h.sequence!=sequence ||
                body["status"]!="success" || details["size"].toInteger(-1)!=received ||
                (streamDownload && (received!=downloadSize || details["task_id"]!=downloadTask ||
                 details["stream_id"].toInt()!=1 || details["offset"].toInteger(-1)!=downloadStart ||
                 details["length"].toInteger(-1)!=received-downloadStart || details["digest_scope"]!="file")) ||
                details["sha256"].toString().size()!=64 || details["sha256"].toString().toLatin1()!=hash.result().toHex())
            status="下载完整性校验失败";
        else if(!output->commit())
            status=output->errorString();
        else {
            success=true;
            status=QString("下载完成，已校验 %L1 字节").arg(received);
        }

        output.reset();
        downloadAckTimer.stop();
        downloading=false;
        link.channels[fileChannel()].pending=0;
        transferTimeout.stop();
        showDownloadStatus(status);
        tasks.transferFinished(success?"SUCCEEDED":"FAILED",status);
    }
    void startUpload(const QString& source,const QString& target) {
        if(!online() || input || output) return;
        auto file=std::make_unique<QFile>(source);
        if(!QFileInfo(source).isFile() || !file->open(QIODevice::ReadOnly)) {
            files.showTransfer("无法读取本地文件");
            return;
        }
        uploadSize=file->size();
        if(uploadSize<0 || uploadSize>qint64(studio::maxTransfer)) {
            files.showTransfer("文件超过 512 MiB 上传上限");
            return;
        }
        input=std::move(file);
        uploadPeer=link.peerIdentity;
        uploadToken.clear();
        uploadTask.clear();
        uploadDigest.clear();
        explicitUpload=canFinalize;
        preparingUpload=explicitUpload;
        if(uploadResumeSupported && !explicitUpload) {
            std::array<quint32,8> words;
            QRandomGenerator::system()->fillRange(words.data(),words.size());
            uploadToken=QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(words.data()),sizeof(words)).toHex());
        }
        uploadPath=target;
        sent=0;
        uploadSequence=0;
        uploadFinSent=false;
        checkingPrefix=false;
        hash.reset();
        transferDisplay.invalidate();
        files.showTransfer("等待上传");
        tasks.transferStarted("上传",target);
        if(preparingUpload) {
            files.showTransfer("正在计算上传文件 SHA-256");
            prefixTimer.start(0);
        } else sendUpload();
    }
    // Hash in bounded event-loop slices, never blocking the GUI on a full
    // file read. Hash again while sending to detect local changes.
    void prepareUpload() {
        if(!online() || !input || !preparingUpload) return;
        auto left=uploadSize-input->pos();
        if(left>0) {
            auto block=input->read(qMin(qint64(1024*1024),left));
            if(block.isEmpty() || !hash.addData(block)) {
                finishUpload("无法核对本地文件，未创建上传");
                return;
            }
            prefixTimer.start(0);
            return;
        }
        uploadDigest=hash.result().toHex();
        if(left || uploadDigest.size()!=64 || input->size()!=uploadSize) {
            finishUpload("本地文件已变化，未创建上传");
            return;
        }
        preparingUpload=false;
        sendUpload();
    }
    void sendUpload() {
        if(!online() || !input || preparingUpload || uploading || link.channels[fileChannel()].pending) return;
        if(!input->seek(0)) {
            finishUpload("无法读取本地上传文件");
            return;
        }
        uploadPaused=false;
        uploading=true;
        waitingUploadCheckpoint=explicitUpload || !uploadToken.isEmpty();
        uploadSequence=0;
        uploadFinSent=false;
        uploadCancelReason.clear();
        sent=0;
        hash.reset();
        transferTimeout.start(waitingUploadCheckpoint?60000:10000);
        QJsonObject request{{"operation",waitingUploadCheckpoint?"UPLOAD_RESUMABLE":"UPLOAD"},
                            {"path",uploadPath},{"size",uploadSize},{"window",uploadWindow}};
        if(muxBytes) {
            request["window_bytes"]=muxBytes;
            outgoing=studio::SendWindow(muxBytes);
        }
        if(explicitUpload) {
            request["operation"]="CREATE_UPLOAD";
            request["sha256"]=QString::fromLatin1(uploadDigest);
            if(!uploadToken.isEmpty()) request["resume_token"]=uploadToken;
        } else if(waitingUploadCheckpoint) request["upload_token"]=uploadToken;
        send(fileChannel(),studio::Xfer,request,3);
    }
    void finishUpload(const QString& message,bool success=false,bool unknown=false) {
        if(batchUpload) {
            batchResult=message;
            batchUpload=false;
        }
        input.reset();
        prefixTimer.stop();
        checkingPrefix=uploadPaused=preparingUpload=false;
        if(uploading) link.channels[fileChannel()].pending=0;
        uploading=false;
        transferTimeout.stop();
        files.showTransfer(message);
        tasks.transferFinished(success?"SUCCEEDED":unknown?"UNKNOWN":"FAILED",message);
    }
    void readUpload(const studio::Header& h,const QByteArray& bytes) {
        if(muxBytes && h.type==studio::Event && h.module==studio::Mux) {
            if(h.session!=link.session || h.request!=link.channels[fileChannel()].pending || h.stream!=3 ||
               h.flags || uploadFinSent || checkingPrefix || waitingUploadCheckpoint)
                throw std::runtime_error("上传流确认不匹配");
            const auto data=QJsonDocument::fromJson(bytes).object();
            const auto update=data["window_update"].toObject();
            const auto credit=update["credit_bytes"].toInteger(-1);
            if(data["operation"]!="ACK" || data["stream_id"].toInt()!=3 ||
               data["cumulative_seq"].toInteger(-1)!=h.sequence || update["operation"]!="WINDOW_UPDATE" ||
               update["sequence"].toInteger(-1)!=h.sequence || credit<0 || credit>muxBytes)
                throw std::runtime_error("上传窗口确认无效");
            studio::StreamAck ack;
            ack.cursor=h.sequence;
            ack.credit=credit;
            ack.parseBitmap(data["nack_bitmap"].toString().toStdString());
            for(auto seq:outgoing.acknowledge(ack)) {
                auto retry=uploadReady;
                retry.type=studio::Chunk;
                retry.flags=studio::More|studio::AckRequested;
                retry.sequence=seq;
                const auto& block=outgoing.block(seq);
                link.writeFrame(fileChannel(),retry,QByteArray::fromRawData(
                    reinterpret_cast<const char*>(block.data()),block.size()));
            }
            sendUploadChunk(uploadReady);
            return;
        }
        if(h.session!=link.session || h.request!=link.channels[fileChannel()].pending || h.module!=studio::Xfer ||
           h.stream!=3 || h.type!=studio::Response)
            throw std::runtime_error("上传响应不匹配");
        if(h.flags==(studio::Fin|studio::Failed) && h.sequence==0) {
            const auto failure=QJsonDocument::fromJson(bytes).object();
            if(uploadFinSent && explicitUpload && (failure["status"]!="error" || failure["unconfirmed"].toBool()))
                finishUpload("上传结果未确认，请核对远端文件，未自动重试",false,true);
            else finishUpload(uploadCancelReason.isEmpty()?failure["error"].toString("上传失败"):uploadCancelReason);
            return;
        }
        if(waitingUploadCheckpoint) {
            if(h.sequence || h.flags!=studio::More)
                throw std::runtime_error("上传续传响应无效");
            auto body=QJsonDocument::fromJson(bytes).object();
            if(explicitUpload) {
                const auto details=body["data"].toObject();
                const auto id=details["task_id"].toString();
                const auto resume=details["resume_token"].toString();
                if(body["status"]!="success" || id.isEmpty() || id.size()>64 ||
                   (!uploadTask.isEmpty() && uploadTask!=id) || details["stream_id"].toInt()!=3 ||
                   details["chunk_size"].toInteger()!=qint64(studio::chunkSize) ||
                   details["window_bytes"].toInteger()!=muxBytes || details["sha256"].toString().toLatin1()!=uploadDigest ||
                   (uploadResumeSupported && (resume.size()!=64 || QByteArray::fromHex(resume.toLatin1()).toHex()!=resume.toLatin1())) ||
                   (!uploadToken.isEmpty() && resume!=uploadToken) ||
                   (uploadToken.isEmpty() && details["offset"].toInteger(-1)!=0))
                    throw std::runtime_error("上传流、断点或摘要与请求不符");
                uploadTask=id;
                uploadToken=uploadResumeSupported?resume:QString{};
                body=details;
            }
            uploadOffset=body["offset"].toInteger(-1);
            uploadPrefix=body["prefix_sha256"].toString().toLatin1();
            if(uploadOffset<0 || uploadOffset>uploadSize || uploadPrefix.size()!=64)
                throw std::runtime_error("上传续传位置无效");
            waitingUploadCheckpoint=false;
            uploadReady=h;
            files.showTransfer("校验上传断点");
            checkingPrefix=true;
            prefixTimer.start(0);
            return;
        }
        if(explicitUpload && uploadFinSent) {
            const auto receipt=QJsonDocument::fromJson(bytes).object();
            const auto details=receipt["data"].toObject();
            if(h.flags!=studio::Fin || h.sequence!=uploadSequence || receipt["status"]!="success" ||
               details["task_id"]!=uploadTask || details["path"]!=uploadPath || details["stream_id"].toInt()!=3 ||
               details["size"].toInteger(-1)!=uploadSize || details["sha256"].toString().toLatin1()!=uploadDigest)
                finishUpload("上传回执不匹配，请核对远端文件，未自动重试",false,true);
            else finishUpload(QString("上传完成，已核实设备 SHA-256 和 %L1 字节").arg(sent),true);
            return;
        }
        if(h.sequence!=uploadSequence || !bytes.isEmpty())
            throw std::runtime_error("上传确认序号或载荷无效");
        if(uploadFinSent && h.flags==studio::Fin) {
            finishUpload(QString("上传完成，设备已校验 %L1 字节").arg(sent),true);
            return;
        }
        if(uploadFinSent || h.flags!=studio::More)
            throw std::runtime_error("上传确认标志无效");

        uploadReady=h;
        sendUploadChunk(h);
    }
    void cancelUploadCheckpoint(const QString& reason) {
        checkingPrefix=false;
        uploadCancelReason=reason;
        auto frame=uploadReady;
        frame.type=studio::Request;
        frame.module=studio::Task;
        frame.sequence=uploadSequence;
        frame.flags=0;
        transferTimeout.start(10000);
        link.writeFrame(fileChannel(),frame,QByteArrayLiteral("{\"operation\":\"CANCEL_TASK\"}"));
    }
    void checkUploadPrefix() {
        if(!uploading || !input || !checkingPrefix) return;
        if(sent<uploadOffset) {
            auto bytes=input->read(qMin(qint64(1024*1024),uploadOffset-sent));
            if(bytes.isEmpty()) {
                cancelUploadCheckpoint("本地文件长度已变化，无法续传上传");
                return;
            }
            if(!hash.addData(bytes)) { stop("无法计算上传断点摘要"); return; }
            sent+=bytes.size();
            prefixTimer.start(0);
            return;
        }
        const auto prefix=hash.result();
        if(prefix.size()!=32) { stop("无法计算上传断点摘要"); return; }
        if(prefix.toHex()!=uploadPrefix) {
            cancelUploadCheckpoint("本地内容与设备断点不匹配，已取消续传");
            return;
        }
        checkingPrefix=false;
        sendUploadChunk(uploadReady);
    }
    void sendUploadChunk(studio::Header chunk) {
        uploadPaused=false;
        chunk.type=studio::Chunk;
        chunk.sequence=uploadSequence;
        if(sent==uploadSize) {
            if(muxBytes && outgoing.inFlight()) return;
            if(input->size()!=uploadSize) { cancelUploadCheckpoint("上传期间本地文件大小发生变化"); return; }
            const auto digest=hash.result();
            if(digest.size()!=32) { stop("无法计算上传摘要"); return; }
            if(explicitUpload && digest.toHex()!=uploadDigest) {
                cancelUploadCheckpoint("本地文件与上传前摘要不一致，已取消提交");
                return;
            }
            chunk.flags=studio::Fin;
            uploadFinSent=true; // never replay after handing FINALIZE to the transport
            transferTimeout.start(10000);
            if(explicitUpload) send(fileChannel(),studio::Xfer,{{"operation","FINALIZE_UPLOAD"},
                {"stream_id",3},{"task_id",uploadTask}},3);
            else link.writeFrame(fileChannel(),chunk,digest);
            return;
        }

        for(int inFlight=0;sent<uploadSize && (muxBytes || inFlight<uploadWindow);++inFlight) {
            if(muxBytes && !outgoing.available(qMin(qint64(studio::chunkSize),uploadSize-sent))) break;
            if(muxBytes && !link.canQueue(std::size_t(qMin(qint64(studio::chunkSize),uploadSize-sent)))) {
                uploadPaused=true;
                break;
            }
            auto body=input->read(qMin(qint64(studio::chunkSize),uploadSize-sent));
            if(body.isEmpty()) { cancelUploadCheckpoint("无法读取完整的本地文件"); return; }
            if(!hash.addData(body)) { stop("无法计算上传摘要"); return; }
            sent+=body.size();
            chunk.sequence=uploadSequence++;
            chunk.flags=studio::More;
            if(muxBytes) {
                outgoing.push(body.constData(),body.size());
                if(outgoing.requestAck(qMin(qint64(studio::chunkSize),uploadSize-sent)))
                    chunk.flags|=studio::AckRequested;
            } else if(uploadWindow>1 && sent==uploadSize)
                chunk.flags|=studio::AckRequested;
            link.writeFrame(fileChannel(),chunk,body);
        }
        if(updateProgress()) files.showTransfer(QString("已发送 %L1 / %L2 字节").arg(sent).arg(uploadSize));
        transferTimeout.start(10000);
    }
    void read(int i) {
        if(i && link.singleChannel) return;
        const auto bytes=link.receive(i);
        auto& channel=link.channels[i];
        try {
            for(qsizetype pos=0;pos<bytes.size();) {
                std::size_t consumed=0;
                const auto decoded=channel.decoder.consume(reinterpret_cast<const uint8_t*>(bytes.constData()+pos),
                                                           bytes.size()-pos,consumed);
                pos+=consumed;
                if(decoded==studio::DecodeStatus::NeedMore) continue;
                if(decoded==studio::DecodeStatus::BadFrame) throw std::runtime_error(channel.decoder.errorReason());
                auto h=channel.decoder.header();
                if(const auto error=studio::semanticError(h)) throw std::runtime_error(error);
                auto payload=QByteArray::fromRawData(reinterpret_cast<const char*>(channel.decoder.payload()),
                                                     channel.decoder.payloadSize());
                // Both halves of a streamed edit belong to one request. Only
                // its final response releases the control-channel request slot.
                if(!i && online() && editorStream.active() && channel.module==studio::File &&
                   h.module==studio::File && h.session==link.session && h.request && h.request==channel.pending) {
                    if(h.type==studio::Chunk) {
                        editorStream.receive(h,payload);
                        continue;
                    }
                    if(h.type==studio::Response && h.flags==studio::More) {
                        if(!link.canQueueEditor()) throw std::runtime_error("编辑发送队列繁忙，未重发请求");
                        editorStream.ready(h,QJsonDocument::fromJson(payload).object(),
                            [this](const studio::Header& frame,const QByteArray& block){
                                link.writeFrame(0,frame,block);
                            });
                        continue;
                    }
                }
                if(!i && online() && h.session==link.session && !h.request &&
                   h.module==studio::Task && h.type==studio::Event) {
                    tasks.eventFrame(h,payload);
                    continue;
                }
                // PTY frames are unsolicited on the authenticated control channel.
                // Route before a single-channel transfer, without consuming its request.
                if(!i && online() && h.session==link.session && !h.request) {
                    if(h.type==studio::Chunk && h.module==studio::Command && h.stream>=8) {
                        terminals.output(h.stream,h.sequence,h.flags,payload);
                        continue;
                    }
                    if(h.type==studio::Event && h.module==studio::Mux && !h.flags && !h.stream && !h.sequence) {
                        if(payload.size()>2048) throw std::runtime_error("终端确认消息过长");
                        terminals.grant(QJsonDocument::fromJson(payload).object());
                        continue;
                    }
                }
                if(!i && h.type==studio::Chunk && h.module==studio::Process && h.stream==6 &&
                   online() && h.session==link.session && !h.request) {
                    programs.live.chunk(h.sequence,h.flags,payload);
                    continue;
                }
                if(!i && h.type==studio::Chunk && h.module==studio::Debug && h.stream==4 &&
                   h.session==link.session && link.session && !h.request) {
                    debug.logChunk(h.sequence,h.flags,payload);
                    continue;
                }
                if(!i && h.type==studio::Chunk && h.module==studio::System &&
                   h.stream==2 && h.session==link.session && !h.request && h.flags==studio::More && monitorSubscribed) {
                    if(h.sequence!=monitorSequence++) throw std::runtime_error("监控样本序号错误");
                    if(monitoring())
                        showSample(studio::decodeSample(channel.decoder.payload(),channel.decoder.payloadSize()));
                    continue;
                }
                // A takeover can interrupt a single-channel file transfer.
                // Process session events before dispatching to the file decoder.
                if(!i && h.type==studio::Event && h.module==studio::Auth && !h.flags &&
                   !h.stream && !h.request && link.session && h.session==link.session) {
                    const auto event=QJsonDocument::fromJson(payload).object();
                    if(event["event"]=="SERVER_SHUTDOWN") { stop("设备服务正在关闭",true); return; }
                    if(event["event"]=="SESSION_TAKEOVER") {
                        const auto ip=QHostAddress(event["new_peer"].toString()).toString();
                        stop(ip.isEmpty()?QString("设备会话已被其他客户端接管"):QString("设备会话已被 %1 接管").arg(ip));
                        return; // Intentional takeover is not a transient disconnect.
                    }
                }
                if(i==fileChannel() && uploading) {
                    readUpload(h,payload);
                    continue;
                }
                if(i==fileChannel() && downloading) {
                    readDownload(h,payload);
                    continue;
                }
                if(h.type==studio::Pong && online() && h.module==studio::Auth && !h.flags && !h.stream &&
                   !h.sequence && h.session==link.session && channel.pending==h.request && h.request && payload.isEmpty()) {
                    channel.pending=0;
                    if(!link.channels[0].pending && (!link.channels[1].pending || transferring())) link.timeout.stop();
                    if(i==fileChannel()) { sendDownload(); sendUpload(); }
                    // A data-channel PONG can be the last outstanding reply.
                    // Resume queued editor pages immediately instead of waiting for a polling tick.
                    if(!link.channels[0].pending && (editor.pending() || hex.pending() || tasks.eventPending() ||
                       (tasks.available() && (tasks.needsResume() || tasks.hasPending()))))
                        QTimer::singleShot(0,this,[this]{refresh();});
                    continue;
                }
                auto obj=QJsonDocument::fromJson(payload).object();
                if(!i && link.phase==State::Authenticating && h.type==studio::Response &&
                   h.module==studio::Auth && h.request==channel.pending && h.flags==studio::Failed &&
                   obj["code"].toInt()==static_cast<int>(studio::ErrorCode::InvalidState)) {
                    const bool mayRequest=!link.reconnecting && !link.takeoverRequested;
                    stop("设备已有活动会话");
                    QTimer::singleShot(0,this,[this,mayRequest,request=link.serial]{
                        if(mayRequest && link.phase==State::Idle && link.serial==request &&
                           QMessageBox::question(this,"接管设备会话",QString("设备 %1:%2 正由另一个客户端使用。接管会断开其连接，是否接管？")
                               .arg(link.endpoint.toHtmlEscaped()).arg(link.endpointControl),
                               QMessageBox::Yes|QMessageBox::No,QMessageBox::No)==QMessageBox::Yes &&
                           link.phase==State::Idle && link.serial==request && address.text().trimmed()==link.endpoint &&
                           controlPort.value()==link.endpointControl && dataPort.value()==link.endpointData) {
                            link.takeoverRequested=true;
                            connectEndpoint();
                        }
                    });
                    return;
                }
                if(!channel.pending || h.request!=channel.pending || h.module!=channel.module ||
                    h.type!=studio::Response || h.stream || h.sequence)
                    throw std::runtime_error("响应无效");
                channel.pending=0;
                const bool failed=obj["status"]=="error" && h.flags==studio::Failed;
                if(failed && (!online() || (h.module!=studio::File && h.module!=studio::System && h.module!=studio::Task && h.module!=studio::Command && h.module!=studio::Network && h.module!=studio::Audit && h.module!=studio::Debug && h.module!=studio::Process && h.module!=studio::Extension && h.module!=studio::Mux))) {
                    auto message=QString("[%1] %2").arg(obj["code"].toInt()).arg(obj["error"].toString());
                    throw std::runtime_error(message.toUtf8().constData());
                }
                if((!failed && (h.flags || obj["status"]!="success")) ||
                    !h.session || (link.session && h.session!=link.session))
                    throw std::runtime_error("响应无效");
                if(!i && batchRequest && h.request==batchRequest) {
                    batchRequest=0;
                    if(failed) batchResult=obj["error"].toString("设备拒绝请求");
                    else if(h.module==studio::System) {
                        const auto info=obj["data"].toObject();
                        batchResult=info["hostname"].toString()+" · "+info["architecture"].toString()+
                            " · "+info["kernel"].toString();
                    } else {
                        programs.showReply(obj);
                        batchResult="设备已接受 "+channel.operation;
                    }
                    if(!link.channels[1].pending || transferring()) link.timeout.stop();
                    continue;
                }
                if(link.phase==State::Authenticating && !i) {
                    if(link.takeoverRequested && obj.contains("inherited")) {
                        const auto inherited=obj["inherited"].toObject();
                        handoffSummary=inherited["available"].toBool()?
                            QString("接管时：活动任务 %1 · 终端 %2 · 网络事务 %3")
                            .arg(inherited["active_tasks"].toInt()).arg(inherited["terminals"].toInt())
                            .arg(inherited["network_transactions"].toInt()):QString("接管时设备未能提供任务汇总");
                    }
                    link.authenticated(h.session,obj);
                } else if(link.phase==State::Binding && i) {
                    link.bound();
                } else if(link.phase==State::Capabilities && !i) {
                    const auto capabilities=obj["data"].toObject();
                    if(capabilities["protocol_version"].toInt()!=studio::version ||
                       capabilities["agent_version"].toString().isEmpty())
                        throw std::runtime_error("设备能力响应无效");
                    const auto spki=QString::fromLatin1(link.peerIdentity.toHex());
                    files.setEndpoint(DeviceSession::identityKey(link.endpoint,link.endpointControl)+":"+spki);
                    fileService=capabilities["file_service"].toBool(true);
                    pages.setTabEnabled(pages.indexOf(&files),fileService);
                    files.setFileOps(capabilities["file_operations"].toBool());
                    files.setHexSupported(capabilities["hex_editor"].toBool(),capabilities["block_devices"].toArray());
                    hex.setSupported(capabilities["hex_editor"].toBool());
                    files.setEditorSupported(capabilities["text_editor"].toBool());
                    const auto streaming=capabilities["editor_stream"].toBool();
                    editorStream.configure(streaming,capabilities["editor_hex_stream"].toBool(),
                                           capabilities["block_devices"].toArray());
                    editor.setSupported(capabilities["text_editor"].toBool(),
                                        streaming && capabilities["editor_history"].toBool());
                    binaryMonitor=capabilities["sample_v1"].toBool();
                    monitorMinimum=qBound(1000,capabilities["monitor_min_interval_ms"].toInt(1000),30000);
                    {
                        const QSignalBlocker noRequest(processCount);
                        processCount.setMaximum(qBound(1,capabilities["monitor_max_processes"].toInt(20),500));
                        processCount.setEnabled(binaryMonitor && capabilities.contains("monitor_max_processes"));
                    }
                    pages.setTabEnabled(pages.indexOf(&extensions),extensions.configure(capabilities));
                    settings.connected(link.endpoint,link.endpointControl,link.endpointData,link.peerIdentity,capabilities);
                    const bool terminalSupport=capabilities["terminal"].toBool();
                    terminals.useEndpoint(terminalSupport,DeviceSession::identityKey(link.endpoint,link.endpointControl)+
                        ":"+spki,capabilities["pty_stream"].toBool());
                    pages.setTabEnabled(pages.indexOf(&terminals),terminalSupport);
                    if(terminalSupport) terminalPulse.start(150);
                    const bool processSupport=capabilities["process_manager"].toBool();
                    programs.setSupported(processSupport,capabilities["kill_confirmation"].toBool(),
                        capabilities["program_log_stream"].toBool(),
                        DeviceSession::identityKey(link.endpoint,link.endpointControl)+":"+spki);
                    pages.setTabEnabled(pages.indexOf(&programs),processSupport);
                    const bool debugging=capabilities["debug"].toBool();
                    debug.configureCoreDownload(capabilities);
                    debug.setLogSources(capabilities["log_sources"].toArray());
                    debug.setSupported(debugging);
                    files.setDebugSupported(debugging);
                    pages.setTabEnabled(pages.indexOf(&debug),debugging);
                    const auto diagnosticCatalog=capabilities["diagnostics"].toObject();
                    diagnostics.setCatalog(diagnosticCatalog);
                    pages.setTabEnabled(pages.indexOf(&diagnostics),!diagnosticCatalog.isEmpty());
                    auditAvailable=capabilities["audit_log"].toBool();
                    audit.setPaged(capabilities["audit_query"].toBool(),capabilities["audit_export_snapshot"].toBool());
                    pages.setTabEnabled(pages.indexOf(&audit),auditAvailable);
                    networkWrites=capabilities["network_transactions"].toBool();
                    dnsWrites=capabilities["dns_transactions"].toBool();
                    preflight=networkWrites && capabilities["network_preflight"].toBool();
                    linkWrites=preflight && capabilities["link_settings_transactions"].toBool();
                    topologyWrites=preflight && capabilities["topology_transactions"].toBool();
                    canPreviewMembers=preflight && capabilities["topology_member_preview"].toBool();
                    setTopology.setEnabled((topologyWrites || canPreviewMembers) && interfaces.currentItem());
                    dhcp=preflight && capabilities["dhcp_transactions"].toBool();
                    setDhcp.setEnabled(dhcp && interfaces.currentItem());
                    pollNetworkTxn=networkWrites;
                    setMtu.setEnabled(networkWrites && interfaces.currentItem());
                    setAddress.setEnabled(networkWrites && interfaces.currentItem());
                    setRoute.setEnabled(networkWrites && interfaces.currentItem());
                    setDns.setEnabled(dnsWrites && interfaces.currentItem());
                    setLink.setEnabled(linkWrites && interfaces.currentItem());
                    muxBytes=capabilities["mux_window_bytes"].toInt();
                    if(muxBytes<int(studio::chunkSize) || muxBytes>int(studio::kStreamWindow)) muxBytes=0;
                    uploadWindow=qBound(1,capabilities["upload_window"].toInt(1),8);
                    canFinalize=muxBytes && capabilities["xfer_finalize"].toBool();
                    canOpenDownload=muxBytes && capabilities["file_download_stream"].toBool();
                    uploadResumeSupported=capabilities["upload_resume"].toBool();
                    if(input && (!uploadResumeSupported || (explicitUpload && !canFinalize) ||
                        uploadPeer!=link.peerIdentity)) {
                        files.showTransfer("无法续传上传，请重新选择文件");
                        tasks.transferFinished("FAILED","设备证书变化或当前 Agent 不支持续传上传");
                        input.reset();
                    }
                    downloadResumeSupported=capabilities["download_resume"].toBool();
                    if(output && ((streamDownload && !canOpenDownload) || downloadPeer!=link.peerIdentity ||
                                  (received && !downloadResumeSupported))) {
                        output.reset();
                        showDownloadStatus("无法续传，请重新下载");
                        tasks.transferFinished("FAILED","设备证书变化或当前 Agent 不支持续传");
                    }
                    credentials.prepareTaskOwner(capabilities);
                } else if(!online()) {
                    throw std::runtime_error("响应与连接状态不匹配");
                } else if(!i && tasks.eventWaiting() && (h.module==studio::Task || h.module==studio::Mux)) {
                    tasks.eventReply(channel.operation,obj);
                    if(channel.operation=="SUBSCRIBE_TASKS") {
                        if(!credentials.subscriptionReady()) return;
                        if(!link.singleChannel) { sendDownload(); sendUpload(); }
                    }
                } else if(!i && h.module==studio::Task && channel.operation=="GET_RESOURCE_STATS") {
                    if(failed) resourceBar.setText("资源统计暂不可用");
                    else {
                        const auto snapshot=obj["data"].toObject();
                        const auto usage=snapshot["inUse"].toObject(),limits=snapshot["limits"].toObject();
                        auto entry=[&](QString label,const char* key,const char* maximum) {
                            return QString("%1 %2/%3").arg(label).arg(usage[key].toInt()).arg(limits[maximum].toInt());
                        };
                        resourceBar.setText(QStringList{
                            entry("任务","tasks","max_tasks"),entry("执行名额","workers","max_workers"),
                            entry("传输","fileTransfers","max_file_transfers"),entry("终端","ptySessions","max_pty_sessions"),
                            entry("流","streams","max_streams_per_session")}.join("    "));
                    }
                } else if(!i && !sentTerminal.isEmpty() && (h.module==studio::Command || h.module==studio::Mux)) {
                    terminals.reply(std::exchange(sentTerminal,QJsonObject{}),obj);
                } else if(!i && (h.module==studio::Task || h.module==studio::Command)) {
                    tasks.showReply(obj,channel.operation);
                    if(pages.currentWidget()==&overview) overview.showRecent(taskSummary());
                } else if(!i && h.module==studio::File) {
                    if(sentEdit.isEmpty()) files.showPage(obj);
                    else {
                        editorStream.finish(obj);
                        const auto request=std::exchange(sentEdit,QJsonObject{});
                        const auto operation=request["operation"].toString();
                        if(operation=="READ_HEX" || operation=="SAVE_HEX" || operation=="FIND_HEX" || operation=="HEX_DIFF") hex.showReply(request,obj);
                        else editor.showReply(request,obj);
                    }
                } else if(!i && h.module==studio::Extension) {
                    extensions.reply(channel.operation,obj);
                } else if(!i && (h.module==studio::Mux ||
                          (h.module==studio::Process && channel.operation=="SUBSCRIBE_LOG"))) {
                    programs.live.reply(channel.operation,obj);
                } else if(!i && h.module==studio::Process) {
                    programs.showReply(obj);
                } else if(!i && h.module==studio::Debug) {
                    debug.showReply(channel.operation,obj);
                } else if(!i && h.module==studio::Audit) {
                    audit.showReply(channel.operation,obj);
                } else if(!i && h.module==studio::Network) {
                    if(diagnostics.recognizes(channel.operation)) diagnostics.showReply(obj);
                    else if(channel.operation=="PREVIEW_TOPOLOGY_MEMBERS") {
                        const auto detail=memberPreview.finish(obj["data"].toObject(),link.generation);
                        if(failed || detail.isEmpty()) {
                            networkTxnState.setText("只读预演失败，未修改设备。"+obj["error"].toString());
                        } else {
                            auto dialog=new QMessageBox(QMessageBox::Information,"多网口只读预演","",QMessageBox::Close,this);
                            dialog->setAttribute(Qt::WA_DeleteOnClose);
                            dialog->setTextFormat(Qt::PlainText);
                            dialog->setText(link.endpoint+"\n"+detail);
                            dialog->open();
                        }
                    } else if(sentNetworkTxn) showNetworkTransaction(obj,failed);
                    else showNetwork(obj,failed);
                    sentNetworkTxn=false;
                } else if(!i && h.module==studio::System) {
                    if(failed) {
                        metrics.clear();
                        new QTreeWidgetItem(&metrics,{"采样失败",obj["error"].toString()});
                    } else if(channel.operation=="SUBSCRIBE") {
                        const auto details=obj["data"].toObject();
                        if(details["format"]!="sample_v1" || details["stream_id"].toInt()!=2)
                            throw std::runtime_error("设备监控流参数无效");
                        for(auto key:{"mounts","interfaces","temperatures","root_total_bytes","root_used_bytes","root_available_bytes"}) {
                            if(details.contains(key)) monitorIdentity[key]=details[key];
                            else if(key==QStringLiteral("temperatures")) monitorIdentity.remove(key);
                        }
                        subscribedProcesses=details["top_processes"].toInt(processCount.value());
                        topologyChanged=false;
                        monitorSubscribed=true;
                        subscribedInterval=details["interval_ms"].toInt();
                        monitorSequence=0;
                    } else if(channel.operation=="UNSUBSCRIBE") {
                        monitorSubscribed=false;
                        subscribedInterval=0;
                        history.pause();
                    } else {
                        monitorIdentity=obj["data"].toObject();
                        showMetrics(monitorIdentity);
                    }
                }
                if(online() && !link.channels[0].pending && (!link.channels[1].pending || transferring())) {
                    link.timeout.stop();
                    if(terminals.pending()) terminalDispatch.start();
                    if(editor.pending() || hex.pending() || tasks.eventPending() ||
                       (tasks.available() && tasks.needsResume()) || programs.live.pending() || tasks.hasPending() || debug.pending() || diagnostics.pending() || audit.pending() ||
                       (!i && channel.operation=="UNSUBSCRIBE" && !failed))
                        QTimer::singleShot(0,this,[this]{refresh();});
                }
                if(i==fileChannel() && online()) { sendDownload(); sendUpload(); }
            }
        } catch(const std::exception& e) { stop(QString::fromUtf8(e.what())); }
    }
    void updateNetworkLease() {
        networkCountdown.setText(lease.status());
        if(lease.expired()) {
            networkTick.stop();
            confirmMtu.setEnabled(false);
            rollbackMtu.setEnabled(false);
            pollNetworkTxn=true;
        }
    }

    void showNetworkTransaction(const QJsonObject& reply,bool failed) {
        if(failed) {
            preview.clear();
            const auto code=reply["code"].toInt();
            networkTxnState.setText((code==0x4005?QString("多个网络后端冲突，未执行修改。 "):
                code==0x4003?QString("回滚失败，需人工检查设备。 "):QString())+
                QString("[%1] %2").arg(code).arg(reply["error"].toString()));
            networkTick.stop();
            lease.clear();
            networkCountdown.clear();
            confirmMtu.setEnabled(false);
            rollbackMtu.setEnabled(false);
            pollNetworkTxn=true;
            return;
        }
        auto body=reply["data"].toObject();
        const auto state=body["state"].toString();
        if(state=="PREVIEW") {
            const auto diff=preview.describe(body,link.generation,networkRoundTrip.isValid()?networkRoundTrip.elapsed():0);
            if(diff.isEmpty() || !online() || !preflight) {
                preview.clear();
                networkTxnState.setText("预演信息无效，未发送变更。");
                return;
            }
            auto dialog=new QMessageBox(QMessageBox::Warning,"确认网络变更","",
                QMessageBox::Yes|QMessageBox::No,this);
            dialog->setAttribute(Qt::WA_DeleteOnClose);
            dialog->setTextFormat(Qt::PlainText);
            dialog->setText("目标设备："+link.endpoint+":"+QString::number(link.endpointControl)+"\n"+diff);
            dialog->setDefaultButton(QMessageBox::No);
            connect(dialog,&QMessageBox::finished,this,[this,attempt=link.generation](int result){
                if(!online() || attempt!=link.generation) return;
                const auto request=preview.take(link.generation,result==QMessageBox::Yes);
                if(request.isEmpty() || !networkRequest.isEmpty()) {
                    networkTxnState.setText("已取消或预演失效，请重新预演。");
                    return;
                }
                networkRequest=request;
                refresh();
            });
            dialog->open();
            return;
        }
        networkTxnId=body["id"].toString();
        const bool awaiting=state=="AWAIT_CONFIRM" && !networkTxnId.isEmpty();
        if(awaiting) {
            lease.observe(networkTxnId,body["remaining_ms"].toInteger(-1),
                networkRoundTrip.isValid()?networkRoundTrip.elapsed():0);
            networkTick.start(250);
        } else {
            lease.clear();
            networkTick.stop();
        }
        updateNetworkLease();
        const bool canAct=awaiting && !lease.expired() && networkRequest.isEmpty();
        confirmMtu.setEnabled(canAct);
        rollbackMtu.setEnabled(canAct);
        QString change;
        if(body["kind"]=="address" || body["kind"]=="route")
            change=QString("%1 %2/%3").arg(body["new_present"].toBool()?"添加":"删除",
                body["kind"]=="address"?body["ip"].toString():body["destination"].toString()).arg(body["prefix"].toInt());
        else if(body["kind"]=="topology") change=QString("%1 %2 %3%4").arg(
            body["new_present"].toBool()?"创建":"删除",body["link_type"].toString(),body["target"].toString(),
            body.contains("vlan_id")?QString(" (ID %1)").arg(body["vlan_id"].toInt()):QString());
        else if(body["kind"]=="dhcp") change="启用 IPv4 DHCP";
        else if(body["kind"]=="dns") change="修改 DNS";
        else if(body["kind"]=="link_settings") change=body["new_autoneg"].toBool()?"链路自动协商":
            QString("%1 Mbps · %2双工").arg(body["new_speed"].toInt()).arg(body["new_full"].toBool()?"全":"半");
        else change=QString("MTU %1 → %2").arg(body["old_mtu"].toInt()).arg(body["new_mtu"].toInt());
        if(body["kind"]=="link_settings") {
            const auto actual=body[state=="ROLLED_BACK"?"rollback_readback":"applied_readback"].toObject();
            if(actual["verified"].toBool()) {
                change+=QString(" · 回读 %1 %2 %3").arg(actual["autoneg"].toBool()?"自动":"固定",
                    actual["speed"].isDouble()?QString::number(actual["speed"].toInt())+" Mbps":"速率未知",
                    actual["full"].isBool()?(actual["full"].toBool()?"全双工":"半双工"):"双工未知");
            }
        }
        const auto persistence=body["persist"].isBool() && !body["persist"].toBool() && body["kind"]!="dns"
            ?QString(" · 重启设备后失效"):QString();
        if(state=="ROLLBACK_FAILED" || body["needs_attention"].toBool()) {
            networkTxnState.setText(QString("回滚失败，需人工检查设备 [%1] %2").arg(
                body["error_code"].toInt(0x4003)).arg(body["error"].toString()));
            return;
        }
        networkTxnState.setText(state.isEmpty()?QString():
            QString("%1 · %2 · %3 %4").arg(body["iface"].toString(),change,state,body["error"].toString())+persistence);
    }

    void queueNetwork(QJsonObject body) {
        if(!online() || !networkWrites || !networkRequest.isEmpty() || preview.pending() || memberPreview.pending()) return;
        if(!body.contains("txn_id")) {
            if(body["operation"]=="SET_DHCP" && !dhcp) return;
            if(body["operation"]=="SET_LINK_SETTINGS" && !linkWrites) return;
            if(body["operation"]=="CHANGE_TOPOLOGY" && !topologyWrites) return;
            if(preflight && !preview.begin(body,link.generation)) return;
        }
        if(body.contains("txn_id")) {
            if(lease.expired() || networkTxnId.isEmpty() || body["txn_id"].toString()!=networkTxnId) return;
            confirmMtu.setEnabled(false);
            rollbackMtu.setEnabled(false);
        }
        networkRequest=std::move(body);
        refresh();
    }
    void showNetwork(const QJsonObject& reply,bool failed) {
        const auto selected=interfaces.currentItem()?interfaces.currentItem()->text(0):QString();
        interfaces.clear();
        linkDetails.clear();
        for(auto* table:{&routes,&ipDetails,&policyRules,&neighbors}) table->clear();
        if(failed) {
            networkSummary.setText(reply["error"].toString("网卡信息不可用"));
            return;
        }
        const auto details=reply["data"].toObject();
        QStringList dns;
        for(const auto& server:details["nameservers"].toArray()) dns.append(server.toString());
        auto summary=QString("控制通道 %1 · %2\nDNS %3").arg(details["control_interface"].toString("—"),
            details["control_address"].toString("—"),dns.isEmpty()?"—":dns.join(", "));
        if(details["routes_truncated"].toBool()) summary+="\n路由仅显示前 512 条";
        if(details.contains("routes_error")) summary+="\n"+details["routes_error"].toString();
        QStringList managers;
        for(const auto& manager:details["manager_candidates"].toArray())
            if(manager.isString()) managers.append(manager.toString());
        if(!managers.isEmpty())
            summary+=(managers.size()>1?"\n多个网络管理后端，请核对设备配置：":"\n网络管理后端：")+managers.join("、");
        for(auto key:{"address_error","rule_error","neighbor_error","backend_probe_error"})
            if(details.contains(key)) summary+="\n"+details[key].toString();
        networkSummary.setText(summary);
        auto cell=[](const QJsonValue& v) {
            return v.isNull() || v.isUndefined()?QStringLiteral("—"):v.toVariant().toString();
        };
        auto populate=[&](const char* key,QTreeWidget& table,const QStringList& columns) {
            for(const auto& value:details[key].toArray()) {
                const auto row=value.toObject();
                QStringList cells;
                for(const auto& column:columns)
                    cells.append(cell(row[column]));
                new QTreeWidgetItem(&table,cells);
            }
        };
        populate("address_details",ipDetails,{"iface","address","prefix","local","broadcast","scope",
                                               "valid_lft","preferred_lft"});
        populate("rules",policyRules,{"family","priority","table","source","src_len","destination","dst_len",
                                       "input","output","fwmark","fwmask","action"});
        populate("neighbors",neighbors,{"iface","destination","lladdr","state","flags"});
        for(const auto& value:details["interfaces"].toArray()) {
            auto row=value.toObject();
            const auto name=row["name"].toString();
            QStringList addresses;
            for(const auto& ip:row["addresses"].toArray()) addresses.append(ip.toString());
            QStringList cells{name,row["up"].toBool()?"启用":"停用",
                row["operstate"].toString("—"),addresses.join(", "),
                row["mac"].toString(row["address"].toString("—")),cell(row["mtu"]),
                row["driver"].toString("—"),row["duplex"].toString("—")};
            for(auto key:{"speed_mbps","rx_bytes","tx_bytes","rx_errors","tx_errors","rx_dropped","tx_dropped",
                          "ifindex","type","carrier","gateway4","gateway6","unavailable_reason"})
                cells.append(cell(row[key]));
            auto item=new QTreeWidgetItem(&interfaces,cells);
            const auto ethtool=row["ethtool"].toObject();
            for(auto key:{"pause","eee","ring","channels","coalesce"}) {
                if(!ethtool.contains(key)) continue;
                const auto info=ethtool[key].toObject();
                QStringList fields;
                if(info["available"].toBool()) {
                    for(auto it=info.constBegin();it!=info.constEnd() && fields.size()<32;++it)
                        if(it.key()!="available" && !it.value().isArray() && !it.value().isObject())
                            fields.append(it.key()+"="+cell(it.value()));
                } else fields.append(info["reason"].toString("不可用"));
                new QTreeWidgetItem(&linkDetails,{name,key,fields.join("   ")});
            }
            if(name==selected) interfaces.setCurrentItem(item);
        }
        for(const auto& value:details["routes"].toArray()) {
            auto row=value.toObject();
            new QTreeWidgetItem(&routes,{row["destination"].toString(),row["gateway"].toString("—"),
                row["iface"].toString("—"),row["table"].toVariant().toString(),
                row["metric"].toVariant().toString()});
        }
    }
    void showSample(const studio::Sample& sample) {
        auto values=monitorIdentity;
        auto percent=[](std::uint16_t value) {
            return value==studio::Sample::missing?QJsonValue():QJsonValue(double(value)/100.0);
        };
        values["cpu_percent"]=(sample.flags&1)?QJsonValue():percent(sample.cpu);
        const auto names=monitorIdentity["cpu_cores"].toArray();
        QJsonArray cores;
        for(std::size_t i=0;i<sample.cores.size();++i) {
            auto name=i<std::size_t(names.size())?names[qsizetype(i)].toObject()["name"].toString():QString();
            cores.append(QJsonObject{{"name",name.isEmpty()?QString("cpu%1").arg(i):name},{"percent",(sample.flags&1)?QJsonValue():percent(sample.cores[i])}});
        }
        values["cpu_cores"]=cores;
        values["uptime_seconds"]=qint64(sample.uptime);
        values["load_1m"]=double(sample.load[0]);
        values["load_5m"]=double(sample.load[1]);
        values["load_15m"]=double(sample.load[2]);
        values["ram_bytes"]=qint64(sample.memory[0]*1024);
        values["ram_available_bytes"]=qint64(sample.memory[1]*1024);
        values["ram_used_bytes"]=qint64((sample.memory[0]-qMin(sample.memory[0],sample.memory[1]))*1024);
        values["ram_available_estimated"]=bool(sample.flags&2);
        values["swap_bytes"]=qint64(sample.memory[4]*1024);
        values["swap_used_bytes"]=qint64((sample.memory[4]-qMin(sample.memory[4],sample.memory[5]))*1024);
        MonitorDetails::apply(values,sample);
        if(sample.flags&8) {
            topologyChanged=true;
            history.pause();
        }
        QJsonArray processes;
        for(const auto& process:sample.processes) {
            processes.append(QJsonObject{{"pid",qint64(process.pid)},{"rss",qint64(process.rss)*1024},
                {"percent",percent(process.cpu)}});
        }
        values["processes"]=processes;
        showMetrics(values,&sample);
    }

    void showMetrics(const QJsonObject& values,const studio::Sample* sample=nullptr) {
        history.record(values,sample,monitorInterval.currentData().toInt());
        const auto& latest=history.at(history.size()-1);
        trend.update();
        overview.sample(values,latest);
        if(pages.currentWidget()==&overview) overview.showRecent(taskSummary());
        QSet<QString> expanded;
        for(int i=0;i<metrics.topLevelItemCount();++i) {
            const auto row=metrics.topLevelItem(i);
            if(row->isExpanded()) expanded.insert(row->text(0));
        }
        const int scroll=metrics.verticalScrollBar()->value();
        metrics.clear();
        const QLocale locale;
        auto add = [&](const QString& label,const QString& value) {
            new QTreeWidgetItem(&metrics,{label,value});
        };
        auto percent = [&](const QJsonValue& value) {
            return value.isDouble()?locale.toString(value.toDouble(),'f',1)+" %":QString("—");
        };
        auto storage = [&](const char* key) {
            auto value=values[key].toInteger(-1);
            return value>=0?locale.formattedDataSize(value):QString("—");
        };
        add("主机名",values["hostname"].toString());
        add("架构",values["architecture"].toString());
        add("内核",values["kernel"].toString());
        add("运行时间",locale.toString(values["uptime_seconds"].toInteger())+" 秒");
        add("CPU 总利用率",percent(values["cpu_percent"]));
        if (!values["cpu_cores"].toArray().isEmpty()) {
            auto cpu=new QTreeWidgetItem(&metrics,{"各核 CPU 利用率"});
            cpu->setExpanded(expanded.contains(cpu->text(0)));
            for (const auto& value:values["cpu_cores"].toArray()) {
                auto core=value.toObject();
                new QTreeWidgetItem(cpu,{core["name"].toString(),percent(core["percent"])});
            }
        }
        const auto load=[&](const char* key){return locale.toString(values[key].toDouble(),'f',2);};
        add("负载（1 / 5 / 15 分钟）",load("load_1m")+" / "+load("load_5m")+" / "+load("load_15m"));
        add("内存已用 / 总量",storage("ram_used_bytes")+" / "+storage("ram_bytes"));
        add(values["ram_available_estimated"].toBool()?"内存可用（估算）":"内存可用",
            storage("ram_available_bytes"));
        add("Swap 已用 / 总量",storage("swap_used_bytes")+" / "+storage("swap_bytes"));
        add("根分区已用 / 总量",storage("root_used_bytes")+" / "+storage("root_total_bytes"));
        add("根分区可用",storage("root_available_bytes"));
        add("全部网口 · 接收 / 发送",Telemetry::formatted(Telemetry::Receive,latest.values[Telemetry::Receive])+
            " / "+Telemetry::formatted(Telemetry::Send,latest.values[Telemetry::Send]));
        MonitorDetails::render(metrics,values,expanded);
        if(!values["processes"].toArray().isEmpty()) {
            auto active=new QTreeWidgetItem(&metrics,{"进程 PID / CPU / RSS"});
            active->setExpanded(expanded.contains(active->text(0)));
            const auto processes=values["processes"].toArray();
            for(const auto& item:processes) {
                auto process=item.toObject();
                new QTreeWidgetItem(active,{QString::number(process["pid"].toInteger()),
                    percent(process["percent"])+" · "+locale.formattedDataSize(process["rss"].toInteger())});
            }
        }
        metrics.verticalScrollBar()->setValue(scroll);
    }
    void pulseTerminal() {
        if(!online() || link.channels[0].pending || !terminals.needsPulse() || !link.canQueueTerminal()) return;
        try {
            // Drop the bytes from the local queue before dispatch. A failed
            // connection cannot tell us whether the peer accepted the input.
            const auto input=terminals.takeInput();
            if(!input.bytes.isEmpty()) {
                studio::Header header;
                header.type=studio::Chunk;
                header.module=studio::Command;
                header.session=link.session;
                header.stream=input.stream;
                header.sequence=input.sequence;
                header.flags=studio::More;
                link.writeFrame(0,header,input.bytes);
            }
            auto request=terminals.nextRequest();
            if(request.isEmpty()) {
                if(terminals.pending()) terminalDispatch.start();
                return;
            }
            sentTerminal=request;
            send(0,request["operation"]=="WINDOW_UPDATE"?studio::Mux:studio::Command,request);
            link.timeout.start(10000);
        } catch(const std::exception& error) { stop(QString::fromUtf8(error.what())); }
    }
    void refresh() {
        if(!online() || link.channels[0].pending || (!link.singleChannel && link.channels[1].pending && !transferring())) return;
        link.timeout.start(10000);
        const bool showingMonitor=monitoring();
        const bool taskDue=tasks.available() && (tasks.needsResume() || tasks.hasPending() ||
            (tasks.polling() && tasks.hasRunning() && pollTaskNext));
        const auto chosen=monitorInterval.currentData().toInt();
        const auto interval=chosen?qMax(chosen,monitorMinimum):0;
        if(tasks.eventPending()) {
            const auto request=tasks.eventRequest();
            send(0,request["operation"]=="SUBSCRIBE_TASKS"?studio::Task:studio::Mux,request);
        } else if(monitorSubscribed && (!showingMonitor || !interval)) {
            send(0,studio::System,{{"operation","UNSUBSCRIBE"}});
        } else if(networkWrites && !networkRequest.isEmpty()) {
            sentNetworkTxn=true;
            if(networkRequest.contains("txn_id") &&
               (lease.expired() || networkRequest["txn_id"].toString()!=networkTxnId)) {
                networkRequest={};
                send(0,studio::Network,{{"operation","NETWORK_TXN_STATUS"}});
            } else send(0,studio::Network,std::exchange(networkRequest,QJsonObject{}));
        } else if(editor.pending() || hex.pending()) {
            sentEdit=editor.pending()?editor.takeRequest():hex.takeRequest();
            // Local request identity is not part of the ERS3 wire format.
            // Keep the matching copy until reply, disconnect or timeout.
            try {
                send(0,studio::File,editorStream.begin(sentEdit));
                if(editor.saveInProgress()) link.timeout.start(120000);
            } catch(const std::exception& error) { stop(QString::fromUtf8(error.what())); }
        } else if(programs.live.pending()) {
            auto request=programs.live.request();
            send(0,request["operation"]=="SUBSCRIBE_LOG"?studio::Process:studio::Mux,request);
        } else if(programs.available() && (programs.pending() || (pages.currentWidget()==&programs && !taskDue && !debug.pending() && !diagnostics.pending() && !audit.pending()))) {
            send(0,studio::Process,programs.request());
        } else if(debug.pending()) {
            send(0,studio::Debug,debug.request());
        } else if(diagnostics.pending()) {
            const auto request=diagnostics.request();
            send(0,studio::Network,request);
            link.timeout.start(request["operation"]=="TRACEROUTE"?65000:20000);
        } else if(auditAvailable && (audit.pending() ||
                   (pages.currentWidget()==&audit && !taskDue && audit.needsRefresh()))) {
            send(0,studio::Audit,audit.request());
        } else if(tasks.available() && tasks.needsResume()) {
            send(0,studio::Task,tasks.resumeRequest());
        } else if(tasks.available() && (tasks.hasPending() || (tasks.polling() &&
                  (pages.currentWidget()==&tasks || (tasks.hasRunning() && pollTaskNext))))) {
            auto request=tasks.request();
            const auto module=(request["operation"]=="RUN_DIAGNOSTIC" || request["operation"]=="EXECUTE")
                ?studio::Command:studio::Task;
            send(0,module,request);
            pollTaskNext=false;
        } else if(pages.currentWidget()==&files) {
            if(fileService && files.pending()) send(0,studio::File,files.request());
            else send(0,studio::Auth,{{"operation","PING"}});
        } else if(extensions.pending()) {
            send(0,studio::Extension,extensions.request());
        } else if(showingMonitor && (manualSample || monitorIdentity.isEmpty() || (!binaryMonitor && interval))) {
            manualSample=false;
            send(0,studio::System,{{"operation","GET_SYSTEM_INFO"}});
        } else if(showingMonitor && binaryMonitor && interval && (!monitorSubscribed || topologyChanged ||
                  interval!=subscribedInterval || subscribedProcesses!=processCount.value())) {
            QJsonObject request{{"operation","SUBSCRIBE"},{"interval_ms",interval}};
            if(processCount.isEnabled()) request["top_processes"]=processCount.value();
            send(0,studio::System,request);
        } else if(pages.currentWidget()==&networkPage) {
            sentNetworkTxn=networkWrites && pollNetworkTxn;
            if(sentNetworkTxn) send(0,studio::Network,{{"operation","NETWORK_TXN_STATUS"}});
            else send(0,studio::Network,{{"operation","GET_NETWORK_DETAILS"}});
            pollNetworkTxn=!pollNetworkTxn;
        }
        else send(0,studio::Auth,{{"operation","PING"}});
        if(link.channels[0].module!=studio::Task && link.channels[0].module!=studio::Command) pollTaskNext=true;
        if(!link.singleChannel && !transferring()) send(1,studio::Auth,{{"operation","PING"}});
    }
public:
    std::function<bool()> persistProfile;
    Monitor() {
        address.setObjectName("deviceAddress");
        token.setObjectName("deviceToken");
        controlPort.setObjectName("controlPort");
        dataPort.setObjectName("dataPort");
        certificate.setObjectName("selectCertificate");
        connectButton.setObjectName("connectDevice");
        state.setObjectName("connectionState");
        state.setTextFormat(Qt::PlainText);
        overview.showSession(state.text());
        metrics.setObjectName("systemMetrics");
        setWindowTitle("Host Studio · 设备监控");
        resize(620,460);
        auto layout=new QVBoxLayout(this);
        auto form=new QFormLayout;
        layout->addLayout(form);
        for(auto* port:{&controlPort,&dataPort}) port->setRange(1,65535);
        controlPort.setValue(19000);
        dataPort.setValue(19001);
        token.setEchoMode(QLineEdit::Password);
        form->addRow("管理地址",&address);
        form->addRow("控制端口",&controlPort);
        form->addRow("数据端口",&dataPort);
        form->addRow("设备 Token",&token);
        auto trustBar=new QHBoxLayout;
        trustBar->addWidget(&certificate);
        trustBar->addWidget(&forgetCertificate);
        trustBar->addWidget(&useSaved);
        useSaved.setObjectName("useSavedCredential");
        useSaved.setEnabled(false);
        layout->addLayout(trustBar);
        connect(&forgetCertificate,&QPushButton::clicked,this,[this]{
            const auto endpointKey=DeviceSession::identityKey(address.text(),controlPort.value());
            if(QMessageBox::question(this,"重新信任设备","清除该设备的公钥指纹？下次连接会要求确认。",
                QMessageBox::Yes|QMessageBox::No,QMessageBox::No)!=QMessageBox::Yes) return;
            try {
                if(credentials.protectsPin(endpointKey)) {
                    state.setText("请先在设备设置中删除已绑定的系统凭据。");
                    return;
                }
                identity.forget(endpointKey);
                link.discoveryPin.clear();
                qInfo().noquote() << "[Host Studio] 已清除设备指纹" << endpointKey;
                state.setText("下次连接需确认公钥指纹");
            } catch(const std::exception& error) {
                state.setText(QString::fromUtf8(error.what()));
            }
        });
        layout->addWidget(&connectButton);
        layout->addWidget(&state);
        metrics.setHeaderLabels({"系统指标","当前值"});
        metrics.header()->setSectionResizeMode(QHeaderView::Stretch);
        auto monitorLayout=new QVBoxLayout(&monitorPage);
        auto monitorControls=new QHBoxLayout;
        monitorControls->addWidget(new QLabel("采样周期",&monitorPage));
        for(auto seconds:{1,2,5,10,30}) monitorInterval.addItem(QString("%1 秒").arg(seconds),seconds*1000);
        monitorInterval.addItem("暂停",0);
        monitorInterval.setCurrentIndex(1);
        monitorControls->addWidget(&monitorInterval);
        processCount.setObjectName("topProcesses");
        processCount.setRange(0,500);
        processCount.setValue(20);
        processCount.setPrefix("进程数 ");
        processCount.setEnabled(false);
        monitorControls->addWidget(&processCount);
        connect(&processCount,&QSpinBox::editingFinished,this,[this]{if(online()) refresh();});
        monitorControls->addWidget(&refreshMetrics);
        monitorControls->addStretch();
        trendMetric.setObjectName("trendMetric");
        trendMetric.addItems(Dashboard::titles());
        monitorControls->addWidget(&trendMetric);
        connect(&trendMetric,&QComboBox::currentIndexChanged,&trend,&MetricChart::select);
        monitorLayout->addLayout(monitorControls);
        monitorLayout->addWidget(&trend);
        monitorLayout->addWidget(&metrics,1);
        pages.addTab(&monitorPage,"系统监控");
        pages.addTab(&overview,"设备概览");
        connect(&monitorInterval,&QComboBox::currentIndexChanged,this,[this]{if(online()) refresh();});
        connect(&refreshMetrics,&QPushButton::clicked,this,[this]{manualSample=true; if(online()) refresh();});
        connect(&pages,&QTabWidget::currentChanged,this,[this]{
            if(pages.currentWidget()==&overview) overview.showRecent(taskSummary());
            if(!monitoring()) history.pause();
            if(pages.currentWidget()!=&programs) programs.live.suspend();
            if(online()) refresh();
        });
        auto networkLayout=new QVBoxLayout(&networkPage);
        networkSummary.setTextFormat(Qt::PlainText);
        networkSummary.setWordWrap(true);
        interfaces.setObjectName("networkInterfaces");
        networkLayout->addWidget(&networkSummary);
        interfaces.setHeaderLabels({"网口","管理状态","链路","IP 地址","MAC","MTU","驱动","双工","速率（Mbps）",
            "接收字节","发送字节","接收错误","发送错误","接收丢包","发送丢包",
            "索引","类型","载波","IPv4 网关","IPv6 网关","不可用原因"});
        routes.setHeaderLabels({"目标网络","网关","网口","路由表","优先级"});
        interfaces.header()->setSectionResizeMode(QHeaderView::ResizeToContents);
        routes.header()->setSectionResizeMode(QHeaderView::ResizeToContents);
        networkLayout->addWidget(&interfaces);
        networkPage.setObjectName("interfacePage");
        ipDetails.setObjectName("ipDetails");
        policyRules.setObjectName("policyRules");
        ipDetails.setHeaderLabels({"网口","地址","前缀长度","本地地址","广播","作用域","有效期（秒）","首选期（秒）"});
        policyRules.setHeaderLabels({"IP 版本","优先级","表","源地址","源前缀","目标地址","目标前缀",
                                     "入接口","出接口","标记","掩码","动作编号"});
        neighbors.setHeaderLabels({"网口","目标地址","链路地址","NUD 状态码","标志"});
        for(auto* tree:{&ipDetails,&neighbors,&policyRules})
            tree->header()->setSectionResizeMode(QHeaderView::ResizeToContents);
        auto detailTabs=new QTabWidget;
        detailTabs->addTab(&routes,"路由");
        detailTabs->addTab(&ipDetails,"IP 地址");
        detailTabs->addTab(&policyRules,"策略规则");
        detailTabs->addTab(&neighbors,"邻居表");
        linkDetails.setObjectName("linkDetails");
        linkDetails.setHeaderLabels({"网口","功能","参数 / 不可用原因"});
        detailTabs->addTab(&linkDetails,"链路参数");
        networkLayout->addWidget(detailTabs);
        auto networkActions=new QHBoxLayout;
        for(auto* button:{&setMtu,&setAddress,&setRoute,&setDns,&setLink,&setDhcp,&setTopology,&confirmMtu,&rollbackMtu}) {
            networkActions->addWidget(button);
            button->setEnabled(false);
        }
        networkLayout->addLayout(networkActions);
        networkTxnState.setTextFormat(Qt::PlainText);
        networkTxnState.setObjectName("networkTransaction");
        confirmMtu.setObjectName("confirmNetwork");
        networkTxnState.setWordWrap(true);
        networkLayout->addWidget(&networkTxnState);
        networkCountdown.setObjectName("networkCountdown");
        networkCountdown.setTextFormat(Qt::PlainText);
        networkLayout->addWidget(&networkCountdown);
        connect(&networkTick,&QTimer::timeout,this,&Monitor::updateNetworkLease);
        connect(&interfaces,&QTreeWidget::currentItemChanged,this,[this](QTreeWidgetItem* item){
            setMtu.setEnabled(networkWrites && item);
            setAddress.setEnabled(networkWrites && item);
            setRoute.setEnabled(networkWrites && item);
            setDns.setEnabled(dnsWrites && item);
            setLink.setEnabled(linkWrites && item);
            setDhcp.setEnabled(dhcp && item);
            setTopology.setEnabled((topologyWrites || canPreviewMembers) && item);
        });
        setTopology.setObjectName("previewTopology");
        setTopology.setToolTip("仅限已授权的空闲实验网口，需独立管理链路和 NetworkManager 适配器。");
        connect(&setTopology,&QPushButton::clicked,this,[this] {
            if((!topologyWrites && !canPreviewMembers) || !interfaces.currentItem() || !online()) return;
            const auto attempt=link.generation;
            const auto anchor=interfaces.currentItem()->text(0);
            QDialog dialog(this);
            dialog.setWindowTitle("预演虚拟接口变更");
            QFormLayout form(&dialog);
            QComboBox action,type;
            if(canPreviewMembers) action.addItem("多网口规划（只读）","members");
            if(topologyWrites) {
                action.addItem("创建空接口","add");
                action.addItem("删除空接口","remove");
            }
            QLineEdit members;
            members.setMaxLength(48);
            members.setPlaceholderText("除测试口外，按授权顺序填 1 至 3 个网口，空格分隔");
            QLineEdit target;
            target.setMaxLength(15);
            target.setPlaceholderText("ers- 加 1 至 11 位小写字母或数字");
            QSpinBox tag;
            tag.setRange(1,4094);
            QDialogButtonBox buttons(QDialogButtonBox::Ok|QDialogButtonBox::Cancel);
            auto previewButton=buttons.button(QDialogButtonBox::Ok);
            previewButton->setText("查看预演");
            previewButton->setEnabled(false);
            connect(&type,&QComboBox::currentTextChanged,&tag,[&tag](const QString& kind){tag.setEnabled(kind=="vlan");});
            auto modeChanged=[&] {
                const bool planning=action.currentData()=="members";
                members.setEnabled(planning);
                type.clear();
                if(!planning) type.addItem("vlan");
                type.addItems({"bridge","bond"});
            };
            connect(&action,&QComboBox::currentIndexChanged,&dialog,modeChanged);
            modeChanged();
            connect(&target,&QLineEdit::textChanged,&dialog,[previewButton](const QString& value){
                previewButton->setEnabled(QRegularExpression("^ers-[a-z0-9]{1,11}$").match(value).hasMatch());
            });
            connect(&buttons,&QDialogButtonBox::accepted,&dialog,&QDialog::accept);
            connect(&buttons,&QDialogButtonBox::rejected,&dialog,&QDialog::reject);
            form.addRow("专用测试口",new QLabel(anchor));
            form.addRow("操作",&action);
            form.addRow("类型",&type);
            form.addRow("目标接口名",&target);
            form.addRow("VLAN ID",&tag);
            if(canPreviewMembers) form.addRow("其他成员",&members);
            form.addRow(new QLabel("仅管理预先授权的空接口。多口规划只读，不会接入成员。"));
            form.addRow(&buttons);
            if(dialog.exec()!=QDialog::Accepted || attempt!=link.generation || !online()) return;
            if(action.currentData()=="members") {
                if(!canPreviewMembers || !networkRequest.isEmpty() || preview.pending() || memberPreview.pending()) return;
                QJsonArray names{anchor};
                for(const auto& name:members.text().simplified().split(' ',Qt::SkipEmptyParts)) names.append(name);
                QJsonObject request{{"operation","PREVIEW_TOPOLOGY_MEMBERS"},{"iface",anchor},{"target",target.text()},
                    {"link_type",type.currentText()},{"members",names},{"dry_run",true}};
                if(!memberPreview.begin(request,attempt)) {
                    networkTxnState.setText("请按授权顺序输入 1 至 3 个其他成员，不要重复测试口。");
                    return;
                }
                networkRequest=request;
                refresh();
                return;
            }
            QJsonObject body{{"operation","CHANGE_TOPOLOGY"},{"iface",anchor},{"target",target.text()},
                             {"action",action.currentData().toString()},{"link_type",type.currentText()}};
            if(type.currentText()=="vlan") body["vlan_id"]=tag.value();
            queueNetwork(body);
        });
        setDhcp.setObjectName("previewDhcp");
        connect(&setDhcp,&QPushButton::clicked,this,[this]{
            if(dhcp && interfaces.currentItem())
                queueNetwork({{"operation","SET_DHCP"},{"iface",interfaces.currentItem()->text(0)}});
        });
        connect(&setMtu,&QPushButton::clicked,this,[this]{
            const auto attempt=link.generation;
            auto selected=interfaces.currentItem();
            if(!selected || !online()) return;
            const auto iface=selected->text(0);
            bool accepted=false;
            const auto mtu=QInputDialog::getInt(this,"网络 MTU 事务",
                QString("接口 %1 的新 MTU。提交后有 90 秒确认，超时会回滚。").arg(iface),
                qBound(1280,selected->text(5).toInt(),65536),1280,65536,1,&accepted);
            if(accepted && attempt==link.generation) queueNetwork({{"operation","SET_MTU"},{"iface",iface},{"mtu",mtu}});
        });
        connect(&setAddress,&QPushButton::clicked,this,[this]{
            const auto attempt=link.generation;
            auto selected=interfaces.currentItem();
            if(!selected || !online()) return;
            const auto iface=selected->text(0);
            bool accepted=false;
            const auto action=QInputDialog::getItem(this,"IP 地址事务","操作",
                QStringList{"添加地址","删除地址"},0,false,&accepted);
            if(!accepted || !online()) return;
            auto cidr=QInputDialog::getText(this,"IP 地址事务",
                QString("接口 %1 的地址和前缀。提交后有 90 秒确认。").arg(iface),
                QLineEdit::Normal,{},&accepted).trimmed();
            auto values=cidr.split('/');
            if(!accepted) return;
            bool numeric=false;
            const auto prefix=values.size()==2?values[1].toInt(&numeric):0;
            QHostAddress parsed;
            if(!numeric || prefix<1 || !parsed.setAddress(values[0]) ||
               prefix>(parsed.protocol()==QAbstractSocket::IPv4Protocol?32:128)) {
                networkTxnState.setText("请输入有效的地址和前缀，例如 192.168.10.20/24");
                return;
            }
            if(attempt!=link.generation) return;
            queueNetwork({{"operation","CHANGE_ADDRESS"},{"iface",iface},{"address",values[0]},
                {"prefix",prefix},{"action",action=="添加地址"?"add":"remove"}});
        });
        connect(&setRoute,&QPushButton::clicked,this,[this]{
            const auto attempt=link.generation;
            auto item=interfaces.currentItem();
            if(!item || !online()) return;
            const auto iface=item->text(0);
            bool ok=false;
            auto action=QInputDialog::getItem(this,"静态路由事务","主路由表操作",
                {"添加静态路由","删除静态路由"},0,false,&ok);
            if(!ok) return;
            const auto input=QInputDialog::getText(this,"静态路由事务",
                "目标网段/前缀 网关 [优先级]。提交后有 90 秒确认。",
                QLineEdit::Normal,{},&ok).simplified();
            if(!ok) return;
            const auto fields=input.split(' ');
            const auto target=fields.value(0).split('/');
            const auto prefix=target.size()==2?target[1].toInt(&ok):-1;
            QHostAddress destination,gateway;
            if(!ok || (fields.size()!=2 && fields.size()!=3) || target.size()!=2 ||
               !destination.setAddress(target[0]) || !gateway.setAddress(fields[1]) ||
               gateway.protocol()!=destination.protocol() || prefix<0 ||
               prefix>(destination.protocol()==QAbstractSocket::IPv4Protocol?32:128)) {
                networkTxnState.setText("请输入有效路由，例如 0.0.0.0/0 192.168.1.1 100");
                return;
            }
            const auto metric=fields.size()==3?fields[2].toInt(&ok):0;
            if(!ok || metric<0 || metric>1000000) {
                networkTxnState.setText("路由优先级范围为 0 至 1000000");
                return;
            }
            if(attempt!=link.generation) return;
            queueNetwork({{"operation","CHANGE_ROUTE"},{"iface",iface},{"destination",target[0]},
                {"gateway",fields[1]},{"prefix",prefix},{"metric",metric},{"action",action.startsWith("添加")?"add":"remove"}});
        });
        connect(&setDns,&QPushButton::clicked,this,[this]{
            const auto attempt=link.generation;
            auto item=interfaces.currentItem();
            if(!item || !online()) return;
            const auto iface=item->text(0);
            bool ok=false;
            auto addresses=QInputDialog::getText(this,"DNS 事务",
                "输入 1 至 3 个 DNS 服务器地址，用空格分隔。提交后有 90 秒确认。",
                QLineEdit::Normal,{},&ok).simplified().split(' ',Qt::SkipEmptyParts);
            if(!ok) return;
            if(addresses.isEmpty() || addresses.size()>3) {
                networkTxnState.setText("请输入 1 至 3 个 DNS 服务器地址");
                return;
            }
            QJsonArray servers;
            for(const auto& server:addresses) {
                QHostAddress parsed;
                if(!parsed.setAddress(server)) {
                    networkTxnState.setText("DNS 地址格式无效");
                    return;
                }
                servers.append(server);
            }
            if(attempt!=link.generation) return;
            queueNetwork({{"operation","SET_DNS"},{"iface",iface},{"servers",servers}});
        });
        connect(&setLink,&QPushButton::clicked,this,[this]{
            const auto attempt=link.generation;
            const auto item=interfaces.currentItem();
            if(!item || !online()) return;
            const auto iface=item->text(0);
            bool ok=false;
            const auto choice=QInputDialog::getItem(this,"链路设置事务",
                "仅支持设备管理员授权的独立空闲测试口。请先核对预演，再应用。",
                {"自动协商","10 Mbps 半双工","10 Mbps 全双工","100 Mbps 半双工","100 Mbps 全双工",
                    "1000 Mbps 全双工","2500 Mbps 全双工","10000 Mbps 全双工"},0,false,&ok);
            if(!ok) return;
            const bool automatic=choice=="自动协商";
            if(attempt!=link.generation) return;
            queueNetwork({{"operation","SET_LINK_SETTINGS"},{"iface",iface},{"autoneg",automatic},
                  {"full_duplex",choice.endsWith("全双工")},{"speed",automatic?0:choice.section(' ',0,0).toInt()}});
        });
        connect(&confirmMtu,&QPushButton::clicked,this,[this]{
            queueNetwork({{"operation","NETWORK_TXN_CONFIRM"},{"txn_id",networkTxnId}});
        });
        connect(&rollbackMtu,&QPushButton::clicked,this,[this]{
            queueNetwork({{"operation","NETWORK_TXN_CANCEL"},{"txn_id",networkTxnId}});
        });
        pages.addTab(&networkPage,"网卡与路由");
        pages.addTab(&files,"文件浏览");
        files.wake=[this]{if(online()) refresh();};
        editor.setObjectName("textEditor");
        pages.addTab(&editor,"文本编辑");
        editor.wake=[this]{if(online()) refresh();};
        files.openEditor=[this](const QString& path){
            pages.setCurrentWidget(&editor);
            editor.openPath(path);
        };
        hex.setObjectName("hexEditor");
        pages.addTab(&hex,"HEX 编辑");
        hex.wake=[this]{if(online()) refresh();};
        files.openHex=[this](const QString& path){
            pages.setCurrentWidget(&hex);
            hex.openPath(path);
        };
        tasks.setObjectName("taskCenter");
        pages.addTab(&tasks,"任务中心");
        tasks.wake=[this]{if(online()) refresh();};
        pages.addTab(&audit,"审计");
        audit.wake=[this]{if(online()) refresh();};
        pages.setTabEnabled(pages.indexOf(&audit),false);
        pages.addTab(&debug,"调试");
        pages.addTab(&diagnostics,"网络诊断");
        pages.setTabEnabled(pages.indexOf(&diagnostics),false);
        diagnostics.wake=[this]{if(online()) refresh();};
        pages.setTabEnabled(pages.indexOf(&debug),false);
        debug.wake=[this]{if(online()) refresh();};
        debug.startDownload=[this](const QString& source,const QString& target){startDownload(source,target,true);};
        files.analyzeElf=[this](const QString& path){
            pages.setCurrentWidget(&debug);
            debug.analyzePath(path);
        };
        pages.addTab(&extensions,"设备扩展");
        pages.setTabEnabled(pages.indexOf(&extensions),false);
        extensions.wake=[this]{if(online()) refresh();};
        pages.addTab(&settings,"设备设置");
        pages.addTab(&programs,"程序管理");
        pages.setTabEnabled(pages.indexOf(&programs),false);
        programs.wake=[this]{if(online()) refresh();};
        pages.addTab(&terminals,"终端");
        pages.setTabEnabled(pages.indexOf(&terminals),false);
        // Coalesce a paste and short bursts without re-entering the frame decoder.
        terminalDispatch.setSingleShot(true);
        terminalDispatch.setInterval(0);
        terminals.wake=[this]{if(!terminalDispatch.isActive()) terminalDispatch.start();};
        connect(&terminalDispatch,&QTimer::timeout,this,[this]{pulseTerminal();});
        connect(&terminalPulse,&QTimer::timeout,this,[this]{pulseTerminal();});
        layout->addWidget(&pages,1);
        resourceBar.setObjectName("resourceStats");
        resourceBar.setWordWrap(true);
        layout->addWidget(&resourceBar);
        connect(&resourceTimer,&QTimer::timeout,this,[this]{
            if(!online() || link.channels[0].pending) return;
            link.timeout.start(10000);
            send(0,studio::Task,{{"operation","GET_RESOURCE_STATS"}});
        });
        connect(&connectButton,&QPushButton::clicked,this,[this]{
            if(link.phase!=State::Idle) { stop("已断开"); return; }
            link.endpoint=address.text().trimmed();
            link.endpointControl=controlPort.value();
            link.endpointData=dataPort.value();
            if(link.endpoint.isEmpty()) { state.setText("请输入设备地址"); return; }
            connectEndpoint();
        });
        connect(&certificate,&QPushButton::clicked,this,[this]{
            auto path=QFileDialog::getOpenFileName(this,"选择设备证书","","PEM (*.pem *.crt);;全部文件 (*)");
            if(path.isEmpty()) return;
            QFile file(path);
            const auto pem=file.open(QIODevice::ReadOnly)?file.readAll():QByteArray();
            if(QSslCertificate::fromData(pem).isEmpty()) {
                state.setText("无法读取证书");
                return;
            }
            link.trust=workspace_db::publicCertificates(pem);
            certificate.setText(QFileInfo(path).fileName());
        });
        downloadAckTimer.setSingleShot(true);
        downloadAckTimer.setTimerType(Qt::PreciseTimer);
        connect(&downloadAckTimer,&QTimer::timeout,this,[this]{
            if(!downloading || !online() || !muxBytes || downloadAckHeader.session!=link.session ||
               downloadAckHeader.request!=link.channels[fileChannel()].pending) return;
            try { acknowledgeDownload(); }
            catch(const std::exception& e) { stop(QString::fromUtf8(e.what())); }
        });
        connect(&timer,&QTimer::timeout,this,[this]{refresh();});
        connect(&transferTimeout,&QTimer::timeout,this,[this]{
            if(link.phase!=State::Idle) stop("文件传输超时",true);
        });
        prefixTimer.setSingleShot(true);
        connect(&prefixTimer,&QTimer::timeout,this,[this]{
            if(preparingUpload) prepareUpload();
            else checkUploadPrefix();
        });
        link.inputReady=[this](int i){read(i);};
        link.failed=[this](const QString& reason,bool transient){stop(reason,transient);};
        link.stateChanged=[this](const QString& message) {
            state.setText(message);
            overview.showSession(message);
        };
        link.consent=[this](const QString& host,const QByteArray& pin) {
#ifdef STUDIO_HOST_TEST
            Q_UNUSED(host);
            Q_UNUSED(pin);
            return acceptTrustForTest;
#else
            const auto shown=QString::fromLatin1(pin.toHex(':').toUpper());
            return QMessageBox::question(this,"确认设备公钥",QString("%1\nSHA-256 %2\n信任并保存此公钥？")
                .arg(host.toHtmlEscaped(),shown),QMessageBox::Yes|QMessageBox::No,QMessageBox::No)==QMessageBox::Yes;
#endif
        };
        link.loginNeeded=[this](bool known){credentials.authorizeLogin(known);};
        link.dataInterrupted=[this]{resumeDataChannel();};
        link.writable=[this] {
            if(uploadPaused && online() && input && uploading && muxBytes && !uploadFinSent &&
               !checkingPrefix && !waitingUploadCheckpoint && uploadCancelReason.isEmpty() && link.canQueue(studio::chunkSize))
                sendUploadChunk(uploadReady);
        };
    }

    QJsonObject profileData() const {
        return {{"address",address.text()},{"control_port",controlPort.value()},{"data_port",dataPort.value()},
                {"ca_pem",QString::fromLatin1(link.trust.toBase64())},
                {"credential_ref",credentials.reference()},{"discovery_pin",QString::fromLatin1(link.discoveryPin.toHex())}};
    }
    void useProfile(const QJsonObject& profile) {
        address.setText(profile["address"].toString("localhost"));
        controlPort.setValue(profile["control_port"].toInt(19000));
        dataPort.setValue(profile["data_port"].toInt(19001));
        link.trust=QByteArray::fromBase64(profile["ca_pem"].toString().toLatin1());
        link.discoveryPin=QByteArray::fromHex(profile["discovery_pin"].toString().toLatin1());
        credentials.loadReference(profile["credential_ref"].toString());
        if(!link.trust.isEmpty()) certificate.setText("已选信任证书");
    }
    QJsonArray taskSummary() const {
        auto entries=tasks.summary();
        for(int i=0;i<entries.size();++i) {
            auto item=entries[i].toObject();
            if(!TaskDock::active(item)) continue;
            if(!online()) item["cancelable"]=false;
            if(item["local_transfer"].toBool()) {
                if(input && uploadSize>0) item["progress"]=int(1000*sent/uploadSize);
                if(output) item["transfer"]=QLocale().formattedDataSize(received);
            }
            entries[i]=item;
        }
        return entries;
    }
    void focusTask(const QString& id) {
        pages.setCurrentWidget(&tasks);
        auto table=tasks.findChild<QTreeWidget*>("taskEntries");
        if(!table) return;
        const auto match=table->findItems(id,Qt::MatchExactly,0);
        table->setCurrentItem(match.isEmpty()?nullptr:match.first());
    }
    bool confirmClose(bool quitting=false) {
        if(editor.saveInProgress()) {
            QMessageBox::information(this,"正在保存","请等待设备确认保存结果后再关闭工作区。");
            return false;
        }
        if(credentials.busy()) {
            QMessageBox::information(this,"系统凭据","正在等待系统凭据库响应，请稍后再关闭。");
            return false;
        }
        if(terminals.hasSessions() && QMessageBox::question(this,"仍有终端会话",
            "关闭工作区会丢弃仅保存在内存中的终端恢复凭据。设备上的终端可能继续运行。确定关闭？",
            QMessageBox::Yes|QMessageBox::Cancel,QMessageBox::Cancel)!=QMessageBox::Yes) return false;
        const bool submitting=link.channels[0].pending && (link.channels[0].operation=="RUN_DIAGNOSTIC" ||
            link.channels[0].operation=="EXECUTE" || link.channels[0].operation=="CANCEL_TASK");
        if(input || output || tasks.hasRunning() || tasks.hasPending() || submitting) {
            if(!quitting) {
                QMessageBox::information(this,"任务仍在运行","请切换标签页让任务在后台继续，或等任务结束后再关闭设备。");
                return false;
            }
            if(QMessageBox::question(this,"仍有活动任务","退出会中断本地传输，设备上的任务可能继续运行。仍要退出？",
               QMessageBox::Yes|QMessageBox::No,QMessageBox::No)!=QMessageBox::Yes) return false;
        }
        return !(editor.dirty() || hex.dirty()) || QMessageBox::question(this,"关闭设备工作区",
            "仍有文件修改未确认保存。退出并放弃这些修改？",
            QMessageBox::Discard|QMessageBox::Cancel,QMessageBox::Cancel)==QMessageBox::Discard;
    }

#ifdef STUDIO_HOST_TEST
    bool acceptTrustForTest=false;
    void identityForTest(const QJsonObject& value) { monitorIdentity=value; }
    void sampleForTest(const studio::Sample& sample) { showSample(sample); }
    void taskForTest() { tasks.transferStarted("下载","hidden-path"); }
    void txnForTest(const QJsonObject& data) { showNetworkTransaction({{"data",data}},false); }
    void networkForTest(const QJsonObject& data) { showNetwork({{"data",data}},false); }
    void setTrustForTest(const QByteArray& pem) { link.trust=pem; acceptTrustForTest=true; }
    bool batchReadyForTest() const { return online() && !link.channels[0].pending && !link.channels[1].pending && !input && !output; }
    quint64 sessionForTest() const { return link.session; }
    bool interruptDataForTest() {
        if(!input || !uploading || uploadFinSent || sent<1024*1024 || link.singleChannel) return false;
        link.interruptDataForTest();
        return true;
    }
    bool transferBusyForTest() const { return input || output; }
    void uploadForTest(const QString& source,const QString& target) { startUpload(source,target); }
    void downloadForTest(const QString& source,const QString& target) { startDownload(source,target); }
#endif

    BatchTarget batchTarget(const QString& name) {
        const auto label=name+" · "+link.endpoint+":"+QString::number(link.endpointControl);
        return {label,online()?quint64(link.session):0,
            [this](quint64 expected,BatchAction kind,const QString& file,const QString& arg)->QString {
                if(!online() || link.session!=expected) return "会话已变化，请重新选择设备";
                if(batchRequest || batchUpload || input || output || link.channels[0].pending) return "设备忙，未执行";
                batchResult.clear();
                if(kind==BatchAction::Upload) {
                    if(!fileService) return "设备已禁用文件服务";
                    batchUpload=true;
                    startUpload(file,arg);
                    if(!input) {
                        batchUpload=false;
                        return "无法开始上传，请检查文件";
                    }
                    return {};
                }
                if(kind==BatchAction::Inspect) send(0,studio::System,{{"operation","GET_SYSTEM_INFO"}});
                else if(kind==BatchAction::Start || kind==BatchAction::Stop) {
                    if(!programs.available()) return "设备未启用程序托管";
                    send(0,studio::Process,{{"operation",kind==BatchAction::Start?"PROCESS_START":"PROCESS_STOP"},{"id",arg}});
                } else return "不支持此操作";
                batchRequest=link.channels[0].pending;
                link.timeout.start(10000);
                return {};
            },[this]{return batchResult;}};
    }
    ~Monitor() {
        if(link.phase!=State::Idle) stop("已断开");
    }
};
