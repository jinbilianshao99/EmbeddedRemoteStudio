#pragma once
#include "protocol.hpp"
#include <QtWidgets>
#include <functional>
#include <utility>

class DebugCenter : public QWidget {
    QLineEdit path;
    QPlainTextEdit output;
    QPushButton analyze{"分析 ELF"}, kernel{"读取内核日志"}, core{"刷新 Core Dump"},
        download{"下载所选文件"}, refresh{"刷新设备调试信息"};
    QPushButton associate{"关联 ELF"}, remove{"删除所选转储"};
    QComboBox mappings,logSource,severity;
    QLineEdit keyword;
    QSpinBox tail;
    QCheckBox follow{"跟随"};
    quint32 logSequence=0;
    bool streaming=false,logAvailable=false;
    void updateLogControls() {
        kernel.setText(streaming?"停止跟随":logAvailable?"读取日志":"读取内核日志");
        kernel.setEnabled(enabled);
        for(QWidget* field:QList<QWidget*>{&logSource,&severity,&keyword,&tail,&follow})
            field->setEnabled(enabled && logAvailable && !streaming);
    }
    QPointer<QMessageBox> confirmation;
    QTreeWidget cores;
    QSpinBox minSize, maxSize, age;
    QLabel summary, transfer;
    QJsonObject queued;
    bool enabled=false;
    qint64 downloadLimit=0;
    quint64 sessionGeneration=0;

    void coreSummary(const QJsonObject& data) {
        const auto pattern=data["core_pattern"].toString("—");
        const auto mode=data["core_mode"].toString("—");
        QString text;
        if(mode=="pipe") {
            const auto owner=data["pipe_owner"].toString();
            text=QString("内核将 Core Dump 交给 %1，文件由收集程序管理。")
                .arg(owner.isEmpty()?QString("管道程序"):owner);
        } else {
            text=QString("Core Dump 模式 %1").arg(mode);
        }
        text+=" · "+pattern;
        if(data["truncated"].toBool()) text+="\n达到列表上限，已显示最新条目。";
        summary.setText(text);
    }

    QString selectedCorePath() const {
        const auto* item=cores.currentItem();
        return item?item->data(0,Qt::UserRole).toString():QString();
    }

public:
    std::function<void()> wake;
    std::function<void(QString,QString)> startDownload;

    DebugCenter() {
        auto layout=new QVBoxLayout(this);
        auto bar=new QHBoxLayout;
        layout->addLayout(bar);
        path.setPlaceholderText("设备上的 ELF 绝对路径");
        bar->addWidget(&path,1);
        bar->addWidget(&analyze);
        auto actions=new QHBoxLayout;
        for(auto* button:{&refresh,&core,&download}) actions->addWidget(button);
        layout->addLayout(actions);
        auto filters=new QHBoxLayout;
        layout->addLayout(filters);
        for(auto* box:{&minSize,&maxSize,&age}) {
            box->setRange(0,box==&age?3650:1048576);
            box->setSuffix(box==&age?" 天":" MiB");
            box->setSpecialValueText("不限");
        }
        minSize.setObjectName("coreMinMiB");
        filters->addWidget(new QLabel("最小"));
        filters->addWidget(&minSize);
        filters->addWidget(new QLabel("最大"));
        filters->addWidget(&maxSize);
        filters->addWidget(new QLabel("最近"));
        filters->addWidget(&age);
        summary.setTextFormat(Qt::PlainText);
        summary.setObjectName("coreDumpSummary");
        summary.setWordWrap(true);
        layout->addWidget(&summary);
        cores.setObjectName("coreDumpEntries");
        cores.setHeaderLabels({"文件","大小","修改时间","设备路径"});
        cores.setRootIsDecorated(false);
        cores.header()->setSectionResizeMode(0,QHeaderView::ResizeToContents);
        layout->addWidget(&cores);
        auto linked=new QHBoxLayout;
        layout->addLayout(linked);
        associate.setObjectName("associateCoreDump");
        remove.setObjectName("deleteCoreDump");
        mappings.setObjectName("coreMappings");
        mappings.setPlaceholderText("选择 NT_FILE 中的映射路径");
        mappings.setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
        linked->addWidget(&associate);
        linked->addWidget(&mappings,1);
        linked->addWidget(&remove);
        connect(&associate,&QPushButton::clicked,this,[this]{analyzePath(selectedCorePath());});
        connect(&remove,&QPushButton::clicked,this,[this]{
            if(!selectedCorePath().isEmpty()) schedule("CORE_DELETE",selectedCorePath());
        });
        connect(&mappings,&QComboBox::textActivated,this,[this](const QString& value){path.setText(value);});
        transfer.setTextFormat(Qt::PlainText);
        transfer.setWordWrap(true);
        layout->addWidget(&transfer);
        auto logs=new QHBoxLayout;
        layout->addLayout(logs);
        logSource.setObjectName("logSource");
        logSource.setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
        logSource.setMinimumContentsLength(10);
        severity.addItems({"紧急","警报","严重","错误","警告","通知","信息","全部级别"});
        severity.setCurrentIndex(7);
        severity.setToolTip("显示所选级别及更严重的日志");
        keyword.setPlaceholderText("日志关键字");
        keyword.setMaxLength(240);
        tail.setRange(1,64);
        tail.setValue(32);
        tail.setSuffix(" KiB");
        kernel.setObjectName("readSystemLog");
        logs->addWidget(&logSource,1);
        logs->addWidget(&severity);
        logs->addWidget(&keyword,1);
        logs->addWidget(&tail);
        logs->addWidget(&follow);
        logs->addWidget(&kernel);
        output.setObjectName("debugOutput");
        output.setMaximumBlockCount(3000);
        output.setReadOnly(true);
        output.setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
        layout->addWidget(&output);
        connect(&refresh,&QPushButton::clicked,this,[this]{schedule("DEBUG_INFO");});
        connect(&kernel,&QPushButton::clicked,this,[this]{
            if(!enabled || !queued.isEmpty()) return;
            if(!logAvailable) return schedule("KERNEL_LOG");
            if(streaming) return schedule("LOG_STOP");
            queued={{"operation","LOG_STREAM"},{"follow",follow.isChecked()},
                    {"params",QJsonObject{{"source",logSource.currentData().toString()},
                        {"keyword",keyword.text()},{"level",severity.currentIndex()},{"tail_bytes",tail.value()*1024}}}};
            if(wake) wake();
        });
        connect(&analyze,&QPushButton::clicked,this,[this]{analyzePath(path.text());});
        core.setObjectName("listCoreDumps");
        download.setObjectName("downloadCoreDump");
        connect(&core,&QPushButton::clicked,this,[this]{schedule("CORE_LIST");});
        connect(&cores,&QTreeWidget::currentItemChanged,this,[this]{
            mappings.clear();
            setSupported(enabled);
        });
        connect(&download,&QPushButton::clicked,this,[this]{
            const auto source=selectedCorePath();
            if(source.isEmpty() || !startDownload || !download.isEnabled()) return;
            const auto generation=sessionGeneration;
            const auto target=QFileDialog::getSaveFileName(this,"下载 Core Dump",source.section('/',-1));
            // A reconnect or selection change can occur inside the modal event loop.
            if(!target.isEmpty() && generation==sessionGeneration && download.isEnabled() &&
               source==selectedCorePath()) startDownload(source,target);
        });
        setSupported(false);
    }
    void schedule(const QString& operation,const QString& file={}) {
        if(!enabled || !queued.isEmpty()) return;
        queued={{"operation",operation}};
        if(operation=="CORE_LIST") {
            if(maxSize.value() && minSize.value()>maxSize.value()) {
                queued={};
                summary.setText("最小文件大小不能超过最大值");
                return;
            }
            constexpr qint64 mib=1024*1024;
            QJsonObject filters{{"min_bytes",minSize.value()*mib},{"max_age_days",age.value()}};
            if(maxSize.value()) filters["max_bytes"]=maxSize.value()*mib;
            queued["params"]=filters;
        }
        if(!file.isEmpty()) queued["path"]=file;
        if(wake) wake();
    }
    void analyzePath(const QString& file) {
        if(file.isEmpty()) return;
        path.setText(file);
        schedule("ELF_ANALYZE",file);
    }
    void configureCoreDownload(const QJsonObject& capabilities) {
        // Mirror the Agent's 1 byte .. 1 TiB configuration domain. An old
        // Agent may have a debug page but no dedicated Core download policy.
        const auto bytes=capabilities["max_core_download_bytes"].toInteger();
        downloadLimit=capabilities["coredump"].toBool() && bytes>0 && bytes<=(qint64(1)<<40)?bytes:0;
        setSupported(enabled);
    }
    qint64 coreDownloadLimit() const { return enabled?downloadLimit:0; }
    void setSupported(bool support) {
        enabled=support;
        analyze.setEnabled(enabled);
        refresh.setEnabled(enabled);
        updateLogControls();
        core.setEnabled(enabled);
        const bool selected=enabled && !selectedCorePath().isEmpty();
        const auto size=selected?cores.currentItem()->data(0,Qt::UserRole+1).toLongLong():-1;
        download.setEnabled(selected && downloadLimit && size>=0 && size<=downloadLimit);
        download.setToolTip(!downloadLimit?"设备未声明 Core 专用下载能力，不能改用普通文件下载":
                            selected && size<0?"无法确认转储大小":
                            size>downloadLimit?"转储超过设备的下载上限":"");
        associate.setEnabled(selected);
        remove.setEnabled(selected && !confirmation);
    }
    void setLogSources(const QJsonArray& sources) {
        logSource.clear();
        for(const auto& item:sources) {
            const auto name=item.toString();
            logSource.addItem(name=="kernel"?"内核消息":name=="journal"?"系统日志":name,name);
        }
        logAvailable=logSource.count()>0;
        logSource.setCurrentIndex(std::max(0,logSource.findData("kernel")));
        updateLogControls();
    }
    void logChunk(quint32 sequence,quint32 flags,const QByteArray& payload) {
        if(!streaming || sequence!=logSequence++ ||
           (flags!=studio::More && flags!=studio::Fin && flags!=(studio::Fin|studio::Failed)))
            throw std::runtime_error("系统日志流异常");
        auto line=QString::fromUtf8(payload);
        if(line.endsWith('\n')) line.chop(1);
        if(!line.isEmpty()) output.appendPlainText(line);
        if(flags&studio::Fin) {
            streaming=false;
            updateLogControls();
        }
    }
    bool pending() const { return !queued.isEmpty(); }
    void showTransfer(const QString& status) { transfer.setText(status); }
    QJsonObject request() { return std::exchange(queued,QJsonObject{}); }
    void reset() {
        ++sessionGeneration;
        downloadLimit=0;
        transfer.clear();
        if(confirmation) confirmation->reject();
        queued={};
        mappings.clear();
        cores.clear();
        summary.clear();
        streaming=false;
        setLogSources({});
        output.clear();
        setSupported(false);
    }
    void showReply(const QString& operation,const QJsonObject& reply) {
        if(operation=="CORE_DELETE" && reply["code"].toInt()==0x3007) {
            const auto source=reply["path"].toString();
            const auto token=reply["token"].toString();
            if(source.isEmpty() || source!=selectedCorePath() || token.isEmpty() || confirmation) return;
            confirmation=new QMessageBox(QMessageBox::Warning,"确认删除转储",
                "将永久删除设备上的文件。请在 30 秒内确认。",QMessageBox::Yes|QMessageBox::Cancel,this);
            confirmation->setTextFormat(Qt::PlainText);
            confirmation->setInformativeText(source);
            confirmation->setDefaultButton(QMessageBox::Cancel);
            confirmation->setAttribute(Qt::WA_DeleteOnClose);
            remove.setEnabled(false);
            connect(confirmation,&QDialog::finished,this,[this,source,token](int result){
                confirmation=nullptr;
                setSupported(enabled);
                if(result!=QMessageBox::Yes || !enabled || source!=selectedCorePath() || !queued.isEmpty()) return;
                queued={{"operation","CORE_DELETE"},{"path",source},{"confirm_token",token}};
                if(wake) wake();
            });
            QTimer::singleShot(30000,confirmation,&QDialog::reject);
            confirmation->open();
            return;
        }
        if(reply["status"]!="success") {
            if(operation=="CORE_LIST") cores.clear();
            output.setPlainText(reply["error"].toString("调试请求失败"));
            return;
        }
        const auto data=reply["data"].toObject();
        if(operation=="LOG_STREAM" || operation=="LOG_STOP") {
            streaming=operation=="LOG_STREAM";
            if(streaming) {
                if(data["stream_id"].toInt()!=4) throw std::runtime_error("系统日志流编号无效");
                logSequence=0;
                output.clear();
            }
            updateLogControls();
            return;
        }
        if(operation=="CORE_LIST") {
            const auto previous=selectedCorePath();
            cores.clear();
            for(const auto& value:data["cores"].toArray()) {
                const auto row=value.toObject();
                const auto source=row["path"].toString();
                const auto modified=QDateTime::fromMSecsSinceEpoch(row["mtime_ms"].toInteger());
                auto* item=new QTreeWidgetItem(&cores,{row["name"].toString(),
                    QLocale().formattedDataSize(row["size"].toInteger()),
                    modified.toString(Qt::ISODate),source});
                item->setData(0,Qt::UserRole,source);
                item->setData(0,Qt::UserRole+1,row["size"].toInteger(-1));
                if(source==previous) cores.setCurrentItem(item);
            }
            setSupported(enabled);
            coreSummary(data);
        } else if(operation=="CORE_DELETE") {
            transfer.setText("已删除转储");
            schedule("CORE_LIST");
        } else if(operation=="ELF_ANALYZE") {
            mappings.clear();
            for(const auto& file:data["mapped_files"].toArray()) mappings.addItem(file.toString());
            mappings.setCurrentIndex(-1);
            output.setPlainText(QString::fromUtf8(QJsonDocument(data).toJson(QJsonDocument::Indented)));
        } else if(operation=="DEBUG_INFO") {
            coreSummary(data);
        } else if(data.contains("output")) output.setPlainText(data["output"].toString());
        else output.setPlainText(QString::fromUtf8(QJsonDocument(data).toJson(QJsonDocument::Indented)));
    }
};
