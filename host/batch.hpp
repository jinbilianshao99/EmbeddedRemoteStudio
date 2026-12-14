#pragma once
#include <QtWidgets>

enum class BatchAction { Inspect, Upload, Start, Stop };
struct BatchTarget {
    QString label;
    quint64 session;
    std::function<QString(quint64,BatchAction,const QString&,const QString&)> submit;
    std::function<QString()> result;
};

class BatchDialog final : public QDialog {
    QVector<BatchTarget> targets;
    QTreeWidget rows;
    QComboBox action;
    QLineEdit source,argument;
    QPushButton browse{"选择文件"}, execute{"执行"};
    QLabel status;
    QTimer poll;
    QList<int> pending;
    void setRunning(bool active) {
        for(QWidget* field:QList<QWidget*>{&action,&argument,&source,&browse,&execute})
            field->setEnabled(!active);
        rows.setEnabled(!active);
    }
    void updateResults() {
        for(auto i:QList<int>(pending)) {
            const auto value=targets[i].result();
            if(value.isEmpty()) continue;
            rows.topLevelItem(i)->setText(1,value);
            pending.removeOne(i);
        }
        if(pending.isEmpty()) {
            poll.stop();
            setRunning(false);
            status.setText("本次操作已结束，请逐台核对结果。");
        }
    }
    void run() {
        const auto kind=static_cast<BatchAction>(action.currentIndex());
        const auto file=source.text(),arg=argument.text().trimmed();
        if(kind==BatchAction::Upload && (!QFileInfo(file).isFile() || !arg.startsWith('/') ||
            arg.endsWith('/') || arg.split('/').contains(".."))) {
            status.setText("请选择本地文件并填写设备端绝对文件路径。");
            return;
        }
        if((kind==BatchAction::Start || kind==BatchAction::Stop) &&
            !QRegularExpression("^[A-Za-z0-9_-]{1,48}$").match(arg).hasMatch()) {
            status.setText("请填写设备已配置的程序 ID。");
            return;
        }
        QStringList selected;
        QList<int> indexes;
        for(int i=0;i<targets.size();++i) {
            auto row=rows.topLevelItem(i);
            if(row->checkState(0)==Qt::Checked && targets[i].session) {
                indexes.append(i);
                selected.append(targets[i].label);
            }
        }
        if(indexes.isEmpty()) {status.setText("请勾选在线设备。");return;}
        if(kind!=BatchAction::Inspect) {
            QMessageBox prompt(QMessageBox::Warning,"确认批量操作",action.currentText(),
                               QMessageBox::Yes|QMessageBox::Cancel,this);
            prompt.setDefaultButton(QMessageBox::Cancel);
            prompt.setTextFormat(Qt::PlainText);
            prompt.setInformativeText((kind==BatchAction::Upload?file+" → ":QString())+arg+
                "\n目标设备（"+QString::number(selected.size())+"）\n"+selected.join('\n'));
            if(prompt.exec()!=QMessageBox::Yes) return;
        }
        setRunning(true);
        status.setText("正在等待各设备返回结果…");
        for(int i=0;i<rows.topLevelItemCount();++i)
            if(!indexes.contains(i) && targets[i].session) rows.topLevelItem(i)->setText(1,"未选择");
        for(auto i:indexes) {
            const auto& target=targets[i];
            auto error=target.submit(target.session,kind,file,arg);
            if(error.isEmpty()) pending.append(i);
            rows.topLevelItem(i)->setText(1,error.isEmpty()?"等待响应":error);
        }
        poll.start(100);
        updateResults();
    }
public:
    BatchDialog(QVector<BatchTarget> devices,QWidget* parent):QDialog(parent),targets(std::move(devices)) {
        setWindowTitle("多设备操作");
        resize(740,420);
        auto layout=new QVBoxLayout(this);
        action.setObjectName("batchAction");
        action.addItems({"只读诊断 · 系统信息","上传文件","启动托管程序","停止托管程序"});
        layout->addWidget(&action);
        auto inputs=new QHBoxLayout;
        inputs->addWidget(&source);
        inputs->addWidget(&browse);
        inputs->addWidget(&argument);
        layout->addLayout(inputs);
        rows.setObjectName("batchTargets");
        rows.setHeaderLabels({"设备与控制端口","执行结果"});
        rows.setRootIsDecorated(false);
        rows.header()->setSectionResizeMode(0,QHeaderView::ResizeToContents);
        for(const auto& target:targets) {
            auto row=new QTreeWidgetItem(&rows,{target.label,target.session?"在线":"未连接"});
            row->setCheckState(0,Qt::Unchecked);
            row->setDisabled(!target.session);
        }
        layout->addWidget(&rows);
        layout->addWidget(&status);
        execute.setObjectName("batchExecute");
        source.setObjectName("batchSource");
        argument.setObjectName("batchArgument");
        layout->addWidget(&execute);
        connect(&browse,&QPushButton::clicked,this,[this]{
            auto path=QFileDialog::getOpenFileName(this,"选择部署文件");
            if(!path.isEmpty()) source.setText(path);
        });
        auto configure=[this](int index) {
            source.setVisible(index==1);
            browse.setVisible(index==1);
            argument.clear();
            argument.setVisible(index>0);
            argument.setPlaceholderText(index==1?"设备端绝对文件路径":"程序 ID");
        };
        connect(&action,&QComboBox::currentIndexChanged,this,configure);
        configure(0);
        connect(&execute,&QPushButton::clicked,this,[this]{run();});
        connect(&poll,&QTimer::timeout,this,[this]{updateResults();});
    }
};
