#pragma once

#include "monitor.hpp"
#include "discovery.hpp"

// Cross-device navigation, task summary and persistence. Per-device runtime
// state stays inside each Monitor, never in this shared window.
class Workspace : public QMainWindow {
    QTabWidget devices;
    DeviceIdentity storage;
    bool workspaceReadable=false;
    TaskDock dock;
    QTimer taskTick;

    void refreshDock() {
        if(!dock.isVisible()) return;
        QJsonArray active,recent;
        for(int i=0;i<devices.count();++i) {
            const auto pane=static_cast<Monitor*>(devices.widget(i));
            int finished=0;
            for(const auto& value:pane->taskSummary()) {
                auto row=value.toObject();
                const auto running=TaskDock::active(row);
                if(!running && ++finished>3) continue;
                row["profile"]=pane->property("profileId").toString();
                row["name"]=devices.tabText(i);
                (running?active:recent).append(row);
            }
        }
        for(const auto& entry:recent) active.append(entry);
        dock.refresh(active);
    }

    void addProfile(const DeviceIdentity::Profile& profile) {
        if(devices.count()>=32) return;
        auto pane=new Monitor;
        pane->setProperty("profileId",profile.id);
        pane->persistProfile=[this]{return saveWorkspace();};
        pane->useProfile(profile.data);
        auto tab=devices.addTab(pane,profile.name);
        devices.setCurrentIndex(tab);
    }
    void persist() {
        QList<DeviceIdentity::Profile> profiles;
        for(int i=0;i<devices.count();++i) {
            auto pane=static_cast<Monitor*>(devices.widget(i));
            profiles.append({pane->property("profileId").toString(),devices.tabText(i),pane->profileData()});
        }
        storage.saveProfiles(profiles);
    }
    void newDevice() {
        bool accepted=false;
        const auto name=QInputDialog::getText(this,"新建设备档案","名称",QLineEdit::Normal,
            QString("设备 %1").arg(devices.count()+1),&accepted).trimmed();
        if(accepted && !name.isEmpty()) addProfile({QUuid::createUuid().toString(),name,{}});
    }
public:
    Workspace() {
        setWindowTitle("Host Studio");
        resize(1000,740);
        setCentralWidget(&devices);
        devices.setObjectName("deviceWorkspaceTabs");
        devices.setTabsClosable(true);
        devices.setMovable(true);
        addDockWidget(Qt::BottomDockWidgetArea,&dock);
        auto menu=menuBar()->addMenu("设备");
        menuBar()->addMenu("视图")->addAction(dock.toggleViewAction());
        connect(&taskTick,&QTimer::timeout,this,&Workspace::refreshDock);
        taskTick.start(1000);
        connect(&dock.table(),&QTreeWidget::itemActivated,this,[this](QTreeWidgetItem* entry,int){
            const auto profile=entry->data(0,Qt::UserRole).toString(), id=entry->text(1);
            for(int i=0;i<devices.count();++i) {
                auto pane=static_cast<Monitor*>(devices.widget(i));
                if(pane->property("profileId").toString()!=profile) continue;
                devices.setCurrentWidget(pane);
                pane->focusTask(id);
                return;
            }
        });
        menu->addAction("新建设备档案",this,[this]{newDevice();});
        menu->addAction("多设备操作…",this,[this]{
            QVector<BatchTarget> targets;
            for(int i=0;i<devices.count();++i)
                targets.append(static_cast<Monitor*>(devices.widget(i))->batchTarget(devices.tabText(i)));
            BatchDialog dialog(std::move(targets),this);
            dialog.exec();
        })->setObjectName("batchDevices");
        menu->addAction("发现设备…",this,[this]{
            DiscoveryDialog discovery(this);
            if(discovery.exec()==QDialog::Accepted) {
                auto info=discovery.result();
                addProfile({QUuid::createUuid().toString(),info.take("name").toString("设备"),info});
            }
        });
        menu->addAction("重命名当前档案",this,[this]{
            if(devices.currentIndex()<0) return;
            bool ok=false;
            auto name=QInputDialog::getText(this,"重命名设备档案","名称",QLineEdit::Normal,
                devices.tabText(devices.currentIndex()),&ok).trimmed();
            if(ok && !name.isEmpty()) devices.setTabText(devices.currentIndex(),name);
        });
        menu->addAction("保存设备档案",this,[this]{saveWorkspace();});
        connect(&devices,&QTabWidget::tabCloseRequested,this,[this](int index){
            auto pane=static_cast<Monitor*>(devices.widget(index));
            if(!pane->confirmClose()) return;
            devices.removeTab(index);
            pane->deleteLater();
        });
        try {
            for(const auto& profile:storage.profiles()) addProfile(profile);
            workspaceReadable=true;
        } catch(const std::exception& error) {
            statusBar()->showMessage(QString::fromUtf8(error.what()));
        }
        if(!devices.count()) addProfile({QUuid::createUuid().toString(),"设备 1",{}});
    }

#ifdef STUDIO_HOST_TEST
    void refreshDockForTest() { refreshDock(); }
#endif

    bool saveWorkspace() {
        if(!workspaceReadable) {
            statusBar()->showMessage("未能加载原设备档案，禁止覆盖。请修复后重新启动。");
            return false;
        }
        try { persist(); return true; }
        catch(const std::exception& error) {
            statusBar()->showMessage(QString::fromUtf8(error.what()));
            return false;
        }
    }

    void closeEvent(QCloseEvent* event) override {
        for(int i=0;i<devices.count();++i) {
            if(!static_cast<Monitor*>(devices.widget(i))->confirmClose(true)) {
                event->ignore();
                return;
            }
        }
        if(!saveWorkspace() && QMessageBox::question(this,"保存设备档案失败","退出并保留上次保存的设备档案？",
            QMessageBox::Yes|QMessageBox::No,QMessageBox::No)!=QMessageBox::Yes) {
            event->ignore();
            return;
        }
        QMainWindow::closeEvent(event);
    }
};
