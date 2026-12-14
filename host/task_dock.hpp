#pragma once
#include <QtWidgets>

// Only summary metadata crosses the session boundary. A double click navigates
// to the owning device; cancellation remains a separate, device-local action.
class TaskDock : public QDockWidget {
    QTreeWidget rows;
    QJsonArray last;
public:
    TaskDock() : QDockWidget("全局任务") {
        setObjectName("globalTaskDock");
        setAllowedAreas(Qt::BottomDockWidgetArea|Qt::TopDockWidgetArea);
        rows.setObjectName("globalTaskRows");
        rows.setHeaderLabels({"设备","任务 ID","操作","状态","进度","取消","错误"});
        rows.setRootIsDecorated(false);
        rows.setUniformRowHeights(true);
        rows.setToolTip("双击定位到对应设备的任务中心。取消操作必须在那里单独确认。");
        rows.header()->setSectionResizeMode(QHeaderView::Stretch);
        setWidget(&rows);
    }
    QSize sizeHint() const override { return {rows.sizeHint().width(),fontMetrics().height()*8}; }
    QTreeWidget& table() { return rows; }
    static bool active(const QJsonObject& task) {
        return task["status"]=="RUNNING" || task["status"]=="QUEUED" || task["status"]=="CANCEL_REQUESTED";
    }
    void refresh(const QJsonArray& snapshot) {
        if(last==snapshot) return;
        last=snapshot;
        const auto selected=rows.currentItem();
        const auto deviceId=selected?selected->data(0,Qt::UserRole).toString():QString();
        const auto taskId=selected?selected->text(1):QString();
        const int scroll=rows.verticalScrollBar()->value();
        rows.clear();
        int count=0;
        for(const auto& value:snapshot) {
            const auto row=value.toObject();
            const bool running=active(row);
            count+=running?1:0;
            const auto progress=row["progress"].toInt(-1);
            auto detail=row["transfer"].toString();
            if(detail.isEmpty()) detail=progress>=0 && progress<=1000 ?
                QString::number(progress/10.0,'f',1)+" %":"—";
            const int error=row["error_code"].toInt(), code=row["exit_code"].toInt(-1);
            auto issue=error?QString("错误 %1").arg(error):code>0?QString("退出 %1").arg(code):
                row["status"]=="UNKNOWN"?QString("结果未知"):row["status"]=="FAILED"?QString("查看详情"):QString("—");
            const auto id=row["profile"].toString();
            auto entry=new QTreeWidgetItem(&rows,{row["name"].toString(),row["task_id"].toString(),
                row["operation"].toString("命令"),row["status"].toString(),detail,
                row["cancelable"].toBool()?"可取消":"—",issue});
            entry->setData(0,Qt::UserRole,id);
            if(deviceId==id && taskId==entry->text(1)) rows.setCurrentItem(entry);
        }
        rows.verticalScrollBar()->setValue(scroll);
        setWindowTitle(QString("全局任务  ·  %1 项活跃").arg(count));
    }
};
