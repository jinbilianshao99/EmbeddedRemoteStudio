#pragma once
#include "sample.hpp"
#include <QtWidgets>
#include <array>
#include <cmath>
#include <limits>

// Ring per device. Rates use the agent's timestamp, not UI repaint timing.
// Samples with missing data are gaps, never synthetic zeroes.
class Telemetry {
public:
    enum Metric { Cpu, Ram, Root, Receive, Send, Load, Count };
    static constexpr int capacity=3600;
    static constexpr double missing=std::numeric_limits<double>::quiet_NaN();
    struct Point {
        qint64 stamp;
        bool gap;
        std::array<double,Count> values;
    };
private:
    QVector<Point> points;
    int first=0;
    bool breakNext=true;
    QHash<quint32,QPair<quint64,quint64>> counters;
    qint64 networkStamp=0;
    static double ratio(const QJsonObject& data,const char* used,const char* total) {
        const auto n=data[used].toInteger(-1), d=data[total].toInteger();
        return n>=0 && d>0 && n<=d ? 100.0*n/d : missing;
    }
public:
    int size() const { return int(points.size()); }
    const Point& at(int index) const { return points.at((first+index)%capacity); }
    void pause() { breakNext=true; counters.clear(); networkStamp=0; }
    void clear() { pause(); first=0; points.clear(); }
    void record(const QJsonObject& values,const studio::Sample* sample,int interval) {
        const auto stamp=sample?qint64(sample->stamp):QDateTime::currentMSecsSinceEpoch();
        const auto limit=qMax<qint64>(5000,3LL*interval);
        bool gap=breakNext || !size();
        if(!gap) {
            const auto last=at(size()-1).stamp;
            gap=stamp<=0 || last<=0 || stamp<=last || stamp-last>limit;
        }
        double rx=missing, tx=missing;
        if(sample && !sample->network.empty()) {
            bool valid=!gap && networkStamp>0 && stamp>networkStamp && stamp-networkStamp<=limit &&
                       std::size_t(counters.size())==sample->network.size();
            decltype(counters) next;
            double received=0,sent=0;
            for(const auto& port:sample->network) {
                const auto old=counters.constFind(port.index);
                if(old==counters.cend() || port.rx<old->first || port.tx<old->second || next.contains(port.index))
                    valid=false;
                if(valid) {
                    received+=double(port.rx-old->first);
                    sent+=double(port.tx-old->second);
                }
                next.insert(port.index,{port.rx,port.tx});
            }
            if(valid) {
                rx=1000.0*received/(stamp-networkStamp);
                tx=1000.0*sent/(stamp-networkStamp);
            }
            networkStamp=stamp;
            counters.swap(next);
        } else if(sample || gap) { networkStamp=0; counters.clear(); }
        const auto cpu=values["cpu_percent"].toDouble(missing);
        Point p{stamp,gap,{{cpu>=0 && cpu<=100?cpu:missing,
            ratio(values,"ram_used_bytes","ram_bytes"),ratio(values,"root_used_bytes","root_total_bytes"),
            rx,tx,values["load_1m"].toDouble(missing)}}};
        if(size()<capacity) points.append(p);
        else {
            points[first]=p;
            first=(first+1)%capacity;
        }
        breakNext=false;
    }
    static QString formatted(int metric,double value) {
        if(!std::isfinite(value) || value<0) return "—";
        if(metric==Receive || metric==Send)
            return QLocale().formattedDataSize(qint64(qMin(value,9e18)))+"/s";
        return QLocale().toString(value,'f',metric==Load?2:1)+(metric==Load?"":" %");
    }
};

class MetricChart : public QWidget {
    const Telemetry& history;
    int metric=Telemetry::Cpu;
public:
    explicit MetricChart(const Telemetry& series) : history(series) {
        setObjectName("monitorTrend");
        setAccessibleName("指标历史曲线");
        setToolTip("最近 3600 个样本，横轴按采样顺序排列。缺测、暂停和计数器复位处断开。网络为所有接口速率之和。");
        setSizePolicy(QSizePolicy::Expanding,QSizePolicy::Preferred);
    }
    QSize sizeHint() const override { return {fontMetrics().averageCharWidth()*50,fontMetrics().height()*7}; }
    QSize minimumSizeHint() const override { return {0,fontMetrics().height()*4}; }
    void select(int index) {
        if(index>=0 && index<Telemetry::Count) { metric=index; update(); }
    }
protected:
    void paintEvent(QPaintEvent*) override {
        QPainter painter(this);
        painter.fillRect(rect(),palette().base());
        painter.setPen(palette().text().color());
        if(!history.size()) {
            painter.drawText(rect(),Qt::AlignCenter,"等待设备采样");
            return;
        }
        const auto fm=fontMetrics();
        const auto line=fm.height(), pad=fm.averageCharWidth();
        const auto last=history.at(history.size()-1);
        double ceiling=metric<=Telemetry::Root ? 100.0:1.0;
        for(int i=0;i<history.size();++i) {
            const auto v=history.at(i).values[metric];
            if(std::isfinite(v)) ceiling=qMax(ceiling,v);
        }
        const auto maximum=Telemetry::formatted(metric,ceiling);
        const auto gutter=fm.horizontalAdvance(maximum)+2*pad;
        QRect area=rect().adjusted(gutter,line/2,-pad,-line-pad);
        if(area.width()<=1 || area.height()<=1) return;
        painter.drawText(QRect(0,0,gutter-pad,line),Qt::AlignRight|Qt::AlignVCenter,maximum);
        painter.drawText(QRect(0,area.bottom()-line/2,gutter-pad,line),Qt::AlignRight|Qt::AlignVCenter,"0");
        auto stamp=[](qint64 t){return QDateTime::fromMSecsSinceEpoch(t).toString("HH:mm:ss");};
        const auto label=QString("%1   ·   %2/%3   ·   %4   ·   %5")
            .arg(stamp(history.at(0).stamp)).arg(history.size()).arg(Telemetry::capacity)
            .arg(stamp(last.stamp),Telemetry::formatted(metric,last.values[metric]));
        painter.drawText(QRect(area.left(),height()-line,area.width(),line),Qt::AlignCenter,
                         fm.elidedText(label,Qt::ElideMiddle,area.width()));
        painter.setPen(palette().mid().color());
        for(int y:{area.top(),area.center().y(),area.bottom()})
            painter.drawLine(area.left(),y,area.right(),y);
        painter.setRenderHint(QPainter::Antialiasing);
        QPainterPath path;
        bool connect=false;
        for(int i=0;i<history.size();++i) {
            const auto& point=history.at(i);
            const auto value=point.values[metric];
            if(!std::isfinite(value) || value<0) { connect=false; continue; }
            const auto x=area.left()+(area.width()-1)*double(i)/qMax(1,history.size()-1);
            const auto y=area.bottom()-(area.height()-1)*value/ceiling;
            if(connect && !point.gap) path.lineTo(x,y);
            else { path.moveTo(x,y); path.lineTo(x+0.25,y); }
            connect=true;
        }
        painter.setPen(QPen(palette().highlight().color(),qMax(1.5,line/9.0),Qt::SolidLine,Qt::RoundCap,Qt::RoundJoin));
        painter.drawPath(path);
    }
};

class Dashboard : public QWidget {
    QLabel session,device;
    std::array<QLabel,Telemetry::Count> values;
    QTableWidget cores;
    QTreeWidget recent;
    QJsonArray previous;
public:
    static QStringList titles() { return {"CPU","内存","根分区","接收（全部网口）","发送（全部网口）","1 分钟负载"}; }
    Dashboard() {
        setObjectName("deviceOverview");
        auto layout=new QVBoxLayout(this);
        for(auto* info:{&session,&device}) {
            info->setTextFormat(Qt::PlainText);
            info->setWordWrap(true);
            info->setTextInteractionFlags(Qt::TextSelectableByMouse);
            layout->addWidget(info);
        }
        auto cards=new QGridLayout;
        const auto labels=titles();
        for(int i=0;i<Telemetry::Count;++i) {
            auto box=new QGroupBox(labels[i],this);
            auto column=new QVBoxLayout(box);
            auto& label=values[i];
            label.setAlignment(Qt::AlignCenter);
            auto font=label.font();
            font.setBold(true);
            label.setFont(font);
            column->addWidget(&label);
            cards->addWidget(box,i/3,i%3);
        }
        layout->addLayout(cards);
        cores.setObjectName("cpuColumns");
        cores.setEditTriggers(QAbstractItemView::NoEditTriggers);
        cores.setRowCount(1);
        cores.setVerticalHeaderLabels({"CPU"});
        cores.horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
        cores.setMaximumHeight(cores.horizontalHeader()->sizeHint().height()+cores.rowHeight(0)+
            cores.horizontalScrollBar()->sizeHint().height()+2*cores.frameWidth());
        layout->addWidget(&cores);
        recent.setHeaderLabels({"最近任务","操作","状态"});
        recent.header()->setSectionResizeMode(QHeaderView::Stretch);
        recent.setRootIsDecorated(false);
        layout->addWidget(&recent,1);
        clear();
    }
    void showSession(const QString& text) { session.setText(text); }
    void clear() {
        device.clear();
        for(auto& value:values) value.setText("—");
        cores.setColumnCount(0);
        previous={};
        recent.clear();
    }
    void sample(const QJsonObject& details,const Telemetry::Point& point) {
        device.setText(QString("%1    ·    %2    ·    %3").arg(details["hostname"].toString("—"),
            details["architecture"].toString("—"),details["kernel"].toString("—")));
        for(int i=0;i<Telemetry::Count;++i)
            values[i].setText(Telemetry::formatted(i,point.values[i]));
        const auto rows=details["cpu_cores"].toArray();
        const int count=qMin<qsizetype>(rows.size(),4096);
        if(cores.columnCount()!=count) cores.setColumnCount(count);
        for(int i=0;i<count;++i) {
            const auto row=rows[i].toObject();
            if(!cores.item(0,i)) {
                cores.setHorizontalHeaderItem(i,new QTableWidgetItem);
                cores.setItem(0,i,new QTableWidgetItem);
            }
            cores.horizontalHeaderItem(i)->setText(row["name"].toString(QString("cpu%1").arg(i)));
            cores.item(0,i)->setText(Telemetry::formatted(Telemetry::Cpu,row["percent"].toDouble(Telemetry::missing)));
        }
    }
    void showRecent(const QJsonArray& rows) {
        if(previous==rows) return;
        previous=rows;
        recent.clear();
        for(const auto& entry:rows) {
            const auto row=entry.toObject();
            new QTreeWidgetItem(&recent,{row["task_id"].toString(),row["operation"].toString("命令"),row["status"].toString()});
            if(recent.topLevelItemCount()>=10) break;
        }
    }
};
