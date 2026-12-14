#pragma once
#include <QtCore>

// Remaining time is supplied by the device guard. Charge the whole round-trip
// against it and never extend a lease just because a poll came back later.
class NetworkLease {
    QDeadlineTimer deadline;
    QString id;
    bool timed=false;
public:
    void clear() { timed=false; id.clear(); }
    void observe(const QString& transaction,qint64 ms,qint64 elapsed) {
        if(id!=transaction) { clear(); id=transaction; }
        if(ms<0) return; // Older agents have no monotonic remaining_ms.
        const auto remaining=qMax<qint64>(0,qMin<qint64>(ms,300000)-qMax<qint64>(elapsed,0));
        if(!timed || remaining<deadline.remainingTime()) deadline.setRemainingTime(remaining,Qt::PreciseTimer);
        timed=true;
    }
    bool expired() const { return timed && deadline.hasExpired(); }
    QString status() const {
        if(id.isEmpty()) return {};
        if(!timed) return "设备未提供倒计时，请及时确认或回滚";
        if(expired()) return "确认窗口已截止，等待设备报告结果";
        return QString("剩余 %1 秒 · 超时将尝试回滚").arg((deadline.remainingTime()+999)/1000);
    }
};
