#pragma once

#include <QtCore>
#include <QtSql>

// Only diagnostic templates participate. Never persist shell text, PTY input,
// captured output or arbitrary arguments. A digest identifies equivalent
// arguments when the user explicitly resubmits a diagnostic after a lost ACK.
class TaskHistory {
    QString connection_,device_;
    QHash<QString,QString> keysByDigest_,keysByTask_;
    static constexpr int limit=512;

    QSqlDatabase database() const {
        return connection_.isEmpty()?QSqlDatabase{}:QSqlDatabase::database(connection_,false);
    }

    static QString digest(const QByteArray& bytes) {
        return QString::fromLatin1(QCryptographicHash::hash(bytes,QCryptographicHash::Sha256).toHex());
    }
    static QString describe(const QString& command,const QJsonObject& arguments) {
        return QString::fromUtf8(QJsonDocument(QJsonObject{
            {"command",command},{"arguments_sha256",digest(QJsonDocument(arguments).toJson(QJsonDocument::Compact))}
        }).toJson(QJsonDocument::Compact));
    }
    static QStringList statuses() {
        return {"CREATED","QUEUED","RUNNING","SUCCEEDED","FAILED","CANCEL_REQUESTED","CANCELLED","UNKNOWN"};
    }

public:
    const QString& device() const { return device_; }

    bool bind(const QSqlDatabase& db,const QString& device,QJsonArray& restored) {
        connection_=db.connectionName();
        device_=device;
        keysByDigest_.clear();
        keysByTask_.clear();
        if(!db.isOpen() || device.isEmpty()) return false;
        QSqlQuery q(db);
        q.prepare("SELECT idempotency_key, task_id, status, rev, params FROM task_history "
                  "WHERE device_id=? AND operation='RUN_DIAGNOSTIC' ORDER BY id DESC LIMIT ?");
        q.addBindValue(device);
        q.addBindValue(limit);
        if(!q.exec()) return false;
        const auto states=statuses();
        while(q.next()) {
            const auto key=q.value(0).toString();
            const auto id=q.value(1).toString();
            if(key.isEmpty()) continue;
            keysByDigest_.insert(digest(key.toUtf8()),key);
            if(id.isEmpty() || keysByTask_.contains(id)) continue;
            keysByTask_.insert(id,key);
            const auto rev=q.value(3).toLongLong();
            if(restored.size()>=64 || rev<=0) continue;
            const auto command=QJsonDocument::fromJson(q.value(4).toByteArray()).object()["command"].toString();
            restored.append(QJsonObject{{"task_id",id},{"rev",rev},{"status",states.value(q.value(2).toInt(),"UNKNOWN")},
                {"command",command},{"operation","RUN_DIAGNOSTIC"},{"module","Command"},{"cached",true}});
        }
        return true;
    }

    // Before exposing the request to the transport, COMMIT or fail closed.
    // Reuse only an unacknowledged key for the same explicit invocation.
    bool prepare(const QString& command,const QJsonObject& arguments,QString& key,bool& reused) {
        auto db=database();
        if(!db.isOpen() || device_.isEmpty() || !db.transaction()) return false;
        const auto params=describe(command,arguments);
        const auto now=QDateTime::currentMSecsSinceEpoch();
        QSqlQuery q(db);
        q.prepare("SELECT idempotency_key FROM task_history WHERE device_id=? AND operation='RUN_DIAGNOSTIC' "
                  "AND params=? AND task_id IS NULL AND retry_safe=1 AND create_ms BETWEEN ? AND ? ORDER BY id DESC LIMIT 1");
        q.addBindValue(device_);
        q.addBindValue(params);
        q.addBindValue(now-86400000);
        q.addBindValue(now);
        if(!q.exec()) { db.rollback(); return false; }
        reused=q.next();
        key=reused?q.value(0).toString():QUuid::createUuid().toString(QUuid::WithoutBraces);
        q.finish();
        if(!reused) {
            q.prepare("INSERT INTO task_history (device_id,idempotency_key,module,operation,params,status,rev,create_ms,retry_safe)"
                      " VALUES(?,?,5,'RUN_DIAGNOSTIC',?,0,0,?,1)");
            q.addBindValue(device_);
            q.addBindValue(key);
            q.addBindValue(params);
            q.addBindValue(now);
            if(!q.exec()) { db.rollback(); return false; }
            q.prepare("DELETE FROM task_history WHERE id IN (SELECT id FROM task_history WHERE device_id=? "
                      "AND operation='RUN_DIAGNOSTIC' ORDER BY id DESC LIMIT -1 OFFSET ?)");
            q.addBindValue(device_);
            q.addBindValue(limit);
            if(!q.exec()) { db.rollback(); return false; }
        }
        if(key.isEmpty() || !db.commit()) { db.rollback(); return false; }
        if(keysByDigest_.size()>=limit) {
            QJsonArray ignored;
            if(!bind(db,device_,ignored)) return false;
        }
        keysByDigest_.insert(digest(key.toUtf8()),key);
        return true;
    }

    bool reject(const QString& key,int code) {
        auto db=database();
        if(!db.isOpen()) return false;
        QSqlQuery q(db);
        q.prepare("UPDATE task_history SET retry_safe=0, status=4,error_code=?,finish_ms=? "
                  "WHERE device_id=? AND idempotency_key=? AND task_id IS NULL");
        q.addBindValue(code);
        q.addBindValue(QDateTime::currentMSecsSinceEpoch());
        q.addBindValue(device_);
        q.addBindValue(key);
        return q.exec();
    }

    bool merge(const QJsonObject& row,const QString& acknowledgedKey={}) {
        const auto id=row["task_id"].toString(),hash=row["key_digest"].toString();
        if(id.isEmpty()) return false;
        const auto key=!acknowledgedKey.isEmpty()?acknowledgedKey:
            (hash.isEmpty()?keysByTask_.value(id):keysByDigest_.value(hash));
        if(key.isEmpty()) return true; // Another Host or a non-diagnostic task.
        if(!hash.isEmpty() && digest(key.toUtf8())!=hash) return false;
        auto db=database();
        if(!db.isOpen()) return false;
        const auto rev=row["rev"].toInteger(), finish=row["finish_ms"].toInteger();
        const auto status=statuses().indexOf(row["status"].toString("QUEUED"));
        if(rev<0 || status<0) return false;
        QSqlQuery q(db);
        q.prepare("UPDATE task_history SET task_id=?,status=?,rev=?,retry_safe=0,error_code=?,finish_ms=? "
                  "WHERE device_id=? AND idempotency_key=? AND (task_id IS NULL OR (task_id=? AND rev<?))");
        q.addBindValue(id);
        q.addBindValue(status);
        q.addBindValue(rev);
        q.addBindValue(row["error_code"].toInt());
        q.addBindValue(finish);
        q.addBindValue(device_);
        q.addBindValue(key);
        q.addBindValue(id);
        q.addBindValue(rev);
        if(!q.exec()) return false;
        if(q.numRowsAffected()) keysByTask_.insert(id,key);
        return true;
    }
};
