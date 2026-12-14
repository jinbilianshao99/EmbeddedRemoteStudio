#pragma once

#include <QtCore>
#include <array>

// The only durable copy of key_ may live in the OS vault. The independent
// public UUID scopes local idempotency records without storing the key, a
// derivative of it, or an Agent-side authorization digest in SQLite.
class TaskOwner {
    QByteArray key_;
    QUuid history_;
    static QByteArray prefix(const QString& target) {
        return "ERS-TaskOwner:1:"+target.toLatin1()+':';
    }
public:
    ~TaskOwner() { forget(); }
    void forget() {
        key_.fill(0);
        key_.clear();
        history_=QUuid{};
    }
    static QString target(const QString& profile,const QString& endpoint,
                          const QByteArray& pin,const QString& authenticatedId) {
        if(profile.isEmpty() || endpoint.isEmpty() || pin.size()!=32 ||
           profile.contains(QChar()) || endpoint.contains(QChar()) ||
           authenticatedId.isEmpty() || authenticatedId=="device-agent" ||
           authenticatedId!=authenticatedId.trimmed() || authenticatedId.toUtf8().size()>128 ||
           authenticatedId.contains(QRegularExpression("[\\x00-\\x1f\\x7f]"))) return {};
        const auto binding=profile.toUtf8()+'\0'+endpoint.toUtf8()+'\0'+pin+authenticatedId.toUtf8();
        return "Studio/task-owner/"+QString::fromLatin1(
            QCryptographicHash::hash(binding,QCryptographicHash::Sha256).toHex());
    }
    static bool validTarget(const QString& target) {
        static const QRegularExpression allowed(R"(\AStudio/task-owner/[0-9a-f]{64}\z)");
        return allowed.match(target).hasMatch();
    }
    static bool validRecord(const QString& target,const QByteArray& record) {
        const auto head=prefix(target);
        if(!validTarget(target) || !record.startsWith(head) || record.size()!=head.size()+36+1+64 ||
           record[head.size()+36]!=':') return false;
        const auto id=record.mid(head.size(),36);
        const auto uuid=QUuid::fromString(QString::fromLatin1(id));
        if(uuid.isNull() || uuid.toByteArray(QUuid::WithoutBraces)!=id) return false;
        const QByteArrayView key=QByteArrayView(record).last(64);
        for(auto c:key) if(!(c>='a' && c<='f') && !(c>='0' && c<='9')) return false;
        return true;
    }
    bool restore(const QString& target,const QByteArray& record) {
        if(!validRecord(target,record)) return false;
        forget();
        history_=QUuid::fromString(QString::fromLatin1(record.mid(prefix(target).size(),36)));
        key_=record.right(64);
        return true;
    }
    void ensure() {
        if(!key_.isEmpty()) return;
        std::array<quint32,8> entropy{};
        QRandomGenerator::system()->fillRange(entropy.data(),entropy.size());
        key_=QByteArray::fromRawData(reinterpret_cast<const char*>(entropy.data()),sizeof(entropy)).toHex();
        entropy.fill(0);
        history_=QUuid::createUuid();
    }
    QByteArray record(const QString& target) const {
        if(key_.isEmpty() || !validTarget(target)) return {};
        return prefix(target)+history_.toByteArray(QUuid::WithoutBraces)+':'+key_;
    }
    QString historyScope(const QString& target) const {
        if(history_.isNull() || !validTarget(target)) return {};
        return target+":"+history_.toString(QUuid::WithoutBraces);
    }
    QString subscriptionKey() const { return QString::fromLatin1(key_); }
};
