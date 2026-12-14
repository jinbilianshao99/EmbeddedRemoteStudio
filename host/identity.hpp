#pragma once

#include <QtCore>
#include <QtNetwork>
#include <QtSql>
#include <stdexcept>
#include "db/workspace.hpp"

class DeviceIdentity {
    QSqlDatabase database_;
    QString name_;

    static QByteArrayView field(QByteArrayView& input,unsigned type) {
        if(input.size()<2 || static_cast<unsigned char>(input[0])!=type)
            throw std::runtime_error("Invalid certificate structure");
        qsizetype header=2;
        unsigned length=static_cast<unsigned char>(input[1]);
        if(length&0x80) {
            const auto bytes=length&0x7f;
            if(!bytes || bytes>4 || input.size()<qsizetype(2+bytes) || input[2]=='\0')
                throw std::runtime_error("Invalid certificate length");
            length=0;
            for(unsigned i=0;i<bytes;++i) length=(length<<8)|static_cast<unsigned char>(input[header++]);
            if(length<128) throw std::runtime_error("Invalid certificate length");
        }
        if(qint64(length)>input.size()-header) throw std::runtime_error("Incomplete certificate field");
        const auto value=input.sliced(header,length);
        input=input.sliced(header+length);
        return value;
    }

    void ensureOpen() {
        if(database_.isOpen()) return;
        const auto directory=QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
        if(directory.isEmpty() || !QDir().mkpath(directory)) throw std::runtime_error("Cannot open device profile directory");
        database_.setDatabaseName(QDir(directory).filePath("devices.sqlite"));
        database_.setConnectOptions("QSQLITE_BUSY_TIMEOUT=250");
        if(!database_.open()) throw std::runtime_error("Cannot open device profile database");
        try { workspace_db::initialize(database_); }
        catch(...) { database_.close(); throw; }
    }

public:
    DeviceIdentity() : name_(QUuid::createUuid().toString(QUuid::WithoutBraces)) {
        database_=QSqlDatabase::addDatabase("QSQLITE",name_);
    }
    ~DeviceIdentity() {
        database_.close();
        database_=QSqlDatabase{};
        QSqlDatabase::removeDatabase(name_);
    }

    using Profile=workspace_db::Profile;

    QSqlDatabase historyDatabase() {
        ensureOpen();
        return database_;
    }

    QList<Profile> profiles() {
        ensureOpen();
        QSqlQuery query(database_);
        workspace_db::require(query.exec("SELECT d.device_id,d.name,c.address,c.control_port,c.data_port,c.ca_pem,c.cert_pin,c.credential_ref "
            "FROM devices d JOIN connection_profiles c ON d.device_id=c.device_id ORDER BY d.position,d.id LIMIT 33"));
        QList<Profile> result;
        while(query.next()) {
            QJsonObject data{{"address",query.value(2).toString()},{"control_port",query.value(3).toInt()},
                {"data_port",query.value(4).toInt()},{"ca_pem",QString::fromLatin1(query.value(5).toByteArray().toBase64())},
                {"discovery_pin",query.value(6).toString()},{"credential_ref",query.value(7).toString()}};
            result.append({query.value(0).toString(),query.value(1).toString(),workspace_db::publicData(data)});
        }
        workspace_db::require(result.size()<=32 && !query.lastError().isValid() &&
            workspace_db::scalar(database_,"SELECT count(*) FROM devices").toLongLong()==result.size());
        return result;
    }

    void saveProfiles(const QList<Profile>& profiles) {
        ensureOpen();
        workspace_db::require(database_.transaction());
        try {
            workspace_db::writeProfiles(database_,profiles);
            workspace_db::require(database_.commit());
        } catch(...) {
            database_.rollback();
            throw;
        }
    }

    static QByteArray fingerprint(const QSslCertificate& certificate) {
        const auto der=certificate.toDer();
        QByteArrayView encoded(der);
        auto cert=field(encoded,0x30);
        auto tbs=field(cert,0x30);
        if(!tbs.isEmpty() && static_cast<unsigned char>(tbs[0])==0xa0) field(tbs,0xa0);
        field(tbs,0x02); // Serial number.
        for(int i=0;i<4;++i) field(tbs,0x30); // Signature, issuer, validity and subject.
        const auto before=tbs;
        field(tbs,0x30);
        auto spki=before.first(before.size()-tbs.size());
        return QCryptographicHash::hash(QByteArray::fromRawData(spki.data(),spki.size()),QCryptographicHash::Sha256);
    }

    QByteArray saved(const QString& endpoint) {
        ensureOpen();
        QSqlQuery query(database_);
        query.prepare("SELECT cert_fingerprint FROM device_pins WHERE endpoint=?");
        query.addBindValue(endpoint);
        if(!query.exec()) throw std::runtime_error("Cannot read device fingerprint");
        return query.next()?query.value(0).toByteArray():QByteArray{};
    }

    void pin(const QString& endpoint,const QByteArray& fingerprint) {
        ensureOpen();
        QSqlQuery query(database_);
        query.prepare("INSERT INTO device_pins(endpoint,cert_fingerprint) VALUES(?,?)");
        query.addBindValue(endpoint);
        query.addBindValue(fingerprint);
        if(!query.exec()) throw std::runtime_error("Cannot store device fingerprint");
    }

    void forget(const QString& endpoint) {
        ensureOpen();
        QSqlQuery query(database_);
        query.prepare("DELETE FROM device_pins WHERE endpoint=?");
        query.addBindValue(endpoint);
        if(!query.exec()) throw std::runtime_error("Cannot clear device fingerprint");
    }
};
