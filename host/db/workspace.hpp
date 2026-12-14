#pragma once
#include <QtCore>
#include "../credential_store.hpp"
#include <QtNetwork>
#include <QtSql>
#include <stdexcept>

namespace workspace_db {

struct Profile {
    QString id, name;
    QJsonObject data;
};

inline void require(bool success) {
    if(!success) throw std::runtime_error("无法读写设备档案，请检查数据库版本、权限及可用空间");
}

inline void execute(const QSqlDatabase& db,const QString& statement) {
    QSqlQuery query(db);
    require(query.exec(statement));
}

inline QVariant scalar(const QSqlDatabase& db,const QString& statement) {
    QSqlQuery query(db);
    require(query.exec(statement) && query.next());
    return query.value(0);
}

// Re-encode only public certificates: a PEM bundle can also contain private keys.
inline QByteArray publicCertificates(const QByteArray& pem) {
    if(pem.isEmpty()) return {};
    QByteArray result;
    for(const auto& cert:QSslCertificate::fromData(pem)) result+=cert.toPem();
    if(result.isEmpty()) throw std::runtime_error("无法读取档案中的信任证书");
    return result;
}

// A closed allowlist, applied to new writes AND legacy v0 backup records.
// Never serialize an arbitrary profile object (e.g. user-supplied token fields).
inline QJsonObject publicData(const QJsonObject& data) {
    const auto address=data["address"].toString("localhost").trimmed();
    const auto control=data["control_port"].toInt(19000),port=data["data_port"].toInt(19001);
    const auto pin=data["discovery_pin"].toString();
    const auto pem=QByteArray::fromBase64Encoding(data["ca_pem"].toString().toLatin1(),
                                                  QByteArray::AbortOnBase64DecodingErrors);
    require(pem && control>0 && control<=65535 && port>0 && port<=65535 &&
            !address.contains('@') && !address.contains('/') &&
            (pin.isEmpty() || (pin.size()==64 && QByteArray::fromHex(pin.toLatin1()).toHex()==pin.toLower().toLatin1())));
    const auto credential=data["credential_ref"].toString();
    return {{"credential_ref",CredentialStore::validTarget(credential)?credential:QString()},{"address",address},{"control_port",control},{"data_port",port},
            {"discovery_pin",pin},{"ca_pem",QString::fromLatin1(publicCertificates(pem.decoded).toBase64())}};
}

inline void writeProfiles(const QSqlDatabase& db,const QList<Profile>& profiles) {
    require(profiles.size()<=32);
    QSet<QString> keep;
    const auto now=QDateTime::currentMSecsSinceEpoch();
    for(int i=0;i<profiles.size();++i) {
        const auto& profile=profiles[i];
        const auto data=publicData(profile.data);
        require(!profile.id.isEmpty() && !keep.contains(profile.id));
        keep.insert(profile.id);
        QSqlQuery device(db);
        require(device.prepare("INSERT INTO devices(device_id,name,position,created_ms,updated_ms) "
            "VALUES(?,?,?,?,?) ON CONFLICT(device_id) DO UPDATE SET name=excluded.name,"
            "position=excluded.position,updated_ms=excluded.updated_ms"));
        for(const auto& value:QVariantList{profile.id,profile.name,i,now,now}) device.addBindValue(value);
        require(device.exec());
        QSqlQuery details(db);
        require(details.prepare("INSERT INTO connection_profiles(device_id,address,control_port,data_port,cert_pin,ca_pem,credential_ref) "
            "VALUES(?,?,?,?,?,?,?) ON CONFLICT(device_id) DO UPDATE SET address=excluded.address,"
            "control_port=excluded.control_port,data_port=excluded.data_port,cert_pin=excluded.cert_pin,ca_pem=excluded.ca_pem,credential_ref=excluded.credential_ref"));
        details.addBindValue(profile.id);
        details.addBindValue(data["address"].toString());
        details.addBindValue(data["control_port"].toInt());
        details.addBindValue(data["data_port"].toInt());
        details.addBindValue(data["discovery_pin"].toString());
        details.addBindValue(QByteArray::fromBase64(data["ca_pem"].toString().toLatin1()));
        details.addBindValue(data["credential_ref"].toString());
        require(details.exec());
    }
    QSqlQuery remove(db);
    QStringList markers;
    for(int i=0;i<keep.size();++i) markers.append("?");
    require(remove.prepare(keep.isEmpty()?QStringLiteral("DELETE FROM devices"):
        "DELETE FROM devices WHERE device_id NOT IN ("+markers.join(',')+")"));
    for(const auto& id:keep) remove.addBindValue(id);
    require(remove.exec());
}

// SQLite snapshot of only the supported v0 data, never a copy of untrusted
// extra JSON fields, raw PEM, free pages or an uncheckpointed main file.
inline void backupV0(const QSqlDatabase& db,const QList<Profile>& profiles,bool hasPins) {
    QTemporaryFile backup(db.databaseName()+".v0-XXXXXX.sqlite");
    require(backup.open());
    const auto path=backup.fileName();
    backup.close();
    const auto connection=QUuid::createUuid().toString();
    struct RemoveConnection {
        QString name;
        ~RemoveConnection() { QSqlDatabase::removeDatabase(name); }
    } guard{connection};
    auto target=QSqlDatabase::addDatabase("QSQLITE",connection);
    target.setDatabaseName(path);
    require(target.open() && target.transaction());
    execute(target,"CREATE TABLE devices(endpoint TEXT PRIMARY KEY,cert_fingerprint BLOB NOT NULL)");
    execute(target,"CREATE TABLE profiles(id TEXT PRIMARY KEY,name TEXT NOT NULL,data BLOB NOT NULL,position INTEGER NOT NULL)");
    if(hasPins) {
        QSqlQuery pins(db);
        require(pins.exec("SELECT endpoint,cert_fingerprint FROM devices"));
        while(pins.next()) {
            const auto endpoint=pins.value(0).toString();
            require(!endpoint.isEmpty() && !endpoint.contains('@') && !endpoint.contains('/') &&
                    pins.value(1).toByteArray().size()==32);
            QSqlQuery save(target);
            require(save.prepare("INSERT INTO devices VALUES(?,?)"));
            save.addBindValue(endpoint);
            save.addBindValue(pins.value(1).toByteArray());
            require(save.exec());
        }
        require(!pins.lastError().isValid());
    }
    for(int i=0;i<profiles.size();++i) {
        const auto& p=profiles[i];
        QSqlQuery save(target);
        require(save.prepare("INSERT INTO profiles VALUES(?,?,?,?)"));
        save.addBindValue(p.id);
        save.addBindValue(p.name);
        save.addBindValue(QJsonDocument(p.data).toJson(QJsonDocument::Compact));
        save.addBindValue(i);
        require(save.exec());
    }
    require(target.commit() && scalar(target,"PRAGMA quick_check").toString()=="ok");
    target.close();
    backup.setAutoRemove(false);
}

inline void migrateV0(const QSqlDatabase& db) {
    const auto tables=db.tables(QSql::Tables);
    for(const auto& name:tables) require(name=="profiles" || name=="devices");
    require(scalar(db,"SELECT count(*) FROM sqlite_master WHERE type IN ('trigger','view')").toInt()==0);
    QList<Profile> profiles;
    if(tables.contains("profiles")) {
        QSqlQuery read(db);
        require(read.exec("SELECT id,name,data FROM profiles ORDER BY position,id LIMIT 33"));
        while(read.next()) {
            const auto data=QJsonDocument::fromJson(read.value(2).toByteArray());
            require(data.isObject() && profiles.size()<32);
            profiles.append({read.value(0).toString(),read.value(1).toString(),publicData(data.object())});
        }
        require(!read.lastError().isValid());
    }
    const bool hasPins=tables.contains("devices");
    if(!tables.isEmpty()) backupV0(db,profiles,hasPins);
    if(hasPins) execute(db,"ALTER TABLE devices RENAME TO legacy_pins");
    if(tables.contains("profiles")) execute(db,"DROP TABLE profiles");
    QFile migration(":/host/db/migrations/001_workspace.sql");
    require(migration.open(QIODevice::ReadOnly));
    const auto script=QString::fromUtf8(migration.readAll());
    for(const auto& statement:script.split(';'))
        if(!statement.trimmed().isEmpty()) execute(db,statement);
    if(hasPins) {
        execute(db,"INSERT INTO device_pins SELECT endpoint,cert_fingerprint FROM legacy_pins");
        execute(db,"DROP TABLE legacy_pins");
    }
    writeProfiles(db,profiles);
    execute(db,"PRAGMA user_version=1");
}

inline void initialize(QSqlDatabase& db) {
    execute(db,"PRAGMA trusted_schema=OFF");
    execute(db,"PRAGMA foreign_keys=ON");
    require(scalar(db,"PRAGMA foreign_keys").toInt()==1);
    int version=scalar(db,"PRAGMA user_version").toInt();
    if(version==0) {
        execute(db,"PRAGMA secure_delete=ON");
        execute(db,"BEGIN IMMEDIATE");
        try {
            // A second process may just have upgraded the database.
            version=scalar(db,"PRAGMA user_version").toInt();
            if(!version) migrateV0(db);
            require(db.commit());
            version=scalar(db,"PRAGMA user_version").toInt();
        } catch(...) {
            db.rollback();
            throw;
        }
    }
    if(version!=1) throw std::runtime_error("不支持此设备数据库版本，未覆盖原档案");
    require(scalar(db,"PRAGMA journal_mode=WAL").toString().toLower()=="wal");
}

} // namespace workspace_db
