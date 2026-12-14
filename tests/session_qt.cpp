// Synthetic discovery, transfer digests and queue sizing. Never creates a listener or sends a packet.
#include "../host/discovery.hpp"
#include "../host/transport.hpp"
#include "../host/transfer_digest.hpp"

#include <iostream>
#include <limits>
#include <stdexcept>

namespace {
void check(bool condition,const char* message) {
    if(!condition) throw std::runtime_error(message);
}
void digest() {
    TransferDigest value;
    const auto empty=QCryptographicHash::hash(QByteArray(),QCryptographicHash::Sha256);
    check(value.result()==empty,"empty SHA-256");
    check(value.addData("abc") && value.result().toHex()==
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad","SHA-256 vector");
    const auto prefix=value.result();
    QByteArray binary(65539,'\0');
    binary[32768]=char(0xff);
    binary[65538]='x';
    check(value.result()==prefix && value.addData(binary),"resume from non-destructive prefix");
    check(value.result()==QCryptographicHash::hash(QByteArray("abc")+binary,QCryptographicHash::Sha256),"binary suffix");
    value.reset();
    check(value.result()==empty && value.addData(binary.left(1)) && value.addData(binary.mid(1)) &&
          value.result()==QCryptographicHash::hash(binary,QCryptographicHash::Sha256),"reset and split chunks");
}
void budget() {
    const qint64 limit=1024*1024;
    const auto full=limit-static_cast<qint64>(studio::headerSize);
    check(QtTransport::queueLimit==limit,"connection budget");
    check(QtTransport::fitsFrame(0,full),"largest complete frame");
    check(!QtTransport::fitsFrame(1,full),"must account for existing queue");
    check(QtTransport::fitsFrame(full,0),"empty heartbeat with room for header");
    check(!QtTransport::fitsFrame(full+1,0),"cannot split frame header");
    check(!QtTransport::fitsFrame(0,std::numeric_limits<std::size_t>::max()),"overflow safe");
    const qint64 frame=studio::headerSize+studio::chunkSize;
    const qint64 burst=14*frame;
    check(QtTransport::fitsUploadFrame(burst-frame,studio::chunkSize),"14th frame accepted");
    check(!QtTransport::fitsUploadFrame(burst,studio::chunkSize),"upload pauses before control reserve");
    check(QtTransport::fitsFrame(burst,studio::chunkSize),"control reserve retained");
    check(!QtTransport::fitsUploadFrame(-1,0) &&
        !QtTransport::fitsUploadFrame(0,std::numeric_limits<std::size_t>::max()),"bounded upload budget");
    QSslSocket offline;
    QtTransport transport(offline);
    check(transport.writeFrame(studio::Header{},QByteArray())==studio::TransportResult::Closed,
          "no frame before TLS");
}
void discovery() {
    const QString nonce="8f2a1c9e";
    const auto key=QByteArray(32,'a').toHex();
    QJsonObject response{{"studio_announce",1},{"nonce",nonce},{"proto",studio::version},
        {"device_id","test-device"},{"hostname","本地样机"},{"address","192.0.2.1"},
        {"control_port",19000},{"data_port",0},{"uptime_s",125},
        {"tls_fingerprint_sha256",QString::fromLatin1(QByteArray(32,'a').toHex(':'))}};
    auto datagram=[&] {
        QNetworkDatagram packet(QJsonDocument(response).toJson(QJsonDocument::Compact));
        packet.setSender(QHostAddress::LocalHost,19002);
        return packet;
    };
    const auto hint=DiscoveryHint::parse(datagram(),nonce,19002);
    check(hint.valid() && !hint.data && hint.uptime==125 && hint.name=="本地样机","single-channel hint");
    check(hint.spki==QString::fromLatin1(key) && hint.address=="127.0.0.1","observed sender, not advertised alias");
    const auto profile=hint.profile();
    check(profile.size()==5 && profile["discovery_pin"]==hint.spki && profile["name"]==hint.name &&
          profile["address"]==hint.address && profile["control_port"].toInt()==19000 &&
          profile["data_port"].toInt()==19001,"profile whitelist");
    check(!hint.needsAttention,"older peers may omit the warning");
    response.insert("needs_attention",true);
    response.insert("data_port",19001);
    response.insert("tls_fingerprint_sha256",QString::fromLatin1(key));
    const auto flagged=DiscoveryHint::parse(datagram(),nonce,19002);
    check(flagged.data==19001 && flagged.needsAttention && !flagged.profile().contains("needs_attention"),
          "transient rollback warning, not a saved permission");
    check(!DiscoveryHint::parse(datagram(),"new-request",19002).valid(),"stale reply");
    check(!DiscoveryHint::parse(datagram(),nonce,19003).valid(),"different discovery port");
}
}
int main(int argc,char** argv) {
    QCoreApplication app(argc,argv);
    try {
        digest();
        budget();
        discovery();
    } catch(const std::exception& error) {
        std::cerr<<error.what()<<'\n';
        return 1;
    }
    return 0;
}
