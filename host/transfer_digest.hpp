#pragma once

#include <QByteArray>
#include <QCryptographicHash>
#if defined(STUDIO_FILE_EVP) && defined(Q_OS_LINUX)
#include <openssl/evp.h>
#include <memory>
#endif

// File data only. Snapshotting a prefix must not finalize the live stream.
// Choose a provider at reset, never change it in the middle of a transfer.
class TransferDigest {
    QCryptographicHash qt_{QCryptographicHash::Sha256};
#if defined(STUDIO_FILE_EVP) && defined(Q_OS_LINUX)
    using Context=std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)>;
    Context live_{nullptr,EVP_MD_CTX_free};
#endif
public:
    TransferDigest() { reset(); }
    void reset() {
        qt_.reset();
#if defined(STUDIO_FILE_EVP) && defined(Q_OS_LINUX)
        live_.reset(EVP_MD_CTX_new());
        if(live_ && EVP_DigestInit_ex(live_.get(),EVP_sha256(),nullptr)!=1) live_.reset();
#endif
    }
    [[nodiscard]] bool addData(const QByteArray& bytes) {
#if defined(STUDIO_FILE_EVP) && defined(Q_OS_LINUX)
        if(live_) return EVP_DigestUpdate(live_.get(),bytes.constData(),
                                         static_cast<std::size_t>(bytes.size()))==1;
#endif
        qt_.addData(bytes);
        return true;
    }
    [[nodiscard]] QByteArray result() const {
#if defined(STUDIO_FILE_EVP) && defined(Q_OS_LINUX)
        if(live_) {
            Context snapshot(EVP_MD_CTX_new(),EVP_MD_CTX_free);
            unsigned char digest[EVP_MAX_MD_SIZE];
            unsigned length=0;
            if(!snapshot || EVP_MD_CTX_copy_ex(snapshot.get(),live_.get())!=1 ||
               EVP_DigestFinal_ex(snapshot.get(),digest,&length)!=1 || length!=32) return {};
            return QByteArray(reinterpret_cast<const char*>(digest),32);
        }
#endif
        return qt_.result();
    }
};
