#include "file_policy.hpp"
#include "upload.hpp"
#include "checkpoint.hpp"
#include "stage.hpp"
#include <openssl/evp.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <algorithm>
#include <array>
#include <unistd.h>
#include <cerrno>
#include <memory>
#include <stdexcept>

namespace {
void require(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

using Hash=std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;

void writeBytes(int fd,const void* bytes,std::size_t size) {
    auto data=static_cast<const unsigned char*>(bytes);
    while(size) {
        auto count=write(fd,data,size);
        if(count<0 && errno==EINTR) continue;
        requireFileIo(count>0,"Cannot write upload chunk",count<0?errno:0);
        size-=count;
        data+=count;
    }
}

int syncData(int fd) {
    int result;
    do { result=fdatasync(fd); } while(result<0 && errno==EINTR);
    return result;
}

void copyCheckpoint(int fd,std::uint64_t size,EVP_MD_CTX* hash,int target=-1) {
    require(lseek(fd,0,SEEK_SET)==0,"Cannot rewind upload checkpoint");
    std::array<unsigned char,studio::chunkSize> buffer;
    while(size) {
        auto count=read(fd,buffer.data(),std::min<std::uint64_t>(size,buffer.size()));
        if(count<0 && errno==EINTR) continue;
        require(count>0,"Cannot read upload checkpoint");
        if(hash) require(EVP_DigestUpdate(hash,buffer.data(),count)==1,"Cannot update SHA-256");
        if(target>=0) writeBytes(target,buffer.data(),count);
        size-=count;
    }
}

std::string prefixHash(EVP_MD_CTX* hash) {
    Hash copy(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    unsigned char digest[32];
    unsigned length=0;
    require(copy && EVP_MD_CTX_copy_ex(copy.get(),hash)==1 &&
        EVP_DigestFinal_ex(copy.get(),digest,&length)==1 && length==sizeof(digest),
        "Cannot verify upload checkpoint");
    const char hex[]="0123456789abcdef";
    std::string prefix;
    for(auto byte:digest) {
        prefix+=hex[byte>>4];
        prefix+=hex[byte&15];
    }
    return prefix;
}

class StagedFile {
    int directory_ = -1;
    std::unique_ptr<StagedPayload> payload_;
    std::string name_;
public:
    ~StagedFile() {
        payload_.reset();
        if (directory_ >= 0) close(directory_);
    }
    void prepare(const std::string& path,std::uint64_t size) {
        auto slash = path.rfind('/');
        require(!path.empty() && path.front() == '/' && path.find('\0') == std::string::npos,
                "Expected an absolute Linux path");
        name_ = path.substr(slash + 1);
        require(!name_.empty() && name_ != "." && name_ != "..", "Invalid destination name");
        directory_ = file_policy::openParent(path,true);
        require(directory_ >= 0, "Cannot open destination directory");
        require(faccessat(directory_, name_.c_str(), F_OK, AT_SYMLINK_NOFOLLOW) < 0 && errno == ENOENT,
                "Destination already exists or cannot be checked");
        ensureFileSpace(directory_,size);
    }
    void preflight(int checkpoints,std::uint64_t payload,std::uint64_t remaining,std::uint64_t reserve) {
        if(faccessat(directory_,".",W_OK|X_OK,AT_EACCESS)!=0)
            throw std::system_error(errno,std::generic_category(),"Upload directory is not writable");
        if(checkpoints<0) return;
        struct stat target{},state{};
        require(!fstat(directory_,&target) && !fstat(checkpoints,&state),"Cannot inspect upload storage");
        // When both directories share a volume the retained checkpoint
        // coexists with the entire publishable copy until the directory sync.
        ensureFileSpace(checkpoints,remaining+reserve+(target.st_dev==state.st_dev?payload:0));
    }
    int create() {
        payload_.reset(new StagedPayload(directory_,".ers-upload-"));
        return payload_->fd();
    }
    void publish() {
        const auto synced=fsync(payload_->fd());
        requireFileIo(synced==0,"Cannot synchronize uploaded file",errno);
        require(payload_->linkAs(name_), "Cannot publish upload. Destination may already exist");
        payload_.reset();
        require(fsync(directory_) == 0, "File published, but directory synchronization failed");
    }
};
}

void uploadFile(const std::string& path, std::uint64_t size, studio::Header request,
                const FrameReader& receive, const FrameWriter& send,int checkpointDirectory,const std::string& token,unsigned window,
                std::uint64_t stagingLimit,std::size_t windowBytes,xfer::Plan* plan) {
    require(window>=1 && window<=8,"Invalid upload window");
    require(size <= studio::maxTransfer, "File exceeds the upload limit");
    StagingReservation reservation(checkpointDirectory,token.empty()?size:0,stagingLimit);
    StagedFile staged;
    const auto reserve=plan?std::uint64_t(8)*1024*1024:0;
    staged.prepare(path,size+reserve);
    std::unique_ptr<UploadCheckpoint> checkpoint;
    if(!token.empty()) {
        checkpoint.reset(new UploadCheckpoint(checkpointDirectory,token,path,size,stagingLimit,
            plan?plan->digest:std::string{},plan && plan->resume));
        if(plan) checkpoint->attach(plan->id,plan->resume);
    }
    const int fd=checkpoint?checkpoint->descriptor():staged.create();
    Hash hash(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    require(hash && EVP_DigestInit_ex(hash.get(), EVP_sha256(), nullptr) == 1, "Cannot initialize SHA-256");

    auto reply = request;
    reply.type = studio::Response;
    reply.flags = studio::More;
    std::uint64_t received=0;
    if(checkpoint) {
        struct stat info{};
        require(fstat(fd,&info)==0 && info.st_size>=0 && std::uint64_t(info.st_size)<=size,
                "Invalid upload checkpoint size");
        received=info.st_size;
        if(received && syncData(fd)!=0)
            requireFileIo(false,"Cannot synchronize existing upload checkpoint",errno);
        copyCheckpoint(fd,received,hash.get());
    }
    if(plan) {
        try {staged.preflight(checkpoint?checkpointDirectory:-1,size,size-received,reserve);}
        catch(...) {
            if(checkpoint && !plan->resume) checkpoint->remove();
            throw;
        }
        xfer::Message grant(*plan,reply);
        grant.put("offset",received);
        grant.put("prefix_sha256",prefixHash(hash.get()));
        grant.put("chunk_size",studio::chunkSize);
        grant.put("window_bytes",windowBytes);
        grant.put("sha256",plan->digest);
        if(checkpoint) grant.put("resume_token",token);
        const auto body=grant.encode();
        send(reply,body.data(),body.size());
    } else if(checkpoint) {
        const auto body="{\"offset\":"+std::to_string(received)+",\"prefix_sha256\":\""+prefixHash(hash.get())+"\"}";
        send(reply,body.data(),body.size());
    } else send(reply,nullptr,0);
    // A failing write can leave a short suffix. A failing fdatasync can
    // leave an entire unacknowledged window visible in the page cache.
    // Never report either as resumable following an observed I/O failure.
    auto durable=received;
    const auto discardSuffix=[&] {
        struct stat info{};
        const auto previous=static_cast<off_t>(durable);
        const bool known=fstat(fd,&info)==0;
        if(known && info.st_size==previous) return;
        int result=-1;
        if(known && info.st_size>previous) {
            do { result=ftruncate(fd,previous); } while(result<0 && errno==EINTR);
        }
        if(result!=0 || syncData(fd)!=0) {
            // This is only the private, exclusively locked upload checkpoint;
            // no destination exists yet. Fail closed rather than trust its size.
            checkpoint->remove();
        }
    };
    const auto append=[&](const studio::Bytes& block) {
        try { writeBytes(fd,block.data(),block.size()); }
        catch(const std::runtime_error&) {
            if(checkpoint) discardSuffix();
            throw;
        }
        require(EVP_DigestUpdate(hash.get(),block.data(),block.size())==1,"Cannot update SHA-256");
        received+=block.size();
    };
    const auto makeDurable=[&] {
        if(!checkpoint) return;
        if(syncData(fd)!=0) {
            const auto error=errno;
            discardSuffix();
            requireFileIo(false,"Cannot synchronize upload checkpoint",error);
        }
        if(plan && received!=durable) checkpoint->persist(received);
        durable=received;
    };
    studio::ReceiveWindow incoming(windowBytes?windowBytes:studio::kStreamWindow);
    const auto acknowledge=[&] {
        makeDurable();
        const auto body=incoming.acknowledge().encode(request.stream);
        auto ack=reply;
        ack.type=studio::Event;
        ack.module=studio::Mux;
        ack.flags=0;
        send(ack,body.data(),body.size());
    };
    for (;;) {
        auto frame = receive(incoming.deadline(),acknowledge);
        auto& h = frame.header;
        const bool finalize=plan && h.type==studio::Request && h.module==studio::Xfer;
        require(h.session==request.session && (finalize?h.request>request.request:h.request==request.request) &&
                h.stream==request.stream && (windowBytes || h.sequence==reply.sequence),"Unexpected upload frame");
        const auto& bytes = frame.payload;
        if(h.type==studio::Request && h.module==studio::Task) {
            require(!h.flags && std::string(bytes.begin(),bytes.end())=="{\"operation\":\"CANCEL_TASK\"}",
                    "Invalid upload cancellation");
            if(checkpoint) checkpoint->remove();
            throw std::runtime_error("Upload checkpoint cancelled");
        }
        if(finalize) {
            require(!h.flags && !h.sequence && !incoming.buffered() && received==size,
                    "Upload is not complete");
            makeDurable();
            const auto synced=fsync(fd);
            requireFileIo(!synced,"Cannot synchronize uploaded bytes",errno);
            const auto digest=prefixHash(hash.get());
            if(digest!=plan->digest) {
                if(checkpoint) checkpoint->remove();
                throw xfer::ChecksumMismatch{};
            }
            if(checkpoint) {
                // Verify the actual retained bytes as they are copied, not
                // just the sequence previously delivered by the transport.
                require(EVP_DigestInit_ex(hash.get(),EVP_sha256(),nullptr)==1,"Cannot reinitialize SHA-256");
                copyCheckpoint(fd,received,hash.get(),staged.create());
                if(prefixHash(hash.get())!=digest) {
                    checkpoint->remove();
                    throw xfer::ChecksumMismatch{};
                }
            }
            reply.request=h.request;
            reply.flags=studio::Fin;
            xfer::Message receipt(*plan,reply);
            receipt.put("size",size);
            receipt.put("path",path);
            receipt.put("sha256",digest);
            const auto body=receipt.encode();
            plan->mayHavePublished=true;
            staged.publish();
            if(checkpoint) checkpoint->remove();
            send(reply,body.data(),body.size());
            return;
        }
        require(h.type==studio::Chunk && h.module==request.module,"Unexpected upload chunk");
        if (!plan && h.flags == studio::Fin) {
            unsigned char digest[32];
            unsigned length = 0;
            require(h.sequence==reply.sequence && !incoming.buffered() && received == size && bytes.size() == sizeof(digest) &&
                EVP_DigestFinal_ex(hash.get(), digest, &length) == 1 && length == sizeof(digest) &&
                CRYPTO_memcmp(bytes.data(), digest, sizeof(digest)) == 0,
                "Upload size or SHA-256 mismatch");
            if(checkpoint) {
                makeDurable();
                copyCheckpoint(fd,received,nullptr,staged.create());
            }
            staged.publish();
            if(checkpoint) checkpoint->remove();
            reply.flags = studio::Fin;
            send(reply, nullptr, 0);
            return;
        }
        require((h.flags == studio::More || h.flags==(studio::More|studio::AckRequested)) && !bytes.empty() && bytes.size() <= studio::chunkSize &&
                bytes.size() <= size - received, "Invalid upload chunk size");
        if(windowBytes) {
            auto ordered=incoming.accept(h.sequence,std::move(frame.payload));
            for(const auto& block:ordered) {
                require(block.size()<=size-received,"Upload exceeds expected size");
                append(block);
            }
            reply.sequence=incoming.next();
            if(incoming.due() || (h.flags&studio::AckRequested)) acknowledge();
            continue;
        }
        append(bytes);
        ++reply.sequence;
        if(reply.sequence%window==0 || (h.flags&studio::AckRequested)) {
            makeDurable();
            send(reply,nullptr,0);
        }
    }
}
