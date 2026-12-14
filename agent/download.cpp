#include "file_policy.hpp"
#include "download.hpp"
#include <algorithm>
#include <openssl/evp.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <linux/magic.h>
#include <unistd.h>
#include <cerrno>
#include <memory>
#include <stdexcept>

namespace {
struct FileDescriptor {
    int value;
    ~FileDescriptor() { if (value >= 0) close(value); }
};

void require(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

std::string checksum(EVP_MD_CTX* source) {
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> hash(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    require(hash && EVP_MD_CTX_copy_ex(hash.get(),source)==1,"Cannot copy SHA-256 context");
    unsigned char digest[32];
    unsigned length=0;
    require(EVP_DigestFinal_ex(hash.get(),digest,&length)==1 && length==sizeof(digest),
            "Cannot finalize SHA-256");
    const char hex[]="0123456789abcdef";
    std::string result;
    for(auto byte:digest) {
        result+=hex[byte>>4];
        result+=hex[byte&15];
    }
    return result;
}

}

void downloadFile(const std::string& path, studio::Header header, const FrameWriter& send,
                  std::uint64_t offset, const std::string& prefix,const CoreSettings* core,
                  std::size_t windowBytes,const std::function<studio::StreamAck()>& feedback,const xfer::Plan* plan) {
    require(!path.empty() && path.front() == '/' && path.find('\0') == std::string::npos,
            "Expected an absolute Linux path");
    FileDescriptor entry{core?openCoreDump(path,*core):file_policy::openEntry(path,O_PATH)};
    struct stat original{};
    require(entry.value >= 0 && fstat(entry.value, &original) == 0, "Cannot stat source file");
    require(S_ISREG(original.st_mode), "Download requires a regular file");
    struct statfs filesystem{};
    require(fstatfs(entry.value, &filesystem) == 0 &&
        filesystem.f_type != PROC_SUPER_MAGIC && filesystem.f_type != SYSFS_MAGIC,
        "Cannot download procfs or sysfs entries");
    require(original.st_size >= 0 && uint64_t(original.st_size) <= (core?core->downloadLimit:studio::maxTransfer),
            "File exceeds the download limit");
    auto pinned = "/proc/self/fd/" + std::to_string(entry.value);
    FileDescriptor input{open(pinned.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK)};
    require(input.value >= 0, "Cannot open source file");
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> hash(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    require(hash && EVP_DigestInit_ex(hash.get(), EVP_sha256(), nullptr) == 1, "Cannot initialize SHA-256");

    studio::Bytes buffer(studio::chunkSize);
    require(offset<=std::uint64_t(original.st_size),"Download checkpoint exceeds source file");
    const auto fileSize=std::uint64_t(original.st_size);
    const auto count=plan && plan->length!=UINT64_MAX?plan->length:fileSize-offset;
    require(count<=fileSize-offset,"Requested range exceeds source file");
    const bool range=plan && (count!=fileSize-offset || (offset && prefix.empty()));
    const bool resume=offset && !range;
    require((!offset && prefix.empty()) || (range && prefix.empty()) || (resume && xfer::isDigest(prefix)),
            "Invalid download checkpoint checksum");
    if(range) require(lseek(input.value,offset,SEEK_SET)==off_t(offset),"Cannot seek to download range");
    for(auto remaining=resume?offset:0; remaining>0;) {
        auto count=read(input.value,buffer.data(),std::min<std::uint64_t>(remaining,buffer.size()));
        if(count<0 && errno==EINTR) continue;
        require(count>0,"Cannot read checkpoint range");
        require(EVP_DigestUpdate(hash.get(),buffer.data(),count)==1,"Cannot update SHA-256");
        remaining-=count;
    }
    require(!resume || checksum(hash.get())==prefix,"Source prefix differs from the download checkpoint");
    if(plan) {
        xfer::Message grant(*plan,header);
        grant.put("offset",offset);
        grant.put("length",count);
        grant.put("size",fileSize);
        grant.put("chunk_size",studio::chunkSize);
        grant.put("window_bytes",windowBytes);
        grant.put("digest_scope",range?"range":"file");
        auto ready=header;
        ready.stream=0;
        ready.module=studio::Mux;
        ready.type=studio::Response;
        ready.flags=studio::More;
        const auto json=grant.encode();
        send(ready,json.data(),json.size());
    }
    off_t remaining=count;
    header.type = studio::Chunk;
    header.flags = studio::More;
    studio::SendWindow window(windowBytes?windowBytes:studio::kStreamWindow);
    auto replenish=[&] {
        const auto missing=window.acknowledge(feedback());
        for(auto sequence:missing) {
            const auto& block=window.block(sequence);
            auto retry=header;
            retry.flags=studio::More|studio::AckRequested;
            retry.sequence=sequence;
            send(retry,block.data(),block.size());
        }
    };
    while (remaining > 0) {
        const auto want=std::min<std::uint64_t>(remaining,buffer.size());
        if(windowBytes) while(!window.available(want)) replenish();
        auto size = read(input.value, buffer.data(), std::min<std::uint64_t>(remaining, buffer.size()));
        if (size < 0 && errno == EINTR) continue;
        require(size > 0, "Cannot read source file or source changed");
        require(EVP_DigestUpdate(hash.get(), buffer.data(), size) == 1, "Cannot update SHA-256");
        if(windowBytes) {
            window.push(buffer.data(),size);
            header.flags=studio::More;
            if(window.requestAck(std::min<std::uint64_t>(remaining-size,buffer.size())))
                header.flags|=studio::AckRequested;
        }
        send(header, buffer.data(), size);
        ++header.sequence;
        remaining -= size;
    }
    while(window.inFlight()) replenish();
    struct stat current{};
    require(fstat(input.value, &current) == 0 && current.st_size == original.st_size &&
        current.st_mtim.tv_sec == original.st_mtim.tv_sec && current.st_mtim.tv_nsec == original.st_mtim.tv_nsec &&
        current.st_ctim.tv_sec == original.st_ctim.tv_sec && current.st_ctim.tv_nsec == original.st_ctim.tv_nsec,
        "Source changed during download");

    if(plan) {
        xfer::Message receipt(*plan,header);
        receipt.put("offset",offset);
        receipt.put("length",count);
        receipt.put("size",fileSize);
        receipt.put("digest_scope",range?"range":"file");
        receipt.put("sha256",checksum(hash.get()));
        const auto json=receipt.encode();
        header.type=studio::Response;
        header.flags=studio::Fin;
        send(header,json.data(),json.size());
        return;
    }
    auto body = "{\"status\":\"success\",\"size\":" + std::to_string(original.st_size) +
        ",\"sha256\":\"" + checksum(hash.get()) + "\"}";
    header.type = studio::Response;
    header.flags = studio::Fin;
    send(header, body.data(), body.size());
}
