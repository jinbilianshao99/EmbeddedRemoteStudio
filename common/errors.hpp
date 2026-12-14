#pragma once

#include <cstdint>

// 集中错误码（design.md §12）。禁止各模块自定义重复含义的编号。
namespace studio {
enum class ErrorCode : std::uint16_t {
    Success = 0x0000,

    InvalidRequest = 0x1001,
    InvalidState = 0x1002,
    UnsupportedOperation = 0x1003,
    PermissionDenied = 0x1004,
    NotImplemented = 0x1005,
    UnknownFlag = 0x1006,
    IdempotencyConflict = 0x1007,

    ConnectionFailed = 0x2001,
    InvalidSession = 0x2002,
    ProtocolError = 0x2003,
    Timeout = 0x2004,
    ChecksumError = 0x2005,
    AuthenticationFailed = 0x2006,
    AuthLocked = 0x2007,
    SessionTakenOver = 0x2008,
    CertFingerprintMismatch = 0x2009,
    TicketInvalid = 0x200a,

    FileNotFound = 0x3001,
    FileAccessFailed = 0x3002,
    VersionConflict = 0x3003,
    FileChecksumFailed = 0x3004,
    FileStorageFull = 0x3005,
    SymlinkRejected = 0x3006,
    ConfirmRequired = 0x3007,
    FileTooLarge = 0x3008,
    BlockDeviceAlignment = 0x3009,
    PathOutOfWhitelist = 0x300a,

    NetworkInterfaceNotFound = 0x4001,
    NetworkConfigFailed = 0x4002,
    NetworkRollbackFailed = 0x4003,
    EthtoolNotSupported = 0x4004,
    NetworkBackendConflict = 0x4005,

    CommandFailed = 0x5001,
    CommandTimeout = 0x5002,
    CommandOutputLimit = 0x5003,
    PtyUnavailable = 0x5004,
    PtyReattachFailed = 0x5005,

    ProcessNotFound = 0x6001,
    ProcessStartFailed = 0x6002,
    ProcessStopFailed = 0x6003,
    ProcessPermanentlyFailed = 0x6004,

    TaskNotFound = 0x7001,
    TaskCancelFailed = 0x7002,
    ResourceLimit = 0x7003,
    NetworkBusy = 0x7004,
    StreamNotFound = 0x7005,
    StreamReset = 0x7006,
    WindowExceeded = 0x7007,

    ElfParseFailed = 0x8001,
    CoreNotFound = 0x8002,
    ExtensionError = 0x8003,
    ExtensionNotFound = 0x8004,
};
}
