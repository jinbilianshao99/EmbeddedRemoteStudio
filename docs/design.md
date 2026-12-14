
# Device Agent + Host Studio — 设计开发文档 V2.0

> **文档定位**：本文件是本项目的**唯一实现依据**。它取代原产品设计方案，成为需求基线、架构约束和验收标准。
> **实现者**：Codex（自动化编码代理）。本文件按"可直接执行"标准编写：每个决策都已拍板，不留二选一。
> **冲突处理**：若本文件与仓库中已有代码冲突，**以本文件为准**，并按 §2.2 的迁移表改造。若本文件自相矛盾，以 §0 硬约束为准，并在实现记录中标注。

---

## 目录

| 章节 | 内容 |
| --- | --- |
| §0 | 硬约束清单（不可违反） |
| §1 | 产品定位与范围 |
| §2 | 现状基线与迁移计划 |
| §3 | 总体架构 |
| §4 | 传输层与帧协议 |
| §5 | 会话模型与认证 |
| §6 | 任务模型 |
| §7 | 流与流控 |
| §8 | 网络事务与回滚 |
| §9 | 模块规格（Agent） |
| §10 | 模块规格（Host） |
| §11 | 配置、状态目录与日志 |
| §12 | 错误码体系 |
| §13 | 工程结构、构建与交叉编译 |
| §14 | 测试策略 |
| §15 | 里程碑与任务分解 |
| §16 | 验收标准 |
| §17 | 编码规约 |

---

## §0 硬约束清单

以下条目是**架构级不可协商项**。任何实现若违反，即使功能可用也视为缺陷。

| 编号 | 约束 | 理由 / 违反后果 |
| --- | --- | --- |
| C-01 | 帧头与载荷必须**显式序列化**，禁止 `send()` 结构体或其成员偏移 | 对齐、字节序、padding 三重不可移植 |
| C-02 | `payload_len` 必须在**分配内存之前**校验上限；超限立即断连 | 否则单个翻转位导致 4GB 分配，OOM 杀进程 |
| C-03 | 帧头必须含 **CRC32C** 覆盖 header+payload | 明文模式（实验室）下无校验，解析器会吞任意字节 |
| C-04 | **控制通道是唯一存活锚点**：控制通道断开时，其会话绑定的数据通道必须立即关闭 | 否则出现"数据通道活着但会话已死"的半连接态 |
| C-05 | 数据通道加入会话必须使用控制通道下发的**一次性 ticket**，禁止仅凭 session_id 加入 | 会话 ID 可预测或泄露，等于任意流注入 |
| C-06 | **禁止在单条 TCP 流上实现优先级**。已删除 `FLAG_PRIORITY`；需要 QoS 时用独立 stream + credit 调度 | 字节已进内核发送缓冲，应用层无法重排；假实现比不实现更危险 |
| C-07 | 文件原子写必须**保留元数据**（mode / uid / gid / xattr）并显式处理符号链接 | `rename` 换 inode，不保留则目标文件权限被改，程序起不来 |
| C-08 | 网络配置变更必须**经由当前活跃的配置后端**执行；检测到多后端并存时**拒绝执行**，不猜测 | 裸 Netlink 写 + NM 重载 profile = 回滚被覆盖 = 设备彻底失联 |
| C-09 | 网络事务必须**先写 intent 并 fsync，再执行**；执行后写 outcome 并 fsync | 断电窗口落在"已生效未记录"时无法判定状态，回滚机制失效 |
| C-10 | Agent 主进程必须调用 `prctl(PR_SET_CHILD_SUBREAPER, 1)` | 否则 Agent 重启后无法认回 daemonize 过的子进程，进程托管失效 |
| C-11 | 任务状态更新必须携带**单调递增 rev**；Host 只接受 rev 更大的更新 | 否则重连后迟到的 EVENT 会让 UI 状态回退 |
| C-12 | 任何缓冲区、队列、输出、日志必须有**硬上限**并在触顶时有确定行为（截断+标记 / 拒绝 / 背压） | "不允许无限增长"必须落成具体数值 |
| C-13 | 停止受管进程必须向**进程组**发信号（`kill(-pgid, ...)`），禁止只发 pid | 只发 pid 会漏掉子进程，留下孤儿 |
| C-14 | 禁止依赖内核版本号推断能力，必须**实际探测**（syscall 是否返回 ENOSYS、文件是否存在、命令是否可执行） | 厂商 BSP 回移或裁剪导致版本号不可信 |
| C-15 | 禁止用 `ldd` 分析来路不明的 ELF（会执行目标解释器） | 安全 |
| C-16 | 首次连接必须做**证书 SPKI SHA-256 指纹绑定**（TOFU + 落库）；指纹变化必须硬告警并要求显式重新信任 | 无 PKI 时，"预配置密钥"不绑定证书即可被 MITM |
| C-17 | Agent 管理端口**禁止默认监听 0.0.0.0**；未配置 `bind_interface` 或 `bind_address` 时启动失败 | Root Agent 全接口暴露是最高风险项 |
| C-18 | 认证失败必须**限速 + 锁定**（见 §5.6） | 局域网 root agent 无失败计数即等于送上门 |
| C-19 | 单条 PTY 会话必须有**独立有界输出缓冲**，触顶时摘除 epoll 读事件（让子进程自然阻塞），不得共用全局队列 | 否则一条 `cat /dev/urandom` 拖垮整个 Agent |
| C-20 | Agent 空闲线程数目标 ≤ 4（见 §9.1）；禁止每连接或每请求创建线程 | 单核 A7 / 128MB 目标板上线程膨胀即失效 |

---

## §1 产品定位与范围

### 1.1 定位

面向嵌入式 Linux **研发与实验阶段**的远程研发工作台。由两部分组成：

- **Device Agent**：目标板常驻守护进程，C++11，默认 Root，单进程模块化。
- **Host Studio**：桌面图形客户端，C++17 + Qt 6，支持 Windows 10/11 与 Linux 桌面。

不做：企业多租户、RBAC、量产 OTA、云端设备中心、替代 SSH/GDB/Wireshark。这些留扩展接口，不占 V2.0 工期。

### 1.2 目标平台受测矩阵

**这是承诺范围，不是愿望清单。** 超出矩阵的组合不保证可用。

| 维度 | 受测范围 | 说明 |
| --- | --- | --- |
| 内核 | 3.10 / 4.4 / 4.19 / 5.10 / 6.x | 3.10 是下限；`MemAvailable` 缺失需回退（§9.4.2） |
| libc | glibc 2.17+ / musl 1.1.20+ | musl 下 `getpwuid_r` 与 `%m` 行为有差异 |
| 架构 | armv7hf / aarch64 / x86_64 | armv7 必须区分 hf/sf ABI 与 VFP 选项 |
| 编译器 | GCC 4.9+（Agent）、GCC 9+ 或 MSVC 2022（Host） | Agent 不得使用 C++14 及以上特性 |
| Host | Windows 10/11 x64、Ubuntu 20.04+ x64 | 高 DPI 必须验证 |

### 1.3 运行环境假设

- 目标板通常：单核或双核 ARM，64~512MB 内存，可能无 systemd、无 iproute2、无 ethtool、无 Python、无桌面。
- 管理网络通常是**研发局域网**，可能 AP 隔离、可能只放行单端口。
- **研发板 IP 经常未配置或未知**——这是 §4.3 带外发现存在的理由。

---

## §2 现状基线与迁移计划

### 2.1 现有代码基线

仓库 `EmbeddedRemoteStudio/` 包含 Phase 0 骨架及后续模块的实现。`docs/verification.md` 记录已验证的能力与仍需验收的场景。各阶段按 §15 和 §16 的标准逐项验收。

| 现有文件 | 状态 | 处置 |
| --- | --- | --- |
| `common/protocol.hpp/.cpp` | 48B 帧头、增量 Decoder、显式序列化 | **保留骨架，按 §4 扩展**：加 CRC32C、flags 语义、payload 视图、三态解码结果 |
| `agent/main.cpp` `agent/network.cpp` | 双端口监听、TLS、Token 认证、一次性 ticket | **保留**，按 §5 补会话模型与 takeover |
| `agent/services.cpp` | `GET_SYSTEM_INFO` 等查询 | 保留，迁入 §9 模块框架 |
| `agent/directory.*` `agent/upload.*` `agent/download.*` | 目录浏览与上传下载 | **保留**，按 §7 重写为窗口化流水线，按 §9.3 补元数据保留 |
| `host/main.cpp` `host/files.hpp` | Qt 主窗口、连接、文件视图 | **保留**，按 §10 拆分为 DeviceSession + 页面 |
| `tests/protocol.cpp` `tests/integration.py` `tests/host_connection.cpp` | 协议拆包、TLS 集成、Qt 连接 | **保留并扩展**；`integration.py` 升级为测试脚手架基线 |
| `deploy/agent.json` | 最小配置 | 按 §11.1 重写，**必须移除任何 0.0.0.0 类默认** |
| `CMakeLists.txt` | 三工程、Qt6、json-c、OpenSSL | **保留结构**，按 §13 补选项与交叉编译 |

依赖现状：Agent 用 **json-c** + OpenSSL，Host 用 Qt6 Widgets/Network/Sql。**保持不变**，不引入新依赖（见 §13.3）。

### 2.2 必须完成的架构迁移

以下 8 项是相对现有骨架的**结构性改造**，必须在 Phase 1 结束前完成，否则后续模块会建立在错误地基上。

| # | 迁移项 | 从 | 到 | 主要文件 |
| --- | --- | --- | --- | --- |
| M1 | 传输与流解耦 | ProtocolManager 直接持有 socket | `ITransport` 抽象；`Mux` 在其上做 stream 复用 | `common/transport.*`、`agent/network.cpp` |
| M2 | 单端口复用能力 | 控制/数据必须双端口 | 数据通道不可达时自动回落到控制通道多路复用（§4.4） | `common/mux.*`、`agent/network.cpp` |
| M3 | 帧头加 CRC32C | 无校验 | header(48B)+payload 全帧 CRC（§4.2） | `common/protocol.*`、`tests/protocol.cpp` |
| M4 | 会话模型 | 隐式单连接 | 显式 `SessionManager` + takeover 语义（§5.3） | `agent/session.*`、`host/session.*` |
| M5 | 任务模型 | 无 | `TaskManager` + rev 单调版本 + 幂等键落盘（§6） | `agent/task.*`、`host/task.*` |
| M6 | 流控 | 无 | per-stream credit 窗口 + 背压（§7） | `common/mux.*` |
| M7 | 事务基础设施 | 无 | WAL 事务日志 + 独立守护进程（§8）；**Phase 1 就用它写文件事务** | `agent/txn.*` |
| M8 | 带外发现 | 无 | UDP 广播/mDNS 发现 + `ITransport`（§4.3） | `agent/discovery.*`、`host/discovery.*` |

> M7 的时机是刻意的：网络回滚不能在 Phase 3 才第一次验证事务机制。那时它已成承重结构，改不动。

### 2.3 已删除的设计项（**不要实现**）

原方案中以下条目被明确否决。实现时**不得出现**：

| 删除项 | 原因 | 替代 |
| --- | --- | --- |
| `FLAG_PRIORITY` | 单 TCP 流内无法重排字节（C-06） | per-stream credit 调度（§7.3） |
| `allow_plain_tcp` 配置 | 无校验的明文模式风险大于收益 | 强制 TLS；实验室用自签证书（§5.5） |
| `process_manager.auto_restart` 全局开关 | 与"每程序独立策略"矛盾，示例配置会误导实现 | 策略只在 `ManagedProcessProfile` 内（§9.7） |
| `HEARTBEAT` 消息类型 | 与 `PING/PONG` 语义重复 | 统一为 `PING` / `PONG`（§4.5） |
| `CANCEL` 消息类型 | 与 `TASK_MGR/CANCEL_TASK` 重复 | 统一走 `TASK_MGR`（§6.5） |
| `FLAG_COMPRESSED` | 未定义算法，无法互操作 | V2.0 不压缩；位保留但不实现 |
| `TaskInfo.status` 用 `int` | 无类型约束 | `enum class TaskStatus : uint8_t`（§6.2） |
| Host 目录递归浏览 | `/proc` `/sys` 无限深度 | 懒加载分页 + 深度上限（§9.3.2） |
| HEX 编辑器插入/删除字节 | 需重写文件尾、偏移全失效、大文件 COW | V2.0 只做定长覆写（§9.5） |
| `bind_address` 出厂默认值 | 板子此时还没 IP | `bind_interface` 优先；未配置则启动失败（C-17） |

---

## §3 总体架构

### 3.1 分层

```
┌────────────────────── Host Studio (C++17 / Qt6) ──────────────────────┐
│ UI 层     Dashboard / Monitor / Files / HEX / Network / Terminal / …   │
│ 应用层    ViewModel · PageRegistry · LayoutService                     │
│ 会话层    DeviceSession = { ControlLink, DataLink, RequestRouter,      │
│                             TaskStore, EventBus, ReconnectPolicy }     │
│ 传输层    ITransport → TcpTransport(+TLS) │ SerialTransport │ Discovery│
│ 持久化    SQLite(devices/tasks/audit/profiles) + 系统凭证库(密钥)       │
└────────────────────────────────┬───────────────────────────────────────┘
                                 │  Frame(48B header + payload, CRC32C)
┌────────────────────────────────┴───────────────────────────────────────┐
│ Device Agent (C++11 / Linux)                                           │
│ Core     AgentCore · ProtocolCodec · Mux · SessionManager · AuthManager│
│          TaskManager · EventDispatcher · ResourceManager               │
│          CapabilityManager · AuditManager · RecoveryManager            │
│          TransactionStore                                              │
│ Modules  SystemMonitor · FileManager · TransferManager · EditorService │
│          NetworkManager · EthtoolManager · NetworkTxnManager           │
│          CommandExecutor · PtySessionManager · ProcessSupervisor       │
│          DebugManager · ExtensionManager                               │
│ Platform POSIX · procfs · sysfs · Netlink · ioctl · epoll · fork/exec  │
└────────────────────────────────────────────────────────────────────────┘
```

**依赖方向硬规则**（用 CMake target 强制，CI 检查）：

- `common/` 不依赖 Qt，不依赖 Agent 具体实现，只依赖 C++11 标准库 + 可选 OpenSSL。
- `agent/` 不包含任何 `host/` 头文件，不链接 Qt。
- `host/` 不包含任何 `agent/` 头文件，只经 `common/` 的协议定义通信。
- **GUI 层不直接持有 socket**；业务模块不直接依赖通信实现（经 `IDeviceLink` 接口）。

### 3.2 进程与连接拓扑

```
Host Studio (单进程, 多线程)
  └─ 每台在线设备一个 DeviceSession
        ├─ ControlLink   ── TLS ──┐
        ├─ DataLink(可选) ─ TLS ──┤
        └─ DiscoveryListener(UDP) │
                                  │
Device Agent (单主进程)            │
  ├─ net-loop (epoll, 1 线程) ◄───┘
  ├─ TaskScheduler (1)
  ├─ WorkerPool (有界, 2~4)
  ├─ BlockingIoPool (文件/Netlink, 1~2)
  ├─ Timer (1)
  ├─ Monitor / Audit / Recovery (各 1，可合并)
  └─ txn-guard (独立进程, §8.4)
```

### 3.3 关键设计决策表

| 决策 | 结论 | 依据 |
| --- | --- | --- |
| 会话并发 | **单活动会话 + 显式接管**（§5.3） | 一块板子一个人调；避免并发写冲突与事务归属歧义 |
| 双通道 | **是能力，不是架构**。默认双端口，不可达时回落单端口复用 | 企业网/AP 隔离常只放一个端口 |
| 优先级 | 不做帧级优先级，做 per-stream credit | C-06 |
| 任务取消 | 逐任务类型定义；副作用已提交则报 SUCCEEDED + `cancel_rejected`（§6.5） | 报 CANCELLED 会让用户以为文件没写 |
| 断线 PTY | **存活**（reattach token + 滚动回滚缓冲 + TTL） | 否则 Wi-Fi 抖一下 20 分钟编译没了 |
| 进程归属 | cgroup v2 > subreaper+pgid；pidfd 只解决身份，不解决归属（§9.7.2） | 程序 daemonize 后只能靠 cgroup/subreaper 界定 |
| 网络后端 | 单一活跃后端；多后端并存拒绝执行（C-08） | 双写会互相覆盖 |
| 确认窗口 | 默认 **90s**，范围 30~300s；迟到的确认可中止未落盘的回滚（§8.3） | 30s 小于重连预算，必然抖动 |
| 监控上报 | SUBSCRIBE + 二进制样本帧；JSON 只用于控制面（§9.4.4） | 16 核每秒全量 JSON 序列化吃掉可观 CPU |
| 消息类型 | `REQ / RESP / EVENT / CHUNK` 四类 + flags（§4.5） | 收敛重复语义 |

---

## §4 传输层与帧协议

### 4.1 ITransport 抽象（M1）

**所有传输都实现同一接口，上层（Mux / 协议层）不知道底下是 TCP、TLS 还是串口。**

```cpp
// common/transport.hpp  —— C++11
namespace studio {

enum class TransportResult : std::uint8_t { Ok, WouldBlock, Closed, Fatal };

class ITransport {
public:
    virtual ~ITransport() = default;

    // 返回本次写入的字节数。WouldBlock 表示内核发送缓冲已满，调用方必须等待可写。
    virtual TransportResult write(const std::uint8_t* data, std::size_t size,
                                  std::size_t& written) = 0;

    // 返回本次读到的字节数。WouldBlock 表示暂无数据。
    virtual TransportResult read(std::uint8_t* buffer, std::size_t capacity,
                                 std::size_t& got) = 0;

    virtual int nativeHandle() const = 0;   // epoll/Qt 注册用，串口同样返回 fd
    virtual bool isSecure() const = 0;
    virtual void close() = 0;
};

} // namespace studio
```

实现清单：

| 实现 | 说明 | 阶段 |
| --- | --- | --- |
| `TcpTransport` | 裸 TCP，未加密。**仅供 TLS 握手前的内部使用，不得直接挂 Mux** | P1 |
| `TlsTransport` | 包装 `TcpTransport` + OpenSSL `SSL*`，处理 `SSL_ERROR_WANT_READ/WRITE` | P1 |
| `SerialTransport` | 打开 `/dev/ttyUSB*` 等，帧定界靠 magic 重同步 | **P5 预留，接口先定** |
| `MemoryTransport` | 测试用，双端内存管道 | P1（测试必需） |

**硬性要求**：

- `TlsTransport` 必须把 OpenSSL 的 `WANT_READ` / `WANT_WRITE` 映射成 `WouldBlock`，**不得阻塞**。
- 控制通道连接建立后必须立即设置 `TCP_NODELAY`（否则 Nagle + delayed ACK 造成每键约 40ms 回显延迟）。
- 所有写 socket 必须用 `MSG_NOSIGNAL`，或进程启动时 `signal(SIGPIPE, SIG_IGN)`。二者选一，**必须做**。
- 串口同步策略：接收侧在 `WouldBlock` 时扫描缓冲区找 `magic` 重新对齐；magic 不匹配即丢弃 1 字节继续扫。

### 4.2 帧格式（M3）

**48 字节固定帧头，网络字节序。** 相对现有 `common/protocol.hpp` 的改动：`reserved` 字段改为 `crc32c`，magic 与 version 升级。

| 偏移 | 字段 | 类型 | 长度 | 说明 |
| --- | --- | --- | --- | --- |
| 0 | `magic` | u32 | 4 | `0x45525333`（"ERS3"） |
| 4 | `version` | u16 | 2 | `3` |
| 6 | `header_len` | u16 | 2 | 恒为 48；接收方必须校验 |
| 8 | `msg_type` | u16 | 2 | §4.5 |
| 10 | `module_id` | u16 | 2 | §4.6 |
| 12 | `flags` | u32 | 4 | §4.5 |
| 16 | `payload_len` | u32 | 4 | 载荷长度 |
| 20 | `session_id` | u64 | 8 | 会话标识，未认证时为 0 |
| 28 | `request_id` | u64 | 8 | 请求/响应关联 |
| 36 | `stream_id` | u32 | 4 | 流标识，0 表示控制面消息 |
| 40 | `sequence` | u32 | 4 | 流内序号，控制面为 0 |
| 44 | `crc32c` | u32 | 4 | 见下 |

**CRC32C 计算与校验**：

- 计算范围 = `header[0..44)` **加** `payload[0..payload_len)`，**不含** `crc32c` 字段本身。
- 发送：先填好其它字段，再算 CRC 写入偏移 44。
- 接收顺序（**严格按此顺序，任何一步失败即断连**）：
  1. 读满 48 字节 → 校验 `magic`（不符：断连，计 `protocol_error`）
  2. 校验 `version`（不符：断连，**不尝试兼容解析**）
  3. 校验 `header_len == 48`（不符：断连）
  4. 校验 `payload_len <= limit(module, msg_type)` —— **在分配任何内存之前**
  5. 读满 `payload_len` 字节
  6. 计算并比对 CRC32C（不符：断连，计 `checksum_error`）
  7. 校验 `msg_type` / `module_id` 合法（不符：回 `ERROR` 帧，不断连）
  8. 校验 `flags` 未知位（非零且非已定义位：回 `ERROR`，不断连）

**上限表**（`limit(module, msg_type)`）：

| 情形 | 上限 |
| --- | --- |
| 控制面 `REQ` / `RESP` / `EVENT` | 1 MB（`maxControl`） |
| `CHUNK` | 256 KB（`maxChunk`） |
| `PING` / `PONG` | 64 B |
| 其它 | 1 MB |

**Decoder 接口改为三态**（消除"数据不足"与"帧错误"混淆）：

```cpp
enum class DecodeStatus : std::uint8_t { Ok, NeedMore, BadFrame };

class Decoder {
public:
    // 视图：有效期为下一次 consume() 之前。避免 64KB 块被二次拷贝。
    DecodeStatus consume(const std::uint8_t* data, std::size_t size, std::size_t& consumed);
    const Header& header() const;
    const std::uint8_t* payload() const;
    std::size_t payloadSize() const;
    // 错误原因（BadFrame 时有效）：magic / version / header_len / length / checksum
    const char* errorReason() const;
};
```

**禁止事项**：Decoder 内部**不得**用 `std::vector` 累积整个载荷再交出所有权（现有实现如此，必须改）。内部只保留帧头 + 一个按需增长、有上限的载荷缓冲，且该缓冲在会话生命周期内**复用**（避免每块 malloc/free）。

### 4.3 带外发现（M8）

**解决的问题**：板子刚烧完、IP 未知或未配置时，Host 无法连接。

**协议**：UDP，端口 **19002**，仅在 `discovery.enabled=true` 时监听。

Host 主动探测（广播到配置的网段或 `255.255.255.255`）：

```json
{
  "studio_discover": 1,
  "nonce": "8f2a1c9e",
  "proto_min": 3,
  "proto_max": 3
}
```

Agent 单播应答：

```json
{
  "studio_announce": 1,
  "nonce": "8f2a1c9e",
  "device_id": "device-001",
  "hostname": "embedded-device",
  "proto": 3,
  "agent_version": "2.0.0",
  "control_port": 19000,
  "data_port": 19001,
  "addresses": [
    { "iface": "eth0", "family": "ipv4", "addr": "192.168.1.100" },
    { "iface": "eth0", "family": "ipv6", "addr": "fe80::1" }
  ],
  "capabilities": { "network_manager": true, "process_manager": true },
  "tls_fingerprint_sha256": "AB:CD:...",
  "uptime_s": 1234
}
```

**约束**：

- **只应答，不主动广播**（默认 `discovery.announce_interval_ms = 0`，即关闭被动通告）。减少暴露面。
- 每源 IP 限速 **1 次/秒**，超限静默丢弃。
- 应答**不得**包含任何凭据、文件路径、进程列表。
- `tls_fingerprint_sha256` 用于 Host 首次连接前的指纹预校验（配合 C-16），**必须在 Agent 侧从实际证书计算**，不是配置项。
- 广播应答总长 ≤ 1400 字节（避免 IP 分片）。
- 可选的 mDNS 服务类型 `_studio._tcp` 属于 P5 范围，接口预留但不实现。

### 4.4 单端口复用与双端口（M2）

**连接模式**：

| 模式 | 配置 | 行为 |
| --- | --- | --- |
| `dual`（默认） | `network.mode = "dual"` | 控制 19000 + 数据 19001，两条独立 TLS |
| `single` | `network.mode = "single"` | 只开 19000，全部 stream 复用 |

**Host 侧自动降级**（不得要求用户手动选）：

1. 连控制通道（超时 `connect_timeout_ms`，默认 5000）。
2. 认证通过后，尝试连数据通道，**超时 1500ms**。
3. 数据通道成功 → `linkMode = Dual`；失败或超时 → `linkMode = Single`，**继续正常工作**，并在 UI 状态栏标注"单通道模式"。
4. 运行中数据通道断开 → 该通道上的所有 stream 立即 **RESET**，并按 `stream.reopen_on_single` 决定是否在控制通道重建（默认 **重建**，仅限可续传流：文件传输按已确认 offset 续传；PTY 用 reattach token；日志流重新订阅）。

**流 ID 分配规则**（避免冲突，双方无需协商）：

- `stream_id = 0`：控制面消息（REQ/RESP/EVENT/PING），不占流。
- **Host 发起**的流用**奇数**：1, 3, 5, …
- **Agent 发起**的流用**偶数**：2, 4, 6, …
- 分配后回绕时跳过仍在使用的 ID；ID 用尽（≥ 2^31）时拒绝新建流并返回 `RESOURCE_LIMIT`。

### 4.5 消息类型与标志

**消息类型（`msg_type`，收敛为四类 + 心跳）**：

| 值 | 名称 | 用途 |
| --- | --- | --- |
| 1 | `REQ` | 请求 |
| 2 | `RESP` | 响应，与 `request_id` 关联 |
| 3 | `EVENT` | 异步事件推送（无 `request_id`，用 `request_id = 0`） |
| 4 | `CHUNK` | 流式数据块 |
| 5 | `PING` | 心跳/延迟探测 |
| 6 | `PONG` | 心跳应答 |
| 7 | `ERROR` | 协议级或通信级错误（非业务错误；业务错误走 `RESP` + `flags.FAILED`） |

**已删除**：`HEARTBEAT`（并入 `PING`）、`CANCEL`（并入 `TASK_MGR/CANCEL_TASK`）。

**标志位（`flags`）**：

| 位 | 名称 | 语义 |
| --- | --- | --- |
| 0x00000001 | `FLAG_FIN` | 该流/该请求的最后一个分片 |
| 0x00000002 | `FLAG_FAILED` | `RESP` 表示业务失败，载荷含 `code` + `error` |
| 0x00000008 | `FLAG_MORE` | 还有后续 `CHUNK` |
| 0x00000010 | `FLAG_NO_REPLY` | `REQ` 不需要 `RESP`（仅用于可安全丢弃的遥测类请求） |
| 0x80000000 | `FLAG_ACK_REQ` | 要求对端回 `RESP` 确认（流控/事务用） |

**已删除**：`FLAG_PRIORITY`（C-06）、`FLAG_COMPRESSED`（未定义算法）。接收方遇到**未定义位**：回 `ERROR` 帧（`code = 1006 UNKNOWN_FLAG`），不断连。

### 4.6 模块编号

| ID | 模块 | 说明 |
| --- | --- | --- |
| 0x0001 | `AUTH_HB` | 登录、票据、PING/PONG、能力交换 |
| 0x0002 | `SYS_MON` | 系统监控、订阅 |
| 0x0003 | `FILE_SVC` | 目录、属性、编辑、HEX |
| 0x0004 | `NET_CTRL` | 网卡、地址、路由、ethtool、诊断、事务 |
| 0x0005 | `CMD_EXEC` | 命令模板、Shell 执行 |
| 0x0006 | `PROC_MGR` | 进程托管、信号、日志 |
| 0x0007 | `DEBUG` | ELF、core dump、系统日志 |
| 0x0008 | `AUDIT` | 审计查询与导出 |
| 0x0009 | `DEVICE_EXT` | 设备扩展 |
| 0x000A | `TASK_MGR` | 任务管理 |
| 0x000B | `MUX` | 流管理（新增） |
| 0x000C | `XFER` | 文件传输流控制（新增，与 `FILE_SVC` 的元数据操作分离） |

### 4.7 载荷编码

**控制面**：JSON（`json-c` 解析，Agent 侧；Qt `QJsonDocument`，Host 侧）。

统一信封：

```json
{ "operation": "GET_SYSTEM_INFO", "params": { } }
```

成功响应：

```json
{ "status": "success", "data": { } }
```

失败响应（同时置 `flags.FLAG_FAILED`）：

```json
{ "status": "error", "code": 4002, "error": "network config failed", "detail": "..." }
```

**JSON 解析硬规则**：

- 未知字段**必须忽略**（前向兼容）。
- 未知 `operation` **返回** `1004 UNSUPPORTED`，**不得断连**。
- `params` 必须是对象；缺失时按空对象处理。
- 单次解析深度上限 16 层，防止恶意嵌套。

**数据面**：二进制。文件数据、HEX 数据、日志、PTY、监控样本**一律不得** Base64 塞进 JSON。

### 4.8 三条 ID 的分工（不变，但要写清）

| ID | 作用 | 生命周期 | 谁分配 |
| --- | --- | --- | --- |
| `request_id` | 请求/响应关联 | 单次请求 | 发起方，**单调递增，连接内唯一** |
| `task_id` | 异步任务身份 | 任务生命周期（跨重连） | Agent 分配，格式 `t-<epoch_ms>-<seq>` |
| `stream_id` | 数据流身份 | 流生命周期（跨重连可续） | 按 §4.4 奇偶规则 |

一个上传任务 = 1 个 `task_id` + 1 个 `stream_id` + N 个 `request_id`。

---

## §5 会话模型与认证

### 5.1 会话并发：单活动会话 + 显式接管

**决策**：同一 `device_id` 同一时刻**只允许一个活动会话**。第二个连接请求**接管**（takeover），旧会话被踢下线。

**为什么不是多会话**：多会话要求并发写冲突仲裁、事务归属仲裁、进程托管归属仲裁、审计身份区分——这是 4 个独立子系统的工作量，而真实使用方式是"一块板子一个人调"。

**接管流程**：

```
新连接 LOGIN(device_id, token)
        │
        ├─ 无活动会话 ──→ 直接建立，返回 session_id
        │
        └─ 存在活动会话
              │
              ├─ token 校验失败 ──→ 拒绝（1002），旧会话不受影响
              │
              └─ token 校验成功
                    │
                    v
              向旧会话推送 EVENT(SESSION_TAKEOVER, { new_peer: "..." })
                    │
                    v
              等待旧会话关闭，最多 2 秒
                    │
                    v
              强制关闭旧会话的所有链路（含数据通道）
                    │
                    v
              新会话建立，携带旧会话的"可继承资产清单"：
                - 存活的任务 ID 列表（任务归 Agent，不随会话消亡）
                - 存活的 PTY 会话 + reattach token
                - 未完成的事务 ID
                    │
                    v
              Host 侧 UI 提示"已接管来自 <peer> 的会话"
```

**关键语义**：

- **任务归属 Agent，不归属会话。** 会话被接管后，正在执行的任务**继续执行**，只是事件订阅者换成新会话。
- **PTY 默认存活**，新会话凭 reattach token 重新绑定（§9.6.3）。
- **审计记录**必须记录接管事件（谁接管了谁，来自哪个 IP）。

### 5.2 会话状态机

```
DISCONNECTED
     │ connect()
     v
CONNECTING ──失败──→ DISCONNECTED (记录原因)
     │ TCP 建立
     v
TLS_HANDSHAKE ──失败──→ DISCONNECTED (证书/指纹错误)
     │ 握手完成
     v
AUTHENTICATING ──失败──→ DISCONNECTED (1002)
     │ LOGIN 成功
     v
SESSION_INIT
     │ 数据通道绑定（可降级为单通道）
     v
CAPABILITY_EXCHANGE
     │ 收到 capabilities
     v
CONNECTED
     │
     ├── 心跳超时 / socket 错误 ──→ RECONNECTING
     │                                    │ 退避后重试
     │                                    v
     │                              RESUME_SESSION
     │                                    │ 成功
     │                                    v
     │                                CONNECTED
     │
     └── 被接管 / 用户断开 ──→ DISCONNECTED
```

**重连策略**（Host 侧，必须在 UI 可见）：

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `heartbeat_interval_ms` | 5000 | PING 间隔 |
| `heartbeat_timeout_ms` | 15000 | 连续 3 次无 PONG 判定失联 |
| `backoff_initial_ms` | 1000 | |
| `backoff_max_ms` | 30000 | |
| `backoff_jitter` | ±20% | 防止多设备同时重连打爆网络 |
| `max_attempts` | 0（无限） | 用户主动断开除外 |

**重连地址回退顺序**（重要，配合 §8）：

1. 当前配置的地址列表（用户填写的）。
2. **上次网络事务快照中的地址集合**（设备可能已回滚到旧 IP）。
3. UDP 广播发现（§4.3），按 `device_id` 匹配。
4. 全部失败 → 进入 `WAITING_USER`，UI 显示"设备失联，已尝试 N 个地址"，提供手动输入与重新扫描。

### 5.3 认证

**模式**（`authentication.mode`）：

| 模式 | 说明 | 建议用途 |
| --- | --- | --- |
| `token`（默认） | 共享密钥，`credential_file` 内 32+ 字节随机串 | 研发环境 |
| `psk` | 预共享密钥用于 TLS-PSK 或 HMAC 挑战 | 有合规要求时 |
| `none` | **仅当显式配置**，且必须同时满足 `bind_interface` 为回环 | 单机调试 |

**TLS**：

- 最低 TLS 1.2，优先 TLS 1.3（由 OpenSSL 版本决定，**不硬编码**）。
- 证书：自签即可，但**必须**是 X.509 且 CN/SAN 含设备标识。
- **Host 侧必须校验证书链 + 主机名/IP**（SAN 含 IP 时按 IP 校验）；提供"接受自签证书"的显式开关，默认关闭。
- **必须**实现证书 SPKI SHA-256 指纹绑定（C-16）：
  - 首次连接：计算指纹 → 若本地库无记录，UI 弹窗显示指纹，用户确认后落库（`devices.cert_fingerprint`）。
  - 后续连接：指纹不匹配 → **硬失败**，UI 显示"证书已变更（可能被替换或中间人）"，要求显式"重新信任"操作，并写审计。
  - 发现包（§4.3）里的 `tls_fingerprint_sha256` 可用于连接前预校验。

### 5.4 数据通道票据（C-05）

**票据格式**：32 字节 CSPRNG 随机值，十六进制传输。

**生命周期**：

1. 控制通道 `LOGIN` 成功响应中携带 `ticket`（首次）。
2. 数据通道连接后发 `AUTH_HB/BIND`，载荷 `{ "ticket": "<hex>" }`。
3. Agent 校验：票据存在 **且未使用** **且** 未过期（TTL 10s）**且** 来源 IP 与控制通道对端 IP 相同。
4. 校验通过 → 票据**立即失效**，绑定到该会话。
5. 票据可**按需重新签发**（`AUTH_HB/NEW_TICKET`），用于数据通道重连；旧票据签发新票据时立即作废。

**禁止**：仅凭 `session_id` 加入数据通道。

### 5.5 认证失败限速与锁定（C-18）

| 项 | 默认值 | 行为 |
| --- | --- | --- |
| 失败计数窗口 | 60s | 滑动窗口 |
| 单 IP 阈值 | 5 次 | 超出后该 IP 拒绝连接 **300s** |
| 全局阈值 | 50 次/分钟 | 超出后**所有**新连接拒绝 60s，并写审计告警 |
| 锁定期间响应 | 立即 `ERROR` 帧后关闭 | **不得**透露"token 错"还是"被锁定" |

失败计数在 Agent 内存 + 落盘（`state/auth_failures.json`），重启不清零。

### 5.6 断线后的行为纪律

**Host 不得默认重放未完成操作。**

| 操作类型 | 重连后行为 |
| --- | --- |
| 只读查询（`GET_*`、`LIST_*`） | 可以重发 |
| 文件传输 | 按 `stream` 已确认 offset 续传；若 Agent 已清理临时文件，则从头开始并提示 |
| 命令执行 / PTY | **不重发**；查询任务状态，标记 `UNKNOWN` 直到可判定 |
| 网络配置 / 文件删除 / 进程启停 | **绝对不重发**；先 `QUERY_TASK`，再用 `idempotency_key` 判断 |
| 网络事务 | 见 §8.3 恢复流程 |

实现上：Host 的 `ReconnectPolicy` 对每个未完成请求按 `retry_safe` 标记分流，**默认 `retry_safe = false`**。

---

## §6 任务模型

### 6.1 TaskInfo（M5）

```cpp
// common/task.hpp —— C++11，双端共用
enum class TaskStatus : std::uint8_t {
    Created = 0, Queued, Running, Succeeded, Failed,
    CancelRequested, Cancelled, Unknown
};

struct TaskInfo {
    std::string     taskId;              // "t-<epoch_ms>-<seq>"
    std::string     idempotencyKey;      // Host 生成并落盘；空表示不幂等
    std::uint64_t   requestId;           // 创建该任务的请求
    std::uint16_t   module;
    std::string     operation;
    TaskStatus      status;
    std::uint32_t   rev;                 // 单调递增，每状态变更 +1
    std::uint64_t   createTimeMs;
    std::uint64_t   startTimeMs;
    std::uint64_t   finishTimeMs;
    std::uint16_t   progress;            // 0..1000；0xFFFF = 进度未知
    std::uint16_t   errorCode;           // §12
    std::string     errorMessage;
    bool            cancelable;
    std::uint64_t   ownerSession;        // 创建者会话，仅审计用
    std::uint64_t   deadlineMs;          // 0 = 无期限
    std::uint32_t   streamId;            // 关联流，0 = 无
};
```

**硬规则**：

- `rev` **由 Agent 独占递增**，Host 只读。Host 侧 `TaskStore` 收到任何更新时：`if (incoming.rev <= stored.rev) drop;`（C-11）。
- `progress` 量纲固定为 **0..1000**，`0xFFFF` 表示不确定进度。**禁止**用 0..100 之外的量纲。
- `status` 用枚举，**禁止**用 `int`。

### 6.2 状态机

```
Created ──→ Queued ──→ Running ──┬──→ Succeeded
                                 ├──→ Failed
                                 └──→ CancelRequested ──┬──→ Cancelled
                                                        └──→ Succeeded / Failed
                                                             （副作用已提交，见 §6.5）

任何状态 ──（Agent 崩溃/断线）──→ Unknown ──（重连后判定）──→ 真实状态
```

**`Unknown` 的解析规则**：

- Agent 启动时扫描 `state/tasks/`，所有 `Queued/Running/CancelRequested` 任务置为 `Unknown` 并 `rev++`。
- `Unknown` 任务按模块的 `probe()` 判定真实状态（见 §6.6）。
- `Unknown` 任务保留 **7 天**，之后归档删除（审计保留记录）。

### 6.3 幂等键（必须落盘在发送前）

**关键时序**：Host 在**首次发送前**生成 `idempotency_key` 并写入 SQLite `task_history`，**不是**内存里的临时值。否则 Host 崩溃重启后无法重放同一 key，幂等失效。

```cpp
// Host 侧伪代码
const QString key = QUuid::createUuid().toString(QUuid::WithoutBraces);
db.insertPendingTask(key, module, operation, paramsJson);   // 落盘 + commit
sendRequest(module, operation, params, key);                // 再发
```

**Agent 侧行为**：

| 情形 | 响应 |
| --- | --- |
| key 未见过 | 正常创建任务 |
| key 存在，任务仍 `Running/Queued` | **返回同一个 `taskId`（挂接）**，**不**拒绝、**不**重复执行 |
| key 存在，任务已终结 | 返回该任务的最终状态（重放响应） |
| key 存在但参数不同 | 返回 `1007 IDEMPOTENCY_CONFLICT` |

保留期：`task.idempotency_retention_ms`，默认 **24 小时**。

**边界纪律**：只有具备明确业务语义的修改类操作才带 `idempotency_key`。**Shell 命令、PTY 输入永远不带** —— 不能因为有 key 就把任意命令视为幂等。

### 6.4 任务类型与资源约束

| 类型 | 示例 | 并发上限来源 | 可取消 |
| --- | --- | --- | --- |
| 查询 | CPU/内存/网卡状态 | 无独立上限，走通用池 | 是（立即） |
| 修改 | IP/路由/DNS | 全局事务锁（§8.6） | 见 §6.5 |
| 文件 | 上传/下载/编辑 | `max_file_transfers`（默认 2） | 是 |
| 命令 | ping/grep/ethtool | 通用池 | 是（SIGTERM） |
| 终端 | bash/sh | `max_pty_sessions`（默认 4） | 是（结束 PTY） |
| 进程 | start/stop/kill | 无（受管程序数） | 见 §6.5 |
| 长任务 | 日志流/监控订阅 | `max_streams_per_session`（默认 8） | 是 |

### 6.5 取消语义（逐类型写死，**不得留空**）

| 任务类型 | 取消请求后的行为 | 竞态裁决 |
| --- | --- | --- |
| 只读查询 | 立即 `Cancelled` | 无副作用，无竞态 |
| 文件上传 | 停止接收，删除临时文件，`Cancelled` | 若已到 `ATOMIC_RENAME` 阶段：**拒绝取消**，`code = 7002`，继续完成 |
| 文件下载 | 关闭流，`Cancelled` | 无副作用 |
| 命令执行 | `kill(-pgid, SIGTERM)`，等 3s，再 `SIGKILL` | 若已退出：`Succeeded` + `cancel_rejected = "already exited"` |
| PTY | 关闭 PTY，回收子进程 | — |
| 进程启动 | 若仍在 `STARTING`：终止并 `Cancelled` | 若已 `RUNNING`：`Failed` + `cancel_rejected`，提示用户用 Stop |
| 进程停止 | **不可取消**（`cancelable = false`） | 返回 `7002` |
| 网络事务 | **不可直接取消**，转入事务管理器判定 | 见 §8 |
| 受管程序重启等待 | `Cancelled`（取消重启意图） | 无副作用 |

**统一裁决原则**：**副作用已提交 → 报 `Succeeded` + `cancel_rejected` 原因；副作用未提交 → 报 `Cancelled`。** 绝不把"已完成"报成"已取消"。

### 6.6 任务协议接口（`TASK_MGR`）

| operation | params | data |
| --- | --- | --- |
| `CREATE_TASK` | `module, operation, params, idempotency_key?, deadline_ms?` | `task_id, rev, status` |
| `QUERY_TASK` | `task_id` | 完整 `TaskInfo` |
| `LIST_TASKS` | `status[]?, module?, since_rev?, limit?` | `TaskInfo[]` |
| `CANCEL_TASK` | `task_id` | `status, cancel_rejected?` |
| `CLEAR_TASK_HISTORY` | `before_ms` | `removed_count` |

**事件**（`EVENT`，`module = TASK_MGR`）：

- `TASK_UPDATED`：载荷为完整 `TaskInfo` JSON（**必须带 `rev`**）。
- 节流：同一任务 **≤ 10 次/秒** 的状态推送；进度更新合并发送（保留最新 `rev`）。

### 6.7 断线恢复时序（必须实现，且必须被测试）

```
Host 重连成功
   │
   ├─ 发 RESUME_SESSION { last_seen_rev, known_task_ids[] }
   │
   ├─ Agent 回 RESP { tasks: [TaskInfo...],  missing_ids: [...] }
   │        （只回 rev > last_seen_rev 的，加上 missing_ids 的当前状态）
   │
   ├─ Host TaskStore 逐条按 rev 合并（C-11）
   │
   ├─ 对 status == Unknown 的任务，Host 显示"状态未知，正在确认…"
   │
   └─ Agent 异步 probe 后推送 TASK_UPDATED
```

---

## §7 流与流控

### 7.1 流类型

| 类型 | 方向 | 用于 |
| --- | --- | --- |
| `FILE_UPLOAD` | Host → Agent | 文件上传 |
| `FILE_DOWNLOAD` | Agent → Host | 文件下载 |
| `LOG_STREAM` | Agent → Host | 进程日志、dmesg、journal |
| `PTY` | 双向 | 交互终端 |
| `MONITOR` | Agent → Host | 监控样本订阅 |
| `TASK_OUTPUT` | Agent → Host | 命令实时输出 |

### 7.2 流控制消息（`MUX` 模块）

| operation | params | 说明 |
| --- | --- | --- |
| `OPEN_STREAM` | `kind, params, window_bytes?` | 返回 `stream_id` |
| `CLOSE_STREAM` | `stream_id, reason` | 正常关闭 |
| `RESET_STREAM` | `stream_id, code` | 异常中止，丢弃未确认数据 |
| `WINDOW_UPDATE` | `stream_id, credit_bytes, sequence` | 接收方授予发送方额度 |
| `ACK` | `stream_id, cumulative_seq, nack_bitmap` | 累积确认 + 选择性否定确认 |
| `LIST_STREAMS` | — | 当前活跃流（重连恢复用） |

### 7.3 窗口化流水线（**必须实现，不得 stop-and-wait**）

**问题**：每块一个 ACK 的停等模型，在 64KB 块 + 1ms RTT 下理论 64MB/s，实测含 TLS、JSON 头、进度上报会掉到 2~5MB/s。

**设计**：

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `chunk_size` | 64 KB | |
| `max_chunk_size` | 256 KB | 协商上限 |
| `stream_window_bytes` | 1 MB | 单流在途未确认字节上限 |
| `ack_interval_chunks` | 8 | 每 8 块或 100ms 发一次 ACK（先到者） |
| `nack_bitmap_bits` | 256 | 覆盖最近 256 个序号 |
| `conn_send_queue_bytes` | **1 MB** | 单连接待发送上限（原方案 4MB 太大） |
| `max_file_transfers` | 2 | 并发流数 |

**发送侧**：维护 `in_flight_bytes`，只有 `in_flight + chunk <= window` 才发送；否则等待 `WINDOW_UPDATE` 或 `ACK`。

**接收侧**：每 `ack_interval_chunks` 块或 100ms（先到者）回 `ACK{cumulative_seq, nack_bitmap}`，并回 `WINDOW_UPDATE{credit}` 补充额度。

**重传**：按 `nack_bitmap` 重传缺失块；接收侧 `cumulative_seq` 之后有空洞时**必须**缓冲（上限 = `stream_window_bytes`），不得直接丢弃。

**为什么必须有 credit 而不是只靠 TCP 背压**：两条并发流里快的那条会吃满发送队列，把双通道想解决的队头阻塞原样搬回来。

#### 文件传输的协商与编码

Agent 在能力响应中给出 `mux_window_bytes`。Host 在文件请求中带 `window_bytes` 启用窗口，取值从 64 KiB 到双方支持的上限，最多 1 MiB。未带该字段时兼容原有传输协议。序号从零开始，断点续传时重新计数。

文件接收方通过 `Event/Mux` 返回 ACK，将同序号的 WINDOW_UPDATE 放入 `window_update`。帧头沿用传输的会话、请求和流 ID。`cumulative_seq` 与头部序号均表示下一个未连续收到的块。`nack_bitmap` 是 32 字节的十六进制编码，从首字节最低位起表示该序号及后续缺块。每个块最多重传三次。`credit_bytes` 等于本次连续确认范围的字节数，重复确认不会增加额度。旧式上传和新式传输均保留完整文件的 SHA-256 作为最终提交条件。

### 7.4 内存预算（必须按此校验，C-12）

| 项 | 上限 | 触顶行为 |
| --- | --- | --- |
| 单连接发送队列 | 1 MB | 暂停从任务池取新数据（背压），**不丢弃** |
| 单连接接收缓冲 | 1 MB | 停止读 socket（内核缓冲自然背压） |
| 单流接收重排缓冲 | 1 MB | 回 `RESET_STREAM` |
| 单 PTY 输出缓冲 | 256 KB | **摘除 epoll 读事件**，让子进程自然阻塞（C-19） |
| 单命令输出总量 | 1 MB | 截断 + 置 `FLAG_FIN` + 附 `truncated: true` |
| 单任务输出缓冲 | 1 MB | 同上 |
| 日志环形缓冲 | 512 KB/文件 | 滚动 |
| 监控历史（Host） | 环形缓冲 3600 点/指标 | 覆盖最旧 |

**64MB 内存板子的默认预算核对**：1MB(控制发送) + 1MB(数据发送) + 2×1MB(传输窗口) + 4×256KB(PTY) ≈ **6MB**，加 TLS 缓冲与运行时约 10MB，落在 §16.2 的 20~30MB 目标内。**若实现后超出，先砍 `max_file_transfers` 与 PTY 数，不得提高缓冲。**

---

## §8 网络事务与回滚

**这是全项目风险最高的模块。** 目标：改网络不会把板子改失联；即使失联，也能自动恢复。

### 8.1 后端探测（C-08）

**启动时与每次事务前**探测，结果缓存 30s：

| 优先级 | 后端 | 探测方法 |
| --- | --- | --- |
| 1 | NetworkManager | `/run/NetworkManager/NetworkManager.pid` 存在 且 `nmcli -t -f RUNNING general` 返回 `running` |
| 2 | systemd-networkd | `/run/systemd/netif/links/` 非空 且 `networkctl --no-pager list` 有 managed 接口 |
| 3 | ifupdown | `/etc/network/interfaces` 存在 且 `/sbin/ifup` 可执行 且 无 NM/networkd |
| 4 | ConnMan | `/run/connman/` 存在 |
| 5 | 厂商脚本 | 配置项 `network.vendor_backend_script` 指定 |
| 6 | 裸 Netlink | 以上皆无 |

**硬规则**：

- 探测到**多个**后端同时活跃（例如 NM 与 networkd 都有 managed 接口）→ **拒绝执行任何修改**，返回 `4005 NETWORK_BACKEND_CONFLICT`，并在 UI 显示冲突详情。**不要猜。**
- 有 manager 时**禁止**裸 Netlink 写。裸 Netlink 只允许在优先级 6 时使用。
- 后端选择结果必须写入事务日志，回滚时使用**同一个后端**。

### 8.2 快照内容（必须完整，缺项会导致回滚不彻底）

| 类别 | 内容 | 来源（按后端） |
| --- | --- | --- |
| 接口状态 | `operstate`、`flags`、`mtu`、`mac` | sysfs + Netlink |
| IPv4 | 地址/前缀/scope/peer/broadcast | Netlink `RTM_GETADDR` |
| IPv6 | 同上 + `valid_lft`/`preferred_lft` | Netlink |
| 默认路由 | 全部 family 的默认路由 | Netlink `RTM_GETROUTE` |
| 静态路由 | 受影响接口相关表 | Netlink（`ip route show table all` 等价） |
| 策略规则 | `ip rule` 全表 | Netlink `RTM_GETRULE` |
| DNS | `/etc/resolv.conf` 原文 + `resolvconf`/`systemd-resolved` 状态 | 文件 + 命令 |
| 邻居表 | 受影响接口的 ARP/ND 项 | Netlink `RTM_GETNEIGH` |
| sysctl | `rp_filter`、`accept_ra`、`forwarding`、`arp_ignore`（受影响接口） | `/proc/sys/net/...` |
| 防火墙 | 引用受影响接口的 iptables/nftables 规则 | `iptables-save` / `nft list ruleset` |
| VLAN/Bridge/Bond | 归属关系与成员 | sysfs `/sys/class/net/*/{bridge,vlan,bonding}` |
| **后端原生配置** | **必须包含**，见下 | 见下 |

**后端原生快照（关键）**：

| 后端 | 快照内容 |
| --- | --- |
| NetworkManager | `nmcli connection show <name>` 全量 + `/etc/NetworkManager/system-connections/*.nmconnection` 原文 |
| systemd-networkd | 对应 `.network` / `.netdev` 文件原文 |
| ifupdown | `/etc/network/interfaces` 中相关 stanza 原文 |
| ConnMan | `/var/lib/connman/*/settings` 原文 |

**只快照 `ip addr` 输出是不够的**——回滚后 manager 会用原生配置覆盖回去，等于没回滚。

### 8.3 状态机与触发器

```
IDLE
  │
  v
PREPARE ──（后端冲突/快照失败）──→ ABORTED
  │
  v
SAVE_SNAPSHOT ──→ 写 intent + fsync（C-09）
  │
  v
ARM_ROLLBACK ──→ 启动独立守护，注册触发条件
  │
  v
APPLY_CONFIG
  │
  v
VERIFY_CONFIG ──（回读失败）──→ ROLLBACK
  │ 成功
  v
AWAIT_CONFIRM ──┬── 收到 CONFIRM（且 ROLLBACK 未落盘）──→ COMMITTED
                ├── 链路事实触发器命中 ──→ ROLLBACK
                ├── 超时（默认 90s） ──→ ROLLBACK
                └── ERROR ──→ ROLLBACK
```

**确认窗口（重要修正）**：

- 默认 **90 秒**，可配范围 **30~300 秒**。
- 依据：Host 重连预算是 心跳超时 15s + 退避最大 30s + DHCP 重新租约 10s+ + 用户手动操作余量。**30s 窗口会导致大量合法重连被误判为失联，形成 APPLY→ROLLBACK→再 APPLY 的抖动循环。**
- **迟到的确认可以中止回滚**：若 `CONFIRM` 在 `ROLLBACK` 的撤销动作落盘前到达，事务**转为 COMMITTED** 并取消回滚。实现方式：ROLLBACK 分两阶段——先写 `rollback_intent`（此时仍可撤销），执行撤销，再写 `rollback_done`。`CONFIRM` 到达时若只见 `rollback_intent` 则撤销并转 COMMITTED。

**链路事实触发器（不等超时）**——任一命中立即 ROLLBACK：

| 触发器 | 检测方式 | 检查间隔 |
| --- | --- | --- |
| 目标接口 carrier 丢失 | `/sys/class/net/<if>/carrier` 读为 0 或读失败 | 500ms |
| 默认路由消失 | Netlink `RTM_GETROUTE` 无默认路由 | 1s |
| Host 邻居项消失/失败 | `RTM_GETNEIGH` 中 Host 对端为 `FAILED`/不存在 | 1s |
| 会话 socket 被复位 | `EPOLLERR`/`EPOLLHUP` 或 `SO_ERROR` 非零 | 事件驱动 |

**为什么需要**：只有超时触发器意味着改坏网络后设备要**白白失联 90 秒**。直连触发把失联时间压到秒级，同时避免"Host 卡死但网络其实是好的"被误回滚。

### 8.4 独立守护进程（C-09 的载体）

**Agent 主进程被杀后，回滚仍必须执行。** 因此守护必须是**独立进程**。

| 项 | 设计 |
| --- | --- |
| 形态 | Agent 用 `fork()` + `setsid()` 启动 `txn-guard` 子进程，**不是线程** |
| 通信 | 单向管道（Agent → guard）传递事务开始/撤销/完成信号；guard 不依赖 Agent 存活 |
| 心跳 | guard 每 1s 检查 `/proc/<agent_pid>` 是否存在；Agent 消失则按 `rollback_on_agent_death`（默认 **true**）执行回滚 |
| 权限 | 与 Agent 同权限（root） |
| 单实例 | `/run/device-agent/txn-guard.pid` + `flock` |
| systemd 可选 | 有 systemd 时可用 `device-agent-txn-guard.service` 替代 fork，行为一致 |
| 崩溃自恢复 | guard 自身崩溃时，下次 Agent 启动扫描 `state/transactions/` 中未完成事务并接管 |

### 8.5 事务日志格式（WAL）

目录 `/var/lib/device-agent/transactions/network/<txn_id>/`：

| 文件 | 内容 | 写入时机 |
| --- | --- | --- |
| `intent.json` | txn_id、操作摘要、目标接口、后端、创建时间、窗口时长 | **执行前** + `fsync` |
| `snapshot.json` | §8.2 全量快照 | 执行前 + `fsync` |
| `applied.json` | 实际执行的动作列表 + 执行后回读状态 | 执行后 + `fsync` |
| `rollback_intent.json` | 回滚开始标记 | 回滚前 + `fsync` |
| `rollback_done.json` | 回滚完成 + 回滚后回读状态 | 回滚后 + `fsync` |
| `committed.json` | 确认标记 | 确认后 + `fsync` |

**每个文件写入后必须 `fsync` 文件本身，目录变更后 `fsync` 目录。**

**断电恢复判定表**（Agent 或 guard 启动时按此判定）：

| 存在的最后文件 | 判定 | 动作 |
| --- | --- | --- |
| `intent.json` | 可能已改也可能没改 | **执行回滚**（安全优先） |
| `snapshot.json` | 未执行 | 清理 |
| `applied.json` | 已改，未确认 | **执行回滚** |
| `rollback_intent.json` | 回滚中断 | **重新回滚**（幂等） |
| `rollback_done.json` | 已回滚 | 校验状态，清理 |
| `committed.json` | 已确认 | 清理 |

**回滚必须幂等**：重复回滚同一快照结果一致。

### 8.6 并发与租约

- **全局事务锁**：同一时刻只允许一个网络事务。第二个请求立即返回 `7004 NETWORK_TXN_BUSY`，**不排队**。
- 锁文件 `state/transactions/network.lock`（`flock`），由 guard 持有。
- 事务期间，所有网络修改类请求（`NET_CTRL` 的写操作）**一律拒绝** `7004`，直到事务终结。

### 8.7 回滚执行纪律

1. 用**同一后端**回滚（NM 事务用 `nmcli` 回滚，不用裸 Netlink）。
2. 按**逆序**撤销：先恢复原生配置 → 再恢复运行时状态（地址/路由/sysctl/防火墙）→ 最后恢复接口 UP/DOWN。
3. 回滚后**必须回读**并写入 `rollback_done.json`；回读不一致时置 `NETWORK_ROLLBACK_FAILED (4003)` 并写审计告警。
4. 回滚失败**不得重试超过 3 次**，之后保持 `FAILED` 状态，等待人工介入，并在发现包中标记 `needs_attention: true`。

---

## §9 Device Agent 模块规格

### 9.1 线程模型与资源上限（C-20）

**目标：空闲线程数 ≤ 4。**

| 线程 | 数量 | 职责 | 阻塞性 |
| --- | --- | --- | --- |
| `net-loop` | 1 | epoll 驱动所有 socket、PTY master、timerfd、signalfd；协议编解码、路由分发 | **绝不阻塞** |
| `scheduler` | 1 | 任务状态机推进、超时判定、事件出队 | 不阻塞 |
| `worker-pool` | 2~4（`max_workers`） | CPU 型与短阻塞任务：命令执行、监控采集、Netlink 查询 | 允许短阻塞（≤ 100ms） |
| `blocking-io` | 1~2 | 真正会长时间阻塞的：大文件 read/write、fork/exec 等待、外部命令 | 允许长阻塞 |

**取消 5 个独立 worker pool 的原设计**（System/File/Network/Command/Process 各一个）——那是 5 套锁、5 组线程，在单核 A7 上是净负担。改为"通用池 + 阻塞池"，并发上限用**信号量**表达而不是线程数：

| 信号量 | 默认 | 用途 |
| --- | --- | --- |
| `max_workers` | 4 | 通用池并发任务数 |
| `max_file_transfers` | 2 | 并发文件传输 |
| `max_pty_sessions` | 4 | 并发 PTY |
| `max_streams_per_session` | 8 | 每会话活跃流 |
| `max_connections` | 4 | 同时 TCP 连接（含未认证） |
| `max_tasks` | 64 | 活跃任务数上限 |
| `max_task_output` | 1 MB | 单任务输出 |
| `max_staging_bytes` | 512 MB | 文件暂存总量（`state/transfers/`） |

超限行为：返回 `7003 RESOURCE_LIMIT`，**不排队、不静默丢弃**。

**`ResourceManager` 必须提供运行时快照**（`GET_RESOURCE_STATS`），Host 显示在状态栏。

### 9.2 AgentCore 与生命周期

**启动顺序（严格）**：

1. 解析命令行（`start/stop/status/version/config-check`）。
2. `config-check`：校验配置合法性；**失败即退出码 2**，打印具体错误。
3. 建立 `/var/lib/device-agent/` 目录树（§11.2），检查写权限。
4. **`prctl(PR_SET_CHILD_SUBREAPER, 1)`**（C-10）——必须在 fork 任何子进程之前。
5. `signal(SIGPIPE, SIG_IGN)`；安装 `SIGTERM/SIGINT` → `signalfd`；`SIGHUP` → 重载配置。
6. 初始化日志（先写 `stderr`，配置就绪后切文件）。
7. `RecoveryManager` 扫描 `state/`，恢复未完成任务/事务/受管程序（§9.13）。
8. `CapabilityManager` 探测能力（C-14，§9.2.1）。
9. 绑定监听端口（按 `bind_interface` 或 `bind_address`，C-17）。
10. 启动 `txn-guard` 若存在未完成事务或 `enable_auto_rollback`。
11. 启动 `discovery` 监听（若启用）。
12. 进入 `net-loop`。

**关闭顺序（逆序）**：停止接受新连接 → 通知会话 `SERVER_SHUTDOWN` → 让可取消任务进入 `CancelRequested`（等 5s）→ 落盘任务/事务状态 → 关闭 txn-guard 管道（**guard 不退出**，它自行判定）→ 关闭 socket → 退出。

**`config-check` 必须校验的项**（缺一即失败）：

- `bind_interface` 或 `bind_address` 至少一个（C-17）。
- `bind_address` 不得是 `0.0.0.0` / `::`（除非显式 `allow_any_bind = true` **且** 日志告警 **且** UI 显示红标）。
- 证书与私钥文件存在、可读、匹配（`X509_check_private_key`）。
- `credential_file` 存在且长度 ≥ 32 字节。
- 端口范围 1~65535，且 control ≠ data。
- 状态目录与日志目录可写。
- 所有数值项在合法范围。

#### 9.2.1 CapabilityManager 探测表（C-14）

**禁止用 `uname` 版本号推断。** 逐项实际探测：

| 能力 | 探测方法 | 结果字段 |
| --- | --- | --- |
| `epoll` | `epoll_create1(0)` 返回 ≥0 | `epoll: {available, reason}` |
| `pidfd` | `syscall(SYS_pidfd_open, getpid(), 0)` 成功 | `pidfd` |
| `cgroup_v2` | `/sys/fs/cgroup/cgroup.controllers` 存在且可读 | `cgroup_v2` |
| `openat2` | `syscall(SYS_openat2, ...)` 不返回 `ENOSYS` | `openat2` |
| `mem_available` | `/proc/meminfo` 含 `MemAvailable` | `mem_available` |
| `netlink_route` | `socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE)` + 一次 `RTM_GETLINK` dump | `netlink_route` |
| `ethtool_netlink` | `NETLINK_GENERIC` 解析 `ethtool` family 成功 | `ethtool_netlink` |
| `ethtool_ioctl` | `SIOCETHTOOL` + `ETHTOOL_GDRVINFO` 成功 | `ethtool_ioctl` |
| `ethtool_cmd` | `which ethtool` 且可执行 | `ethtool_cmd` |
| `systemd` | `/run/systemd/system/` 存在 且 `systemctl --version` 成功 | `systemd` |
| `thermal` | `/sys/class/thermal/thermal_zone*/temp` 至少一个可读 | `thermal` |
| `proc_stat` `proc_net` `sysfs_net` | 对应路径可读 | 各项 |
| `readelf` `file` `objdump` | `which` + `--version` 成功 | 各 `*_cmd` |
| `core_pattern_pipe` | 读 `/proc/sys/kernel/core_pattern` 首字符为 `|` | `core_pipe` |
| `tcpdump` `ss` `ping` `tracepath` | `which` + 可执行 | 各 `*_cmd` |

**能力文件格式**（不只是布尔，含失败原因）：

```json
{
  "agent_version": "2.0.0",
  "protocol_version": 3,
  "device_id": "device-001",
  "probed_at_ms": 1700000000000,
  "capabilities": {
    "epoll":        { "available": true },
    "pidfd":        { "available": false, "reason": "ENOSYS" },
    "cgroup_v2":    { "available": true,  "version": 2 },
    "mem_available":{ "available": false, "reason": "kernel < 3.14" },
    "ethtool":      { "available": true,  "modes": ["netlink","ioctl"] },
    "systemd":      { "available": false, "reason": "no /run/systemd/system" },
    "thermal":      { "available": true,  "zones": 2 },
    "elf_tools":    { "available": true,  "readelf": "/usr/bin/readelf", "file": null }
  }
}
```

Host **必须**按此动态启用/禁用 UI 功能，并对不可用项显示 `reason`。

### 9.3 FileManager（`FILE_SVC`）

#### 9.3.1 浏览（必须懒加载，**禁止递归整树**）

**问题**：对 `/` 做递归会撞进 `/proc`、`/sys` 的无限深度（`/proc/self/root/proc/self/root/...`）。

| operation | params | 说明 |
| --- | --- | --- |
| `LIST_DIR` | `path, offset, limit(≤1000), sort, show_hidden` | **单层**分页列举 |
| `STAT` | `paths[]（≤ 100）` | 批量属性 |
| `READLINK` | `path` | 符号链接目标 |
| `MKDIR` `CREATE_FILE` `REMOVE` `RENAME` `COPY` `MOVE` | 各自参数 | 见 9.3.3 |
| `CHMOD` `CHOWN` `UTIME` | 各自参数 | |
| `SEARCH_NAME` | `root, pattern, max_depth(≤8), limit(≤500)` | 名称匹配，**有深度与数量上限** |

**必须识别的文件类型**（`dirent.d_type` + `lstat`）：普通、目录、符号链接、块设备、字符设备、FIFO、Socket。

**虚拟文件系统特殊处理**：

| 路径 | 处理 |
| --- | --- |
| `/proc`、`/sys` | 只读标记；禁止"递归搜索"；`stat` 返回 `st_size = 0` 时不显示大小而是"虚拟" |
| `/dev` | 显示主/次设备号（`st_rdev`）；禁止文本编辑器打开字符设备 |
| `/sys` 下 `.` 开头文件 | 正常列出但 UI 标注"内核接口" |

**路径安全（必须实现）**：

- 所有路径经 `realpath` 规范化后**必须**落在 `file_service.root_whitelist` 内（默认 `["/"]`，即全盘；可配置收紧）。
- 禁止 `..` 逃逸：规范化后再校验前缀，**不**用字符串 `startsWith`（`/data2` 会误匹配 `/data`），必须按路径分量比较。
- 打开文件用 `O_NOFOLLOW`（或 `openat2` + `RESOLVE_NO_SYMLINKS`，能力可用时），防止 TOCTOU 符号链接攻击。
- 拒绝操作 `/proc/sysrq-trigger`、`/proc/kcore` 等危险节点（黑名单可配）。

#### 9.3.2 原子写（C-07，**这是最高频真 bug 的地方**）

**保存流程（顺序不可变）**：

```
1. 打开目标 O_RDONLY | O_NOFOLLOW → 失败则按符号链接策略处理（见下）
2. fstat → 记录 mode / uid / gid / size / mtime / st_nlink
3. 记录 xattr（listxattr + getxattr 逐个）
4. 校验空间：statvfs，要求 free >= new_size + 保留余量(默认 8MB)
   并对临时文件 fallocate(new_size) 预占（失败降级为不预占并警告）
5. 在同目录创建临时文件 .<name>.tmp.<pid>.<rand>，O_CREAT|O_EXCL|O_WRONLY，0600
6. 写入数据
7. fchmod(temp, 原 mode)
8. fchown(temp, 原 uid, 原 gid)      ← 失败不致命（非 root 时），但必须记录
9. 恢复 xattr（逐个 setxattr，失败记录不中断）
10. fsync(temp)
11. rename(temp, target)
12. fsync(dirfd(父目录))            ← 必须，否则断电后 rename 可能丢失
13. 若 st_nlink > 1 → 返回警告 "该文件有 N 个硬链接，其他链接仍指向旧内容"
```

**符号链接策略**（必须显式，不得默认）：

| `file_service.symlink_policy` | 行为 |
| --- | --- |
| `follow`（默认） | `realpath` 解析到真实目标，对目标做原子写；返回实际写入路径 |
| `replace` | 替换链接本身为普通文件（**危险**，需 UI 二次确认） |
| `reject` | 返回 `3006 SYMLINK_REJECTED` |

**必须检测并拒绝的情况**：

- 目标是目录 → `3002`
- 目标是块/字符设备/FIFO/Socket（普通编辑器路径）→ `3002`，引导用户走 §9.3.4 或 §9.5
- `st_nlink > 1` → 允许但返回警告
- 空间不足 → `3005 FILE_STORAGE_FULL`（**在写入前**判定，不要写到 99% 才 ENOSPC）

#### 9.3.3 文件操作细节

| 操作 | 硬要求 |
| --- | --- |
| `REMOVE` | 目录必须为空才删（`rmdir`）；提供 `recursive: true` 时要求 `confirm_token`（见下） |
| `RENAME` `MOVE` | 同 `fs` 用 `rename`；跨 `fs` 用 copy+fsync+unlink，中途失败保留源文件 |
| `COPY` | 保留元数据（同 9.3.2 的 2~9 步）；大文件走 §7 的流式通道 |
| `CHMOD` `CHOWN` | 必须先 `stat` 校验存在；`chown` 需 root，失败返回 `1004 PERMISSION_DENIED` |
| 危险操作确认 | 删除非空目录、递归删除、覆盖已存在文件 → 需 `confirm_token`：Agent 先返回 `3007 CONFIRM_REQUIRED` + `token`（TTL 30s，一次性），Host 展示确认后带 token 重发 |

**临时文件清理**：`state/transfers/` 与 `*.tmp.*` 残留文件由 `RecoveryManager` 在启动时清理，TTL 默认 24h，且总量超 `max_staging_bytes` 时按最旧优先删除。

#### 9.3.4 在线文本编辑（`EditorService`）

| operation | params | data |
| --- | --- | --- |
| `OPEN_TEXT` | `path, max_bytes` | `content(流), encoding, eol, version_token, size, truncated` |
| `SAVE_TEXT` | `path, content(流), expected_version, backup?` | `new_version, backup_path?` |
| `DIFF` | `path_a, path_b` | 行级差异 |
| `DETECT_ENCODING` | `path` | `encoding, confidence, eol, bom` |

**版本令牌**：`version_token = sha256(st_size || st_mtime_ns || st_ino)` 的十六进制前 32 字符。保存时比对，不一致返回 `3003 FILE_VERSION_CONFLICT` + 当前 `version_token`，Host 提示用户比较后决定。

**编码**：必须支持 UTF-8、UTF-8 BOM、ASCII。GBK 为**可选**（编译开关 `STUDIO_WITH_ICONV`）。检测顺序：BOM → 严格 UTF-8 校验 → 可选 GBK。**检测不出时默认 UTF-8 并标注"未识别"**，不得猜测后静默保存。

**换行符**：检测 CRLF/LF/CR 比例，保存时**保持原样**，不得自动转换。

**备份**：`file_service.backup_before_save = true` 时，写 `<state>/backup/<sha1(path)>/<timestamp>.bak`，保留最近 **5** 份/文件，总配额 `backup.max_total_bytes`（默认 128MB）。

**大文件**：`max_file_size`（默认 512MB）内允许编辑；超过时返回 `3008 FILE_TOO_LARGE` 并建议用 HEX 或下载。**编辑器不得一次性载入超过 `editor.max_load_bytes`（默认 8MB）**，超出走分页视图。

### 9.4 SystemMonitor（`SYS_MON`）

#### 9.4.1 数据源与降级

| 指标 | 首选 | 降级 | 注意 |
| --- | --- | --- | --- |
| CPU 总量/单核 | `/proc/stat` 的 `cpu` 与 `cpuN` | — | 首次采样不计算使用率，需两次差值 |
| Load | `/proc/loadavg` | `getloadavg()` | |
| Memory | `/proc/meminfo` 的 `MemAvailable` | **缺失时**：`MemFree + Buffers + Cached + SReclaimable - Shmem` | **C-14：不得假设 MemAvailable 存在**（3.14+） |
| Swap | `/proc/meminfo` | — | |
| Storage | `statvfs()` per 挂载点 | — | 挂载点从 `/proc/mounts` 读，过滤 `proc/sysfs/devtmpfs/cgroup` |
| Network | Netlink `RTM_GETLINK` + sysfs `statistics/` | `/proc/net/dev` | |
| Uptime | `/proc/uptime` | `clock_gettime(CLOCK_BOOTTIME)` | |
| Temperature | `/sys/class/thermal/thermal_zone*/temp` | 无则**不显示该项** | 类型从 `type` 文件读，单位按 `temp` 值量级判断（>1000 视为毫摄氏度） |
| Processes | `/proc/[pid]/stat` + `statm` | — | 见 9.4.3 |

#### 9.4.2 采样与差值计算

- CPU 使用率 = `1 - Δidle/Δtotal`，`Δtotal = Σ 所有字段`。**首次采样返回 `null` 而非 0**（否则 UI 显示 0% 误导）。
- 计数器回绕（32 位系统上 `/proc/net/dev` 字段可能回绕）：`if (cur < prev) 视为回绕，用 `cur + 2^32 - prev``。
- 采样间隔由订阅者指定，Agent 侧按**最小间隔去重**（多个订阅者用同一采样），避免重复读 procfs。

#### 9.4.3 进程列表

必须从 `/proc/[pid]/stat` 解析（注意 `comm` 字段含空格和括号，**必须**从最后一个 `)` 反向定位）。

计算：`utime+stime` 差值 / 采样间隔 / `CLK_TCK` = CPU%。RSS 从 `statm` 第 2 字段 × `PAGE_SIZE`。

上限：`monitor.max_processes`（默认 500），按 CPU 降序截断并标记 `truncated`。

#### 9.4.4 订阅协议（**不要用 1 秒全量 JSON**）

```json
// REQ  SYS_MON / SUBSCRIBE
{ "operation": "SUBSCRIBE",
  "params": { "metrics": ["cpu","mem","net","disk","load"],
              "interval_ms": 2000, "top_processes": 20 } }
// RESP → { "status":"success", "data": { "stream_id": 7, "format":"sample_v1", "interval_ms":2000 } }
```

**样本帧（`CHUNK`，`module = SYS_MON`，二进制定长布局，小端）**：

| 偏移 | 字段 | 类型 |
| --- | --- | --- |
| 0 | `sample_version` | u8 (=1) |
| 1 | `flags` | u8（bit0=首次采样，CPU 字段无效） |
| 2 | `ncpu` | u16 |
| 4 | `timestamp_ms` | u64 |
| 12 | `uptime_s` | u32 |
| 16 | `load1/load5/load15` | f32 ×3 |
| 28 | `mem_total_kb` `mem_avail_kb` `mem_free_kb` `mem_cached_kb` `swap_total_kb` `swap_free_kb` | u64 ×6 |
| 76 | `cpu_total_pct_x100` | u16 |
| 78 | `cpu_per_core_pct_x100[ncpu]` | u16 × ncpu |
| … | `net[n]`：`{ifindex u32, rx_bytes u64, tx_bytes u64, rx_err u32, tx_err u32, rx_drop u32, tx_drop u32}` | 变长，头部带 n u16 |
| … | `disk[n]`：`{mount_id u16, total_kb u64, free_kb u64}` | 变长 |
| … | `proc[n]`：`{pid u32, cpu_pct_x100 u16, rss_kb u32}` | 变长 |

挂载点与接口名在 `SUBSCRIBE` 的响应里一次性给出（JSON），样本帧只带索引，避免每帧重复字符串。

**未订阅时不得有任何周期性 procfs 读取。**

### 9.5 HEX 服务（`FILE_SVC`，V2.0 范围收窄）

**V2.0 只做定长覆写**。插入/删除字节**不实现**（见 §2.3）。

| operation | params | 说明 |
| --- | --- | --- |
| `HEX_READ` | `path, offset, length(≤64KB)` | 返回二进制块 |
| `HEX_SEARCH` | `path, pattern(bytes hex), max_hits(≤100)` | 流式扫描，不载入全文 |
| `HEX_WRITE` | `path, offset, data(bytes), expected_version` | **定长覆写**，长度必须与 `data` 一致 |
| `HEX_DIFF` | `path_a, path_b, offset, length` | 块级差异 |

**硬要求**：

- 大文件**禁止**整文件载入；分页窗口默认 4KB 行 × 64 行 = 256KB/页。
- `HEX_WRITE` 必须：打开 `O_RDWR|O_NOFOLLOW` → `pwrite` → `fsync` → 回读校验。**不得**用"读全文-改-写全文"。
- 写入前备份原区间（`<state>/backup/hex/`）默认开启。
- 块设备写入**必须走独立路径**（§9.3.4 的块设备规则）：要求 `offset % sector_size == 0`、`length % sector_size == 0`、显式 `danger_mode: true`、写后回读校验；否则返回 `3009 BLOCK_DEVICE_ALIGNMENT`。

### 9.6 CommandExecutor 与 PTY（`CMD_EXEC`）

#### 9.6.1 两种执行模式

| 模式 | 实现 | 用途 |
| --- | --- | --- |
| `argv`（推荐） | `fork` + `execve(exe, argv, envp)`，**不经过 shell** | 命令模板 |
| `shell` | `fork` + `execve("/bin/sh", ["-c", cmd], envp)` | 自由命令 |

**命令模板**必须用 `argv` 模式，参数逐个进 `argv`，**禁止**字符串拼接后交 shell（注入）。

模板字段类型：`string / integer / enum / boolean / path`。校验：`required`、`min`/`max`、`pattern`（正则）。**服务端必须重新校验**，不信任 Host。

#### 9.6.2 执行规格

当前实现将命令输出写入设备的私有任务状态目录。任务列表只返回前 4 KiB 预览，Host 可用 `READ_TASK_OUTPUT` 分页保存保留的输出。单任务上限读取 `resource.max_task_output`。

- 每个命令在**新进程组**中执行：`setpgid(0,0)`，便于整组终止。
- `stdout` / `stderr` 分离，各自经 `pipe` → `epoll` 读 → `TASK_OUTPUT` 流。
- 超时：`timeout_ms`（默认 `command.default_timeout_ms = 60000`）。超时后 `kill(-pgid, SIGTERM)` → 3s → `SIGKILL`，任务置 `Failed` + `5002`。
- 输出上限：`max_output_size`（默认 1MB）。触顶后**继续读但不转发**（防止子进程因管道满而阻塞），置 `truncated: true` 并在流末尾标记。
- 退出码、耗时、是否被信号终止全部返回。
- 环境变量：继承 Agent 环境 + 模板/请求指定项；**不得**把 Agent 的 `credential` 路径等敏感变量泄漏（启动时从环境中剔除）。

#### 9.6.3 PTY 会话

| operation | params | 说明 |
| --- | --- | --- |
| `PTY_OPEN` | `shell, cols, rows, term, env?` | 返回 `stream_id, pty_id, reattach_token` |
| `PTY_RESIZE` | `pty_id, cols, rows`` | `TIOCSWINSZ` + `SIGWINCH` 到前台进程组 |
| `PTY_CLOSE` | `pty_id` | 关闭 |
| `PTY_LIST` | — | 存活会话（重连接管用） |
| `PTY_ATTACH` | `pty_id, reattach_token, last_seq?` | 重连后重新绑定 |

**实现要点**：

- `posix_openpt` / `grantpt` / `unlockpt` / `ptsname_r` → `fork` → `setsid` → `TIOCSCTTY` → `execve(shell)`。
- 子进程必须 `setsid()` 并成为控制终端，否则 `Ctrl+C` 不能正确送到前台进程组。
- 父进程关闭 `slave` fd，只保留 `master` 注册到 epoll。
- 终端类型默认 `xterm-256color`（可通过配置降级为 `vt100`，适配老 terminfo）。

**断线后存活（默认开启）**：

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `pty.survive_disconnect` | true | 会话断线后 PTY 继续运行 |
| `pty.reattach_ttl_ms` | 1800000（30 分钟） | 超时未重连则回收 |
| `pty.scrollback_bytes` | 256 KB | 环形回滚缓冲 |
| `pty.max_sessions` | 4 | |

**慢 Host 背压（C-19）**：

- 每个 PTY 有**独立** `scrollback_bytes` 缓冲。
- 缓冲满时：**从 epoll 摘除该 master 的读事件**，子进程在 `write()` 上自然阻塞（这就是终端语义，正确行为）。
- **禁止**：共用全局队列、丢弃输出、或阻塞 `net-loop`。
- 缓冲从满恢复时重新注册读事件。

**审计**：PTY 全量输入**默认不记录**（等于记录密码）。`audit.record_pty_input = true` 时，UI 必须常驻红标提示，且落盘前脱敏常见口令模式。

### 9.7 ProcessSupervisor（`PROC_MGR`）

#### 9.7.1 受管程序档案

```json
{
  "id": "device_service",
  "name": "Device Service",
  "executable": "/opt/device/bin/device_service",
  "working_directory": "/opt/device",
  "arguments": ["--config", "/opt/device/config/service.json"],
  "environment": { "APP_MODE": "debug" },
  "stdout_log": "/var/log/device/service.log",
  "stderr_log": "/var/log/device/service_error.log",
  "restart_policy": {
    "mode": "on_failure",
    "max_retries": 5,
    "window_ms": 600000,
    "stable_uptime_ms": 60000,
    "initial_delay_ms": 1000,
    "max_delay_ms": 30000
  },
  "stop_policy": { "signal": "SIGTERM", "grace_timeout_ms": 5000, "force_kill": true },
  "log_policy": { "max_file_bytes": 10485760, "rotate_keep": 5, "mode": "reopen_signal" }
}
```

**`auto_restart` 不存在于全局配置**（§2.3）。策略只在档案内。

#### 9.7.2 进程归属（C-10 的应用）

| 机制 | 解决什么 | 优先级 |
| --- | --- | --- |
| **cgroup v2** | **归属**：把整棵进程树圈进 `studio-<id>.scope` | 1（能力可用时**首选**） |
| **subreaper** | **归属**：所有后代（含 daemonize 过的）reparent 回 Agent | 2（无 cgroup 时必需） |
| **进程组 + `setpgid`** | 信号投递范围 | 始终 |
| **pidfd** | **身份**：PID 复用不被骗 | 始终优先，不可用时回退 `pid + /proc/pid/stat 的 starttime` |

**关键点**：`pidfd` 只解决"这个 PID 还是不是那个进程"，**不解决"这个程序包含哪些进程"**。程序 fork 后父进程退出（daemonize）时，只有 cgroup 或 subreaper 能界定归属。

**启动流程**：

```
1. 若 cgroup v2 可用：创建 /sys/fs/cgroup/studio.slice/studio-<id>.scope
   （写 cgroup.procs 需要先 fork，故先创建 scope 文件结构）
2. fork()
3. 子进程：setsid() → setpgid(0,0) → 重定向 stdout/stderr 到日志 fd
           → chdir(working_directory) → 设置 env → 若 cgroup 可用则写自身 pid 到 cgroup.procs
           → execve()
4. 父进程：pidfd_open(child) → 记录 {pid, pidfd, pgid, starttime, cgroup_path}
5. 登记到 ProcessInstance，状态 STARTING → RUNNING（检测到 exec 成功或存活 200ms）
```

**守护回收**：Agent 作为 subreaper 会收到孤儿的 `SIGCHLD`。必须 `waitpid(-1, WNOHANG)` 循环收割，并按 `pgid` / `cgroup` 归属回对应 `ProcessInstance`，**不得**直接丢弃。

#### 9.7.3 状态机与重启策略

```
STOPPED ──start──→ STARTING ──┬──→ RUNNING
                              └──→ FAILED（exec 失败/启动检测超时）

RUNNING ──stop──→ STOPPING ──→ STOPPED
RUNNING ──异常退出──→ FAILED ──（策略允许）──→ RESTART_WAIT ──→ STARTING
RUNNING ──异常退出──→ FAILED ──（策略不允许）──→ STOPPED
```

**重启策略（必须有时间窗口，否则每天崩一次的程序 5 天后永久 FAILED）**：

- `window_ms` 内重启次数 `< max_retries` 才允许重启。
- 稳定运行超过 `stable_uptime_ms` 后，**重启计数清零**。
- 退避：`delay = min(initial_delay_ms * 2^(n-1), max_delay_ms)` + ±20% 抖动。
- 超出 `max_retries` → 置 `FAILED_PERMANENT`，写审计，**不再自动重启**，等待人工。
- 启动检测：`execve` 成功后存活 `startup_probe_ms`（默认 200ms）视为启动成功；更严格的可配 `health_check_cmd`。

#### 9.7.4 停止流程（C-13）

```
1. kill(-pgid, stop_policy.signal)     ← 进程组，不是 pid
2. 等待最多 grace_timeout_ms，用 pidfd 或 waitpid 检测主进程退出
3. 若仍有进程组存活 且 force_kill：
   kill(-pgid, SIGKILL)
   再等 1s
4. 收割所有子进程（waitpid 循环）
5. 若 cgroup 可用：读 cgroup.procs，仍非空则逐个 SIGKILL（兜底，处理逃出 pgid 的进程）
6. 状态 → STOPPED
```

#### 9.7.5 日志

| 模式 | 行为 | 陷阱 |
| --- | --- | --- |
| `reopen_signal`（默认） | Agent 写日志文件；滚动时 rename 后向进程组发 `SIGUSR1`，程序需自行 reopen | 程序不处理 SIGUSR1 则写旧 inode |
| `copytruncate` | 复制后截断原文件 | 有丢失窗口（复制与截断之间） |
| `agent_pipe` | Agent 接管 stdout/stderr 管道并自行落盘 | **必须**有有界环形缓冲 + 丢弃计数，否则 Agent 卡住 → 子进程写管道阻塞 → 业务假死 |

默认 `reopen_signal`；若程序不支持（配置项 `log_policy.mode = "copytruncate"`），UI 提示风险。`agent_pipe` 模式下：缓冲 512KB，满时丢弃最旧并累加 `dropped_bytes`，日志流中插入 `<<< N bytes dropped >>>` 标记。

**滚动**：`max_file_bytes` 达到后 rename 为 `.1`…`.N`，超出 `rotate_keep` 删除最旧。

#### 9.7.6 接口

| operation | params |
| --- | --- |
| `LIST_PROFILES` `GET_PROFILE` `PUT_PROFILE` `DELETE_PROFILE` | |
| `START` `STOP` `RESTART` `SIGNAL` `KILL` | `profile_id` 或 `pid` + `signal` |
| `STATUS` | `profile_id?` |
| `PROCESS_TREE` | `profile_id` 或 `pid`，返回树（pid、ppid、comm、cmdline、rss、cpu） |
| `SUBSCRIBE_LOG` | `profile_id, which(stdout/stderr), tail_bytes?` → `stream_id` |

**`KILL` 与 `STOP` 的区别**：`STOP` 走 grace 流程；`KILL` 直接 `SIGKILL` 到进程组，需 `confirm_token`（危险操作）。

### 9.8 NetworkManager 与 EthtoolManager（`NET_CTRL`）

#### 9.8.1 接口发现与状态

数据源优先级：Netlink（`RTM_GETLINK`/`RTM_GETADDR`/`RTM_GETROUTE`）→ sysfs `/sys/class/net/*/` → `/proc/net/dev`。

接口类型判定：读 `/sys/class/net/<if>/` 下是否存在 `bridge/`、`bonding/`、`vlan/`、`tun_flags` 等；`ARPHRD_*` 判断 Ethernet/CAN/Loopback。

字段清单（**全部必须返回**，缺失的字段置 null 并在 UI 显示为"—"，不得省略字段本身）：

| 字段 | 来源 | 说明 |
| --- | --- | --- |
| `name` `ifindex` `type` | Netlink `RTM_GETLINK` | type 为 Ethernet/WiFi/Loopback/Bridge/VLAN/Bond/Tunnel/CAN/Other |
| `admin_state` | `IFF_UP` | UP / DOWN |
| `carrier` | `/sys/class/net/<if>/carrier` | UP / DOWN / **Unknown**（读失败时） |
| `mac` `mtu` | Netlink | |
| `ipv4[]` `ipv6[]` | `RTM_GETADDR` | 每项含 address、prefixlen、scope、peer?、broadcast?、valid_lft? |
| `gateway4` `gateway6` | `RTM_GETROUTE` | 默认路由 |
| `rx_bytes` `tx_bytes` `rx_errors` `tx_errors` `rx_dropped` `tx_dropped` | sysfs `statistics/` | 处理 32 位回绕（§9.4.2） |
| `speed` `duplex` | ethtool | 不可用时 null + `unavailable_reason` |

补充：

- `carrier` 读失败（接口 down 时返回 `EINVAL`）必须显示 `Unknown`，**不得**显示 "down"。
- `speed` / `duplex` 用 ethtool，不可用时留空并标注 `unavailable`。
- `rx/tx bytes` 处理 32 位回绕（§9.4.2）。

#### 9.8.2 控制连接网口识别

通过 `getsockname` / `getpeername` 取本地/对端地址 → 在路由表中查 `RTM_GETROUTE` 得 `oif`（输出接口索引）→ 映射为接口名。

**多路径/Bridge/Bond/Tunnel 情形**：只显示"可确定的逻辑路径"；无法确定物理出接口时明确显示 `Unknown`，**不得猜测**。

#### 9.8.3 配置修改（必须经后端，C-08）

| 操作 | 后端实现 |
| --- | --- |
| 接口 UP/DOWN | `nmcli` / `networkctl` / `ifup/ifdown` / Netlink `RTM_NEWLINK` |
| 静态 IPv4 | `nmcli con mod ipv4.addresses ...` / `.network` 文件 / `interfaces` 文件 |
| DHCP | `nmcli ... ipv4.method auto` / `DHCP=yes` / `iface ... inet dhcp` |
| IPv6 | 同上 `ipv6.*` |
| 默认网关/静态路由 | `ipv4.gateway` / `[Route]` 段 / `up ip route add` |
| DNS | `ipv4.dns` / `DNS=` / `dns-nameservers` |
| MTU | 各自后端字段 |
| VLAN/Bridge/Bond | 必须用后端的对象模型（`nmcli con add type vlan/bridge/bond` 等） |

**持久化**：所有修改必须同时落到后端原生配置，**不只是运行时**。若后端无持久化能力（裸 Netlink），返回警告 `persist: false` 并在 UI 标注"重启后失效"。

**多后端冲突**：见 §8.1，返回 `4005`。

#### 9.8.4 Ethtool

查询优先级：Netlink（`NETLINK_GENERIC` ethtool family）→ ioctl（`SIOCETHTOOL`）→ `ethtool` 命令。

修改：仅支持速率/双工/自协商。**修改后必须再次查询实际状态并返回**（驱动可能静默拒绝）。

高级项（Pause/EEE/Ring/Channels/Coalesce）**只在能力探测为真时暴露**，否则 UI 置灰并显示原因。

#### 9.8.5 网络诊断

| 功能 | 实现 | 裁剪系统降级 |
| --- | --- | --- |
| Ping | `ping` 命令（无则 `ICMP` raw socket 自实现，需 root） | 不可用时返回 `1004 UNSUPPORTED` |
| Traceroute | `tracepath` → `traceroute` | 均无则不可用 |
| ARP/邻居 | Netlink `RTM_GETNEIGH` | 始终可用 |
| DNS | `getaddrinfo()`（进程内，不走外部命令） | 始终可用 |
| 路由 | Netlink | 始终可用 |
| Socket 状态 | `/proc/net/tcp``udp` + `/proc/net/tcp6` | `ss` 可选 |
| TCP 状态 | `TCP_INFO` getsockopt | |
| 抓包 | `tcpdump`（可选） | 不可用则置灰 |

**每个诊断项必须独立可用/不可用**，一项缺失不影响其它。

### 9.9 DebugManager（`DEBUG`）

#### 9.9.1 ELF 分析

**基础 ELF 头 / program header / section header / 动态段用内部解析器**（约 300 行，读 `Elf32_Ehdr`/`Elf64_Ehdr`），**不解析 `readelf` 文本输出**（不同 binutils 版本格式有差异，脆弱）。`readelf` 仅用于补充符号表等内部不实现的部分。

**绝对禁止**：`ldd`（C-15）、执行目标文件、`dlopen`。所有分析都是纯读。

输出：class（ELF32/64）、endianness、machine、type、entry、program headers（type/flags/vaddr/memsz）、section headers（name/type/size/addr）、dynamic（NEEDED/RPATH/RUNPATH）、interpreter、build-id。

#### 9.9.2 Core Dump

调试页通过 `CORE_LIST` 显示文件、大小、时间和路径。选择文件后使用 §7 的文件传输通道下载并校验 SHA-256。

**必须处理 `core_pattern` 为管道的情况**（`systemd-coredump` / `apport`）：读 `/proc/sys/kernel/core_pattern`，首字符 `|` 时 UI 显示"core 由 `<程序>` 接管，不在文件系统"，**不得**显示"没有 core 文件"。

列表来源：配置的搜索路径（默认 `/var/lib/systemd/coredump/`、`/var/crash/`、`/core`、`./core*`），带大小/时间过滤与数量上限（100）。

支持：列表、下载（走 §7 流）、删除（需 `confirm_token`）、关联 ELF（按 `NT_FILE` 提示匹配二进制路径）。

#### 9.9.3 系统日志

- `dmesg`：读 `/dev/kmsg`（需 root，流式）或 `syslog(SYSLOG_ACTION_READ_ALL)`；`dmesg_restrict=1` 时返回 `1004` + 原因。
- `/var/log/*`：按配置的 glob 列表（默认 `syslog`、`messages`、`kern.log`）。
- journald：`journalctl -f -o json`（能力可用时）。
- 均走 `LOG_STREAM`，带 `tail_bytes` 与过滤（关键字、级别）。

### 9.10 AuditManager（`AUDIT`）

记录（写入 `audit.log`，JSON Lines）：

| 字段 | 说明 |
| --- | --- |
| `event_id` `ts_ms` `device_id` `session_id` `peer_ip` `task_id` | |
| `module` `operation` `target` | 目标对象（路径/接口/pid） |
| `result` `error_code` `duration_ms` | |
| `detail` | 有上限（默认 4KB），敏感项脱敏 |

**必须记录**：登录/登出/接管、认证失败与锁定、文件写/删/改权限、上传下载（含校验结果）、网络修改、ethtool 修改、网络事务全生命周期、Shell 执行（命令 + 退出码 + 输出摘要）、进程启停/KILL、配置备份恢复、Agent 异常恢复。

**输出上限**：Shell 输出只记录前 4KB + 总长度 + `truncated` 标记。**PTY 输入默认不记录**（§9.6.3）。

**滚动**：`audit.max_size`（默认 100MB），超出滚动保留 3 份。

**查询接口**：`QUERY_AUDIT`（时间范围、模块、结果、关键字，分页 ≤ 500）、`EXPORT_AUDIT`（JSON/CSV，走流）。

### 9.11 ExtensionManager（`DEVICE_EXT`）

**V2.0 用编译期注册**，不做第三方动态插件。

```cpp
// agent/extension/IDeviceExtension.h —— C++11
namespace studio {

struct ExtensionContext {
    std::uint16_t moduleId;        // 0x0009
    std::string   taskId;          // 当前任务（可能为空）
    std::uint64_t sessionId;
    std::uint64_t deadlineMs;      // 0 = 无
    // 由 Agent 注入的资源接口，扩展不得自行开线程或建 socket
    ITaskReporter*    reporter;    // 上报进度/状态
    IAuditSink*       audit;
    IResourceLimiter* limiter;
};

class IDeviceExtension {
public:
    virtual ~IDeviceExtension() = default;

    virtual const char* name() const = 0;             // 唯一标识
    virtual const char* version() const = 0;          // "1.0.0"
    virtual std::uint32_t abiVersion() const = 0;     // 恒为 1

    // 能力清单：Host 据此决定是否显示该扩展的页面
    virtual std::string capabilitiesJson() const = 0;

    virtual bool initialize(std::string& error) = 0;

    // 必须在 ExtensionContext 的 deadline 内返回；不得阻塞 net-loop
    // 返回值：成功写 resultJson，失败写 errorCode + errorJson
    virtual bool handleRequest(const ExtensionContext& ctx,
                               const std::string& operation,
                               const std::string& paramsJson,
                               std::string& resultJson,
                               std::uint16_t& errorCode,
                               std::string& errorJson) = 0;

    virtual void shutdown() = 0;
};

} // namespace studio
```

**线程安全要求**：`handleRequest` 可能在 `worker-pool` 的**不同线程**上并发调用，扩展**必须**自行保证线程安全；若无法保证，须在 `capabilitiesJson` 中声明 `"concurrency": "single"`，Agent 会为该扩展串行化调用。

**注册**：`agent/extension/Registry.cpp` 中的静态表。新增扩展 = 加一个文件 + 一行注册。

### 9.12 TransferManager（`XFER`）

**必须实现窗口化流水线**（§7.3），**不得** stop-and-wait。

**上传流程**：

```
CREATE_UPLOAD  { path, size, sha256, resume_token? }
    → 校验空间（statvfs，含余量）、校验父目录可写、分配 task_id
    → 创建临时文件 <dir>/.<name>.upload.<task_id>，O_CREAT|O_EXCL|O_WRONLY|O_NOFOLLOW
    → 返回 { task_id, stream_id, offset(已确认), chunk_size, window_bytes }
    ⇄ CHUNK 流水线（窗口 1MB，每 8 块或 100ms ACK）
    → FINALIZE_UPLOAD { stream_id }
        → fsync(temp)
        → 校验 SHA-256（不符 → 删除临时文件 → 3004）
        → 按 §9.3.2 步骤 7~12 恢复元数据并原子替换
        → 返回 { task_id, path, size, sha256 }
```

**断点续传**：`resume_token = sha256(path || size || mtime_of_temp)`，落盘到 `state/transfers/<task_id>.json`（含 offset、已确认分块位图、chunk_size、sha256 目标）。Agent 重启后按此恢复；Host 重连时 `CREATE_UPLOAD` 带 `resume_token` 则返回已有 `offset`。

**下载**：`OPEN_STREAM(FILE_DOWNLOAD, {path, offset, length?})` → `CHUNK` 流水线 → `FLAG_FIN`。下载前 `stat` 校验类型（拒绝目录、FIFO、字符设备；块设备需 `danger_mode`）。

**并发**：受 `max_file_transfers` 信号量限制；超出返回 `7003`。

### 9.13 RecoveryManager

**Agent 启动时按表恢复**：

| 项目 | 恢复动作 |
| --- | --- |
| 只读查询任务 | 丢弃，置 `Cancelled` + 原因 `"agent restarted"` |
| 命令任务 | 置 `Unknown` → probe：`pidfd` 是否存活 / `pgid` 是否存在 → 存活则继续跟踪，否则按退出判定 |
| 文件上传 | 读 `state/transfers/*.json` → 临时文件存在则保留可续传，否则清理 |
| 文件下载 | 无状态（Host 侧根据实际文件恢复） |
| 网络事务 | 按 §8.5 判定表处理，**优先于一切其它恢复** |
| 受管程序 | 读 `state/processes/*.json` → 用 `pidfd`/`cgroup` 重新认领 → 未找到则按重启策略处理 |
| PTY 会话 | **默认全部结束**并清理（`pty.survive_agent_restart = false`；跨 Agent 重启保留 PTY 不现实） |
| 能力状态 | 重新探测（C-14） |
| 审计日志 | 追加打开，不截断 |

**恢复必须先于接受连接**（§9.2 步骤 7），否则 Host 一连上就看到错误的初始状态。

---

## §10 Host Studio 模块规格

### 10.1 技术栈（不变）

| 项 | 选型 |
| --- | --- |
| 语言 | C++17 |
| GUI | Qt 6（Widgets；`QtCharts` 可选，缺失时用自绘 `QWidget`） |
| 网络 | `QTcpSocket` + `QSslSocket`（**必须**用 `QSslSocket`，不用原生 OpenSSL） |
| 数据库 | SQLite（`QtSql`，WAL 模式） |
| JSON | `QJsonDocument` |
| 构建 | CMake ≥ 3.21 |
| 日志 | 自建 `Logger`（分级、滚动、可导出） |

**不引入新依赖**：图表用自绘（`QPainter`）以保证无 `QtCharts` 时仍能构建。

### 10.2 DeviceSession

```cpp
// host/session/DeviceSession.h
class DeviceSession : public QObject {
    Q_OBJECT
public:
    enum class State { Disconnected, Connecting, TlsHandshake, Authenticating,
                       SessionInit, CapabilityExchange, Connected, Reconnecting,
                       WaitingUser, TakenOver };

    void connectDevice(const DeviceProfile&);
    void disconnectDevice(bool userInitiated);

    // 统一请求入口：返回 requestId；响应经信号回投
    quint64 request(quint16 module, const QString& op, const QJsonObject& params,
                    const QString& idempotencyKey = {});

signals:
    void stateChanged(State, const QString& detail);
    void taskUpdated(const TaskInfo&);           // 已按 rev 过滤
    void eventReceived(quint16 module, const QString& op, const QJsonObject& data);
    void streamOpened(quint32 streamId, quint16 kind);
    void errorRaised(quint16 code, const QString& message);

private:
    ControlLink*        control_;
    DataLink*           data_;        // 可为 nullptr（单通道模式）
    RequestRouter*      router_;
    TaskStore*          tasks_;
    EventBus*           events_;
    ReconnectPolicy*    reconnect_;
};
```

**硬要求**：

- **UI 线程绝不做阻塞网络操作**。所有 socket 在 `DeviceSession` 所在线程（Qt 事件循环），但**任何**同步等待（如握手完成）都用信号驱动。
- **后台任务不依赖页面生命周期**：关闭页面不中止任务；关闭应用时若有运行中任务，弹窗询问。
- 每台设备**独立** `DeviceSession`，单设备断开不影响其他。
- 重连后自动 `RESUME_SESSION` 同步任务状态（§6.7）。

### 10.3 数据库

```sql
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE devices (
  id INTEGER PRIMARY KEY, device_id TEXT UNIQUE NOT NULL,
  name TEXT, hostname TEXT, group_id INTEGER,
  cert_fingerprint TEXT,            -- SPKI SHA-256，C-16
  last_connected_ms INTEGER, created_ms INTEGER, updated_ms INTEGER);

CREATE TABLE connection_profiles (
  id INTEGER PRIMARY KEY, device_id TEXT NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
  address TEXT, control_port INTEGER DEFAULT 19000, data_port INTEGER DEFAULT 19001,
  auth_mode TEXT DEFAULT 'token', username TEXT,
  credential_ref TEXT,              -- 系统凭证库的键名，不是密钥本身
  tls_verify INTEGER DEFAULT 1, cert_pin TEXT,
  timeout_ms INTEGER DEFAULT 5000, preferred_mode TEXT DEFAULT 'dual');

CREATE TABLE task_history (
  id INTEGER PRIMARY KEY, task_id TEXT, device_id TEXT NOT NULL,
  idempotency_key TEXT UNIQUE,      -- 发送前写入，§6.3
  module INTEGER, operation TEXT, params TEXT,
  status INTEGER, rev INTEGER, error_code INTEGER, error_message TEXT,
  create_ms INTEGER, finish_ms INTEGER, retry_safe INTEGER DEFAULT 0);

CREATE TABLE command_templates (
  id INTEGER PRIMARY KEY, name TEXT, category TEXT, executable TEXT,
  arguments TEXT, fields TEXT, favorite INTEGER DEFAULT 0, sort INTEGER);

CREATE TABLE managed_process_profiles (
  id INTEGER PRIMARY KEY, device_id TEXT NOT NULL, profile_id TEXT,
  json TEXT, synced_ms INTEGER, UNIQUE(device_id, profile_id));

CREATE TABLE audit_events (
  id INTEGER PRIMARY KEY, device_id TEXT, event_id TEXT, ts_ms INTEGER,
  module TEXT, operation TEXT, target TEXT, result TEXT,
  error_code INTEGER, duration_ms INTEGER, detail TEXT);

CREATE TABLE file_bookmarks (
  id INTEGER PRIMARY KEY, device_id TEXT NOT NULL, path TEXT, label TEXT, sort INTEGER);

CREATE TABLE workspace_layouts (
  id INTEGER PRIMARY KEY, name TEXT, data BLOB, updated_ms INTEGER);

CREATE TABLE device_groups (id INTEGER PRIMARY KEY, name TEXT, sort INTEGER);

CREATE INDEX idx_task_device_status ON task_history(device_id, status);
CREATE INDEX idx_audit_ts ON audit_events(ts_ms);
```

**迁移**：`PRAGMA user_version` + 顺序迁移脚本（`host/db/migrations/NNN_*.sql`），启动时自动升级，升级前备份数据库文件。

### 10.4 凭证存储（**不得明文入 SQLite**）

| 平台 | 实现 |
| --- | --- |
| Windows | Credential Manager（`CredWriteW`/`CredReadW`，target `Studio/device/<device_id>`） |
| Linux | Secret Service（libsecret）或 `kwalletcli`；**均不可用时**降级为 `~/.config/host-studio/creds/<device_id>` 且权限 `0600`，并在 UI 明示"未加密存储" |

`connection_profiles.credential_ref` 只存键名。

### 10.5 页面规划

| 页面 | 关键要求 |
| --- | --- |
| Dashboard | 设备摘要、资源卡片、连接状态、最近任务 |
| System Monitor | 订阅样本帧解码；自绘曲线（环形缓冲 3600 点/指标）；多核分列 |
| File Explorer | 懒加载分页；类型图标；收藏；拖拽上传；右键菜单按能力启用 |
| Text Editor | 行号、搜索替换、编码/EOL 显示、版本冲突对话框（并排差异）、保存前备份提示 |
| HEX Viewer | 分页 256KB；只读+定长覆写；地址跳转；十六进制搜索 |
| Network Manager | 网卡列表、地址/路由编辑、事务对话框（**必须显示倒计时与"立即确认"按钮**）、冲突后端告警 |
| Network Diagnostics | Ping/Trace/DNS/邻居/Socket，各项独立可用性 |
| Command Center | 模板列表 + 参数表单（按 `fields` 动态生成控件）+ 实时输出 + 历史 |
| Remote Terminal | 多标签 PTY；断线后保留标签并显示"可重连"；重连走 `PTY_ATTACH` |
| Process Manager | 档案列表、状态、启停、进程树、实时日志（多标签） |
| Debug Center | ELF 分析、core dump 列表/下载、系统日志 |
| Audit Center | 过滤、分页、导出 JSON/CSV |
| Device Extensions | 按 `capabilitiesJson` 动态生成 |
| Device Settings | 档案、连接参数、能力列表、证书指纹 |

**全局任务中心**：底部可停靠面板，显示所有设备的活跃任务（进度、可取消性、错误），可折叠。

### 10.6 多设备与危险操作

- 批量只读诊断：允许。
- 批量上传、批量启停程序：允许，但必须列出目标设备清单并确认。
- **批量网络修改、批量删除**：**禁止批量执行**，必须逐设备确认。
- 网络事务确认按钮在**对应设备**的会话上下文中操作，不得跨设备误点。

### 10.7 高 DPI 与主题

必须验证 100% / 150% / 200% 缩放；图标用 SVG；布局用 `QVBoxLayout`/`QHBoxLayout` + `QSizePolicy`，**禁止**硬编码像素坐标。

---

## §11 配置、状态目录与日志

### 11.1 Agent 主配置 `/etc/device-agent/agent.json`

```json
{
  "agent": { "name": "Device Agent", "device_id": "device-001", "version": "2.0.0" },

  "network": {
    "mode": "dual",
    "bind_interface": "eth0",
    "bind_address": null,
    "control_port": 19000,
    "data_port": 19001,
    "allow_any_bind": false,
    "connect_backlog": 8
  },

  "tls": {
    "enabled": true,
    "min_version": "1.2",
    "certificate": "/etc/device-agent/device.crt",
    "private_key": "/etc/device-agent/device.key"
  },

  "authentication": {
    "enabled": true,
    "mode": "token",
    "credential_file": "/etc/device-agent/credential",
    "max_failures_per_ip": 5,
    "failure_window_ms": 60000,
    "lockout_ms": 300000,
    "global_max_failures": 50
  },

  "discovery": {
    "enabled": true,
    "port": 19002,
    "announce_interval_ms": 0,
    "rate_limit_per_ip_per_s": 1
  },

  "session": {
    "takeover_grace_ms": 2000,
    "heartbeat_interval_ms": 5000,
    "heartbeat_timeout_ms": 15000
  },

  "resource": {
    "max_workers": 4,
    "blocking_io_threads": 2,
    "max_connections": 4,
    "max_tasks": 64,
    "max_file_transfers": 2,
    "max_pty_sessions": 4,
    "max_streams_per_session": 8,
    "max_task_output": 1048576,
    "conn_send_queue_bytes": 1048576,
    "conn_recv_queue_bytes": 1048576,
    "max_staging_bytes": 536870912
  },

  "monitor": {
    "enabled": true,
    "min_interval_ms": 1000,
    "max_processes": 500,
    "enable_temperature": true
  },

  "file_service": {
    "enabled": true,
    "root_whitelist": ["/"],
    "deny_paths": ["/proc/sysrq-trigger", "/proc/kcore"],
    "backup_before_save": true,
    "backup_keep_per_file": 5,
    "backup_max_total_bytes": 134217728,
    "max_file_size": 536870912,
    "editor_max_load_bytes": 8388608,
    "chunk_size": 65536,
    "max_chunk_size": 262144,
    "stream_window_bytes": 1048576,
    "symlink_policy": "follow",
    "confirm_token_ttl_ms": 30000,
    "tmp_ttl_ms": 86400000
  },

  "network_manager": {
    "enabled": true,
    "enable_auto_rollback": true,
    "rollback_timeout_ms": 90000,
    "rollback_timeout_min_ms": 30000,
    "rollback_timeout_max_ms": 300000,
    "rollback_on_agent_death": true,
    "backend_cache_ms": 30000,
    "vendor_backend_script": null
  },

  "command": {
    "allow_shell": true,
    "default_timeout_ms": 60000,
    "max_output_size": 1048576,
    "shell_path": "/bin/sh"
  },

  "pty": {
    "enabled": true,
    "default_shell": "/bin/sh",
    "term": "xterm-256color",
    "survive_disconnect": true,
    "reattach_ttl_ms": 1800000,
    "scrollback_bytes": 262144,
    "survive_agent_restart": false
  },

  "process_manager": {
    "enabled": true,
    "startup_probe_ms": 200,
    "reap_interval_ms": 1000,
    "log_policy": { "max_file_bytes": 10485760, "rotate_keep": 5, "mode": "reopen_signal" }
  },

  "debug": {
    "enabled": true,
    "core_search_paths": ["/var/lib/systemd/coredump", "/var/crash", "/core"],
    "core_list_limit": 100,
    "max_core_download_bytes": 2147483648
  },

  "task": {
    "idempotency_retention_ms": 86400000,
    "unknown_retention_ms": 604800000,
    "history_retention_ms": 604800000,
    "event_throttle_per_s": 10
  },

  "audit": {
    "enabled": true,
    "max_size": 104857600,
    "rotate_keep": 3,
    "detail_max_bytes": 4096,
    "record_pty_input": false
  },

  "logging": {
    "level": "info",
    "dir": "/var/log/device-agent",
    "max_file_bytes": 10485760,
    "rotate_keep": 5,
    "total_max_bytes": 52428800
  },

  "state_dir": "/var/lib/device-agent"
}
```

**注意**：

- `bind_address` 默认 `null`，与 `bind_interface` 二选一，**至少一个**（C-17）。
- **不存在** `process_manager.auto_restart` 全局开关（§2.3）。
- **不存在** `allow_plain_tcp`（§2.3）。
- 所有数值项在 `config-check` 中校验范围，越界即启动失败。

### 11.2 状态目录树

```
/var/lib/device-agent/
├── config/                      # 配置快照（只读备份）
├── certificates/                # 证书（0600）
├── tasks/
│   ├── active/<task_id>.json
│   └── history/<YYYYMMDD>.jsonl
├── transfers/
│   ├── <task_id>.json           # 续传状态
│   └── staging/                 # 临时文件
├── processes/
│   ├── <profile_id>.json        # 档案
│   └── <profile_id>.runtime.json# 运行状态（pid/pidfd/pgid/cgroup/starttime）
├── transactions/
│   ├── network.lock
│   └── network/<txn_id>/{intent,snapshot,applied,rollback_intent,rollback_done,committed}.json
├── pty/<pty_id>.json            # reattach token + 元数据
├── auth_failures.json
├── audit/
│   ├── audit.log
│   └── audit.log.{1,2,3}
└── backup/
    ├── files/<sha1(path)>/<ts>.bak
    └── hex/<sha1(path)>/<ts>.bak
```

**权限**：`/var/lib/device-agent/` 与 `/etc/device-agent/` 均 `0700`（root）。证书与凭证 `0600`。

### 11.3 Host 配置 `~/.config/host-studio/settings.json`

```json
{
  "application": { "version": "2.0.0" },
  "connection": {
    "connect_timeout_ms": 5000,
    "data_channel_timeout_ms": 1500,
    "heartbeat_interval_ms": 5000,
    "heartbeat_timeout_ms": 15000,
    "reconnect_enabled": true,
    "backoff_initial_ms": 1000,
    "backoff_max_ms": 30000,
    "backoff_jitter_pct": 20
  },
  "discovery": { "enabled": true, "port": 19002, "scan_subnets": [] },
  "ui": {
    "theme": "dark", "language": "zh_CN",
    "auto_restore_workspace": true,
    "monitor_history_points": 3600
  },
  "task": { "max_concurrent_tasks": 16 },
  "log": { "level": "info", "max_file_bytes": 10485760, "rotate_keep": 5 }
}
```

### 11.4 日志

**Agent**：`/var/log/device-agent/` 下 `agent.log`、`error.log`、`audit.log`、`network.log`、`transfer.log`。

格式（每行）：
```
2026-01-01T00:00:00.000Z INFO  [net] session=1234 peer=192.168.1.20 event=login result=ok
```

**强制脱敏**：`token`、`ticket`、`password`、`credential` 的值在落盘前替换为 `***`。日志模块必须提供 `redact()` 并在所有结构化输出路径上调用。

**总空间上限** `total_max_bytes`（默认 50MB），超出按最旧文件删除。

---

## §12 错误码体系

**集中定义在 `common/error_codes.h`，禁止各模块自定义重复含义的编号。**

| 区间 | 域 |
| --- | --- |
| 0x0000 | 成功 |
| 0x1xxx | 通用 / 参数 / 状态 / 权限 |
| 0x2xxx | 连接 / 会话 / 协议 |
| 0x3xxx | 文件 |
| 0x4xxx | 网络 |
| 0x5xxx | 命令 / PTY |
| 0x6xxx | 进程 |
| 0x7xxx | 任务 / 资源 / 事务 |
| 0x8xxx | 调试 / 扩展 |

| 码 | 名称 | 说明 |
| --- | --- | --- |
| 0x0000 | `SUCCESS` | |
| 0x1001 | `INVALID_ARGUMENT` | 参数非法 |
| 0x1002 | `INVALID_STATE` | 当前状态不允许该操作 |
| 0x1003 | `UNSUPPORTED` | 操作或能力不支持 |
| 0x1004 | `PERMISSION_DENIED` | 权限不足 |
| 0x1005 | `NOT_IMPLEMENTED` | 未实现 |
| 0x1006 | `UNKNOWN_FLAG` | 帧含未定义标志位 |
| 0x1007 | `IDEMPOTENCY_CONFLICT` | 同一幂等键参数不一致 |
| 0x2001 | `CONNECTION_FAILED` | |
| 0x2002 | `SESSION_EXPIRED` | |
| 0x2003 | `PROTOCOL_ERROR` | 帧格式/魔数/版本错误 |
| 0x2004 | `TIMEOUT` | |
| 0x2005 | `CHECKSUM_ERROR` | CRC32C 不匹配 |
| 0x2006 | `AUTH_FAILED` | 认证失败（对外不区分原因） |
| 0x2007 | `AUTH_LOCKED` | 被锁定（对外统一报 2006，此码仅审计用） |
| 0x2008 | `SESSION_TAKEN_OVER` | 会话被接管 |
| 0x2009 | `CERT_FINGERPRINT_MISMATCH` | 证书指纹变化 |
| 0x200A | `TICKET_INVALID` | 票据无效/已用/过期 |
| 0x3001 | `FILE_NOT_FOUND` | |
| 0x3002 | `FILE_ACCESS_FAILED` | 打不开/无权限/类型不符 |
| 0x3003 | `FILE_VERSION_CONFLICT` | 版本令牌不匹配 |
| 0x3004 | `FILE_CHECKSUM_FAILED` | SHA-256 不符 |
| 0x3005 | `FILE_STORAGE_FULL` | |
| 0x3006 | `SYMLINK_REJECTED` | 按 `symlink_policy=reject` |
| 0x3007 | `CONFIRM_REQUIRED` | 需 `confirm_token` |
| 0x3008 | `FILE_TOO_LARGE` | |
| 0x3009 | `BLOCK_DEVICE_ALIGNMENT` | 块设备对齐/危险模式校验失败 |
| 0x300A | `PATH_OUT_OF_WHITELIST` | 路径越界 |
| 0x4001 | `NETWORK_INTERFACE_NOT_FOUND` | |
| 0x4002 | `NETWORK_CONFIG_FAILED` | |
| 0x4003 | `NETWORK_ROLLBACK_FAILED` | |
| 0x4004 | `ETHTOOL_NOT_SUPPORTED` | |
| 0x4005 | `NETWORK_BACKEND_CONFLICT` | 多后端并存 |
| 0x5001 | `COMMAND_EXEC_FAILED` | |
| 0x5002 | `COMMAND_TIMEOUT` | |
| 0x5003 | `COMMAND_OUTPUT_LIMIT` | 输出截断（非错误，但需告知） |
| 0x5004 | `PTY_SESSION_NOT_FOUND` | |
| 0x5005 | `PTY_REATTACH_FAILED` | token 无效或已过期 |
| 0x6001 | `PROCESS_NOT_FOUND` | |
| 0x6002 | `PROCESS_START_FAILED` | |
| 0x6003 | `PROCESS_STOP_FAILED` | |
| 0x6004 | `PROCESS_PERMANENTLY_FAILED` | 超出重启次数 |
| 0x7001 | `TASK_NOT_FOUND` | |
| 0x7002 | `TASK_CANCEL_FAILED` | 含 `cancel_rejected` 原因 |
| 0x7003 | `RESOURCE_LIMIT` | |
| 0x7004 | `NETWORK_TXN_BUSY` | 全局事务锁被占（跨域统一码） |
| 0x7005 | `STREAM_NOT_FOUND` | |
| 0x7006 | `STREAM_RESET` | |
| 0x7007 | `WINDOW_EXCEEDED` | 违反流控 |
| 0x8001 | `ELF_PARSE_FAILED` | |
| 0x8002 | `CORE_NOT_FOUND` | |
| 0x8003 | `EXTENSION_ERROR` | |
| 0x8004 | `EXTENSION_NOT_FOUND` | |

**规则**：

- 同一含义**只能有一个码**。"事务忙"统一用 `0x7004`，网络域不再单列。
- 业务错误走 `RESP` + `FLAG_FAILED` + `code`；协议错误走 `ERROR` 帧。二者不混用。
- `errorMessage` 面向开发者（英文、含上下文）；UI 展示用本地化映射表 + `errorMessage` 折叠显示。

---

## §13 工程结构、构建与交叉编译

### 13.1 目录（在现有骨架上扩展）

```
EmbeddedRemoteStudio/
├── CMakeLists.txt
├── cmake/
│   ├── toolchain-armv7hf.cmake
│   ├── toolchain-aarch64.cmake
│   ├── toolchain-x86_64-linux.cmake
│   └── StudioOptions.cmake
├── docs/
│   ├── design.md               # 本文件
│   ├── protocol.md             # 帧/消息/错误码速查（从本文件派生）
│   └── build.md                # 构建与部署
├── common/                     # C++11，无 Qt
│   ├── protocol.hpp/.cpp       # 帧编解码（§4.2）
│   ├── crc32c.hpp/.cpp         # 软件实现（表驱动，勿依赖 SSE4.2）
│   ├── transport.hpp           # ITransport（§4.1）
│   ├── tcp_transport.hpp/.cpp
│   ├── memory_transport.hpp/.cpp
│   ├── mux.hpp/.cpp            # 流复用与流控（§7）
│   ├── message.hpp/.cpp        # 信封与 JSON 辅助
│   ├── task.hpp/.cpp           # TaskInfo + 状态机（§6）
│   ├── error_codes.h
│   └── version.h
├── agent/
│   ├── main.cpp
│   ├── core/                   # AgentCore, Config, Logger, ResourceManager
│   ├── net/                    # net-loop, Connection, TlsTransport
│   ├── session/                # SessionManager, AuthManager, Ticket
│   ├── task/                   # TaskManager, IdempotencyStore
│   ├── system/                 # SystemMonitor, CapabilityManager
│   ├── file/                   # FileManager, EditorService, HexService
│   ├── transfer/               # TransferManager
│   ├── network/                # NetworkManager, EthtoolManager, Diagnostics
│   ├── txn/                    # TransactionStore, TxnGuard(子进程), BackendDetect
│   ├── command/                # CommandExecutor, PtySessionManager, TemplateManager
│   ├── process/                # ProcessSupervisor, ProcessInstance, RestartPolicy
│   ├── debug/                  # ElfAnalyzer, CoreDumpManager, SysLogReader
│   ├── audit/                  # AuditManager
│   ├── recovery/               # RecoveryManager
│   ├── discovery/              # UdpDiscovery
│   └── extension/              # IDeviceExtension, Registry
├── host/
│   ├── main.cpp
│   ├── session/                # DeviceSession, ControlLink, DataLink, ReconnectPolicy
│   ├── protocol/               # FrameCodec(Qt), RequestRouter
│   ├── task/                   # TaskStore
│   ├── db/                     # Database, migrations/
│   ├── services/               # Discovery, CredentialStore, Logger
│   └── ui/                     # mainwindow + 每页面一个子目录
├── deploy/                     # agent.json, systemd unit, install.sh
├── tests/
│   ├── unit/                   # 协议、CRC、路径、任务状态机、mux
│   ├── fuzz/                   # libFuzzer: protocol decoder
│   ├── integration/            # Python 端到端（含故障注入）
│   └── fixtures/
└── scripts/
    ├── build-linux.sh
    ├── build-windows.bat
    ├── build-arm.sh
    └── package.sh
```

### 13.2 CMake 选项

| 选项 | 默认 | 说明 |
| --- | --- | --- |
| `STUDIO_AGENT` | Linux=ON | 构建 Agent |
| `STUDIO_HOST` | ON | 构建 Host |
| `STUDIO_TESTS` | ON | 单元/集成测试 |
| `STUDIO_FUZZ` | OFF | libFuzzer harness |
| `STUDIO_WITH_ICONV` | OFF | GBK 等编码支持 |
| `STUDIO_STATIC` | OFF | Agent 静态链接（OpenSSL/json-c 静态库） |
| `STUDIO_SANITIZE` | OFF | `-fsanitize=address,undefined` |
| `STUDIO_STRICT_WARNINGS` | ON | `-Wall -Wextra -Werror`（CI 开启） |

**目标属性必须显式设置**：`studio_protocol` 与 `device-agent` 用 `CXX_STANDARD 11`；`host-studio` 用 `CXX_STANDARD 17`。**CI 必须验证 Agent 在 `-std=c++11 -pedantic-errors` 下编译通过**。

### 13.3 依赖策略

| 组件 | Agent | Host |
| --- | --- | --- |
| JSON | **json-c**（现状，保留） | Qt `QJsonDocument` |
| TLS | OpenSSL 1.1.1+（mbedTLS 作为编译开关 `STUDIO_TLS_MBEDTLS`，**P5 再做**） | Qt `QSslSocket` |
| 压缩 | 无 | 无 |
| 测试 | CTest + Python3 | CTest + Qt Test（offscreen） |

**禁止新增**：Boost、protobuf、gRPC、spdlog、fmt、nlohmann。理由：嵌入式工具链精简，且现有代码已用 json-c/OpenSSL，换库是纯成本。

**glibc 内存**：Agent 启动时 `mallopt(M_ARENA_MAX, 1)`，避免多线程 arena 膨胀（对 20~30MB 目标至关重要）。

### 13.4 交叉编译

`cmake/toolchain-armv7hf.cmake` 示例（注意 `${...}` 是 CMake 变量展开）：

```cmake
set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR arm)
set(TOOLCHAIN_PREFIX arm-linux-gnueabihf)
set(CMAKE_C_COMPILER   ${TOOLCHAIN_PREFIX}-gcc)
set(CMAKE_CXX_COMPILER ${TOOLCHAIN_PREFIX}-g++)
set(CMAKE_FIND_ROOT_PATH /opt/sysroot-armv7hf)
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_CXX_FLAGS "-march=armv7-a -mfpu=neon-vfpv4 -mfloat-abi=hard" CACHE STRING "")
```

**必须验证**：`readelf -A <binary>` 的 Tag_ABI_VFP_args 与目标一致；`ldd` 依赖的 libc 版本不高于目标。

**产物**：`device-agent-armv7hf.tar.gz` / `device-agent-aarch64.tar.gz` / `device-agent-x86_64.tar.gz`，各含 `bin/` `config/` `scripts/` `service/` `README.md`。

### 13.5 systemd 单元

`deploy/device-agent.service`：

```ini
[Unit]
Description=Device Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/device-agent start
ExecReload=/bin/kill -HUP $MAINPID
Restart=always
RestartSec=3
LimitNOFILE=4096
# 注意：不要设 ProtectSystem=strict，Agent 需要写 /etc 与 /var
MemoryMax=192M

[Install]
WantedBy=multi-user.target
```

无 systemd 时用 `scripts/start.sh`（`nohup` + pidfile + 简单 watchdog）。

---

## §14 测试策略

### 14.1 分层

| 层 | 工具 | 覆盖 |
| --- | --- | --- |
| 单元 | CTest | 帧编解码、CRC32C、路径规范化、任务状态机、mux 流控、幂等键、重启策略 |
| Fuzz | libFuzzer | `protocol::Decoder`、JSON 信封解析、ELF 头解析 |
| 集成 | Python3（扩展 `tests/integration.py`） | 真实 Agent 二进制 + TLS + 双通道 + 全模块 happy path |
| 故障注入 | `tc netem` + `LD_PRELOAD` + qemu | 见 14.3 |
| GUI | Qt Test（offscreen） | 连接、页面切换、任务中心、高 DPI |
| 长稳 | 脚本 | 24h 运行，监控 RSS/句柄/任务积压 |

### 14.2 必须有的单元测试（按风险排序）

1. **Decoder**：逐字节喂入、跨帧边界、`payload_len` 为 0 / 1 / 上限 / 上限+1 / 0xFFFFFFFF、CRC 错、magic 错、版本错、flags 未知位。
2. **CRC32C**：与已知向量比对（`"123456789"` → `0xE3069283`）。
3. **路径安全**：`/data2` vs `/data` 前缀误判、`..` 逃逸、符号链接、空路径、超长路径。
4. **原子写**：目标为符号链接 / 硬链接 / 只读文件 / 无权限目录 / 空间不足（用限容 tmpfs 模拟）。
5. **任务状态机**：所有合法转移、非法转移被拒、`rev` 单调、取消竞态裁决。
6. **Mux 流控**：窗口耗尽阻塞、ACK 推进、NACK 重传、乱序缓冲、窗口越界拒绝。
7. **重启策略**：窗口内 N 次、稳定后清零、退避上限。
8. **后端探测**：mock 文件系统下 NM/networkd/ifupdown/冲突检测。

### 14.3 故障注入（**必做，不是可选**）

| 场景 | 手段 |
| --- | --- |
| 丢包/乱序/延迟 | `tc qdisc add dev lo root netem loss 5% reorder 25% delay 50ms` |
| `write`/`fsync`/`rename` 返回 `EIO` | `LD_PRELOAD` 注入库，第 N 次调用失败 |
| `ENOSPC` | 挂载限容 tmpfs（`mount -t tmpfs -o size=8M`） |
| 拔网线 | `ip link set <if> down`（在测试网卡上） |
| Agent 被 SIGKILL | `kill -9`，然后验证 `txn-guard` 仍执行回滚 |
| 设备断电 | qemu `system_reset`，或专用测试机上 `echo b > /proc/sysrq-trigger` |
| 极大量 Shell 输出 | `yes` / `cat /dev/urandom`，验证 1MB 截断且 Agent 内存不涨 |
| PID 复用 | 快速 fork 退出，验证 pidfd/starttime 校验拒绝误杀 |

### 14.4 CI 门禁

- 编译：`-Wall -Wextra -Werror`，Agent 在 `-std=c++11 -pedantic-errors` 下通过。
- 单元测试全绿。
- Fuzz 至少 60 秒无 crash。
- 集成测试全绿（Linux x86_64）。
- **禁止**在 CI 中跳过故障注入测试（可用 `STUDIO_FAST_TESTS=1` 缩短时长，但不得跳过）。

---

## §15 里程碑与任务分解

**每个里程碑必须独立可验收、可回滚。** 顺序不可调换（后一个依赖前一个的接口稳定）。

### Phase 0：地基

| # | 任务 | 验收 |
| --- | --- | --- |
| P0-1 | 帧头升级到 v3：加 CRC32C，Decoder 三态 + 视图 API | 单元测试全绿；fuzz 60s 无 crash |
| P0-2 | `ITransport` + `TcpTransport` + `TlsTransport` + `MemoryTransport` | 现有 Agent/Host 经新抽象连通 |
| P0-3 | 会话状态机 + takeover + 数据通道 ticket 重签 | 两 Host 抢连，后者接管，前者收到事件并被断开 |
| P0-4 | `config-check` 全量校验（C-17 等） | 缺 `bind_interface` 时启动失败并给出明确错误 |
| P0-5 | 日志脱敏 + 错误码集中定义 | 单元测试验证 token 不出现在日志 |
| P0-6 | 现有 `directory/upload/download` 迁入模块框架（行为不变） | 现有集成测试仍通过 |

**出口**：双端能连、能查系统信息、能传文件；硬约束 C-01~C-05 有对应测试。

### Phase 1：核心可用

| # | 任务 | 验收 |
| --- | --- | --- |
| P1-1 | `Mux` + 流控（窗口/ACK/NACK/重排） | 单元测试；千兆环回吞吐 ≥ 60MB/s |
| P1-2 | 单端口模式 + Host 自动降级 | 关闭 19001 端口仍能完整工作 |
| P1-3 | `TaskManager` + `rev` + 幂等键落盘 | 重连后任务状态不回退；重复 key 挂接同一任务 |
| P1-4 | `ResourceManager` + 全部上限生效 | 触顶返回 `7003`，不 OOM |
| P1-5 | `TransferManager` 窗口化上传下载 + 断点续传 | 100MB 传输 + 中途断线续传成功 |
| P1-6 | 原子写（元数据保留 + 符号链接策略） | 符号链接/硬链接/只读目标用例全过 |
| P1-7 | `TransactionStore` WAL 基础设施 + `txn-guard` 进程 | **用文件事务验证**：SIGKILL Agent 后 guard 仍完成回滚 |
| P1-8 | `SystemMonitor` 订阅 + 二进制样本帧 + `MemAvailable` 回退 | mock procfs 下正确降级 |
| P1-9 | `CapabilityManager` 全项探测 | 探测结果与实际能力一致 |

**出口**：能稳定远程管理一台真实板子（监控、文件、传输）；故障注入下不丢数据。

### Phase 2：终端与编辑

| # | 任务 | 验收 |
| --- | --- | --- |
| P2-1 | `CommandExecutor` argv + shell 双模式 + 输出截断 | `yes` 输出 1MB 截断且内存稳定 |
| P2-2 | `PtySessionManager` + 断线存活 + reattach + 独立背压 | `cat /dev/urandom` 不拖垮 Agent；重连恢复终端 |
| P2-3 | 命令模板系统（Host 表单 + Agent 侧二次校验） | 注入尝试被拒 |
| P2-4 | `EditorService` 版本令牌 + 备份 + 编码/EOL | 并发修改触发 `3003` |
| P2-5 | `HexService` 只读 + 定长覆写 + 块设备对齐 | 块设备非对齐写入被拒 |

### Phase 3：网络与进程

| # | 任务 | 验收 |
| --- | --- | --- |
| P3-1 | `NetworkManager` 查询（Netlink 全项 + 降级） | 与 `ip` 输出一致 |
| P3-2 | 后端探测 + 冲突拒绝（§8.1） | 人为造冲突，修改被拒 |
| P3-3 | 配置修改经后端 + 持久化 | 重启设备后配置仍在 |
| P3-4 | `NetworkTxnManager` + 快照 + 触发器 + 迟到确认 | 断电恢复判定表全部场景通过 |
| P3-5 | `EthtoolManager` 查询/修改 + 修改后回读 | 回读与修改意图一致或被明确拒绝 |
| P3-6 | 网络诊断各项独立可用性 | 裁剪环境（删 `ping`/`tracepath`）下正确降级 |
| P3-7 | `ProcessSupervisor` + subreaper + cgroup + 重启窗口 | daemonize 的程序能被正确归属与停止 |
| P3-8 | 进程日志三模式 + 滚动 | `agent_pipe` 模式下不阻塞业务 |

### Phase 4：调试、审计、恢复

| # | 任务 | 验收 |
| --- | --- | --- |
| P4-1 | `ElfAnalyzer` 内部解析 + `readelf` 补充 | 32/64 位、大小端均正确；不执行目标文件 |
| P4-2 | `CoreDumpManager` 含 `core_pattern` 管道检测 | 管道模式显示正确提示 |
| P4-3 | 系统日志（dmesg/kmsg/journal） | `dmesg_restrict=1` 时正确报错 |
| P4-4 | `AuditManager` + 查询/导出 | 敏感项脱敏验证 |
| P4-5 | `RecoveryManager` 全表恢复（§9.13） | SIGKILL 后重启，任务/程序/事务全部正确恢复 |
| P4-6 | 24 小时长稳 | RSS 增长 < 5%，句柄不泄漏 |

### Phase 5：扩展与打包

| # | 任务 | 验收 |
| --- | --- | --- |
| P5-1 | `ExtensionManager` 接口 + 编译期注册 + 示例扩展（GPIO 只读） | Host 按能力显示页面 |
| P5-2 | UDP 发现 + Host 扫描 UI | 未知 IP 的板子能被发现并连接 |
| P5-3 | `SerialTransport` 实现 | 经 UART 完成一次查询 |
| P5-4 | 多设备批量只读诊断 + 批量部署 | 危险操作禁止批量（§10.6） |
| P5-5 | 交叉编译产物 + 安装包 + 部署文档 | armv7hf/aarch64 在真机跑通 |
| P5-6 | Windows 打包（windeployqt）与 Linux AppImage | 双平台安装启动 |

---

## §16 验收标准

### 16.1 功能验收

| 编号 | 验收内容 | 判定标准 |
| --- | --- | --- |
| F01 | 双平台连接 | Windows 与 Linux Host 均能连接并完成认证 |
| F02 | 多设备 | 多设备独立连接，单设备断开不影响其他 |
| F03 | 系统监控 | CPU/内存/磁盘/网络数值与 `top`/`free`/`df`/`ip -s` 偏差 < 5% |
| F04 | 文件管理 | 浏览/创建/删除/上传/下载；懒加载无递归爆栈 |
| F05 | 在线编辑 | 打开/编辑/备份/保存；版本冲突被检出 |
| F06 | HEX | 分页查看 + 定长覆写；大文件不整载 |
| F07 | 网络管理 | 查询与修改；重启后配置保留 |
| F08 | ethtool | 查询全部支持项；修改后回读一致 |
| F09 | 网络回滚 | 未确认自动恢复；断电场景按判定表恢复 |
| F10 | 命令模板 | 参数表单 + 二次校验；注入被拒 |
| F11 | Root Shell | 完整交互（颜色、Ctrl+C、方向键、resize） |
| F12 | 多终端 | ≥ 4 个 PTY 并行；断线可 reattach |
| F13 | 程序托管 | 启停/重启/KILL；进程组整体终止 |
| F14 | 实时日志 | 持续输出不丢不卡；`agent_pipe` 模式不阻塞 |
| F15 | 自动重启 | 窗口内 N 次；稳定后清零；超限永久失败 |
| F16 | ELF 分析 | 32/64、大小端正确；不执行 |
| F17 | Core Dump | 列表/下载；管道模式提示正确 |
| F18 | 审计 | 关键操作可追踪；敏感项脱敏 |
| F19 | 故障恢复 | SIGKILL 后任务/程序/事务正确恢复 |
| F20 | 设备扩展 | 新增扩展仅需加文件 + 注册一行 |
| **F21** | **带外发现** | IP 未知的板子可被发现并连接 |
| **F22** | **单端口模式** | 仅 19000 端口可达时全功能可用 |
| **F23** | **会话接管** | 第二连接接管，第一连接收到事件并断开，任务继续 |

### 16.2 性能指标（**必须是实测值，不是愿望**）

| 项 | 目标 | 测量方法 |
| --- | --- | --- |
| Agent 空闲 RSS | ≤ 30 MB（OpenSSL 动态链接）；≤ 24 MB（mbedTLS，P5 验证） | `/proc/pid/status` VmRSS，稳定 5 分钟后 |
| Agent 空闲线程数 | ≤ 4 | `/proc/pid/status` Threads |
| 控制指令延迟 | **p50 < 20 ms，p99 < 100 ms**（局域网） | 1000 次 `PING` 往返统计 |
| 文件传输吞吐 | ≥ 60 MB/s（千兆环回，单流） | 大文件传输实测 |
| 心跳开销 | 空闲时 CPU < 0.5% | `top` 60s 平均 |
| 24h 长稳 | RSS 增长 < 5%，无句柄泄漏 | 前后对比 `ls /proc/pid/fd \| wc -l` |
| 命令输出洪泛 | `yes` 运行 10s，Agent RSS 增长 < 2MB | |

**注意**：原方案的"控制指令 < 200ms"已被否决——那个数字松到会诱导实现走轮询。

### 16.3 可靠性验收（场景必须实跑，不得只写文档）

Host 强杀 / Agent SIGKILL / 设备断电 / 网络中断 / 上传中断 / 磁盘满 / 网络配置失败 / 配置成功未确认 / 受管程序崩溃 / Shell 输出洪泛 / 多任务并发 / PID 复用 / 证书指纹变化。

**重点**：任何异常都不得导致 Agent 无限占用资源；连接断开不得导致盲目重放修改类操作；网络事务未确认时不得永久丢失回滚能力。

### 16.4 跨平台验收

Windows 与 Linux 分别完成：安装启动、连接、TLS、文件操作、终端、网络管理、程序管理、数据库读写、日志导出、100%/150%/200% 缩放。

---

## §17 编码规约

### 17.1 通用

- Agent 与 `common/` 只用 **C++11**。禁用 `auto` 返回类型推导、`std::make_unique`、`if constexpr`、结构化绑定、`std::string_view`、`std::optional`。
- Host 用 **C++17**。
- 头文件用 `#pragma once`（现状已如此）。
- 命名：类型 `PascalCase`，函数 `camelCase`，成员 `camelCase_`（尾下划线），常量 `kPascalCase`，宏仅用于条件编译且全大写。
- 禁止裸 `new`/`delete`；用 `std::unique_ptr`/`std::shared_ptr` 或栈对象。
- 禁止 `using namespace` 于头文件。
- 所有 `switch` 覆盖 `enum class` 时**必须**有 `default` 或穷举全部枚举（开启 `-Wswitch-enum`）。

### 17.2 错误处理

- 库代码**不抛异常**（Agent 侧）；用返回码 + 输出参数。
- 所有系统调用失败必须检查 `errno` 并记录（含 `strerror`）。
- 禁止静默吞掉错误。至少 `LOG_WARN`。
- 资源获取用 RAII（`ScopedFd`、`ScopedDir`、`ScopedLock`），**必须**提供。

### 17.3 并发

- 每个共享状态明确归属一个线程或一把锁，在头文件注释中写明。
- 锁顺序必须文档化；禁止在持锁时做 IO 或调用回调。
- `net-loop` 线程**禁止**任何阻塞调用（包括 `fsync`、`fork`、外部命令）。
- 条件变量等待**必须**带超时（便于关闭）。

### 17.4 安全编码

- 所有来自 Host 的字符串在用于路径/命令/JSON 键前必须校验。
- 禁止 `system()`、`popen()`。外部命令一律 `fork`+`execve`，参数逐个进 `argv`。
- 禁止 `sprintf`、`strcpy`、`strcat`。用 `snprintf`、`std::string`。
- 所有整数参与长度计算时检查溢出（`__builtin_mul_overflow` 或显式判断）。

### 17.5 提交与文档

- 每个 Phase 结束时更新 `docs/design.md` 中受影响的小节，并在 `CHANGELOG.md` 记录。
- 每个公开接口（`common/*.hpp`、`IDeviceExtension`）必须有注释说明：线程安全、所有权、失败语义。
- **测试与实现同提交**，不得后补。

### 17.6 实现顺序纪律

1. **先接口，后实现**：§3.3 与 §2.2 列出的接口必须在写业务代码前定稿并编译通过（哪怕实现是 `return UNSUPPORTED`）。
2. **先单元测试，后集成**：协议、路径、状态机三类必须有单元测试才能进入集成。
3. **禁止跨 Phase 提前实现**：Phase N 不得依赖 Phase N+1 的代码。
4. 遇到本文件未覆盖的设计选择：选**保守**方案（拒绝而非放行、显式而非隐式、有上限而非无上限），并在提交信息中说明。
