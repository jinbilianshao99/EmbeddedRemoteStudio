# EmbeddedRemoteStudio

第一次使用，请先看[本机快速上手](docs/guides/quickstart.md)。它只让文件服务访问一个新建的练习目录，证书、凭据和状态单独存放。

[文档导航](docs/README.md) · [编译安装](docs/guides/build-and-install.md) · [操作手册](docs/guides/user-guide.md) · [升级](docs/guides/upgrade.md) · [排错](docs/guides/troubleshooting.md) · [验收](docs/guides/acceptance.md)

在 Linux x86_64 构建机上运行 `./build-all.sh` 可生成五个发布包。工具链、离线输入和单平台用法见[一键打包](docs/guides/build-and-install.md#一键打包)。

> **实现依据**：[docs/design.md](docs/design.md) 是唯一的架构与需求基线（V2.0）。实现任何功能前先读它；与本文档或现有代码冲突时，以 design.md 为准。
>
> **参考资料**：[ERS3 协议速查](docs/protocol.md) · [首轮审查](docs/review/README.md) · [历史验收记录](docs/verification.md)。历史记录里的测试结果和离线依赖清单只适用于当时的版本和环境。
>
> **部署提示**：旧配置若未指定文件服务根，仍兼容 `/`。实际接入前应显式限制 `file_service.root_whitelist`，并将凭据、状态与可浏览数据分离。

Agent 使用 C++11、OpenSSL 和 json-c。Host 使用 C++17、Qt 6 Widgets、Network 和 Sql，并需要 Qt SQLite 插件。默认控制端口和数据端口为 19000 和 19001。

## 编译与测试

在项目目录运行：

```sh
cmake -S . -B build -G Ninja
cmake --build build
ctest --test-dir build --output-on-failure
```

可用 `-DSTUDIO_HOST=OFF` 单独构建设备端。测试需要 Python 3 和 openssl 命令。标准测试与额外的隔离回环测试用途不同，请见[构建与验证分层](docs/build.md#区分生产测试与隔离验证)。

## 本机运行

按照[快速上手](docs/guides/quickstart.md)创建独立的实验目录，使用[回环示例](examples/loopback/README.md)生成本次实验的 `agent.json`。从存放测试凭据的 Agent 工作目录执行 `device-agent config-check agent.json`（未安装时使用可执行文件的绝对路径）。显示 `Agent configuration valid` 只表示配置校验通过，尚未启动服务。

示例仅绑定 `127.0.0.1`。不要把部署样例 `deploy/agent.json` 直接当作受限实验配置，也不要将它覆盖。实际部署时，证书 SAN 要匹配使用的目标名称或 IP；相对路径以 Agent 的工作目录为准。

## 协议

控制连接发送 AUTH 模块 LOGIN 请求，JSON 包含 operation 和 token。响应帧头携带会话 ID，JSON 返回一次性 ticket。数据连接发送同一会话的 BIND 请求，携带 ticket。已认证的两条连接均支持 PING。控制通道 SYS_MON 模块的 GET_SYSTEM_INFO 返回主机名、架构、内核、运行秒数、物理内存和根分区可用字节。非法认证和会话请求会断开连接。

Host 使用独立的设备标签页，可同时连接多台设备，每台 Agent 只接受一个活动控制会话。设备档案和信任指纹在本地 SQLite 中保存，Token 默认仅保留在当前窗口内。登录后可在设备设置中明确选择系统凭据库；SQLite 只写设备绑定引用，不写 Token。系统凭据库不可用时请手动输入，不能改存明文。

在 Host 的“网卡与路由”页可查看设备各网口的 IPv4/IPv6 地址、管理状态、链路状态及收发累计字节、错误和丢包计数。当前页每两秒刷新一次。控制通道 Network 模块支持 LIST_INTERFACES 请求，以 data 数组返回各接口。驱动未提供的计数在界面中显示为“—”。

“文件浏览”页支持输入绝对路径、双击目录、返回上级和翻页。每页最多 128 项，显示名称、类型、大小与八进制权限。控制通道 File 模块使用 LIST_DIRECTORY 打开目录，NEXT_DIRECTORY_PAGE 读取同一目录的后续页，两者均传 path。游标属于当前控制连接，重新打开目录会重置游标。该列表反映读取时的目录内容。


选中文件浏览页中的普通文件，点击“下载选中文件”并选择本地保存路径。单文件上限为 512 MiB，同一 Host 会话可同时下载一个文件。Agent 每块最多发送 64 KiB，并在末尾返回字节数和 SHA-256。Host 校验完整后原子提交本地文件，失败时丢弃临时文件。Agent 跟踪下载期间的源文件元数据，检测到变更时返回错误。符号链接、特殊文件及 procfs/sysfs 条目无法直接下载。

已绑定的数据通道接受 Xfer 模块的 DOWNLOAD 请求。请求包含 path 和非零 stream，响应沿用请求 ID 与 stream。Chunk 从序号 0 开始递增，设置 More。成功响应设置 Fin，其序号等于已发送块数，JSON 包含 size 和 sha256。失败响应设置 Fin 和 Failed，序号为 0，JSON 包含 error。


点击“上传到当前目录”可选择本地文件。桌面会话每次执行一个上传或下载，单文件上限 512 MiB。上传沿用本地文件名，目标目录需可写且支持硬链接。Agent 以权限 0600 在目标目录创建临时文件，校验长度和 SHA-256、同步数据后原子发布。已有同名文件会保留，连接中断或校验失败时会清理临时文件。成功后可点击“打开”刷新目录。若在提交后收到连接错误，可刷新目录核对结果。

数据通道 Xfer 模块的 UPLOAD 请求包含 path、size 和非零 stream。Agent 发送序号 0 的空 More 响应表示就绪。Host 每发送一个最多 64 KiB 的 More Chunk 就等待 Agent 确认，确认帧的序号等于下一块序号。最后用 Fin Chunk 发送 32 字节原始 SHA-256。成功时 Agent 返回同序号空 Fin 响应。失败时返回序号 0 的 Fin | Failed 响应，其 JSON 包含 error。

## Phase 0

验收条件、协议接口及错误码见 [Phase 0 验收](docs/phase-0.md)，开发记录见 [CHANGELOG](CHANGELOG.md)。

## 系统资源监控

“系统监控”页每两秒查询一次。CPU 总量和各核以设备端两次计数差计算，首次或计数回退时显示“—”。内存可用量优先使用 MemAvailable，旧内核回退至空闲内存并标记为估算。页面还显示 1 / 5 / 15 分钟负载、Swap 和根分区容量。

## 任务中心

“任务中心”可以异步运行三条设备诊断命令（uname -a、uptime、df -h），并查看状态、退出码和输出。Agent 使用固定 argv 和可执行文件路径，按设备环境提供命令。诊断单次限时 10 秒。并发受 resource.max_workers 和 resource.max_tasks 共同限制，超出返回 7003。单任务默认保留 1 MiB 输出，列表提供前 4 KiB，完整保留内容可分页保存。可取消仍在运行的诊断。控制会话断开后，Agent 继续执行已提交的诊断，并持久保存最多 64 条记录。具有相同幂等键的重复请求绑定到已存在任务，进程重启时未完成记录显示 UNKNOWN。

Host 在同一页面显示本地上传下载状态。命令输出通过任务列表轮询读取。上传提交结果因断线无法确认时，任务标记 UNKNOWN，可重新连接后刷新目录核对。

控制通道 Command 模块的 RUN_DIAGNOSTIC 接收 command（uname、uptime 或 df），返回 task_id。Task 模块的 LIST_TASKS 返回设备任务，CANCEL_TASK 接收 task_id。任务输出使用 output_base64 表示，truncated 表示截断。

## 在线文本编辑

在“文件浏览”选中普通文件后点击“编辑选中文件”。编辑器支持 128 KiB 以内的 UTF-8 和 ASCII，保留 UTF-8 BOM 以及统一的 LF 或 CRLF。保存支持 Ctrl+S。连接中断时本地未保存的文本会留在编辑器中，退出应用时会提示确认。

保存时 Agent 检查文件标识和纳秒级修改时间，在同一目录中写入独立备份和临时文件，再原子替换目标。备份保留旧内容，名称以 ers-backup- 开头。Agent 会尝试保留权限、属主和文件扩展属性，失败时会返回错误。符号链接、虚拟文件和具有多个硬链接的目标有限制。

版本冲突时可“读取远端对照”，并选择将对照版本作为新的保存基线来保留本地内容。该选择仅更新版本，下一次按保存时仍会校验并先备份。Agent 内的保存操作串行处理。对于其他程序直接写文件，Agent 在原子替换前重新核对元数据，最后一次核对与替换之间仍存在极短的并发窗口。

控制通道 File 模块的 READ_TEXT 接收 path，返回 text 和 version。SAVE_TEXT 接收 path、version 和 text，返回新 version 与 backup 文件名。版本冲突返回错误码 0x3003。

## HEX 编辑

在“文件浏览”选择普通文件后点击“以 HEX 打开”。每页读取 4096 字节，显示偏移、十六进制和 ASCII。可翻页、按十六进制偏移跳转、查找当前页或流式搜索整个文件。编辑区支持定长替换当前页的字节，预览以加粗行标识和原页的不同。

可分页查看不超过 512 MiB 的文件。保存限于不超过 16 MiB 的文件，替换内容需与原页字节数一致。Agent 流式生成备份和新文件，未修改的页前缀与后缀原样保留。保存采用与文本编辑相同的版本检查、属性保留、同步和原子替换，通过后重新读取当前页。

控制通道 File 模块的 READ_HEX 接收 path 和以字节表示的页对齐 offset，返回 offset、size、version、editable 和 hex。SAVE_HEX 另需 version 及替换整页的 hex，返回新版本、备份名及文件长度。FIND_HEX 接收十六进制 pattern、起始 offset，并返回最多 100 个匹配偏移和继续搜索位置。

网络中断后，Host 使用同一设备档案自动重连，重试间隔从 1 秒递增至最多 30 秒。重连创建新的认证会话，编辑保存、诊断命令等操作需要重新确认。Host 持有下载临时文件时，会在同一设备证书下提交已收字节数及其 SHA-256。Agent 校验该前缀后一边续传剩余字节，一边计算整文件校验值。退出 Host 或主动取消重连会清除未完成的临时文件。

DOWNLOAD 的可选 offset 和 prefix_sha256 分别表示已接收字节数及其 SHA-256。续传流中的块序号从 0 重新开始，完成响应仍返回整文件大小和 SHA-256。

支持 `mux_window_bytes` 的两端按字节窗口传输文件。默认窗口 1 MiB，块长 64 KiB，接收端按序提交并可请求补传缺块。

配置 file_service.checkpoint_directory 后可启用上传续传。Agent 使用仅服务账户可访问的目录保存已同步的数据，最多保留四项，超过 24 小时的闲置断点在下次上传时清理。目标文件仍在全部数据校验后发布。重连时 Host 用同一上传标识查询保存的偏移及前缀 SHA-256，并与本地文件核对。提交后丢失回复时仍记为 UNKNOWN，以免盲目重复发布。Host 进程退出后，当前版本没有界面恢复该上传标识。

UPLOAD_RESUMABLE 在普通上传参数之外接收 64 个小写十六进制字符组成的 upload_token，初次响应返回 offset 和 prefix_sha256。后续块序号从 0 开始，最后的 SHA-256 覆盖整个文件。处于上传流中的 Task/CANCEL_TASK 请求可清除对应断点。


## 网络、程序与调试

- 网卡页展示 IPv4/IPv6、MAC、MTU、驱动、双工和速率，以及 Netlink 单播路由和 DNS。设备侧显式配置 `network_manager.enable_mtu_transactions` 后，可以提交 MTU 和地址事务，默认 90 秒确认窗口。检测到托管后端时拒绝修改。独立 guard 在 Agent 被终止、超时或收到取消请求后依据持久记录回滚。guard 意外退出时，Agent 会在维护周期内重启恢复进程。超时产生回滚意图后，撤销动作开始前仍可确认。地址删除在有 IPv4 次要地址等需要额外快照的情形会被拒绝。
- `process_manager.profiles` 由设备管理员配置。界面可启动、停止、重启和强制停止已配置程序，对程序组发送信号，并分别展示标准输出和标准错误。强制停止须在 30 秒内确认。异常重启支持时间窗口、稳定运行后清零和带抖动的指数退避，超限时停止并写入审计。Agent 重启后比对 boot ID、PID 和进程启动时间，识别仍运行的程序。
- `pty.enabled` 默认为关闭。启用后，界面可以打开最多四个设备终端，通过 TLS 控制通道交换输入和输出。断开后会话在设备端最多保留 30 分钟，原窗口可凭重连凭证恢复。终端使用 libvterm，默认 TERM 为 xterm-256color。可用 `pty.term` 选择 vt100，用 `pty.survive_disconnect` 关闭断线保留。每个终端拥有独立的 `pty.scrollback_bytes` 缓冲，满时暂停读取。
- 调试中心可解析 32/64 位及大小端 ELF 头、程序解释器和依赖项，并查询 Core Dump 模式与内核日志权限。调试页按 `debug.core_search_paths` 列出转储，支持大小与时间筛选、校验下载、删除确认和未压缩 ELF 转储的 NT_FILE 映射提示。下载默认上限 2 GiB。
- 审计页按操作、地址或结果筛选最近记录，支持 JSON 或 CSV 导出。审计日志滚动保存，输入命令、认证凭证和文件内容不进入审计。
- `extensions.gpio` 可配置已由板端导出的 GPIO 编号，界面只读展示其电平与方向。设置 `discovery.enabled` 后可用设备菜单发起 UDP 发现。发现应答中的 SPKI 指纹在实际 TLS 连接时再次核对。

## 安装与交叉构建

```sh
cmake --preset linux-release
cmake --build --preset linux-release
ctest --preset linux-release
cpack --config build-linux-release/CPackConfig.cmake
```

使用 MSVC 2022 的 x64 开发环境和 Windows Qt 6 SDK 时，可运行 `cmake --preset windows-release` 与 `cmake --build --preset windows-release`。安装阶段可用 Qt 部署脚本收集依赖。Linux 归档仍需目标环境安装共享库。

构建与交叉编译步骤见 [docs/build.md](docs/build.md)。交叉构建时使用 `cmake/toolchains/linux-target.cmake`，传入 `ERS_TARGET_ARCH`（armv7hf 或 aarch64）、目标板供应商 sysroot 的 `ERS_TARGET_SYSROOT` 与可选的 `ERS_CROSS_PREFIX`，并关闭 `STUDIO_HOST`。sysroot 中须包含目标架构的 OpenSSL、json-c 和相容的 libc 开发文件。本机 Linux x86_64 验证结果与目标板验收分开记录。

`device-agent config-check agent.json` 可在启动前校验配置、证书和密钥。安装归档附带可选 systemd 单元，安装前需核对二进制路径，并在配置内使用与服务工作目录相容的凭证路径。

### 系统日志和审计导出

调试页可选择内核、journald 或 `debug.log_paths` 匹配的普通文件。配置项采用绝对目录和文件名通配符，最多 16 项。内核设置 `dmesg_restrict=1` 时返回 0x1004。选择级别、关键字、尾部大小后可单次读取或跟随，后者占用一个流名额，停止或断开后释放。

审计页在新 Agent 上导出当前筛选的全部匹配记录。导出以打开时的文件和长度为准，后续追加不混入结果。Host 分批写临时文件，成功后替换目标，并显示跳过的异常记录数。旧 Agent 仍按单帧容量导出。

### 多设备操作

在“设备 → 多设备操作”中勾选已连接的设备。只读诊断返回主机名、架构与内核版本。上传文件时填写相同的设备端绝对路径，目标文件必须尚不存在。启动或停止程序时填写各设备上已经配置的程序 ID。

写操作会逐项列出目标档案和控制端口，默认取消。确认后各设备独立执行，表格逐台显示结果。程序操作返回的是请求受理情况，最终状态可在该设备的程序页核对。会话已变化或设备正忙时跳过该设备，不在重连后自动重放。本入口不提供网络变更、删除或强制结束进程。

### 块设备 HEX 编辑

默认禁止块设备读写。设备管理员可在 `file_service.block_devices` 中逐项授权专用、未挂载、可丢弃的测试盘节点。此项权限同时包括读取和写入。仅支持直接设备路径，不能填写通配符或符号链接。普通文件的版本检查及备份流程保持不变。

块设备没有自动备份。Host 每次写入前显示目标节点、偏移和长度，默认取消。Agent 检查显式危险模式、逻辑扇区对齐、整页等长、独占打开及页内容摘要，写入并同步后回读校验。写入过程中掉电可能造成部分修改，不能将此功能用于系统盘或业务数据盘。

### 托管程序日志

在程序档案内同时设置绝对路径 `stdout_log`、`stderr_log`，分别保留标准输出和错误流。目录应由 Agent 管理，预先存在的文件必须为当前用户所有的私有普通文件。未配置日志路径的旧档案继续提供内存预览。全局 `process_manager.log_policy` 可由各档案的同名字段覆盖。

- `reopen_signal` 默认重命名后向进程组发送 SIGUSR1。只为明确支持此信号并能重新打开日志文件的程序选择此项。
- `copytruncate` 复制后截断，复制到截断之间的追加内容可能丢失。
- `agent_pipe` 独立收集两个管道，分别保留 256 KiB 待写数据。超出容量时丢弃最早的内容，显示累计丢失字节数并在日志中插入标记。

单文件滚动阈值 `max_file_bytes` 默认 10 MiB，归档数量 `rotate_keep` 默认 5，允许 1 至 20。滚动文件用原路径加数字后缀，必须为它们预留独立文件名。

### 厂商网络后端

设备配置 `network.vendor_backend_script` 可指定本地管理员提供的绝对可执行文件路径，另需启用网络事务。脚本必须由 root 或 Agent 服务账号拥有，不能使用符号链接或允许组与其他用户修改。已有网络管理器时拒绝并行启用。不要将测试脚本部署到实际设备。

Agent 直接启动配置的文件，传入一个固定动作参数，标准输入为单条事务 JSON。每次执行最多 4 秒，标准输出限 64 KiB，须返回单个 UTF-8 JSON 对象。脚本需自行管理原生配置及运行时状态。

| 参数 | 后端责任 | 成功返回 |
| --- | --- | --- |
| `snapshot` | 仅读取原生配置，保留回滚所需字段 | `{"ok":true,"snapshot":{}}`，其中 snapshot 填入实际配置 |
| `apply` | 持久化变更、应用并验证 | `{"ok":true,"verified":true}` |
| `restore` | 依据输入中 `native_config` 幂等恢复并验证 | `{"ok":true,"verified":true}` |

后端未支持的事务必须在快照阶段拒绝。Agent 在应用和恢复之后独立回读设备状态。脚本路径及原生快照仅保留在设备端，不随事务查询返回。脚本需保证重启时系统能加载原生配置。测试可使用 `tests/power_loss.py` 的 `--vendor` 模式在私有虚拟机中验证。

### 本机管理与配置重载

以启动用户身份，在同一个网络命名空间里运行以下命令。省略路径时使用当前目录的 agent.json。

```sh
device-agent status agent.json
device-agent stop agent.json
```

本机控制使用 Linux 抽象 Unix 域套接字，由有效 UID 和配置文件的规范路径区分实例，服务端核验内核提供的凭据。status 成功返回 PID，未运行时退出码为 3。stop 收到回执表示正在关闭。SIGINT 和 SIGTERM 同样触发关闭。SIGHUP 先校验磁盘配置，配置无效则保持原服务。通过后关闭会话、取消普通运行任务并重新执行当前程序。该操作会中断连接，若新端口被占用等运行时错误导致启动失败，需要修正配置后重新启动。重载前请先确认或撤销网络事务。

### 监控和日志推送窗口

控制通道的 MUX（模块 11）支持 OPEN_STREAM，kind 为 MONITOR 或 LOG_STREAM。params 分别接收 interval_ms 或原日志源参数。日志流持续跟随。window_bytes 下限为 65536，默认值取连接发送队列和 1 MiB 的较小值。响应给出流号和协商后的窗口。MONITOR 流号为 2，LOG_STREAM 为 4。LIST_STREAMS 列出当前连接的推送流及尚未归还的字节数。

WINDOW_UPDATE 的 sequence 是下一个待接收序号，credit_bytes 必须等于新确认的载荷字节数。ACK 使用 cumulative_seq、credit_bytes 和 64 位十六进制字符串 nack_bitmap。位图从首字节最低位开始，置位表示需重传。CLOSE_STREAM 和 RESET_STREAM 均释放指定流。旧的 SUBSCRIBE 和 LOG_STREAM 请求仍可使用。文件传输沿用 XFER 窗口协议。
