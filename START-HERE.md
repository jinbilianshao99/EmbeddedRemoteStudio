# EmbeddedRemoteStudio V2.0 · 模块化开发候选 d1560f5

**2026-12-14 本地迭代** 已在合并后的 d1560f5 上接入命令和文件服务策略，Linux 复测通过 51/51。详见[本机验收记录](docs/guides/acceptance.md)。下方统计和逐项检查保留原包结果。

**这是源码，不是可直接部署的发行版。** Linux 本轮注册 51 项，47 项通过，4 项受本地控制套接字权限限制而失败，未跳过。ARM 可交叉链接，但不满足 glibc 2.17。没有完成 Windows 原生、板卡和 24 小时长稳验收。详细数据、已知软件缺口和 83 项逐条检查见下方。

## 第一次拿到源码

1. 在新目录解压，进入 `EmbeddedRemoteStudio/`。若下载了外层校验文件，将三份文件和 `SHA256SUMS` 放在同一目录运行 `sha256sum -c SHA256SUMS`；只拿到 ZIP 时，可在项目根目录运行 `sha256sum -c MANIFEST.sha256` 检查单个文件。散列只能核对内容，不能替代可信来源。
2. 先看 [新手入门](docs/guides/quickstart.md)，按 [构建与安装](docs/guides/build-and-install.md) 准备 CMake ≥3.21、Ninja、C/C++ 编译器及所选目标的依赖。Linux 双端还需要 Qt ≥6.2（Widgets、Network、Sql、资源工具、QSQLITE 与 TLS 插件）、OpenSSL 开发包 ≥1.1.1、pkg-config、json-c ≥0.15、openssl 命令及 Python（完整测试建议 ≥3.11）。Host 需要 C++17，Agent 和共享协议层使用 C++11。
3. 先跑离线用例，再按入门指南生成一次性证书和独立测试目录，仅在本机环回上练习。不要将占位配置直接部署到设备；不要关闭证书或身份验证来处理连接失败。若当前环境拒绝 AF_UNIX，本地测试夹具只能提供部分证据，不能替代正式 Agent。
4. [客户端操作](docs/guides/user-guide.md) · [模块导读与加测试](docs/guides/module-layout.md) · [升级](docs/guides/upgrade.md) · [排错](docs/guides/troubleshooting.md) · [验收方法](docs/guides/acceptance.md) · [原始设计](docs/design.md) · [全部文档](docs/README.md)。手册中标明旧提交号的统计用于对照；下方矩阵对应 d1560f5 原包。

在源码根目录执行（普通用户，使用全新的构建目录）：

```sh
cmake -S . -B build-check -G Ninja -DCMAKE_BUILD_TYPE=Release -DSTUDIO_LOOPBACK_FIXTURE=ON
cmake --build build-check --parallel 2
ctest --test-dir build-check -R '^(protocol|stream-window|dispatch-unit|core-ui-test|module-boundaries|docs-link-contract)$' --output-on-failure
ctest --test-dir build-check -L fixture --output-on-failure
# 最后跑全套，包括正式 Agent 的本机控制路径；三条命令的测试数不能相加。
ctest --test-dir build-check --output-on-failure
```

## 选用精简源码或原包增量，二选一

- **精简源码 ZIP**：保留 308 个源树文件（包含 libvterm 源码、测试和七份指南），另附本页及逐文件校验表。没有 IDE 私有配置、字节码缓存、构建目录、凭据或发布二进制。普通 Linux 构建走系统依赖，不需要旧包的离线缓存。
- **原包增量**：仅用于另存的、未修改的原始 `EmbeddedRemoteStudio.zip`。不要对精简源码、上一轮开发版本或有本地编辑的目录再次套用补丁。补丁保持原包的 `third_party/sources/` 不变；不会添加本说明或 ZIP 专用校验表。原包中的 IDE 和 Python 缓存不属于基线，不要将它们一并分享或提交。
- 精简包省略 8 份原始离线输入：`json-c.dsc`、`json-c.tar.xz`、`libvterm.tar.gz`、`openssl.dsc`、`openssl.tar.gz`、`qemu-user.deb`、`qt-win-base.7z`、`qt-win-base.sha1`。如需完全离线材料，也可从自己保留的原包中将这 8 项按原相对路径复制到精简目录，再按 [离线输入清单](docs/review/vendor-inputs.sha256) 核对。存在缓存不代表已验证其运行安全或符合板卡 ABI。

原包大小 111042630 字节，SHA-256 为 `84c444f1cc664ebc0259ef54fc65f7e93715f76d96b3fac265b97967de985797`。从单独新目录解压原包，补丁放在新解压的项目目录旁边。先核验原包摘要；检查失败即停，不要强制覆盖。

```sh
cd EmbeddedRemoteStudio
git apply --check ../EmbeddedRemoteStudio-original-to-d1560f5.patch &&
git apply ../EmbeddedRemoteStudio-original-to-d1560f5.patch &&
sha256sum -c docs/review/vendor-inputs.sha256
```

原始源码基线：`c1c598824c3b08a5060b7921cc46c03493fa7bdb`。本次先从原始 ZIP 逐一复核 177 个基线文件，再在独立副本上检查、应用补丁，并将 316 个结果文件与冻结源树逐字节比对。原设计文件和第三方材料未被补丁改写。以下报告与 ZIP 清单是随包附加材料，不影响源码提交及构建。


## 本版验收记录 · 2026-12-13

源码提交：`d1560f568f396bef521981d3fa9fd62a595ba7c7`，上次兼容性对照：`7cafd3557e28e37279ec76d3ead507129740dec9`。

- Linux x86_64，GCC 14.2，Qt 6.8.2 离屏，OpenSSL 3.5，json-c 0.18。Release，Agent/common 为严格 C++11，Host C++17。唯一冻结提交与每一轮 CTest、测速、兼容记录关联，拒绝沿用上次数据。
- CTest 注册 51，47 项通过，未跳过；不含隔离路径的 30/34，隔离环回 17/17。另用关闭夹具的独立正式构建复测相同 34 项：30 通过、4 失败，不重复累加。四项生产测试失败：agent-f19-recovery, agent-lifecycle, agent-tls-integration, host-agent-connection。环境拒绝创建 AF_UNIX 服务控制端点或本机客户端（Operation not permitted），没有绕过或降级生产路径。不代表允许该 API 后测试必定通过。
- 九个 Qt 离屏测试在 100%、150%、200% 各通过 9/9，非原生桌面验收。Host 启动/TLS/SQLite 自检通过。默认合并构建复用 OpenSSL Crypto，仅用于文件 SHA-256；纯 Qt 与 EVP 同组标准消息和快照向量通过。
- 7cafd35 与新版本双向交叉：单/双端口断流降级、隔离与换证拒绝、文本与 HEX 二进制编辑和任务回执、模拟凭据保管的跨进程恢复，四组双向 8/8。两端驱动使用匹配版本：旧 Host 测试登录与保存，新 Host 另测断开后的迟到凭据结果。旧测试二进制从上一提交源码构建并核对摘要，不代表所有版本和设备。
- Agent：调试与审计处理器拆出，能力响应构造与服务取值分开；入口保留认证和通道校验。Host：程序启动入口、工作区、设备页和凭据控制器分开。共享层：CRC32C 及 ACK 编解码收进内部头文件；公开协议头及设备配置、部署示例未变，固定字节向量通过。构建：CMake 与 Windows 命令沿用同一显式源清单，单元测试检查字面包含和合成编译参数，不等于编译 Windows 实物。
- 文档：七份指南及原有文档路径均保留，源树和四类暂存安装都逐字比对 32 个公开文件并校验 101 条相对链接。七份指南共 27 个 Shell 示例通过语法核查，并非执行全部命令。Windows 只验证与安装共用的文档复制步骤，没有执行 windeployqt、Wine 或原生安装。模块导读所列六项单测均通过，原有入口、链接与路径保持可用。
- 按教程复核临时证书、公钥指纹和凭据权限、模板 config-check、Host 自检。用本地测试夹具和随机回环端口完成 LOGIN/BIND、系统信息、授权目录和上级拒绝，下载 32 字节示例并同时核验 SHA-256 与 cmp。没有把本次协议测试记作实际 GUI 人工操作或生产端点通过。
- 另跑 GCC 合法帧 60 秒属性测试，共 14726841 次，运行输入与本提交相同。未使用 Clang libFuzzer，不替代设计规定的三种解析器完整测试。
- 两套 ARM 工具链判据与原生 CTest 分开：已完成该提交的 ARMv7hf/AArch64 交叉链接及 ELF 静态审查，不执行目标文件。符号下限 GLIBC 2.38、GLIBCXX 3.4.32、CXXABI 1.3.15；glibc 2.17 门槛未满足，ARMv7hf 含 NEON 要求，不能保证所有 ARMv7 设备可用。

## 独立性能验证

私有 IPv4 环回、临时 TLS、Qt 离屏、ext4 工作目录；不是现场链路。双架构交叉编译和本次构建完成后，按原标准独立计量；共享云端 CPU 存在自然波动，不以个别结果推断速度提升。每轮文件为独立随机 100 MiB，首轮上传只中断并重启测试 Agent，验证续传。再测单文件连续上传、下载，以原测例的十进制 MB/s 和 60 MB/s 双向门槛计；并非摘要耗时，亦不含首轮恢复耗时。原件、续传件、连续上传件、下载件 SHA-256 一致。

|试次|断点 B|含重启续传 s|连续上传 MB/s|下载 MB/s|SHA-256|
|---|---:|---:|---:|---:|---|
|1|2097152|3.59809|62.206|196.004|9783832dac7ec743df0c0d331344e320bbee0292ef8fa6845000be26a85d894c|
|2|2097152|2.59036|69.9869|328.106|11132c79a4fa79959a717510c074847f0e3df5419e4dbc734af906d39bd283e8|
|3|2097152|2.66972|63.3755|289.45|cffab9d9a34f7e589a783fdd9dd882dd9636dc3f0059cc16eada413a52617999|

- fixture-agent-tls / control：1,000 次 PING，p50 0.1110 ms，p99 0.4065 ms，仅本地环回。
- fixture-agent-tls / data：1,000 次 PING，p50 0.1105 ms，p99 0.3836 ms，仅本地环回。
- fixture-agent-single / control：1,000 次 PING，p50 0.0843 ms，p99 0.5115 ms，仅本地环回。

## 无法签收的项目

- 软件：设备页仍协调多类业务，部分 Agent 分支未独立；保存为完成完整内容帧后的同步耐久写入，不是脱离会话的可恢复后台作业；仅完整历史版本可回滚。跨模块事件为受控状态回执，不等于任意通用任务编排。文件续传仅持久化已确认连续前缀，未实现乱序分块位图；未登记或无法验证的旧残留不做自动删除。F07–F09 多口 Bridge/Bond 仍仅预演，未实现通用启停、经授权的实际成员变更和所有管理后端。未完整覆盖 ethtool 写回、持久化和重启验证。
- 真实环境：生产控制套接字；Win10/11、原生 Linux 桌面与 Qt 部署；旧内核与 libc、ARMv7hf 与 AArch64 目标板实测（交叉编译结果另计）；物理 UART、真实网口与隔离管理通道、网络管理器和驱动读写回滚、设备重启断电、真实限容卷、进程组/cgroup 和崩溃收集均未全部验收。没有真实设备访问、提权、宿主机网络变更或投产。
- 稳定性：无该版本生产路径 5 分钟资源采样、24 小时完整长稳和全套故障注入数据。已纠正长稳计时和严格阈值，但单元测试不能替代现场长稳。GCC 合法帧回归不等于三类解析器真实模糊测试。

## 83 项设计对照表

D 是 [设计文档](docs/design.md) 的行号。C 为 20 条硬约束、P 为 40 项分阶段门槛、F 为 23 项功能。Checks 中的 pass 或 fail 仅代表所列测试，不代表整条设计要求已通过或失败。Boundary 说明测试边界和仍需验证的部分。

|ID|D|Requirement|Checks|Boundary|
|---|---:|---|---|---|
|C-01|41|帧头与载荷必须显式序列化，禁止 `send()` 结构体或其成员偏移|protocol:pass|Explicit wire encoding, no physical peer.|
|C-02|42|`payload_len` 必须在分配内存之前校验上限；超限立即断连|protocol:pass|Bounded decoder contract tests only.|
|C-03|43|帧头必须含 CRC32C 覆盖 header+payload|protocol:pass, stream-window:pass|Reference CRC32C and literal ACK vectors; revision-to-revision TLS check below.|
|C-04|44|控制通道是唯一存活锚点：控制通道断开时，其会话绑定的数据通道必须立即关闭|session-contract:pass, single-worker-handoff:pass|Old data EOF checked on explicit handoff; not every disconnect fault.|
|C-05|45|数据通道加入会话必须使用控制通道下发的一次性 ticket，禁止仅凭 session_id 加入|session-contract:pass, fixture-agent-tls:pass|Single-use and reissue checks; no real board.|
|C-06|46|禁止在单条 TCP 流上实现优先级。已删除 `FLAG_PRIORITY`；需要 QoS 时用独立 stream + credit 调度|stream-window:pass|No stream priority assumptions.|
|C-07|47|文件原子写必须保留元数据（mode / uid / gid / xattr）并显式处理符号链接|file-policy-test:pass, file-services-test:pass, text-history-test:pass, fixture-storage-recovery:pass, fixture-xfer-v2:pass, stage-recovery-test:pass, fixture-stage-admission:pass|Private file metadata and simulated errors only; hardware/storage/real capacity gates open.|
|C-08|48|网络配置变更必须经由当前活跃的配置后端执行；检测到多后端并存时拒绝执行，不猜测|network-unit:pass, network-adapters:pass|Mock manager only, no OS changes.|
|C-09|49|网络事务必须先写 intent 并 fsync，再执行；执行后写 outcome 并 fsync|network-unit:pass, fixture-storage-recovery:pass|Journal fixture; no actual power cut.|
|C-10|50|Agent 主进程必须调用 `prctl(PR_SET_CHILD_SUBREAPER, 1)`|runtime-tasks-test:pass, fixture-f19-recovery:pass|Private processes only; no board daemon attribution.|
|C-11|51|任务状态更新必须携带单调递增 rev；Host 只接受 rev 更大的更新|runtime-tasks-test:pass, runtime-host-test:pass, fixture-f19-recovery:pass, fixture-task-events:pass, fixture-qt-editor-stream:pass|Revision and recovery checks, not every operation.|
|C-12|52|任何缓冲区、队列、输出、日志必须有硬上限并在触顶时有确定行为（截断+标记 / 拒绝 / 背压）|agent-unit:pass, runtime-tasks-test:pass, program-log-stream:pass, terminal-stream:pass, fixture-stage-admission:pass|Subsystem-specific limits, no whole-board exhaustion test.|
|C-13|53|停止受管进程必须向进程组发信号（`kill(-pgid, ...)`），禁止只发 pid|runtime-tasks-test:pass, fixture-f19-recovery:pass|Fixed child utilities only; no arbitrary process signals.|
|C-14|54|禁止依赖内核版本号推断能力，必须实际探测（syscall 是否返回 ENOSYS、文件是否存在、命令是否可执行）|debug-unit:pass, host-workspace-test:pass|Bounded probes and unknown statuses; real vendor BSP unavailable.|
|C-15|55|禁止用 `ldd` 分析来路不明的 ELF（会执行目标解释器）|debug-unit:pass|Read-only internal ELF checks.|
|C-16|56|首次连接必须做证书 SPKI SHA-256 指纹绑定（TOFU + 落库）；指纹变化必须硬告警并要求显式重新信任|fixture-qt-isolation:pass, fixture-qt-task-owner:pass|Private CA, no machine trust-store edits.|
|C-17|57|Agent 管理端口禁止默认监听 0.0.0.0；未配置 `bind_interface` 或 `bind_address` 时启动失败|agent-config-policy:pass|Missing binding and wildcard rejected by config-check without listener.|
|C-18|58|认证失败必须限速 + 锁定（见 §5.6）|session-contract:pass|In-process guard persistence; no login volume/credential testing.|
|C-19|59|单条 PTY 会话必须有独立有界输出缓冲，触顶时摘除 epoll 读事件（让子进程自然阻塞），不得共用全局队列|runtime-tasks-test:pass, terminal-stream:pass, fixture-qt-pty:pass|Inert pseudo-terminal isolation only.|
|C-20|60|Agent 空闲线程数目标 ≤ 4（见 §9.1）；禁止每连接或每请求创建线程|stability-metrics:pass|Clock unit checks only. No native 5-minute idle thread measurement for this build.|
|P0-1|2346|帧头升级到 v3：加 CRC32C，Decoder 三态 + 视图 API / 单元测试全绿；fuzz 60s 无 crash|protocol:pass|See separate GCC valid-frame run for this exact revision. It covers one concrete positive property only. Not a Clang libFuzzer run.|
|P0-2|2347|`ITransport` + `TcpTransport` + `TlsTransport` + `MemoryTransport` / 现有 Agent/Host 经新抽象连通|fixture-agent-tls:pass, fixture-qt-fallback:pass, fixture-qt-isolation:pass, fixture-qt-task-owner:pass|Qt and Agent TLS exercised through local-only fixture; verify full ITransport abstraction and production IPC separately.|
|P0-3|2348|会话状态机 + takeover + 数据通道 ticket 重签 / 两 Host 抢连，后者接管，前者收到事件并被断开|single-worker-handoff:pass, session-contract:pass|Counts-only handover preserves a 2 s fixed active task. Local fixture only; no identifiers shared with the new user.|
|P0-4|2349|`config-check` 全量校验（C-17 等） / 缺 `bind_interface` 时启动失败并给出明确错误|agent-config-policy:pass, agent-layout-contract:pass, docs-link-contract:pass, module-boundaries:pass|A non-running loopback template is checked alongside compatibility paths. Monitor, backup, timing, file and binding limits checked. Full design config parity pending.|
|P0-5|2350|日志脱敏 + 错误码集中定义 / 单元测试验证 token 不出现在日志|agent-unit:pass|Redaction/unit evidence only; no raw operating system credential-store use.|
|P0-6|2351|现有 `directory/upload/download` 迁入模块框架（行为不变） / 现有集成测试仍通过|agent-tls-integration:fail, host-agent-connection:fail, agent-lifecycle:fail|Production control socket required.|
|P1-1|2359|`Mux` + 流控（窗口/ACK/NACK/重排） / 单元测试；千兆环回吞吐 ≥ 60MB/s|stream-window:pass, protocol:pass|Check throughput log independently; do not adopt an older speed as current.|
|P1-2|2360|单端口模式 + Host 自动降级 / 关闭 19001 端口仍能完整工作|fixture-agent-single:pass, fixture-qt-fallback:pass, fixture-qt-pty:pass, fixture-qt-editor-stream:pass, editor-stream:pass, fixture-task-events:pass|Control channel transfer and same-session data loss; cross-module concurrent behavior still needs target tests.|
|P1-3|2361|`TaskManager` + `rev` + 幂等键落盘 / 重连后任务状态不回退；重复 key 挂接同一任务|runtime-host-test:pass, runtime-tasks-test:pass, fixture-task-events:pass, fixture-qt-editor-stream:pass, fixture-qt-task-owner:pass, session-contract:pass|Owner-scoped event streams, metadata-only receipts and opt-in scoped reattachment with test credentials (not a real OS keychain); no generic restart/replay of background actions.|
|P1-4|2362|`ResourceManager` + 全部上限生效 / 触顶返回 `7003`，不 OOM|agent-unit:pass, runtime-tasks-test:pass|Resource and limit cases do not exercise simultaneous exhaustion of every pool.|
|P1-5|2363|`TransferManager` 窗口化上传下载 + 断点续传 / 100MB 传输 + 中途断线续传成功|fixture-qt-fallback:pass, session-qt-test:pass, session-qt-portable:pass, fixture-xfer-v2:pass, fixture-stage-admission:pass|See revision-matched 100 MiB report below; local transfer protocol, explicit commit, interrupted prefix and SHA-256 checks. Ordered prefixes only; no out-of-order persisted chunk bitmaps, no existing-destination overwrite and no board link.|
|P1-6|2364|原子写（元数据保留 + 符号链接策略） / 符号链接/硬链接/只读目标用例全过|file-policy-test:pass, file-services-test:pass, fixture-storage-recovery:pass, stage-recovery-test:pass, fixture-stage-admission:pass|Synthetic errors within private test files. Orphans without valid provenance remain protected, not blanket-cleaned. Not an actual limit-volume, read-only mount or physical write.|
|P1-7|2365|`TransactionStore` WAL 基础设施 + `txn-guard` 进程 / 用文件事务验证：SIGKILL Agent 后 guard 仍完成回滚|network-unit:pass, fixture-storage-recovery:pass, stage-recovery-test:pass, fixture-stage-admission:pass|Offline stage records are not an actual power outage or an independent live rollback guard.|
|P1-8|2366|`SystemMonitor` 订阅 + 二进制样本帧 + `MemAvailable` 回退 / mock procfs 下正确降级|agent-unit:pass, monitor-sources:pass, fixture-agent-tls:pass, stability-metrics:pass|Synthetic and temporary local sources; exact-interface matching is offline only. No physical NIC or all-metric 5% claim.|
|P1-9|2367|`CapabilityManager` 全项探测 / 探测结果与实际能力一致|agent-unit:pass, debug-unit:pass|BSP feature probes and all cut-down OS combinations pending.|
|P2-1|2375|`CommandExecutor` argv + shell 双模式 + 输出截断 / `yes` 输出 1MB 截断且内存稳定|runtime-tasks-test:pass|Restricted local templates; not a flood test against a board.|
|P2-2|2376|`PtySessionManager` + 断线存活 + reattach + 独立背压 / `cat /dev/urandom` 不拖垮 Agent；重连恢复终端|runtime-tasks-test:pass, runtime-host-test:pass, terminal-stream:pass, fixture-qt-pty:pass|Disposable pseudoterminals with fixed inert utilities. No privileged shell or board activity.|
|P2-3|2377|命令模板系统（Host 表单 + Agent 侧二次校验） / 注入尝试被拒|runtime-tasks-test:pass, runtime-host-test:pass|Typed schemas and form validation; not all arbitrary custom patterns supported.|
|P2-4|2378|`EditorService` 版本令牌 + 备份 + 编码/EOL / 并发修改触发 `3003`|file-services-test:pass, file-pages-test:pass, editor-async-test:pass, fixture-agent-tls:pass, text-history-test:pass, editor-stream:pass, fixture-qt-editor-stream:pass|Binary text pages, full backups and restore after preview + CAS. No independent daemonized background save; range backups cannot be blindly restored.|
|P2-5|2379|`HexService` 只读 + 定长覆写 + 块设备对齐 / 块设备非对齐写入被拒|file-services-test:pass, block-ui:pass, editor-stream:pass, fixture-qt-editor-stream:pass|Binary HEX pages for regular files. No real block device access.|
|P3-1|2385|`NetworkManager` 查询（Netlink 全项 + 降级） / 与 `ip` 输出一致|network-unit:pass|No live NIC/Netlink parity.|
|P3-2|2386|后端探测 + 冲突拒绝（§8.1） / 人为造冲突，修改被拒|network-unit:pass, network-adapters:pass|Synthetic manager precedence and ambiguity.|
|P3-3|2387|配置修改经后端 + 持久化 / 重启设备后配置仍在|network-adapters:pass, network-unit:pass, host-workspace-test:pass|NetworkManager lab objects only. Multiport bridge/bond membership is PREVIEW ONLY. No actual port attachment, general administrative state or live reboot proof.|
|P3-4|2388|`NetworkTxnManager` + 快照 + 触发器 + 迟到确认 / 断电恢复判定表全部场景通过|network-unit:pass, network-adapters:pass, fixture-storage-recovery:pass|Recovery ledger fixtures are not a physical cut or route failure.|
|P3-5|2389|`EthtoolManager` 查询/修改 + 修改后回读 / 回读与修改意图一致或被明确拒绝|network-unit:pass, network-adapters:pass|Readback fixture covers speed, duplex and negotiation. Native-first, administrator-opt-in read-only CLI fallback covered by offline fixtures; real driver behavior and write-readback require hardware.|
|P3-6|2390|网络诊断各项独立可用性 / 裁剪环境（删 `ping`/`tracepath`）下正确降级|agent-unit:pass|No live diagnostics, capture, system executable removal or active external network probing.|
|P3-7|2391|`ProcessSupervisor` + subreaper + cgroup + 重启窗口 / daemonize 的程序能被正确归属与停止|runtime-tasks-test:pass|PID proof and local lifecycle checks only. True cgroup/delegation and daemon ownership pending.|
|P3-8|2392|进程日志三模式 + 滚动 / `agent_pipe` 模式下不阻塞业务|runtime-tasks-test:pass, runtime-host-test:pass, program-log-stream:pass|Bounded replay, retention and modes; no 24h service logs or sustained-pressure proof.|
|P4-1|2398|`ElfAnalyzer` 内部解析 + `readelf` 补充 / 32/64 位、大小端均正确；不执行目标文件|debug-unit:pass|ELF32/64 LE/BE positive read-only fixtures. No execution of artifacts.|
|P4-2|2399|`CoreDumpManager` 含 `core_pattern` 管道检测 / 管道模式显示正确提示|debug-unit:pass, dispatch-unit:pass, core-ui-test:pass, fixture-core-audit:pass|Only guarded synthetic Core transfer, denied paths, final digest and approved capture metadata; systemd/apport/path/other parser fixtures only; actual collector and true core capture pending.|
|P4-3|2400|系统日志（dmesg/kmsg/journal） / `dmesg_restrict=1` 时正确报错|agent-unit:pass|No real restricted ring buffer or journal setting changes.|
|P4-4|2401|`AuditManager` + 查询/导出 / 敏感项脱敏验证|agent-unit:pass, dispatch-unit:pass, single-worker-handoff:pass, fixture-core-audit:pass|Paginated JSONL/CSV snapshots with synthetic sources only. Audit redaction and record unit checks; full cross-device event matrix pending.|
|P4-5|2402|`RecoveryManager` 全表恢复（§9.13） / SIGKILL 后重启，任务/程序/事务全部正确恢复|network-unit:pass, runtime-tasks-test:pass, fixture-task-events:pass, fixture-storage-recovery:pass, fixture-f19-recovery:pass, agent-f19-recovery:fail, fixture-stage-admission:pass, stage-recovery-test:pass|Interrupted command, program and transfer case separate from native IPC. No hardware power failure, live network transaction or board reset.|
|P4-6|2403|24 小时长稳 / RSS 增长 < 5%，句柄不泄漏|stability-metrics:pass|Synthetic acceptance arithmetic only. Blocked: no full 24h target soak.|
|P5-1|2409|`ExtensionManager` 接口 + 编译期注册 + 示例扩展（GPIO 只读） / Host 按能力显示页面|agent-unit:pass, host-workspace-test:pass|Static GPIO demo and UI fixture only; no pin access.|
|P5-2|2410|UDP 发现 + Host 扫描 UI / 未知 IP 的板子能被发现并连接|session-qt-test:pass, session-contract:pass|Synthetic signed-in trust state / discovery packets; no LAN scan.|
|P5-3|2411|`SerialTransport` 实现 / 经 UART 完成一次查询|agent-serial-query:pass|Only a pseudoterminal, not a physical UART.|
|P5-4|2412|多设备批量只读诊断 + 批量部署 / 危险操作禁止批量（§10.6）|host-workspace-test:pass, fixture-qt-isolation:pass, host-agent-connection:fail|Two separate local TLS processes; no multi-device deployment or physical equipment.|
|P5-5|2413|交叉编译产物 + 安装包 + 部署文档 / armv7hf/aarch64 在真机跑通|release-abi-parser:pass|Static ABI gate parser only. No ARM hardware. Cross-build evidence is recorded separately, not part of native JUnit.|
|P5-6|2414|Windows 打包（windeployqt）与 Linux AppImage / 双平台安装启动|host-workspace-test:pass, docs-link-contract:pass, agent-layout-contract:pass|Public copy manifest and temporary CMake installation are separate from installers. No native Windows/Ubuntu installation or AppImage mount.|
|F01|2424|双平台连接 / Windows 与 Linux Host 均能连接并完成认证|fixture-agent-tls:pass, fixture-qt-fallback:pass, fixture-qt-isolation:pass, fixture-qt-task-owner:pass, host-workspace-test:pass, docs-link-contract:pass, agent-layout-contract:pass|P0-2 P5-6: Qt and Agent TLS exercised through local-only fixture; verify full ITransport abstraction and production IPC separately. Public copy manifest and temporary CMake installation are separate from installers. No native Windows/Ubuntu installation or AppImage mount.|
|F02|2425|多设备 / 多设备独立连接，单设备断开不影响其他|host-workspace-test:pass, fixture-qt-isolation:pass, host-agent-connection:fail|P5-4: Two separate local TLS processes; no multi-device deployment or physical equipment.|
|F03|2426|系统监控 / CPU/内存/磁盘/网络数值与 `top`/`free`/`df`/`ip -s` 偏差 < 5%|agent-unit:pass, monitor-sources:pass, fixture-agent-tls:pass, stability-metrics:pass|P1-8: Synthetic and temporary local sources; exact-interface matching is offline only. No physical NIC or all-metric 5% claim.|
|F04|2427|文件管理 / 浏览/创建/删除/上传/下载；懒加载无递归爆栈|fixture-qt-fallback:pass, session-qt-test:pass, session-qt-portable:pass, fixture-xfer-v2:pass, fixture-stage-admission:pass, file-policy-test:pass, file-services-test:pass, fixture-storage-recovery:pass, stage-recovery-test:pass|P1-5 P1-6: See revision-matched 100 MiB report below; local transfer protocol, explicit commit, interrupted prefix and SHA-256 checks. Ordered prefixes only; no out-of-order persisted chunk bitmaps, no existing-destination overwrite and no board link. Synthetic errors within private test files. Orphans without valid provenance remain protected, not blanket-cleaned. Not an actual limit-volume, read-only mount or physical write.|
|F05|2428|在线编辑 / 打开/编辑/备份/保存；版本冲突被检出|file-services-test:pass, file-pages-test:pass, editor-async-test:pass, fixture-agent-tls:pass, text-history-test:pass, editor-stream:pass, fixture-qt-editor-stream:pass|P2-4: Binary text pages, full backups and restore after preview + CAS. No independent daemonized background save; range backups cannot be blindly restored.|
|F06|2429|HEX / 分页查看 + 定长覆写；大文件不整载|file-services-test:pass, block-ui:pass, editor-stream:pass, fixture-qt-editor-stream:pass|P2-5: Binary HEX pages for regular files. No real block device access.|
|F07|2430|网络管理 / 查询与修改；重启后配置保留|network-unit:pass, network-adapters:pass, host-workspace-test:pass|P3-1 P3-3: No live NIC/Netlink parity. NetworkManager lab objects only. Multiport bridge/bond membership is PREVIEW ONLY. No actual port attachment, general administrative state or live reboot proof.|
|F08|2431|ethtool / 查询全部支持项；修改后回读一致|network-unit:pass, network-adapters:pass|P3-5: Readback fixture covers speed, duplex and negotiation. Native-first, administrator-opt-in read-only CLI fallback covered by offline fixtures; real driver behavior and write-readback require hardware.|
|F09|2432|网络回滚 / 未确认自动恢复；断电场景按判定表恢复|network-unit:pass, network-adapters:pass, fixture-storage-recovery:pass|P3-4: Recovery ledger fixtures are not a physical cut or route failure.|
|F10|2433|命令模板 / 参数表单 + 二次校验；注入被拒|runtime-tasks-test:pass, runtime-host-test:pass|P2-3: Typed schemas and form validation; not all arbitrary custom patterns supported.|
|F11|2434|Root Shell / 完整交互（颜色、Ctrl+C、方向键、resize）|runtime-tasks-test:pass, runtime-host-test:pass, terminal-stream:pass, fixture-qt-pty:pass|P2-2: Disposable pseudoterminals with fixed inert utilities. No privileged shell or board activity.|
|F12|2435|多终端 / ≥ 4 个 PTY 并行；断线可 reattach|runtime-tasks-test:pass, runtime-host-test:pass, terminal-stream:pass, fixture-qt-pty:pass|P2-2: Disposable pseudoterminals with fixed inert utilities. No privileged shell or board activity.|
|F13|2436|程序托管 / 启停/重启/KILL；进程组整体终止|runtime-tasks-test:pass|P3-7: PID proof and local lifecycle checks only. True cgroup/delegation and daemon ownership pending.|
|F14|2437|实时日志 / 持续输出不丢不卡；`agent_pipe` 模式不阻塞|runtime-tasks-test:pass, runtime-host-test:pass, program-log-stream:pass|P3-8: Bounded replay, retention and modes; no 24h service logs or sustained-pressure proof.|
|F15|2438|自动重启 / 窗口内 N 次；稳定后清零；超限永久失败|runtime-tasks-test:pass|P3-7: PID proof and local lifecycle checks only. True cgroup/delegation and daemon ownership pending.|
|F16|2439|ELF 分析 / 32/64、大小端正确；不执行|debug-unit:pass|P4-1: ELF32/64 LE/BE positive read-only fixtures. No execution of artifacts.|
|F17|2440|Core Dump / 列表/下载；管道模式提示正确|debug-unit:pass, dispatch-unit:pass, core-ui-test:pass, fixture-core-audit:pass|P4-2: Only guarded synthetic Core transfer, denied paths, final digest and approved capture metadata; systemd/apport/path/other parser fixtures only; actual collector and true core capture pending.|
|F18|2441|审计 / 关键操作可追踪；敏感项脱敏|agent-unit:pass, dispatch-unit:pass, single-worker-handoff:pass, fixture-core-audit:pass|P4-4: Paginated JSONL/CSV snapshots with synthetic sources only. Audit redaction and record unit checks; full cross-device event matrix pending.|
|F19|2442|故障恢复 / SIGKILL 后任务/程序/事务正确恢复|network-unit:pass, runtime-tasks-test:pass, fixture-task-events:pass, fixture-storage-recovery:pass, fixture-f19-recovery:pass, agent-f19-recovery:fail, fixture-stage-admission:pass, stage-recovery-test:pass|P4-5: Interrupted command, program and transfer case separate from native IPC. No hardware power failure, live network transaction or board reset.|
|F20|2443|设备扩展 / 新增扩展仅需加文件 + 注册一行|agent-unit:pass, host-workspace-test:pass|P5-1: Static GPIO demo and UI fixture only; no pin access.|
|F21|2444|带外发现 / IP 未知的板子可被发现并连接|session-qt-test:pass, session-contract:pass|P5-2: Synthetic signed-in trust state / discovery packets; no LAN scan.|
|F22|2445|单端口模式 / 仅 19000 端口可达时全功能可用|fixture-agent-single:pass, fixture-qt-fallback:pass, fixture-qt-pty:pass, fixture-qt-editor-stream:pass, editor-stream:pass, fixture-task-events:pass|P1-2: Control channel transfer and same-session data loss; cross-module concurrent behavior still needs target tests.|
|F23|2446|会话接管 / 第二连接接管，第一连接收到事件并断开，任务继续|single-worker-handoff:pass, session-contract:pass|P0-3: Counts-only handover preserves a 2 s fixed active task. Local fixture only; no identifiers shared with the new user.|

## §16.2–4 hardware, performance, availability and reliability

|Gate|Result and boundary|
|---|---|
|x86_64 Linux|Managed Linux x86-64 cloud, GCC 14, Qt offscreen. Not an Ubuntu desktop certificate.|
|Linux 3.10 / 4.4 / 4.19 / 5.10|Unavailable.|
|glibc 2.17 / musl 1.1.20|Runtime unavailable. See separate per-ABI evidence; glibc 2.38 references are not compatible with the 2.17 floor.|
|armv7hf / aarch64|No target execution. Static ELF and compiler results are separate from native JUnit; only exact revision counts.|
|GCC 4.9 / GCC 9 / MSVC 2022|Not available here.|
|Memory/thread/CPU|5-min sample requires explicit evidence for latest revision; no 24h extrapolation.|
|Latency|See fixture-only 1,000-ping reports. Not LAN.|
|Throughput|See independent SHA-256 assertions and rates in latest transfer logs. Not line rate.|
|24h soak / FD growth|Not completed.|
|10s output flood|Not a generated benchmark in this integration run.|
|Host kill|Not exercised.|
|Agent kill|Only test process interruption where evidenced; never a production service.|
|Board power loss|No reset; offline phase fixtures only.|
|Network interruption|Only isolated data socket drop if fixture-qt-fallback passed.|
|Interrupted upload|Only isolated local test credentials/files.|
|Storage full / EIO|Only temporary process-local synthetic storage errors. No mounted limit-volume or hardware failure.|
|Network change failure / unconfirmed change|No real mutation. Offline adapter and state tests only.|
|Program crash and restart|Independent local fixtures, no production supervisor stress.|
|Concurrent tasks|Synthetic lifecycle evidence only.|
|PID reuse|Identity mismatch fixture only, no forced PID recycling.|
|Certificate change|Two temporary loopback servers and CA-valid different public key refusal if fixture-qt-isolation passed. No external changes.|

|§16.4|Linux x86_64|Windows 10 / 11 x64|
|---|---|---|
|Install/start|Staged CMake self-test only when recorded separately; no desktop installation|Unavailable|
|Connect|TLS local fixture only|Unavailable|
|TLS|Temporary certs only|Unavailable|
|Files|Temporary local regular files only|Unavailable|
|Terminals|Local pseudoterminal tests only|Unavailable|
|Network management|Offline manager fixtures only|Unavailable|
|Program management|Synthetic/local tests only|Unavailable|
|Database|Test QSQLITE database only|Unavailable|
|Log export|Synthetic loopback audit checks only; no complete native desktop run|Unavailable|
|100%|Offscreen only|Unavailable|
|150%|Offscreen only|Unavailable|
|200%|Offscreen only|Unavailable|

Physical NIC, supported AF_UNIX IPC, real serial device, target-board power loss, log export and desktop UX sign-off remain separate gates. Clang libFuzzer is not available here; deterministic GCC positive property testing is not its substitute.

## §14.3 injection checks (distinct from ordinary tests)

|Scenario|Evidence|
|---|---|
|Loss/reorder/delay|Wire ordering unit cases only. No netem.|
|write/fsync/rename EIO|Private synthetic fixture only: fixture-storage-recovery:pass. Native gate blocked.|
|ENOSPC|Synthetic fixture only; no dedicated limit-volume run.|
|Physical link|No live NIC disconnected.|
|SIGKILL|Only local child fixtures, not a live network rollback.|
|Power cut|No real reset.|
|Shell flood|No flood or privileged shell.|
|PID reuse|Identity mismatch only; no forced reuse.|

## Cross-version and throughput evidence

Three separate 100 MiB attempts after native and cross-build loads finished on this shared CPU; all rates retained; fixed thresholds and file size. Not a speedup claim.

|Run|MiB|4-file digest checked|MB/s up|MB/s down|Gate|
|---|---|---|---|---|---|
|1|100|True|62.206|196.004|PASS|
|2|100|True|69.9869|328.106|PASS|
|3|100|True|63.3755|289.45|PASS|

Old: 7cafd35. Matching 0 exit code means the specified test passed for this pair. Both pairs verify binary text, hex changes, explicit operation receipts and owner-scoped re-attachment using isolated test credentials only. These pairs do not constitute whole-device compatibility.

|Old component|Test|Exit code|
|---|---|---|
|host-old|qt_fallback|0|
|host-old|qt_isolation|0|
|agent-old|qt_fallback|0|
|agent-old|qt_isolation|0|
|agent-old|qt_edit_stream|0|
|host-old|qt_edit_stream|0|
|agent-old|qt_task_owner|0|
|host-old|qt_task_owner|0|

## Cross-link evidence for d1560f568f396bef521981d3fa9fd62a595ba7c7

Only the Agent target was linked; no board or emulator was used. A 2.38 import does not satisfy the required 2.17 ceiling.

- armv7hf: arm-linux-gnueabihf-g++ (Debian 14.2.0-19) 14.2.0, 48 translation units; 50/50 build steps. ELF32, GLIBC ≥2.38, GLIBCXX ≥3.4.32, CXXABI ≥1.3.15. NEONv1 recorded. SHA-256 56161b63e0c010a9348d1161e2d6b76f111d69f46a6aa1f670a6b0f2f02a0d93
- aarch64: aarch64-linux-gnu-g++ (Debian 14.2.0-19) 14.2.0, 48 translation units; 50/50 build steps. ELF64, GLIBC ≥2.38, GLIBCXX ≥3.4.32, CXXABI ≥1.3.15. SHA-256 223c39c84749c2ba19940e30a56ae01ed6c3b8718d1d27b55fa3ad4294f8f17b
