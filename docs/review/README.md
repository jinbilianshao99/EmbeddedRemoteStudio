# EmbeddedRemoteStudio V2.0｜首轮源码审查、修订与验收

> **历史快照。** 以下测试数量、缺口和各模块旁注仅对应首轮开发副本。后续源码新增的功能及测试需在当前代码上复验，不能沿用本页通过结论。参见[构建与验证分层](../build.md#区分生产测试与隔离验证)。

**2026-12-13 · Linux x86_64 开发验证版，非全平台验收版。** Agent 与 Host 均能编译。共 19 项测试，16 通过、3 失败；所有修改均在副本中。未改原始设计，未改用户电脑、连接真实板卡、修改真实网络、部署服务或发布远端版本。

资料库原件 `EmbeddedRemoteStudio.zip`，111,042,630 字节，SHA-256 `84c444f1cc664ebc0259ef54fc65f7e93715f76d96b3fac265b97967de985797`。唯一工程根 `EmbeddedRemoteStudio/`；`docs/design.md` 为 2,518 行，SHA-256 `269f38b3b68d8bb42b543fafa48a10de7ae8cb6aee176fbc30e5046c0cf9f759`。以下 D 为该文件行号。压缩包内原有 `docs/verification.md` 是历史数据，本轮不沿用其通过结论。

## 先看结论

- 原版允许配置文件服务范围，但执行路径没有统一采用。现在配置、入口和普通文件操作均使用相同策略，覆盖目录、复制两端、编辑、传输和 ELF 读取。**若省略根白名单，仍兼容旧项目的 `/`；实际部署务必显式缩小。** 这不是操作系统沙箱，Core、日志、块设备、进程等另有独立配置。
- 原来诊断请求丢 ACK 后，重启难以区分已执行和未受理。现在 Host 先提交 SQLite 记录再发，按已验证公钥分域，Agent 记录排队和执行状态，按 rev 恢复。未知状态不自动重跑。全模块通用任务引擎、统一事件总线、跨模块取消仍未完工。
- 网络事务增加归属检查、失败次数及失败状态持久化、确认剩余时间、双栈默认路由保护。仍未实现所有管理器原生配置与完整恢复。**不建议直接在唯一管理链路上验收改网。**
- Host 增加迁移与可恢复备份、设备概览、六项 3,600 点历史曲线、全局任务栏、设备隔离收藏。TLS 接管和单端口传输已作回环验证；没有以离屏测试替代真实 Windows 桌面或多设备网络。
- 修复 ARM 交叉预设漏指定工具链、Windows 手工构建未嵌入迁移资源。Agent 增加按目标架构检查的打包脚本。不增加应用层外部依赖，保留 Agent C++11、Host C++17 和既有源码分区。

## 一、当前验收矩阵（§16.1）

“局部通过”仅指所列场景有本轮执行结果，**不是整项验收**。“待验”表示已有代码但无本轮目标环境证据；“部分”表示仍有实现缺口。每项均有详细记录，见源码中的 `docs/review/` 和 `docs/protocol.md`。

| 编号、设计行 | 本轮修改与可复核证据 | 未完成／未实测 |
|---|---|---|
| F01 双平台，D2424 | 局部通过。Host 启动、SPKI 档案与 WAL 迁移、重复握手修正；Qt 离屏 TLS 传输。 | 原生 Windows、生产 IPC 及实网换钥重信任。 |
| F02 多设备，D2425 | 局部通过。工作区、任务栏和历史按设备隔离；同任务号跨页定位、活动任务关闭保护。 | 两台实体设备互不影响，独立 DeviceSession 分层。 |
| F03 监控，D2426 | 部分。六条有界时间序列、网口集合与计数回退、暂停断点和设备摘要；host-workspace-test。 | 多挂载点、温度、可调进程上限及与板端工具偏差 <5%。 |
| F04 文件，D2427 | 局部通过。白名单、拒绝路径、元数据、收藏、单文件拖放；真实进程中断后续传和校验。 | 批量 STAT、READLINK、UTIME、名称查找、跨盘移动、Host 进程退出恢复。 |
| F05 编辑，D2428 | 局部通过。元数据与备份、BOM、混合换行、并排差异、过期版本拒写并返回当前标识。 | 现有 128 KiB 上限；8 MiB 分页、GBK、备份总额与五份轮转、通用 DIFF。 |
| F06 HEX，D2429 | 部分。普通文件纳入路径策略，现有分页、定长编辑和离屏确认测试。 | 4 KiB 页、普通文件最多修改 16 MiB；缺大窗口、区间备份回读和块级差异。未访问块设备。 |
| F07 网络，D2430 | 部分。保守后端判断、控制路径、接口和网关字段、缺测原因。 | NM/ifupdown/ConnMan 原生适配、DHCP、VLAN/Bridge/Bond 与持久化矩阵。 |
| F08 ethtool，D2431 | 部分。速度、双工、自协商等字段及不可用标识。 | 全部高级选项、真实驱动读写与回读。 |
| F09 回滚，D2432 | 局部通过。network-unit 检查离线事务与日志，界面租约过期不延长。最多三次撤销尝试，失败阻止后续事务。 | 真实后端、双栈断链、全量快照与逐阶段断电恢复。 |
| F10 模板，D2433 | 部分。已有约束与表单；本轮补齐安全诊断请求的持久化顺序、ACK 丢失处理、状态过滤和查询。 | 自定义 pattern、required 全套语义。仅限明确允许重复的诊断；不能推导任意操作恰好一次。 |
| F11 终端，D2434 | 待验。保留原有 PTY 与 libvterm。 | 未扩展远程命令能力；现有轮询 Base64 不等于二进制流，未做原生交互验收。 |
| F12 多终端，D2435 | 部分。保留有界缓冲及 attach 接口。 | PTY_LIST 完整交接、四终端同时重连和过期回收。 |
| F13 托管，D2436 | 部分。完善资源和恢复边界，保留已有程序档案与进程组。 | 进程树、档案增删改、PID 复用与 cgroup 真机恢复。 |
| F14 日志，D2437 | 部分。日志限额与轮转处理，临时文件单测。 | 完整订阅流和持续洪泛验收。高压下有界丢弃并计数，不承诺无损。 |
| F15 重启，D2438 | 待验。已有窗口、稳定期限、退避和终止策略。 | 真实受管程序崩溃、稳定清零、超限后人工恢复。 |
| F16 ELF，D2439 | 局部通过。debug-unit 对 ELF32/64、大小端组合、段节表、搜索路径、build-id、截断边界做只读检查。 | 各目标工具链实物仍需比对；不执行被分析文件。 |
| F17 Core，D2440 | 部分。已有文件列表和管道提示，ELF 关联遵循文件策略。 | 配置仍可达 500 项；真实管道、下载、确认删除未验。 |
| F18 审计，D2441 | 局部通过。写入与读取历史记录都脱敏，规范化后再筛选；agent-unit。 | 目标、详情、退出信息等字段及多类日志覆盖未齐。 |
| F19 恢复，D2442 | 局部通过。模拟任务恢复、诊断 ACK 中断、重启记录、文件续传进程中断。 | 无法证明的任务保持 UNKNOWN；跨模块异步探测和全故障收敛未完。 |
| F20 扩展，D2443 | 部分。修正 deadlineMs=0、取消与类型化错误，agent-unit。 | Host 仍有 GPIO 专用界面，第二扩展即插即用、耗时调度与硬件待验。 |
| F21 发现，D2444 | 局部通过。发现应答地址、uptime、能力字段及串口有界组帧；合成包与伪终端。 | 未做局域网扫描、物理 UART 或未知板接入；未知地址不等于设备无 IP。 |
| F22 单端口，D2445 | 局部通过。仅一个 TLS 监听，认证后 PING、文件上传、下载、断点读、系统查询。 | 未证明所有日志/终端/任务流动态回退。 |
| F23 接管，D2446 | 局部通过。显式接管后新旧端都收到对端信息，旧数据通道关闭，新会话查询已结束任务。 | 运行中长任务与 PTY 继续、已有事务交接、两个独立 Host 实机。 |

## 二、验收数据（§16.2–16.4）

Linux x86_64，G++ 14.2，Qt 6.8.2 + QSQLITE，动态 OpenSSL 3.5.10，json-c 0.18，CMake 4.5.1，Ninja。干净配置 Release（`-O3 -DNDEBUG`），后续改动同树重编译并全量复测。原件与本轮运行均未使用交付包内预构建程序。

| 范围 | 结果 |
|---|---|
| 修订前基线 | 5 / 8；以下三个本地 IPC 相关测试未通过。 |
| 修订后普通 CTest | 14 / 17；新增 9 项均通过。 |
| 显式开启的隔离测试 | fixture-agent-tls、fixture-agent-single 均通过，2 / 2。 |
| 合计 | 16 / 19，通过 16、失败 3、跳过 0。三项失败不是通过，也没有从总数里剔除。 |
| Qt 离屏 | 自检验证窗口可见、TLS 插件和 QSQLITE；100% / 150% / 200% 各跑 4 项，均通过。 |
| 设备打包 | 暂存的 x86_64 Agent 在两个目录重复打包，553,532 字节，结果逐字节相同；外层及内层 6 项校验通过。最高 GLIBC 符号 2.38，不可据此承诺兼容 glibc 2.17。源码交付不附此测试二进制。 |

**三项失败原因。** `agent-tls-integration`、`host-agent-connection` 启动时无法绑定本地控制 socket；`agent-lifecycle` 无法打开本地客户端 socket。当前容器限制 AF_UNIX，路由 Netlink 也不可用。生产 Agent 的本地控制逻辑、拒绝条件没有放宽。测试专用可执行文件仅替换这一生命周期入口，沿用相同的协议、TLS、认证、文件和任务代码，仅接受回环配置，不安装；不算生产进程管理或真实网络验证。

**普通通过明细。** file-ui-test、runtime-host-test、host-workspace-test、block-ui、stream-window、protocol、agent-unit、file-policy-test、session-contract、network-unit、debug-unit、runtime-tasks-test、agent-config-policy、agent-serial-query。单元测试和多次缩放重跑均不重复增加总数。

### 性能数据：限定于回环夹具

- 单端口控制通道 1,000 次 PING：p50 0.087 ms、p99 0.272 ms；双端口数据通道 1,000 次：p50 0.063 ms、p99 0.288 ms。不是局域网实测。
- 双端口 TLS 夹具心跳空闲 300 秒后，RSS 7,728 KiB、线程 4、文件描述符 13；最后约 60 秒进程 CPU 0.067%。该采样不含生产本地控制通道，不能证明 24 小时无泄漏。
- 每次均用随机 100 MiB，上传约 2 MiB 后终止并重启测试进程，记录含重连的首次上传时长。另测同大小连续上传、下载，按十进制 MB/s，原门槛为双向均 ≥60。每轮独立核对源、续传、连续上传、下载四文件 SHA-256。未降低 TLS 或认证要求。
- 初次 Release 原夹具上/下行 26.16 / 47.92 MB/s；门槛失败时原脚本在核对摘要前退出。改为先验证摘要、再报告速度门槛；加入 8 KiB 分表 CRC32C 后仍用旧等待方式，49.96 / 56.07，四文件一致但速度仍不足。新旧编解码各自通过同一黄金向量、独立按位参考和非对齐边界测试。
- 原 Qt 测试每轮在 UI 线程强制睡眠 5 ms，导致收发同时暂停。修正为 Qt 正常事件循环，仍每 5 ms 检查一次完成条件。下表为修正后连续三次，不将夹具变化归因于产品加速。

| 轮次 | 含重连续传（秒） | 连续上传 MB/s | 下载 MB/s | 四份摘要 |
|---|---:|---:|---:|---|
| 1 | 2.938 | 67.87 | 90.98 | 一致 |
| 2 | 2.490 | 68.31 | 91.14 | 一致 |
| 3 | 3.217 | 71.02 | 90.63 | 一致 |

**仍须单独验收。** 24 小时 RSS 与句柄增长、10 秒高输出压力、真实断电、磁盘满、网卡及管理器切换、真实 UART、Windows 10/11、ARMv7hf / AArch64、指定内核与 libc 矩阵、原生桌面与硬件缩放。不要把本次 16 个通过用例写成 23 项功能全部完成。

## 三、使用方式与复现

### 二选一获取代码

1. **直接使用源码包**：解压 `EmbeddedRemoteStudio-source.zip`，进入 `EmbeddedRemoteStudio`。已包含修订，无需再打补丁。内含 libvterm 源码和许可；不包含原件的 `third_party/sources/` 8 个第三方离线输入、IDE 私人状态、任务残留和缓存。标准 Linux CMake 构建不需要这些离线归档。若要使用原来的离线交叉构建，按下项操作，或将自己原件中的该目录原样复制到源码包，再在工程根执行 `sha256sum -c docs/review/vendor-inputs.sha256`。不要执行未核验的原包二进制。
2. **保留原有离线输入**：新建空目录，将原包解压进去，在刚解出的工程根执行下列命令。先核对文首原件摘要，不要在已有个人改动的工作区直接套用。补丁只更新项目文件，不移除旧缓存或本地状态。不要把旧状态作为服务工作目录。

```sh
git apply --check /path/to/EmbeddedRemoteStudio.patch
git apply /path/to/EmbeddedRemoteStudio.patch
sha256sum -c docs/review/vendor-inputs.sha256
```

### 编译与测试

已有 Linux 编译环境需要 C++11 / C++17 编译器与 C 编译器、CMake ≥3.21、Ninja、pkg-config、OpenSSL ≥1.1.1 及开发头、json-c ≥0.15 开发头、Qt ≥6.2 的 Widgets、Network、Sql 及 QSQLITE 插件。完整测试另需 Python ≥3.11 和 openssl 命令。Debian 系可对照 `build-essential cmake ninja-build pkg-config libssl-dev libjson-c-dev qt6-base-dev libqt6sql6-sqlite python3 openssl`。测试请在临时、无生产资料、普通用户的 Linux 环境进行。不要设置外部网络修改类测试变量。

```sh
cmake -S . -B build-review -G Ninja -DCMAKE_BUILD_TYPE=Release -DSTUDIO_LOOPBACK_FIXTURE=ON
cmake --build build-review -j 3
QT_QPA_PLATFORM=offscreen ctest --test-dir build-review --output-on-failure
# 只复现隔离夹具，不能取代上一条全量测试
ctest --test-dir build-review -L fixture -V
python3 tests/loopback_smoke.py build-review/studio-loopback-fixture "$(command -v openssl)" --idle-seconds 300
python3 tests/performance.py build-review/studio-loopback-fixture build-review/host-connection-test "$(command -v openssl)"
```

生产构建使用新的构建目录并省略 `STUDIO_LOOPBACK_FIXTURE`（默认关闭）；若只编译设备端，可用 `-DSTUDIO_HOST=OFF -DBUILD_TESTING=OFF`。目标机部署前核对系统库、服务用户、凭据文件和目录权限。ARM 需对应交叉工具链及目标 sysroot，并按 `docs/build.md` 准备依赖；不得把宿主构建产物改名当 ARM 包。

### 迁移注意事项

- 保持原配置其余各段不变；下面只是要合入的片段，示例路径应换成设备管理员已准备的专用目录。状态、证书、Token、备份应位于开放目录之外。不要把调试配置当成生产默认值。
- 文件根与拒绝列表均要求绝对路径，拒绝优先。空白名单、相对项、显式 null、点段等无效策略会被拒绝。若更改文件根，在文件页输入允许的绝对路径，不能再从 `/` 起步浏览。
- 网络配置确认默认 90 秒，最小和最大均为 30–300 秒内的整秒值；本片段不启用写操作。先在专用目录运行 `build-review/device-agent config-check /path/to/agent.json`。

```json
{
  "file_service": {
    "root_whitelist": ["/srv/ers-data"],
    "deny_paths": ["/srv/ers-data/private"]
  },
  "network_manager": {
    "rollback_timeout_ms": 90000,
    "rollback_timeout_min_ms": 30000,
    "rollback_timeout_max_ms": 300000
  }
}
```

- Host 首次打开旧档案会做受限逻辑备份及版本迁移。备份只包含支持的公开档案和设备绑定，不是整库副本。Token 仍只在内存，平台凭据库尚未接入。重要工作区请另做私有备份。
- 源码内索引：`docs/review/baseline.md` 为改动前对照；`session.md`、`files.md`、`network.md`、`runtime.md`、`host.md`、`diagnostics.md`、`platform.md` 为分模块工作记录；`docs/protocol.md` 是实际线格式速查。模块级数据与合并测试有差异时，以本报告明确列出的构建和测试口径为准。
