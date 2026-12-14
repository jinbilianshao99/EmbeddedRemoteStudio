# V2.0 历史验收记录

> 此页保留原始项目的历史数据。除非标注同一提交和测试环境，不得把旧结果作为当前代码或目标设备的验收证据。

产品目标与完整验收矩阵以 [设计开发文档](design.md) 为准。Linux 本机 TLS 测试、网络命名空间测试、Windows 安装验证和 ARM 真机验证分别记录。

| 项目 | 当前证据 |
| --- | --- |
| v3 协议 | CTest 验证拆包、粘包、CRC32C、帧头错误和三种载荷上限。Clang ASan 与 UBSan 模糊测试连续 62 秒，执行 5,630,714 次。测试环境的 ptrace 限制导致 LeakSanitizer 关闭 |
| Agent 严格编译 | Linux x86_64 使用 C++11、`-Wall -Wextra -Werror -pedantic-errors` 构建通过 |
| TLS 与会话 | 集成测试覆盖证书名称错误、Token 错误、票据失效、接管、持久锁定，Qt 离屏测试验证连接与自动重连 |
| 证书配置和换钥 | Qt 测试通过证书选择对话框载入 CA，验证同一 CA 签发的新设备公钥被拒绝。审计日志确认 Host 在拒绝换钥时未发起登录 |
| 多设备工作区 | Qt 测试同时连接两个 Agent。断开第一台后，第二台仍可查询自己的 Core Dump。设备档案可从 SQLite 读回 |
| 单端口降级 | 关闭 Agent 数据端口后，Qt 自动使用控制端口并完成上传 |
| 文件与断点 | 100 MiB 文件上传到 2 MiB 时强杀 Agent，续传用时 2.09 秒，源文件和传输结果 SHA-256 一致。独立回环上传 111.4 MB/s，下载 219.8 MB/s |
| 文件故障 | 编辑分别注入 `write`、`fsync`、`renameat` 的 EIO。三项均保留原文，移除临时文件，可用同一版本号重试。隔离的 8 MiB tmpfs 写满时，上传返回 `3005` 并清理暂存文件 |
| 网络回滚 | 一次性 Linux 网络命名空间覆盖 Agent 强杀回滚、确认保留、主动撤销、网卡丢失载波和多个后端冲突 |
| 任务协议 | `RESUME_SESSION` 返回比上次版本更新的任务。Agent 强杀期间运行的命令在重启后标为 `UNKNOWN`，版本号继续递增 |
| 命令输出 | `yes` 连续输出 10 秒，Agent RSS 从 14,528 KiB 增至峰值 14,580 KiB。保留 1 MiB 并标记截断，所有分页内容及重启后的末尾数据校验一致 |
| 能力与资源 | CAPABILITIES 返回探测与诊断目录。传输和 PTY 触及配置上限时返回 `7003`，释放后资源计数降低 |
| 调试与审计 | 协议测试覆盖四种 ELF 位宽和字节序组合、Core Dump 列表及管道模式。Qt 验证 Core Dump 下载、DNS 查询、审计筛选和 CSV 导出。审计检查包含会话与操作字段，凭据无泄漏 |
| ARM 交叉编译 | armv7hf 产物的 `Tag_ABI_VFP_args` 为 VFP registers。armv7hf 和 aarch64 已在 QEMU 用户态各完成 TLS、系统查询、心跳及诊断冒烟 |
| Windows | MinGW 与 Qt 6 构建通过，Wine 离屏完成 100% 缩放的端到端流程。原生 Windows 安装和设备操作仍需验证 |

## 当前实测范围

- Linux 回环样本中，1,000 次 TLS 心跳的 p50 为 0.031 ms，p99 为 0.091 ms。
- 连接两个通道后保持空闲 5 分钟，Agent RSS 为 12,324 KiB，线程 3 个。最后 60 秒心跳 CPU 平均 0.017%。
- 24 小时长稳以完整的采样日志和结束断言为验收证据。进行中的短时检查点只作为过程记录。
- ARM QEMU 用户态证据覆盖 ABI、启动与回环 API。物理板的网卡驱动、UART 和断电测试分别验收。

## 2026-12-13 增量验证

- 在本机 x86_64 内核 7.3.4-3-MANJARO 上执行 `python3 tests/power_loss.py build-verify/device-agent --kernel /boot/vmlinuz-7.3-x86_64`。私有虚拟机通过 QMP 重置两次。未确认的 DNS 变更恢复为原始文件并返回 `ROLLED_BACK`，已确认变更保留且返回 `COMMITTED`。该证据仅覆盖 ext4 客户机的两个 DNS 状态。
- Linux CTest 4/4 通过（51.75 秒）。新增 Core Dump 指定目录与限额、带偏移量下载、目录越界和符号链接拒绝、不可重放的删除确认、ELF32/64 大小端 NT_FILE 映射与畸形路径校验。进程测试覆盖启动探测、重启时间窗口和稳定期独立清零、两次抖动退避、永久失败审计、拒绝错误确认和强制停止。
- 该版 Qt 离屏集成在 Linux 和 Wine x64 均通过 100%、150%、200% 缩放。Qt 6.8.3 的 windeployqt 在 Wine 中生成 ZIP 的运行时目录，测试副本额外包含 qoffscreen 和测试程序。界面操作覆盖程序启动、收到设备确认令牌后的整组强制停止，以及原有连接、文件、审计和多设备场景。尚缺原生 Windows 及实际屏幕布局验收。
- armv7hf、aarch64 在 QEMU 用户态各完成 1,000 次心跳与 10 秒冒烟。对应 Agent 的 SHA-256 分别以 `6263b30421eb` 和 `9ee262a95bf3` 开头。以上跨平台测试早于命令并发调度改造。

### 并发、流控及编译期扩展

- epoll 版本空闲 300 秒后 RSS 为 12,380 KiB，12 个描述符、4 个线程，最后 60 秒心跳 CPU 约 0.0334%。回环 1,000 次 PING 的 p50 和 p99 分别为 0.041 ms、0.096 ms。网络命名空间内运行 10 秒输出洪泛时 RSS 从 14,404 KiB 增到 14,444 KiB。该版本又完成两次虚拟机重置，确认和未确认场景分别返回 COMMITTED 和 ROLLED_BACK。
- MUX 版本 Linux CTest 5/5（52.18 秒）。在上传中先发第 1 块、再发第 0 块，检查 256 位缺块位图和连续 6 字节额度。下载端请求重传后校验 SHA-256。Qt 传输 100 MiB，2 MiB 处强杀 Agent 后续传 1.749 秒，连续上传 140.897 MB/s、下载 114.194 MB/s。文件摘要为 `95f0be83398c1c0790bed285e3776c7f6093bf73b526a05a4d5b1707e00694c3`。
- TLS 测试覆盖未完成的握手、仅收到 17 字节的认证帧和另一连接的 21 次连续心跳。两个命令并发时第三个被拒绝，单独取消任务后计数恢复。4 个 PTY 并发，单个 PTY 的 384 KiB 输出超过其 256 KiB 缓冲后，另一终端仍能响应。恢复读取后逐字节比对。Qt 通过 libvterm 验证前景色、Ctrl+C、方向键序列和 stty size。
- 扩展目录版本 Linux CTest 5/5（51.85 秒），验证 GPIO 版本、操作列表、读取与禁用行为。armv7hf 与 aarch64 交叉编译后在 QEMU 用户态各执行 1,000 次心跳、10 秒循环。对应摘要前缀为 `3ddeb9ed160b`、`0a7a6818b9ee`。

### 日志、审计和安装包

- 新增旧内核内存计算、凭据掩码、扩展串行超时及关闭测试。Linux Release CTest 6/6（50.25 秒），其中上传方在一块后停发并只传下一帧的 17 字节，仍能按 100 ms 定时返回额度。
- 系统日志通过 TLS 实测权限拒绝、白名单、过滤、连续追加、文件轮换和停止。Qt 验证读取日志后凭据显示为星号。审计分批导出版本 CTest 6/6（43.12 秒）。额外的严格编译单测验证 3,000 条记录超过 1 MiB 后仍能完整导出，首批后滚动并删除旧文件，结果无重漏。
- Wine x64 的 audit 版安装包离屏验证 100%、150%、200% 通过。Linux AppImage 的 SHA-256 为 `e5f645efe1fcb1554dd60e924890a764f6852601f28fafc04ab7d83e028ab712`，解包后的 AppRun 离屏启动、TLS 与 SQLite 自检通过。当前环境拒绝 fusermount 挂载，直接双击启动仍待验证。
- 按行写任务日志的 Agent 空闲 300 秒后 RSS 12,424 KiB，4 线程、12 个描述符，心跳 CPU 0.0334%。长稳记录截至 2,705 秒，保留任务 64 个，RSS 12,996 KiB。进程已不在运行，此记录不计入 24 小时验收。

### 网络事务的持久化与迟到确认

- Linux Release CTest 6/6（43.40 秒）。私有虚拟机执行两次 QMP 重置，未确认 DNS 配置恢复为原值，已确认配置保留。
- 在独立网络与挂载命名空间内对临时 DNS 文件执行修改，强杀 Agent 后独立 guard 恢复原始字节。检查 snapshot、intent、applied、rollback_intent、rollback_started 和 rollback_done 文件及私有权限。另一次 MTU 变更等待真实 30 秒窗口到期，写入回滚意图后立即确认，观测到 committed 标记且未执行撤销。测试进程退出码为 0，10 秒输出洪泛 RSS 增量为 28 KiB。
- 同期 armv7hf 和 aarch64 产物在 QEMU 用户态各通过 1,000 次 PING 和 10 秒冒烟，结束时分别为 26,952 KiB 和 27,956 KiB，均为 12 个文件描述符。
- 独立 guard 故障注入通过。在私有命名空间内修改临时 DNS 文件后，第二项并发网络事务收到 0x7004。测试只终止已核实属于本次 Agent 的 guard，随后同一条 TLS 连接观测到原事务转为 ROLLED_BACK。校验 Agent 未退出且 DNS 文件逐字节恢复。

### 多设备操作及块设备

- 工作区同时连接单通道和双通道两个独立 Agent。勾选两个设备后查询系统信息，确认对话框必须包含两个设备名。取消后两个目录均无目标文件，确认后分别比对完整文件内容。相同程序 ID 的启动和停止逐台返回受理状态。该版 Linux CTest 6/6（45.04 秒）。加入运行中禁用选项后，Linux 与 Wine x64 的 Qt 回归分别在 100%、150%、200% 缩放下通过。
- 同一批量操作版本，100 MiB 文件在 2 MiB 处强杀 Agent 后续传 2.169 秒，连续上传 128.443 MB/s，下载 101.798 MB/s。源和目标 SHA-256 均为 `5db6ad73d79b06245df20d547d0358e7614fbfeb2d74a041d63b67f610b46a33`。
- 在一次性 QEMU 客户机中新增独立的 1 MiB 原始 virtio 测试盘。测试确认未授权磁盘访问被拒，缺少危险模式、偏移不对齐、长度不对齐均返回 0x3009，磁盘内容保持全零。对齐写入后校验整盘，旧版本重放返回 0x3003，客户机复位后读回一致。DNS 配置两种断电场景仍通过。未在宿主机磁盘上执行写入测试。

### 托管程序的日志策略

- 本机 Linux CTest 7/7（46.27 秒），新增 Qt 模拟块设备编辑用例，覆盖取消、同意、对话框打开时掉线。C++11 严格编译后 Agent CTest 5/5（20.34 秒）。
- 通过 TLS 启动三种日志策略的测试进程。SIGUSR1 模式下确认原有 8 KiB 内容归档，进程收到信号后按新路径继续写入。copytruncate 模式验证归档和截断后新增内容。agent_pipe 模式由进程输出 2 MiB，检查退出码、标准错误独立保存、丢弃标记、保留字节与丢弃计数之和。此测试在本机临时目录运行。

### 厂商网络配置、监控和日志实测

- 配置后端版本 Linux Release 7/7（46.28 秒）。独立命名空间覆盖部分写入后失败、恢复、取消、确认和回读，同时检查响应不含私有配置。QEMU 用户态 armv7hf、aarch64 分别完成 1000 次心跳、10 秒冒烟和 TGZ 打包，结束 RSS 为 27004、30076 KiB，文件描述符均为 12。这些值包括模拟器开销。
- 使用 Linux 7.3 x86_64 内核启动一次性虚拟机，执行 `python3 tests/power_loss.py build-block/device-agent --kernel /boot/vmlinuz-7.3-x86_64 --vendor`。虚拟机从 ext4 读取 MTU 配置。将 lo 从 65536 改为 1700 后发出 QMP system_reset，未确认时恢复到 65536，确认后保留 1700。每次同时核对 GET_NETWORK_DETAILS 和配置文件。验证的是测试厂商后端。
- 日志改动后 Linux Release 7/7（50.10 秒）。验证尾部截取不会泄露被截断行中的凭据、完整行不会漏读、目录软链接拒绝。严格 C++11 Agent 在独立挂载和网络命名空间通过集成测试，临时绑定的 journalctl 替身检查启动参数、无效 JSON、字节数组、优先级过滤、脱敏和停止。10 秒 yes 输出期间 RSS 15252 到 15276 KiB。
- 设置 `STUDIO_COMPARE_MONITOR=1` 运行 Linux TLS 集成测试。3 秒 CPU 采样 24.017%，top 为 24.0%（空闲和 I/O 等待均扣除），free -b 和 df -B1 各三项字节值一致，lo 收发各 812721058 字节，同期 ip -j -s 为 812722066 字节。
- 同版 100 MiB 单流传输在 2 MiB 中断后续传 1.900 秒，上传 123.305 MB/s，下载 99.494 MB/s，SHA-256 为 ee1349fa4f5c3612f4c5a3e6abf25ee713fa036c0c5fa0fca5a06091595ed3e3。Linux AppImage 解包后自检通过。

- 在独立 PID 命名空间中执行 `sh tests/pid_namespace.sh python3 tests/integration.py "$PWD/build-block/device-agent" /usr/bin/openssl`。协议客户端启动受管 sleep 后被 SIGKILL，重连仍可观察 RUNNING。强杀 Agent 后回收原进程，再让同可执行文件的新进程取得相同 PID 52。Agent 重启未认领该进程，拒绝 STOP，新进程存活。此处客户端为 Python TLS 测试端。
- Windows x64 部署包在私有 Wine 前缀中通过 Qt offscreen 100%、150%、200% 集成测试，另行启动 host-studio.exe --self-test 返回 0。该结果未覆盖原生 Windows 桌面。

### 网络恢复矩阵与推送窗口

- 在专用测试构建上向一次性 QEMU 虚拟机发送 7 次 QMP system_reset。依次在 snapshot、intent、applied、rollback_intent、rollback_started、rollback_done、committed 写入并同步后暂停，后六项故意抢在兼容索引更新之前复位。检查 snapshot 未执行且目录已清理，committed 保留新 DNS，其他场景最终均为 ROLLED_BACK 并读回原始文件。测试构建使用 `-DCMAKE_CXX_FLAGS=-DSTUDIO_VM_BARRIERS -DSTUDIO_HOST=OFF`，再运行 `tests/power_loss.py` 的 `--matrix` 模式。该编译宏只供隔离测试使用，禁止用于部署。
- 独立网络命名空间的真实 TCP RST、移除默认路由、删除预先存在的 Host 邻居项、veth 对端断链均在 3 秒内触发回滚。默认路由和邻居测试针对目标接口 IPv4，未建立过直接邻居项的客户端不启用该触发器。Linux Release CTest 7/7（46.41 秒），另跑 Qt 150% 与 200% 缩放均通过。
- 推送窗口版本严格 C++11 CTest 5/5（20.87 秒）。TLS 用例同时开监控和日志推送，验证非法窗口、缺块重传内容、窗口耗尽后仍可查询、错误授信拒绝、恢复推送、关闭和重置。
