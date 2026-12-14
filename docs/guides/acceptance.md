# 验收与限制

## 2026-12-14 · 合并 d1560f5 后的 Linux 本机验证

**尚未达到[设计 §16](../design.md)的全部签收条件。** 本机正式 Agent 可创建本地控制套接字。下方历史环境的权限限制未在本机重现。

| 范围 | 本轮证据与边界 |
|---|---|
| Release 构建和安装 | 启用 STUDIO_LOOPBACK_FIXTURE，CTest 最终通过 51/51，其中 17 项为夹具测试。暂存安装后的 Host 离屏自检与 Agent 版本查询通过。多设备批量操作曾失败一次，单独复测和全量复测通过，原因尚未定位，已补充动作与逐设备状态输出。 |
| P0-1 | Clang libFuzzer 配合 ASan、UBSan，合法帧往返 61 秒共 954891 次，未发现错误。未覆盖全部畸形输入。 |
| P0-4、P1-4、P2-1 | 验证配置类型与范围、重载前后策略、自由命令拒绝与模板放行、输出截断、超时、文件服务拒绝与 64 KiB 窗口超限。其余配置与并发资源耗尽仍需分别验收。 |
| P1-1 与续传 | Qt 本机回环 100 MiB，连续上传 279.004 MB/s、下载 534.987 MB/s。在检查点 2621440 字节处中断 Agent，恢复耗时 1.4537 秒，文件 SHA-256 一致。实际板卡吞吐待测。 |
| 长稳与平台 | Agent SHA-256 为 `b183067a7ba4859afc462d2efe6f94cb1e07b8d220621329104363f27b4478eb`。已启动 300 秒空闲及 24 小时稳定性测试，未计入通过。Windows 原生、ARM 板卡及 glibc 2.17 兼容性仍待验证。 |

以下历史实测只对应源码 `c8e3b3294d7418c3caf4b74893746a5ecdd1bba0`，不自动转给后续版本。新版本、不同工具链、不同目标板分别记录。**不要把通过的用例数当成功能完成率。**

## 1. 已有实测：c8e3b32

| 项目 | 已有证据 | 尚未证明或缺少的证据 |
|---|---|---|
| Linux x86_64 Release | GCC 14.2，Qt 6.8.2 离屏。CTest 注册 45 项，41 通过、4 失败、0 跳过。含隔离回环 16/16；其余 25/29 | 生产路径全部通过 |
| 回环传输 | 3 份独立随机 100 MiB 文件，均从 2 MiB 处中断后续传，原件、续传件、连续上传件、下载件 SHA-256 一致。连续上传 75.7363 / 69.8141 / 86.6286 MB/s，下载 328.355 / 329.503 / 343.381 MB/s | 板卡、物理网口、生产 Agent 的速度。连续传输速度不含重启与恢复用时 |
| 时延和界面 | 双通道模式下控制通道本机回环 PING 1,000 次，p50 0.0687 ms，p99 0.3152 ms；100% / 150% / 200% 各 8/8 个 Qt 离屏用例通过 | 真实局域网时延、桌面显示、系统凭据库或安装包验收 |
| ARMv7hf、AArch64 | 每架构 46 个 C++11 编译单元，48/48 步完成编译与链接；另做静态 ELF 核对 | 未执行 ARM 目标文件，未在开发板上启动 |
| Windows | 本提交没有新 Windows 可执行文件的构建通过记录，也没有 Windows 10/11 原生验收记录 | 旧版交叉构建、Wine、Linux 的 Qt 资源检查都不是本次 Windows 证据 |
| 恢复与长稳 | 私有文件故障模拟、隔离实例重启、长稳指标判定单测有记录 | 真实限容卷、板卡断电、生产 Agent 空闲 5 分钟及连续 24 小时均未签收 |

### 上一版复核：7cafd35

以下记录只对应 `7cafd3557e28e37279ec76d3ead507129740dec9`，不代表本版模块化改造已验收。

- Linux x86_64 Release 合并构建 49 项，45 通过，4 失败，0 跳过。新增配置布局、文档链接、Core 界面与隔离审计四项均通过。回环夹具 17/17；关闭夹具的独立构建 28/32，重复项目不相加。Qt 离屏三档缩放各 9/9。三次 100 MiB 本机 TLS 连续上传分别为 60.43、64.61、80.74 MB/s，下载 336.57、411.30、321.86 MB/s，均校验重启续传与四份 SHA-256。最低上传值接近 60 MB/s 目标，不能推断实机有足够余量。
- 两个 ARM 目标均完成同版交叉链接和静态检查，仍要求 GLIBC 2.38，ARMv7hf 带 NEON 标记。Windows 只核对文档复制清单，没有运行桌面程序。四种 CMake 暂存安装均核对了同版文档及示例；回环练习用专用测试程序完成，没有代替正式本地控制通道。

### 模块化版应复查的项目

新增 `dispatch-unit` 和 `module-boundaries`。在 Linux 合并构建、依赖齐全、启用回环且未开启可选模糊测试时，预期 **34 项非回环标签 + 17 项回环标签 = 51 项**。以同一源码的 CTest 注册清单和实测报告为准，不把预期数当通过数。详见[模块导读](module-layout.md)。单独构建的 `frame-roundtrip` 若以 GCC 运行 60 秒，只是合法帧属性回归，不等于 Clang libFuzzer 或多个解析器的正式模糊测试。

### 四个失败必须保留

| CTest 用例 | 首个已知阻塞点 |
|---|---|
| `agent-tls-integration`、`host-agent-connection` | 创建 AF_UNIX 服务控制套接字时返回 `Operation not permitted` |
| `agent-lifecycle`、`agent-f19-recovery` | 创建 AF_UNIX 本地客户端套接字时返回 `Operation not permitted` |

AF_UNIX 是 Linux 上同机进程之间的控制通道，不是远程 TLS 端口。这里的失败不能解释为证书错误，也不能推断放开限制后一定通过。**CTest 原始结果仍是失败；验收记录另注环境阻塞。** 保留生产端点、内核对端身份校验和单实例保护，不提权、不关策略、不把用例改成跳过。

`STUDIO_LOOPBACK_FIXTURE=ON` 额外生成仅限 `127.0.0.1` 的测试程序 `studio-loopback-fixture`，没有本地控制端点，不安装。它可验证 TLS、会话切换、编辑、传输、任务与部分恢复逻辑，不能替代 `device-agent`。详见[恢复验证边界](../review/recovery.md)。

### 仍需实现或补齐的软件能力

不要把下列差距归因于缺设备。即使有实机，也要先核对本版支持范围。

- **文件与任务**：传输只保留已确认的连续前缀，不是乱序分块位图。编辑保存是完整收帧后的同步耐久写入，不能作为可脱离会话的后台作业恢复；仅完整历史版本可回滚。任务回执只能同步受支持的状态，不应重放修改操作。
- **网络**：网络写入默认关闭。NetworkManager、systemd-networkd、ifupdown、ConnMan 的适配范围不同；管理器冲突或归属不明应拒绝修改。裸模式的运行时变化不能承诺重启保留。多口 Bridge/Bond 成员关系仅支持预演，不代表已经挂接；通用启停、驱动写回与重启持久化未完整覆盖。可选 ethtool 命令回退只读，离线样本不证明驱动支持。见[后端范围](../network-transactions.md)。
- **恢复与凭据**：临时目录中的 EIO、ENOSPC 和进程重启不是硬件故障。模拟凭据库测试不能证明系统凭据库可用；未明确同意保存、身份未核实或证书变化时，不得自动恢复设备操作。

## 2. 先做只读预检

从同版源码根目录运行对应的一行。脚本不连接设备、不创建套接字、不打开串口、不更改网络或配置，只打印工具可见性、架构及设备候选数量。

- Linux：`python3 -I -B scripts/acceptance-preflight.py`
- Windows：`py -3 -I -B scripts/acceptance-preflight.py`

输出 `acceptance: NOT_EVALUATED`、`tests_run: []` 是预期结果。能看到 AF_UNIX 常量不等于有创建权限；设备项为 `null` 表示无法检查，为 0 表示没看到候选，不表示已授权。工具不在 PATH 也不能证明未安装。详见[实机前置条件](../review/target-preflight.md)。

### ARM：先排除不兼容的制品

本次隔离交叉工具链为 Debian GCC 14.2、binutils 2.44、glibc 2.41。两份 ELF 的直接导入均需要 **GLIBC 2.38、GLIBCXX 3.4.32、CXXABI 1.3.15**。静态链接 OpenSSL、json-c 不代表整个程序静态链接。ARMv7hf 是小端 EABI5 硬浮点，另有 CXXABI_ARM 1.3.3 和 NEONv1 属性，不能保证无 NEON 的处理器可运行。AArch64 是小端 ELF64。

用 GNU readelf 和 Python 在构建机检查**自己构建、来源可信**的安装暂存文件。下列路径需换成实物路径；不运行目标文件，不用 `ldd`。

```sh
python3 -I -B scripts/check-agent-abi.py armv7hf stage-arm/bin/device-agent --max-glibc 2.17
python3 -I -B scripts/check-agent-abi.py aarch64 stage-arm64/bin/device-agent --max-glibc 2.17
# 仅在 ARMv7 目标要求不带 NEON 时额外检查
python3 -I -B scripts/check-agent-abi.py armv7hf stage-arm/bin/device-agent --forbid-neon
```

对 c8e3b32 的这两份产物，上述三种约束均返回 1，即拒绝。退出 2 表示参数、工具或文件问题；退出 0 仅表示所选静态检查通过。无 NEON 标记也不证明指令完全兼容。面向旧板须用匹配最旧受支持系统的 SDK、运行库和 CPU 选项重建全部依赖与 Agent，另核对加载器、传递依赖和内核能力。按 [§1.2](../design.md) 单列 glibc 2.17+ 与 musl 1.1.20+、内核 3.10 / 4.4 / 4.19 / 5.10 / 6.x、Agent GCC 4.9+ 和 Host GCC 9+ 或 MSVC 2022。参见[交叉构建与 ABI 复现](../review/cross-abi.md)；其中历史示例的制品摘要不适用于此提交。

## 3. 在独立测试机复跑

**以下步骤会编译或运行程序，不再是只读预检。** 先获准使用可丢弃的普通测试账号、全新工作目录、短期测试凭据和私有数据。仅运行已审查的同版源码构建，不使用已有业务实例。先按[构建与安装](build-and-install.md)准备工具、Qt 平台、TLS、SQLite 插件、OpenSSL 命令和 Python 3；不要用 Python 优化模式关闭断言。

### Linux 原生生产路径

在支持 AF_UNIX 数据报、对端凭据、PTY 的 Linux 测试机上运行。无显示器时可仅为 CTest 设置 `QT_QPA_PLATFORM=offscreen`，单列离屏结果。核对注册清单含上述四个用例，缺项即未覆盖。每次重测用新目录保留旧报告。

```sh
cmake -S . -B out-native -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DSTUDIO_AGENT=ON -DSTUDIO_HOST=ON -DBUILD_TESTING=ON -DSTUDIO_TESTS=ON \
  -DSTUDIO_STRICT_WARNINGS=ON -DSTUDIO_LOOPBACK_FIXTURE=OFF
cmake --build out-native
ctest --test-dir out-native -N
ctest --test-dir out-native -j1 --no-tests=error --output-on-failure --output-junit native.xml
```

如需复核回环结果，在获准使用本机临时端口的环境中**另建目录**。下面只运行带 `fixture` 标签的用例，不会得到该版本的完整报告；如需完整报告，在同一构建目录另跑一次不带 `-L fixture` 的 CTest 并单独保存。不要把两次报告相加。

```sh
cmake -S . -B out-lab -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DSTUDIO_AGENT=ON -DSTUDIO_HOST=ON -DBUILD_TESTING=ON -DSTUDIO_TESTS=ON \
  -DSTUDIO_LOOPBACK_FIXTURE=ON -DSTUDIO_STRICT_WARNINGS=ON
cmake --build out-lab
ctest --test-dir out-lab -N
ctest --test-dir out-lab -L fixture -j1 --no-tests=error --output-on-failure --output-junit fixture.xml
```

新版若已按构建指南安装到新建的私有暂存目录 `stage`，还可从同版源码根目录复核安装清单。这里检查文档路径、链接、内容和回环示例配置，不安装系统服务。只有包含这两个脚本的版本可执行：

```sh
python3 -B tests/documentation_contract.py --installed stage/share/EmbeddedRemoteStudio
python3 -B tests/layout_contract.py out-native/device-agent "$(command -v openssl)" --installed stage/share/EmbeddedRemoteStudio
```

### Windows 与 Linux 桌面

Windows 10、11 x64 分别用匹配的 MSVC 2022、Qt 6 和 Ninja 按构建指南生成 Host。若用 `windows-release` 预设，构建后执行 `ctest --test-dir build-windows-release --no-tests=error --output-on-failure --output-junit windows.xml`。Windows 仅构建 Host，不能拿其用例数与 Linux 合并构建直接比较。

两版 Windows 和 Ubuntu 20.04+ x64 都须在原生桌面逐项记录：全新安装、启动、TLS 依赖、首次指纹确认、双设备相互隔离、单端口、文件、终端、网络管理、程序管理、数据库迁移与读写、日志导出、系统凭据库可用及拒绝分支、卸载。100% / 150% / 200% 分别留脱敏截图，检查控件可见、文字不截断、键盘可操作。离屏、Wine 和交叉编译分别记录，不能替代这些步骤。

### 生产 Agent 性能与长稳

只有同版生产路径能启动、私有临时卷空间足够且时间窗获准后再做。下列脚本启动自己的临时回环实例，测速会中断并重启该实例；不要替换为已部署服务。保留每次退出码、起止时间、制品 SHA-256 和完整脱敏输出。

```sh
python3 -B tests/performance.py out-native/device-agent out-native/host-connection-test "$(command -v openssl)"
python3 -B tests/stability.py out-native/device-agent --idle-seconds 300 --seconds 86400
```

- 单流千兆回环：每轮随机 100 MiB，真实断点位于文件内部；四份摘要相同，连续上传、下载分别 ≥60 MB/s（十进制）。重复三轮，保留失败轮。局域网另做双机控制 PING 1,000 次，p50 <20 ms、p99 <100 ms。
- 空闲 5 分钟后线程 ≤4，动态 OpenSSL 的 RSS ≤30 MB；若另有 mbedTLS 构建则 ≤24 MB。用同一 60 秒窗口核对心跳 CPU 平均 <0.5%。独立受控输出压力窗 10 秒，RSS 增长 <2 MB。两条脚本不覆盖所有现场指标。
- **预热后**同一进程、同一负载持续 ≥86,400 秒；检查 `duration_seconds`，不要只看命令参数。RSS 增长严格 <5%，线程与文件描述符回到基线，无句柄泄漏或任务积压。记录基线、峰值、末值和中间样本；中断、重启或拼接多轮都不算通过。

## 4. 必须由授权现场单独核验

没有隔离环境、回退负责人、独立恢复路径或明确时间窗就停止。下表只给出判据，不提供改网、断电或破坏性故障操作。禁止在当前管理链路、生产卷或个人日常电脑上做此类验证。

| 场景 | 前提及应留证据 |
|---|---|
| 真实 ARM 板 | 每个架构单独使用通过 ABI 预检的制品和可回退测试镜像。记录板型、CPU 特性、内核、libc、加载器、依赖及摘要，核对启动、TLS、文件完整性、恢复和资源。模拟器另记 |
| 物理网口、驱动、带外发现 | 批准的专用备用口及独立管理链路。记录活跃后端、驱动真实值、变更前后回读、未确认回滚和重启结果；未知设备发现不能代替身份认证。监控与系统参考值同窗比较，偏差 <5% |
| UART | 确认授权、接口电气规格与串口参数，用专用测试设备验证只读查询、超时、断开与恢复。伪终端、枚举或日志不能代替真实收发 |
| 供电、存储与事务 | 仅专用试验板、备份镜像和独立限容卷。按下列六种状态分别核对持久记录、重启后回读与清理；真实磁盘不足另验原件完整性及错误码。不可用模拟错误折抵实测 |
| 可靠性 | 对照 [§16.3](../design.md) 的 13 个场景逐项实测，含进程异常退出、链路和上传中断、并发、PID 复用及证书变化。核对在监听前完成恢复、无盲目重放、无无限资源增长、回滚能力保留 |

按 §8.5 的最后持久记录判定：仅 `snapshot.json` 时清理；`intent.json`、`applied.json` 时回滚；`rollback_intent.json` 时幂等重试回滚；`rollback_done.json` 时核对后清理；`committed.json` 时保留已确认结果并清理。每种状态分开记录进程重启与真实断电，不能混为一项。

## 5. 证据怎样算有效

逐项对照 C-01～C-20、P0～P5、F01～F23 及 §16.2～16.4。结果只选其一：`PASS` 实跑且满足全部判据；`FAIL` 实跑且不符合；`BLOCKED` 前置条件不具备；`NOT_RUN` 未跑或没有对应证据。缺项、跳过、受阻、失败均不能签收。保留原始测试结果，另列阻塞原因，不覆盖旧记录。

```text
设计编号 / 场景 / 预期：
源码提交或源码包 SHA-256 / 制品 SHA-256：
平台、架构、工具链、依赖、配置与隔离条件：
证据类型：原生 / 交叉编译 / 离屏 / 隔离回环 / 模拟 / 实机
UTC 起止、实测时长、退出码、原始结果：
实际读数、偏差与脱敏证据文件：
判定、阻塞点、下一步、核验人：
环境清理与回退确认：
```

原始日志只在获准的测试环境保管。共享副本去除口令、令牌、私钥、个人路径、真实设备标识和网络拓扑。
