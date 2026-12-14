# 构建与交叉编译

> 首次构建请先看[构建与安装](guides/build-and-install.md)，其中提供按平台选目标、离屏自检、暂存安装和校验方法。本文保留开发者原有入口与进阶流程。工具链、可选离线依赖和历史构建产物不保证随每个源码包提供；是否实际通过以[验收与限制](guides/acceptance.md)为准。

## 本机构建

```sh
cmake -S . -B build -G Ninja
cmake --build build
ctest --test-dir build --output-on-failure
```

## 区分生产测试与隔离验证

在独立的 Linux 测试账户或可丢弃的测试主机上，从工程根目录执行。默认配置使用生产版 Agent，要求 Linux 本地控制套接字（AF_UNIX）及对端身份检查可用。不要为了让测试通过改动生产权限或关闭 IPC。需要 Qt 6 Widgets、Network、Sql 和 QSQLITE 插件；无桌面的环境仅用离屏模式测试，不代表原生桌面通过。

```sh
cmake -S . -B build-check -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DSTUDIO_LOOPBACK_FIXTURE=ON -DSTUDIO_STRICT_WARNINGS=ON
cmake --build build-check
QT_QPA_PLATFORM=offscreen ctest --test-dir build-check --output-on-failure
```

- `STUDIO_LOOPBACK_FIXTURE` 默认关闭。开启时额外编译仅回环测试程序，不安装、不提供生产控制端点，不取代默认测试。用 `ctest --test-dir build-check -N` 核对注册清单。用 `-L fixture` 只能做夹具复查，不能按此宣布整套通过。
- `agent-config-policy` 只调配置解析器，不启动监听。它单独核对没有指定绑定、通配地址、禁用 TLS 或认证、重复端口、非法文件策略、禁用自动回滚等拒绝条件。
- `fixture-qt-isolation` 为临时的两台本地实例颁发不同证书；一台断开后另一台必须原会话取回文件，换成同一测试 CA 签发的另一公钥后须停止连接。既不写系统信任库，也不使用真实凭据。
- `fixture-qt-fallback` 使用临时文件核对单端口和双端口切换。以下单独的性能脚本每轮传 100 MiB，要求允许在临时目录生成至少四份文件并写入断点。仅终止脚本自己创建的测试进程。核对四份 SHA-256、重连后的续传、连续上传及下载速度。两向都必须达到 60 MB/s；校验正确本身不能算速度通过。

```sh
python3 tests/performance.py build-check/studio-loopback-fixture \
  build-check/host-connection-test "$(command -v openssl)"
```

兼容性验证可用两个可信源码版本分别编译出的 `studio-loopback-fixture` 与 `host-connection-test` 交叉搭配，传给 `tests/qt_fallback.py` 和 `tests/qt_isolation.py`（顺序均为 Agent、Host、openssl 路径）。不要用来历不明的可执行文件。此验证只覆盖列明的协议路径，不等于所有客户端或存量设备兼容。真实板卡、部署后重启、物理串口、受管网络变更与断电恢复、24 小时长稳和原生平台仍须独立验收。

### 版本兼容与文件摘要

- 默认同时构建 Linux Host 和动态链接的 Linux Agent 时，Host 可复用 Agent 已找到的 OpenSSL Crypto 计算文件 SHA-256，不改 TLS 校验、断点摘要、最终比对或持久化时序。显式指定 `-DSTUDIO_HOST_EVP=OFF`、仅构建 Host（`-DSTUDIO_AGENT=OFF`）、配置 `-DSTUDIO_STATIC=ON` 或使用非 Linux 平台时，文件摘要沿用 Qt。配置输出标明实际选择；若初始化阶段无法建立 EVP 上下文，本次摘要从起点使用 Qt，不会在中途切换。
- `session-qt-test` 对照空串、标准向量、二进制块、断点快照和重置；启用 EVP 时，`session-qt-portable` 用纯 Qt 再跑同组向量。摘要一致不代表已达到速度门槛。
- `fixture-qt-pty` 使用固定回显器验证终端恢复，不能当作特权交互验收。用旧版测试 Agent 搭配新版 Host 测试程序时，可在 `tests/qt_pty.py` 的三个路径参数后加 `--legacy`，检查终端是否按旧端能力选择兼容模式。该选项不改变实际协议协商。
- `agent-f19-recovery` 是正式本地控制端点测试；`fixture-f19-recovery` 只检查隔离实例的进程恢复、重载与退出，不验证 AF_UNIX、真实网卡回滚或断电。详见[恢复边界](review/recovery.md)与[实验网络限制](network-transactions.md)。

### 长稳与参考值比对

只在可丢弃的专用 Linux 测试机上，用上述正式构建的 `device-agent`，不要用夹具代替实机验收。测试会在私有临时目录创建短期证书和配置，只使用本机环回；需要正常的本地控制端点。不要给 Python 指定 `-O`。控制与数据通道各 1,000 次心跳单独报告，不能代表真实局域网延迟。

```sh
python3 -B tests/stability.py build-check/device-agent --idle-seconds 300 --seconds 86400
```

`--seconds` 只计算预热之后的观测窗口，另有至多约 60 秒的预热和空闲期。看最终报告中的 `baseline`、`end` 与 `duration_seconds`：观测至少 86,400 秒，RSS 增长须严格小于 5%，FD 和线程数恢复到基线。短自检、`stability-metrics` 的合成数据或模拟器运行均不是 24 小时真机结论。脚本按进程 CPU 时间估算最后至少 60 秒的空闲 CPU，正式现场另保留同窗采样的系统工具读数。

在有明确许可的专用本机测试环境，才可为 `agent-tls-integration` 设置 `STUDIO_COMPARE_MONITOR=1` 比较 top、free、df 和 iproute2 的本机读数。默认只比较回环口；同时给 `STUDIO_REFERENCE_IFACE` 指定一个本地测试接口才会额外核对它的收发字节，缺失或重名不算通过。该项只读本机计数，不会改变端口状态；不设置授权开关时不执行。CPU 按百分数百分点对照，采样需对齐，不可把合成样例当作硬件结果。

## 仓库布局

| 路径 | 内容 |
| --- | --- |
| `agent/` `common/` `host/` `tests/` | 源码 |
| `cmake/toolchains/` | 交叉编译工具链文件 |
| `third_party/libvterm/` | 终端模拟器源码（被 CMake 直接编译） |
| `third_party/sources/` | 交叉构建所需的第三方源码包（OpenSSL、json-c、Qt、qemu） |
| `scripts/build-target.sh` | 一键交叉构建（含 sysroot 准备） |
| `scripts/build-win.sh` | Windows 主机端交叉构建 |
| `release/` | 自行打包生成的输出目录，源码中可能不存在 |
| `deploy/` | 示例配置与 systemd 单元 |

清理前先核对构建目录中的 sysroot、工具链、归档及本地资料是否另有可靠副本。

## 交叉编译 Device Agent

脚本与预设默认查找 `/opt/` 下指定版本的 Linaro 工具。实际目录不同时，给脚本传入第三个参数（完整编译器前缀，含末尾的连字符），或用手动 CMake 配置。

### 一键脚本（推荐）

```sh
sh scripts/build-target.sh "$PWD" armv7hf     # 或 aarch64
```

脚本会自建 sysroot（OpenSSL、json-c 交叉编译）、构建 Agent、输出产物路径。
工具链缺失或架构未知时以退出码 2 报错。

### CMake 预设

```sh
cmake --preset cross-armv7hf && cmake --build --preset cross-armv7hf
cmake --preset cross-aarch64 && cmake --build --preset cross-aarch64
```

预设已指向 `/opt/gcc-linaro-*/`，与脚本等价；前提是 sysroot 已由脚本生成。

产物在 `build-cross/<arch>/studio/device-agent`。

手动配置：

```sh
cmake -S . -B build-cross-out/armv7hf -G Ninja \
  -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/linux-target.cmake \
  -DERS_TARGET_ARCH=armv7hf \
  -DERS_TARGET_SYSROOT="$PWD/build-cross/armv7hf/sysroot" \
  -DERS_CROSS_PREFIX=/opt/gcc-linaro-7.5.0-2019.12-x86_64_arm-linux-gnueabihf/bin/arm-linux-gnueabihf- \
  -DSTUDIO_HOST=OFF -DCMAKE_BUILD_TYPE=Release
cmake --build build-cross-out/armv7hf
```

`ERS_TARGET_ARCH` 取 `armv7hf` 或 `aarch64`；`ERS_CROSS_PREFIX` 省略时用 `<triple>-`。

### 关键：默认不传 `--sysroot`

工具链自带的 `libc.so` 是 GNU ld 脚本，内容写死绝对路径：

```
GROUP ( /lib/libc.so.6 /usr/lib/libc_nonshared.a AS_NEEDED ( /lib/ld-linux-armhf.so.3 ) )
```

若 sysroot 由 `cp -as` 之类的**符号链接农场**构成，该脚本文件本身指向 sysroot 之外的工具链目录，ld 会判定脚本不在 sysroot 内，于是不给那些绝对路径加 `--sysroot` 前缀，直接去读宿主机的 x86-64 `/lib/libc.so.6`，报：

```
/lib/libc.so.6: file not recognized: 不可识别的文件格式
```

因此工具链文件默认 `ERS_USE_SYSROOT=OFF`：不传 `--sysroot`，只把 sysroot 作为 `-I` / `-L` 搜索路径。**不要**随手打开它，除非你的 sysroot 是真实复制的（非符号链接）。

### 已知事项

- OpenSSL 静态库在部分 sysroot 中会编入 `dso_dlfcn`，因此 `CMakeLists.txt` 显式链接 `${CMAKE_DL_LIBS}`。若手工链接出现 `undefined reference to dlerror`，缺的就是 `-ldl`。
- 构建 json-c / OpenSSL 到 sysroot 时，若其自身 `cmake_minimum_required` 低于 3.5，新 CMake 会拒绝配置；加 `-DCMAKE_POLICY_VERSION_MINIMUM=3.5`。**这不影响本项目本身**，sysroot 建好后直接按上面的命令配置即可。
- 产物验证：

```sh
file build-cross-out/armv7hf/device-agent
arm-linux-gnueabihf-readelf -A build-cross-out/armv7hf/device-agent | grep VFP_args
```

`Tag_ABI_VFP_args` 必须与目标板的 float ABI 一致（hard-float 目标应为 `VFP registers`）。

## 打包

三个 Linux 架构均可用同一流程打包，产物进 `release/`：

```sh
# x86_64（同时构建 Agent 与 Host Studio）
cmake --preset linux-release && cmake --build --preset linux-release
(cd build-linux-release && cpack --config CPackConfig.cmake)
mv build-linux-release/*.tar.gz release/

# armv7hf / aarch64（仅 Agent）
sh scripts/build-target.sh "$PWD" armv7hf   # 或 aarch64
(cd build-cross/armv7hf/studio && cpack --config CPackConfig.cmake)
mv build-cross/armv7hf/studio/*.tar.gz release/
```

Windows 用 `cmake --preset windows-release`，安装阶段由 Qt 部署脚本收集依赖。

### Linux 交叉打包 Windows x64

下列步骤要求完整可信的 Qt 6.8.3 MinGW 包、xPack 编译器、Wine、CMake 及构建机原生 Qt 6 的 rcc。将测试前缀隔离在 build-cross 下。

```sh
test "$(sha1sum third_party/sources/qt-win-base.7z | cut -d' ' -f1)" = "$(cat third_party/sources/qt-win-base.sha1)"
7z x -y -obuild-cross/qt-win third_party/sources/qt-win-base.7z
sh scripts/build-win.sh
sh scripts/package-win.sh
```

产物为 `build-cross/Host-Studio-win64.zip`。打包会检查 Qt 平台、SQLite、Schannel 及核心 DLL，压缩包不包含测试程序。构建与打包可通过 `STUDIO_QT_WINDOWS_DIR` 和 `STUDIO_MINGW_PREFIX` 指向同架构的其他安装位置。

### Windows 安装包离屏回归

在 Linux 工作区先生成本机 Agent、MinGW 测试程序及 ZIP，再运行以下命令。

```sh
sh scripts/build-win.sh
sh scripts/package-win.sh
sh scripts/test-win.sh "$PWD/build-verify/device-agent"
```

测试脚本解压到单独目录，加入 Qt 离屏插件和测试程序，在专用 Wine 前缀中分别运行 100%、150%、200% 缩放测试。日志保存在 `build-cross/test-win.*/scale-*.log`。原生 Windows 的桌面布局和真实设备仍需单独验收。

### Linux x86_64 AppImage

在 Qt 6、qmake6、squashfs-tools 和本机 Host Release 构建就绪后运行以下命令。脚本使用 electron-builder 12.0.1 本地缓存中的 x86_64 Type 2 runtime 并检查 SHA-256。也可以同时设置 APPIMAGE_RUNTIME 和 APPIMAGE_RUNTIME_SHA256 指定已核对的运行时。

```sh
scripts/package-linux.sh build-next
sha256sum -c build-next/Host-Studio-x86_64.AppImage.sha256
build-next/Host-Studio-x86_64.AppImage
```

脚本收集 Qt 平台、TLS 和 SQLite 插件以及依赖库。目标系统仍需兼容构建机的 glibc 和图形驱动。打包时会检查 SquashFS 偏移量，再解包到临时目录并用独立数据目录执行离屏自检。没有 FUSE 挂载权限时，可在新的空目录内运行以下命令。

```sh
/path/to/Host-Studio-x86_64.AppImage --appimage-extract
./squashfs-root/AppRun
```
