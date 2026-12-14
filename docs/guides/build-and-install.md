# 从源码构建、暂存安装与打包

[只想先跑一次](quickstart.md) · [Host 操作](user-guide.md) · [升级前检查](upgrade.md) · [排错](troubleshooting.md) · [验收边界](acceptance.md)

本页的“安装”先放进**新的私有暂存目录**，不写入系统路径，不注册服务。命令默认从包含 `CMakeLists.txt`、`CMakePresets.json` 的工程根目录执行。下文 Linux 使用 shell，Windows 单独给出 PowerShell 示例。只运行来源可信并通过校验的源码和工具。

## 一键打包

在 Linux x86_64 上从项目根目录运行以下命令。脚本只在本地构建和打包。

```bash
./build-all.sh --check
./build-all.sh
(cd build-release/binaries && sha256sum -c SHA256SUMS)
```

默认构建下表所有目标。单独构建时传入一个参数，例如 `./build-all.sh win64`。也可按目标预检，例如 `./build-all.sh linux --check`。预检覆盖基础工具及离线输入，完整依赖由编译和打包步骤检查。

| 参数 | 产物 | 构建准备 |
|---|---|---|
| linux | x86_64 Agent 压缩包、Host AppImage | 本机双端编译依赖、qmake6、squashfs-tools、AppImage Type 2 runtime |
| armv7hf | 32 位硬浮点 Agent 压缩包 | Linaro ARM GCC 7.5、Perl、Make、OpenSSL 和 json-c 源码归档 |
| aarch64 | 64 位 ARM Agent 压缩包 | Linaro AArch64 GCC 7.4，其余同上 |
| win64 | Windows x64 Host ZIP | xPack MinGW、Qt 6 原生 rcc、7z、Wine、Windows Qt MinGW 包 |

GitHub 源码未附带离线归档。ARM 需要将 `openssl.tar.gz` 和 `json-c.tar.xz` 放入 `third_party/sources/`，Windows 默认从同一目录读取 `qt-win-base.7z`。脚本依据[离线输入清单](../review/vendor-inputs.sha256)核验所选归档。已有解压的 Qt 时可设置 `STUDIO_QT_WINDOWS_DIR` 指向含 bin 和 plugins 的绝对路径。Linux 默认查找 electron-builder 的 appimage-12.0.1 缓存，也可指定 `APPIMAGE_RUNTIME` 及对应的 `APPIMAGE_RUNTIME_SHA256`。

交叉编译器默认安装在 `/opt`。可用 `ARMV7HF_PREFIX`、`AARCH64_PREFIX`、`STUDIO_MINGW_PREFIX` 指定含末尾短横线的编译器前缀。切换 ARM 工具链或依赖版本前，先移走对应的 `build-cross/<架构>` 缓存。

每次构建的日志和产物保存在 `build-release/run.*/`。成功后 `build-release/binaries/` 指向本次的 packages 目录，单平台构建只展示该目标。失败时仍指向上次成功的产物。

## 一、先选构建目标

| 手头环境 | 建议目标 | 产物和用途 |
| --- | --- | --- |
| Linux 桌面或能运行 Qt 离屏测试的 Linux | 默认双端 | `host-studio` 是图形客户端，`device-agent` 是设备端。先在回环验证。 |
| Linux 设备或无 Qt 的 Linux 构建机 | 只构建 Agent | 设备端不需要桌面，不需要 Qt。 |
| 已有实验设备，只需客户端 | 只构建 Host | 不会生成 Agent；Windows 原生预设也走这个路径。 |
| Linux x86_64 为 ARM Linux 构建 | 交叉编译 Agent | 先确认板卡 ABI，再选择 `armv7hf` 或 `aarch64`，不能在构建机直接运行目标程序。 |
| 只有解压后的二进制包 | 不执行源码构建命令 | 先看包内 README、清单与架构，核对配置和运行库。 |

### 必备工具

- **项目声明的最低要求**：CMake 3.21；以下预设用 Ninja。Linux Agent 需要 C++11、线程、OpenSSL 开发文件（≥ 1.1.1）、pkg-config 和 json-c 开发文件（≥ 0.15）。最低版本不代表推荐安装陈旧的软件，优先使用所在系统维护的兼容版本。
- **Host** 需要 C++17、C 编译器及 Qt 6（CMake 查找下限 6.2），包含 Widgets、Network、Sql 和资源编译工具。运行时还要有匹配的 Qt 平台、TLS 和 QSQLITE 插件。仓库中的 `third_party/libvterm/` 直接参与构建；只拷贝 `host/` 无法编译。
- **测试** 需要 Python 3 和 `openssl` 命令。开发库与同名可执行程序不等价；有 `openssl` 不代表一定有链接库，反之亦然。部分测试仅在有合适的 Linux 系统接口、Qt 组件和本机构建时注册。
- 编译器、Qt、插件和动态库要匹配同一架构及工具链。安装包名因发行版而异，先看本机工具输出，不要用复制任意 DLL 或系统库的办法凑版本。

在 Linux 根目录做只读检查，缺项只需按所选目标补齐：

```sh
cmake --version
cmake --list-presets
ninja --version
c++ --version
pkg-config --modversion openssl json-c
python3 --version
openssl version
```

预设按主机平台过滤，因此在 Linux 看不到 `windows-release` 是正常的。若 Qt 安装在自定义前缀，配置阶段可追加 `-DCMAKE_PREFIX_PATH="/实际的/Qt/构建套件前缀"`，该位置应含 `lib/cmake/Qt6/Qt6Config.cmake`；不要把示例中文路径照抄。

## 二、Linux 构建

### 推荐：建立一个可跑回归的独立目录

```sh
cmake -S . -B build-check -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DSTUDIO_LOOPBACK_FIXTURE=ON
cmake --build build-check --parallel 2
./build-check/device-agent version
```

成功的版本输出示例：`Device Agent 2.0.0 (protocol 3)`。这里的 2.0.0 是程序版本，3 是协议版本。编译成功应能看到 `build-check/host-studio`、`build-check/device-agent`。额外的 `studio-loopback-fixture` 是仅用于隔离回环测试的实验程序，不属于安装包，不应用于实际部署。

内存不足先改为 `--parallel 1`。切换架构、编译器、Qt 版本或静态/动态库方案时另建构建目录，避免上一次的缓存干扰。不要在源码根目录运行会覆盖当前文件的清理命令。

### 其他选项：按需选一条，不必全部执行

```sh
# 标准 Linux Release，无额外回环夹具；输出到 build-linux-release/
cmake --preset linux-release
cmake --build --preset linux-release --parallel 2

# 或仅 Linux Agent
cmake -S . -B build-agent -G Ninja -DCMAKE_BUILD_TYPE=Release -DSTUDIO_HOST=OFF
cmake --build build-agent --parallel 2

# 或仅 Host
cmake -S . -B build-host -G Ninja -DCMAKE_BUILD_TYPE=Release -DSTUDIO_AGENT=OFF
cmake --build build-host --parallel 2
```

| 配置项 | 什么时候改 |
| --- | --- |
| `BUILD_TESTING` 和 `STUDIO_TESTS` | 两项都打开才编译并注册测试。不要为了得到“全绿”关闭测试。 |
| `STUDIO_STRICT_WARNINGS` | 默认开启；主要作用于协议与 Linux Agent。遇到报错先核对编译器及首条错误。 |
| `STUDIO_WITH_ICONV` | 默认关闭。确需 GBK 文本转换时，在 Agent 构建中开启并提供匹配的 Iconv；只改 Host 不生效。 |
| `STUDIO_STATIC` | 静态链接 Agent 的 OpenSSL 与 json-c，要求对应归档；不等于完整静态 Linux 程序。 |
| `STUDIO_HOST_EVP` | 支持时复用 Linux 动态 OpenSSL 计算文件摘要；Host 单独构建等场景使用 Qt。同一文件必须得到相同 SHA-256。 |
| `STUDIO_SANITIZE` | 用 GCC/Clang 建立独立开发检查目录，不用检测版本测发布性能。 |

## 三、验证：先测能否启动，再查功能

下面继续使用 `build-check`。Host 自检会打开并保存设备数据库，所以使用**新的临时用户数据目录**；不要拿已有档案做首次升级试验。

```sh
(
  set -eu
  work=$(mktemp -d)
  export XDG_DATA_HOME="$work/data" XDG_CONFIG_HOME="$work/config"
  QT_QPA_PLATFORM=offscreen ./build-check/host-studio --self-test
  test -f "$work/data/HostStudio/devices.sqlite"
)
```

预期：`Host Studio startup, TLS and SQLite passed` 且退出码为 0。它说明窗口、TLS 后端和 SQLite 基础通路可用，不验证设备登录、用户桌面缩放或真实密钥库。正常打开图形界面时不要设置 `QT_QPA_PLATFORM=offscreen`。

```sh
# 列出实际登记的测试。在只构建一端的配置下，清单会变化。
ctest --test-dir build-check -N

# 快速检查四项；若缺项，先确认环境和目标，不能按四项通过记录。
ctest --test-dir build-check --output-on-failure \
  -R '^(protocol|host-workspace-test|runtime-host-test|agent-config-policy)$'

# 只在获准的隔离测试环境运行这些私有回环用例。
QT_QPA_PLATFORM=offscreen ctest --test-dir build-check --output-on-failure -L fixture

# 正式完整回归，包含要求生产本地控制接口的用例。
QT_QPA_PLATFORM=offscreen ctest --test-dir build-check --output-on-failure
```

检查总数、失败和跳过项，不能把 `No tests were found` 当通过。Linux 正式 Agent 使用本地 AF_UNIX 控制接口及同行身份检查。受限容器若不支持该能力，请保留失败日志并更换具备条件的合规测试机，不关闭保护，不把夹具结果代替正式验收。详见[验收与限制](acceptance.md)。

## 四、安装到私有目录、检查目录结构

以下用 Linux x86_64 双端构建举例，所有输出保存在 `mktemp` 创建的新目录里。保持同一个 shell 执行本节，`stage`、`out` 是临时变量。

```sh
out=$(mktemp -d)
stage="$out/stage"
cmake --install build-check --prefix "$stage"
printf '安装暂存目录：%s\n' "$stage"
"$stage/bin/device-agent" version
```

| 默认相对位置 | 用途 |
| --- | --- |
| `bin/host-studio`、`bin/device-agent` | 两端可执行文件，按构建选择出现 |
| `share/device-agent/agent.json` | 配置样例，并非即用的生产配置 |
| `share/device-agent/device-agent.service` | 服务单元模板，安装到暂存目录不会自动启用它 |
| `libexec/device-agent/` | 可选网络后端脚本，不是首次连接的先决条件 |
| `share/EmbeddedRemoteStudio/docs/` | 随安装树分发的文档；使用精简包时以实际清单为准 |

正式运行前应由管理员核对服务使用的账号、执行路径、工作目录、可读文件根和恢复路径。仓库模板的执行路径是 `/usr/local/bin/device-agent`，配置路径是 `/etc/device-agent/agent.json`，工作目录为 `/var/lib/device-agent`，不能把暂存目录复制过去就假定它会正常运行。首次实验请走[快速入门](quickstart.md)，不要注册服务或扩大监听范围。

## 五、打包和复核

**Linux CPack**：在上节的 shell 里执行 `cpack --config build-check/CPackConfig.cmake -B "$out/packages"`，输出 TGZ。CPack 内容随配置变化，不保证包含本机的所有动态库。不要把整个开发目录、凭据、临时证书或运行状态直接压缩交付。

**仅设备端**：以下示例限定 x86_64，使用已安装的无 RPATH/RUNPATH 程序。脚本检查 ELF 和架构，不执行目标程序；需 GNU tar、readelf、gzip 和 sha256sum。

```sh
sh scripts/package-agent.sh x86_64 "$stage/bin/device-agent" "$out/agent"
(
  cd "$out/agent"
  sha256sum -c device-agent-x86_64.tar.gz.sha256
  tar -tzf device-agent-x86_64.tar.gz
)
```

显示 `OK` 只说明与清单相符，不能证明发布者身份。包内另有 `SHA256SUMS`、`ABI.txt` 和 `README.md`。这个精简包的样例在 `config/agent.json`，不是 CMake 安装树的 `share/device-agent/agent.json`，也不是源码目录的 `deploy/agent.json`。

**可选 Linux x86_64 AppImage**：有匹配的 Qt 插件、SquashFS 工具、可信且核对过摘要的 Type 2 runtime 后，才运行 `bash scripts/package-linux.sh build-check`。输出 `build-check/Host-Studio-x86_64.AppImage` 和同名 `.sha256`。脚本会解析本机程序依赖，只对自己构建的可信程序使用。目标系统 glibc、图形驱动和实际桌面必须另测。

## 六、ARM Linux 交叉构建

先向板卡维护方确认 CPU、用户态位宽、浮点 ABI、libc 类型/版本和动态加载器。**内核是 64 位不等于用户态一定用 aarch64**。ARMv7 硬浮点用 `armv7hf`，64 位 ARM 用户态用 `aarch64`。如果工具链、目标库或开发头缺失，先停止，不能用 x86_64 本机库混编。

### 方案 A：已有受信任的厂商 SDK

示例变量必须事先设置：`BOARD_SYSROOT` 为厂商目标根目录，`BOARD_PREFIX` 为带最后一个连字符的工具链前缀（例如 `arm-linux-gnueabihf-` 或其绝对路径）。目标根要包含目标架构 OpenSSL、json-c、pkg-config 描述及 libc 开发文件。

```sh
(
  set -eu
  : "${BOARD_SYSROOT:?先设置目标 sysroot}" "${BOARD_PREFIX:?先设置交叉工具链前缀}"
  "${BOARD_PREFIX}g++" -dumpmachine
  cmake -S . -B build-board-armv7hf -G Ninja \
    -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/linux-target.cmake \
    -DERS_TARGET_ARCH=armv7hf -DERS_TARGET_SYSROOT="$BOARD_SYSROOT" \
    -DERS_CROSS_PREFIX="$BOARD_PREFIX" -DCMAKE_BUILD_TYPE=Release \
    -DSTUDIO_HOST=OFF -DBUILD_TESTING=OFF
  cmake --build build-board-armv7hf --parallel 2
  python3 -B scripts/check-agent-abi.py armv7hf build-board-armv7hf/device-agent
)
```

配置前确认 `-dumpmachine` 的目标与板卡一致。换 aarch64 时，同时换工具链、目标根、架构参数、构建目录和 ABI 检查参数。工具链文件默认不强制向编译器传 `--sysroot`；遇到 libc 链接脚本与符号链接目录不匹配时，先看[原交叉构建说明](../build.md)，不要随意混用两个根目录。

### 方案 B：已有项目离线材料与配套工具链

仅在源码中确有 `third_party/sources/` 所需文件、已核验合法来源、校验值与工具链后，才从根目录使用 `sh scripts/build-target.sh "$PWD" armv7hf` 或 `sh scripts/build-target.sh "$PWD" aarch64`。脚本默认查找 `/opt/` 中指定的 Linaro 工具，也接受第三个参数指定交叉前缀。默认输出 `build-cross/<架构>/studio/device-agent`。直接调用交叉预设不会替你准备 sysroot。

用 `python3 -B scripts/check-agent-abi.py --help` 查看目标版本上限与 ABI 选项，按板端真实库版本填写，不凭经验猜上限。离线 ELF 检查不运行候选程序，不能代替真实板卡上的首次启动、权限、TLS、I/O 和长稳验收。

## 七、Windows x64 Host（原生环境待验证）

以下是从预设推导的**待在原生环境执行的步骤**，不是已通过的 Windows 结论。准备同架构的 MSVC x64 开发环境、CMake、Ninja、Qt 6 MSVC x64 套件，确认 `cl`、`cmake`、`ninja` 可用。不要把 MinGW Qt 与 MSVC 编译器混用。在开发者 PowerShell 中先把 `Qt6_DIR` 环境变量设置到包含 `Qt6Config.cmake` 的真实目录：

```powershell
if (-not (Test-Path "$env:Qt6_DIR/Qt6Config.cmake")) { throw "请先设置 Qt6_DIR" }
cmake --preset windows-release "-DQt6_DIR=$env:Qt6_DIR"
cmake --build --preset windows-release --parallel 2
ctest --test-dir build-windows-release -N
ctest --test-dir build-windows-release --output-on-failure
$stage = Join-Path $env:TEMP ("HostStudio-" + [guid]::NewGuid())
cmake --install build-windows-release --prefix "$stage"
```

逐项检查退出码，失败不要继续。预设已设 `STUDIO_AGENT=OFF`。Windows 没有同名 test preset，所以用 `ctest --test-dir`。在暂存目录确认 `bin/host-studio.exe`、匹配的 Qt 运行库、平台、SQLite 和 TLS 插件；若没有自动收集依赖，先检查 Qt 部署工具和 `STUDIO_DEPLOY_QT`，不能只复制一个 EXE。Linux 下的 MinGW 交叉构建、Wine 自检与 Windows 原生安装是三种不同证据，不能互相替代。
