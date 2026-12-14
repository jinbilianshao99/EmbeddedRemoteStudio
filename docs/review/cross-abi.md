# P5-5：ARM 交叉编译与离线 ABI 检查

先回答两个不同的问题：**源码能否编译链接**，以及**这份二进制是否适合指定的板卡**。本页只提供前者和后者的必要检查，不替代 [实机验收](target-preflight.md)。面向既有 BSP 构建时仍以 [构建指南](../build.md) 和板卡 SDK 为准。

## 1. 不运行程序，先查 ELF

在带 GNU binutils、Python 3 的 Linux 主机上，检查自己构建的、来源可信的普通 ELF 文件。无需 root 或连接开发板。脚本只调用 `readelf`，不运行候选文件，也不调用 `ldd`。

```sh
# 只查机器类型、位数、字节序、加载器、搜索路径、浮点约定和直接导入版本
python3 -I -B scripts/check-agent-abi.py armv7hf build-arm/bin/device-agent

# 验证目标上限。例如：必须能在 glibc 2.17、GLIBCXX 3.4.19 的环境中加载
python3 -I -B scripts/check-agent-abi.py aarch64 build-arm64/bin/device-agent \
    --max-glibc 2.17 --max-glibcxx 3.4.19

# 不接受 ARMv7 ELF 中的 Advanced SIMD 标志
python3 -I -B scripts/check-agent-abi.py armv7hf build-arm/bin/device-agent --forbid-neon

# 无需开发板、编译器、样本程序即可检查解析器
python3 -I -B tests/agent_abi.py
```

路径请指向实际的安装暂存文件；未安装构建输出中残留的 RPATH/RUNPATH 会被拒绝。目标支持 `armv7hf`、`aarch64`、`x86_64`。也可指定 `--max-cxxabi`、`--max-cxxabi-arm`、`--max-gcc`、`--max-libatomic`。填入的是板卡**能提供的最高符号版本**，不是编译器营销版本。选择 `--libc musl` 只检查加载器及是否混入 GLIBC 需求，不判断 musl 最低版本。

- 退出 0：仅所指定的静态检查成立，JSON 为 `STATIC_CHECKS_ONLY`。未给上限的库只报告版本。不能据此宣称程序已运行。
- 退出 1：不符合指定 ABI，或缺少判断该项的必要证据。全静态、无动态加载器的文件需要单独复核。
- 退出 2：参数、文件或工具问题。不要修改 ELF、伪造符号版本或替换加载器来求通过。

工具只看目标 ELF 的直接导入。传递依赖、驱动、内核系统调用、未标注的 CPU 指令和实际运行资源仍要单独验证。建议记录脚本输出的 SHA-256，将同一份制品带到实机验证。

## 2. 一次可复核的交叉构建

源码 **445ecd9033b4789fe1d0ee7237ce7d34f16b23e7**，Linux x86_64 主机，Debian trixie GCC 14.2 / binutils 2.44 与 glibc 2.41 交叉环境。项目的 46 个 C++ 翻译单元在两个架构上均完成严格 C++11 Release 编译和链接。未执行 ARM 文件、未调用模拟器或烧写设备。

| 平台 | ELF 及动态加载器 | 直接导入的主要版本 | 该次未打包 ELF 的 SHA-256 |
|---|---|---|---|
| armv7hf | ELF32 小端，EABI5，VFP 参数寄存器，`/lib/ld-linux-armhf.so.3` | GLIBC 2.38，GLIBCXX 3.4.32，CXXABI 1.3.15，CXXABI_ARM 1.3.3 | `9db2bc543a96a8ad25eac095c1925f37c723dfd31a847c3eb3e47d3639c26844` |
| aarch64 | ELF64 小端，`/lib/ld-linux-aarch64.so.1` | GLIBC 2.38，GLIBCXX 3.4.32，CXXABI 1.3.15 | `307017be93706bc1d32bd7f95f02e67936f8c978711445ba114f76d71f7364aa` |

**两份 ELF 都不满足设计 §1.2 的 glibc 2.17 下限**。即便选了静态 OpenSSL/json-c，仍有 libc、libstdc++、libgcc_s、加载器的动态要求。ARMv7 编译选项为 VFPv3-D16，但最终整体带 NEONv1 属性，不保证无 NEON 的 CPU 能用。较旧系统须用与目标匹配的最旧 sysroot、运行库和 CPU 选项重建 Agent 及全部目标依赖，并在相同基线上重新验收。此证据不能外推到 GCC 4.9、musl、其他提交或旧版厂商 SDK。

## 3. 复现该 Debian 检查而不改系统安装

此路径用于验证源码可移植性，不是通用 SDK 或推荐部署镜像。请从已认证的 Debian 13.8 trixie main 仓库/对应可信快照准备 [32 个宿主与目标包](cross-sdk.sha256)。原检查使用系统 Debian archive keyring 与 `sqv` 验证 2026-11-21 的 InRelease，在明文 Release 中核对 amd64、armhf、arm64 三个 Packages.xz 的大小及 SHA-256，再按各索引核对 .deb 文件名、大小与 SHA-256。清单是复核用的版本锁，**不是仓库签名的替代品**。不要使用来路不明的二进制。下例只接受已完成该项验签的本地目录。

在项目根目录的 Linux shell 中操作，使用无空格的新临时路径。SDK 为独立目录，既不覆盖系统文件，也不运行包维护脚本：

```sh
set -eu
root=$PWD
debs=/absolute/path/to/verified-debs
work=$(mktemp -d)
sdk=$work/sdk
mkdir "$sdk"
(cd "$debs" && sha256sum -c "$root/docs/review/cross-sdk.sha256")
while read -r digest file; do
    dpkg-deb --extract "$debs/$file" "$sdk"
done < docs/review/cross-sdk.sha256
for triple in arm-linux-gnueabihf aarch64-linux-gnu; do
    ln -s "$triple-gcc-14" "$sdk/usr/bin/$triple-gcc"
    ln -s "$triple-g++-14" "$sdk/usr/bin/$triple-g++"
done
```

以下命令在同一 shell 继续。只对这种**实际解包进独立目录**的布局显式传入 sysroot，不能直接套到符号链接农场。额外的静态 zlib、zstd 和原子库参数来自该发行版 OpenSSL 3.5.9 的 `libcrypto.pc`，不是新增的项目功能依赖。

```sh
(
    export PATH="$sdk/usr/bin:$PATH"
    export LD_LIBRARY_PATH="$sdk/usr/lib/x86_64-linux-gnu"
    unset CMAKE_PREFIX_PATH PKG_CONFIG_PATH PKG_CONFIG_SYSROOT_DIR PKG_CONFIG_LIBDIR
    unset CPLUS_INCLUDE_PATH LIBRARY_PATH CPPFLAGS CFLAGS CXXFLAGS LDFLAGS
    for target in armv7hf aarch64; do
        case "$target" in
            armv7hf) t=arm-linux-gnueabihf; cpu="-march=armv7-a -mfpu=vfpv3-d16 -mfloat-abi=hard" ;;
            aarch64) t=aarch64-linux-gnu; cpu="-march=armv8-a" ;;
        esac
        test "$("$t-g++" -dumpmachine)" = "$t"
        lib=$sdk/usr/lib/$t
        build=$work/build-$target
        export CXXFLAGS="$cpu -I$sdk/usr/include/$t"
        cmake -S "$root" -B "$build" -G Ninja \
          -DCMAKE_TOOLCHAIN_FILE="$root/cmake/toolchains/linux-target.cmake" \
          -DERS_TARGET_ARCH="$target" -DERS_TARGET_SYSROOT="$sdk" -DERS_USE_SYSROOT=ON \
          -DERS_CROSS_PREFIX="$sdk/usr/bin/$t-" -DCMAKE_BUILD_TYPE=Release \
          -DCMAKE_CXX_STANDARD_LIBRARIES="$lib/libz.a $lib/libzstd.a -pthread -ldl -latomic" \
          -DOPENSSL_SSL_LIBRARY="$lib/libssl.a" -DOPENSSL_CRYPTO_LIBRARY="$lib/libcrypto.a" \
          -DOPENSSL_INCLUDE_DIR="$sdk/usr/include" -DSTUDIO_STATIC=ON -DSTUDIO_STRICT_WARNINGS=ON \
          -DSTUDIO_AGENT=ON -DSTUDIO_HOST=OFF -DBUILD_TESTING=OFF \
          -DCMAKE_EXPORT_COMPILE_COMMANDS=ON -DCMAKE_EXE_LINKER_FLAGS="-Wl,-Map,$build/agent.map"
        cmake --build "$build" --target device-agent -j 2
        python3 -I -B scripts/check-agent-abi.py "$target" "$build/device-agent"
    done
)
```

保留 `compile_commands.json`、`agent.map`、ELF 及其检查结果，排查是否混入宿主库。构建目录、工具版本、路径及来源提交变化可能导致制品摘要不同；上表不是未来版本的发布签名。
