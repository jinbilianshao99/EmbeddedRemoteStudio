# §13 / P5 工程构建、部署与跨平台验收

审查依据：本次原包 `docs/design.md` §13、§15 Phase 5、§16.4，原版脚本、`docs/build.md`、`docs/verification.md` 和整合分支。本节为独立验证，以下归档样本来自本轮整合中的临时构建，**不是最终发行文件的哈希或真机验收**。

## 处理和证据

1. **§13.4 / P5-5，防止把宿主二进制标为 ARM。** 原 `CMakePresets.json` 的两个交叉预设未指定工具链文件，现已复核整合预设均引用 `cmake/toolchains/linux-target.cmake` 且关闭目标端测试构建。原 `scripts/build-target.sh` 缺少编译器目标与 sysroot 检查；现验证 gcc/g++ 工具存在、目标三元组匹配、sysroot 非空且非宿主根。实测两个 ARM 目标分别对缺失 Linaro、误用 x86_64 编译器的情况提前拒绝，未解包、未构建第三方归档。
2. **§13.4 专用发布包。** 原 CPack 安装布局与设计要求的独立 Agent 包不同。新增 `scripts/package-agent.sh`，仅用 readelf 读取 ELF，不执行候选文件或调用 ldd。检查架构、位数、小端、可执行类型、Agent 标志及 RPATH/RUNPATH；armv7hf 额外检查 v7、VFP registers。仅按清单打包 `bin/device-agent`、`config/agent.json`、`scripts/networkd-backend.py`、`service/device-agent.service` 和专用 README，附 ABI.txt、内层 SHA256SUMS、外层 .sha256。打包前请确保 deploy 仍为仓库示例，不要将现场配置替换进去。
3. **x86_64 实测。** 仅在临时目录执行 CMake 安装暂存，未部署或启动服务。来自该阶段整合构建的同一输入在两个输出目录（含空格路径）产生字节一致的 413,986 字节包；归档校验、解包后 6 项校验和二进制逐字节比对通过。将该 ELF 标为 armv7hf、aarch64、未知架构，或传入 Host、仍含构建 RUNPATH 的原始二进制，均拒绝。该样本动态依赖 libssl.so.3、libcrypto.so.3、libjson-c.so.5、libstdc++.so.6、libgcc_s.so.1、libc.so.6，要求的最高 GLIBC 符号版本为 2.38；不能原样用于 glibc 2.27 的系统，应面向目标 sysroot 重建。只校验头部和标记不是软件签名或来源鉴定。
4. **P5-6 Windows SQL 资源。** 直接 MinGW 构建绕过 CMake 的 qt6_add_resources，会遗漏 Host 迁移 SQL。现 `scripts/build-win.sh` 通过本机 Qt 6 rcc（可指定 `STUDIO_QT_RCC`）生成 qrc_migrations.cpp 并链接主程序和连接测试。实测本机 Qt 6.8.2 rcc 生成资源，另编译本机小型读取夹具，`:/host/db/migrations/001_workspace.sql` 与 SQL 文件逐字节相同。六个 shell 脚本语法检查通过。**这不代表已生成 Windows 可执行文件**。

## 重现 Linux 归档检查

以独立、非特权、可信构建目录为输入；示例命令应从项目根运行，暂存目录请每次新建。需要 GNU tar、gzip、sha256sum、install 及 GNU readelf。没有运行目标程序或安装系统服务的步骤。

```sh
stage=$(mktemp -d)
cmake --install build-linux-release --prefix "$stage"
sh scripts/package-agent.sh x86_64 "$stage/bin/device-agent" release
(cd release && sha256sum -c device-agent-x86_64.tar.gz.sha256)
```

若已有可信的 ARM 交叉构建，把构建目录替换成 `build-cross/<arch>/studio`，架构参数改为 `armv7hf` 或 `aarch64`，必要时将 READELF 指向对应的 GNU readelf。单独通过 ELF 检查不能证明加载器、动态库和硬件功能可用。

## 尚缺的验收

- §13.1–13.3：实际工程保留较平的现有目录，不是示意树的逐项重构。整合分支可见 STUDIO_TESTS、STUDIO_SANITIZE、STUDIO_STRICT_WARNINGS 和 C++11 严格诊断；未见独立 STUDIO_FUZZ、STUDIO_WITH_ICONV、STUDIO_STATIC、STUDIO_TLS_MBEDTLS 全套开关，亦未见启动时 mallopt(M_ARENA_MAX,1)。已有 OpenSSL 静态库取向不是整机完全静态链接的证明。
- §13.5：示例 service 使用 config-check、私有状态目录、UMask 0077 和 on-failure；与设计中的 ExecReload、LimitNOFILE、MemoryMax、非 systemd 启动脚本尚有差异。未安装、启动或更改本机服务。
- P5-1 至 P5-4：源内已有 GPIO 扩展、发现、串行查询和多设备代码路径；不能替代物理 GPIO、未知设备网络发现、真实 UART、多设备权限矩阵验收，本节不重复宣称运行。
- P5-5、P5-6、§16.4：检查所用环境的 PATH 和默认 /opt 工具链路径，未发现 ARM 交叉 g++、MinGW g++、Wine、QEMU ARM 用户态、mksquashfs。未运行原包中的第三方归档或现成目标程序，未测试真实 ARM、原生 Windows、AppImage 挂载、100/150/200% 真实桌面和 24 小时压力。原包 `docs/verification.md` 所载旧版 QEMU、Wine、AppImage 数据仅作历史参考。
