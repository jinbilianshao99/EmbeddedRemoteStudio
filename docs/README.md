# EmbeddedRemoteStudio 文档导航

第一次使用？先按[本机快速上手](guides/quickstart.md)完成一次隔离练习。只想了解配置时，先看[回环模板说明](../examples/loopback/README.md)，不用启动服务。

## 按任务查找

| 我想做什么 | 从哪里开始 |
| --- | --- |
| 安装依赖、编译、运行测试或安装程序 | [编译与安装](guides/build-and-install.md) |
| 建立第一次连接，区分设备端 Agent 和桌面端 Host | [本机快速上手](guides/quickstart.md) |
| 查某个界面的操作和注意事项 | [操作手册](guides/user-guide.md) |
| 从旧版本迁移，保留配置和数据 | [升级指南](guides/upgrade.md) |
| 排查构建、连接和运行问题 | [故障排查](guides/troubleshooting.md) |
| 判断哪些条件有验证证据、哪些还需目标环境确认 | [验收指南](guides/acceptance.md) |

## 开发与维护

想读代码或添加测试？请看[模块导读](guides/module-layout.md)，从界面操作追到设备端的返回值。

[设计基线 V2.0](design.md)定义需求，不代表每项都已验收。修改实现前先核对设计，再查[协议速查](protocol.md)、[网络事务](network-transactions.md)和[构建与交叉编译](build.md)。

源码目录保留原有入口。以下路径均相对项目根目录，安装程序不一定附带源码和测试。

| 目录 | 内容 |
| --- | --- |
| `agent/`、`host/`、`common/` | Linux 设备端、Qt 桌面端、共享协议与传输接口 |
| `docs/guides/`、`examples/loopback/` | 按任务组织的使用指南、只绑定本机的配置模板 |
| `deploy/`、`cmake/toolchains/`、`scripts/` | 部署样例和服务文件、交叉编译工具链、构建与验收脚本 |
| `tests/`、`tests/support/` | 原有测试入口，以及复用的测试配置、内存传输和模拟凭据库 |
| `third_party/` | 源码树实际收录的第三方组件，不能据此假设含完整离线 SDK |

仍在根目录使用 `CMakeLists.txt` 和 `CMakePresets.json`。旧测试可继续使用 `from config_policy import config_fixture` 和同名 C++ 测试头文件；这些入口转向 `tests/support/`。Windows 隔离测试所复制的独立协议脚本仍在 `tests/`。

## 历史记录

[阶段 0](phase-0.md) · [首轮审查](review/README.md) · [历史验收记录](verification.md) · [变更记录](../CHANGELOG.md)

历史数据只说明对应版本、设备及测试条件下的结果。请勿把回环测试当作实板验收。

[返回项目首页](../README.md)
