# 模块导读：先找到改动应该放在哪里

本页面向第一次接手源码的开发者。只想运行软件，请从[本机快速上手](quickstart.md)开始。以下路径相对于包含 `CMakeLists.txt` 的**源码根目录**。安装目录包含指南，不一定包含源码或测试。

## 一、从一个操作跟到返回结果

以「在电脑上查看设备的 Core 列表」为例。Core 是程序异常退出时可能留下的内存转储；这里用合成测试数据，不读取真实转储。

1. **桌面端**：`host/main.cpp` 启动应用，`host/workspace.hpp` 管理工作区和设备页面。单台设备的 `Monitor` 在 `host/monitor.hpp`，调试页面在 `host/debug.hpp`。先检查设备声明的能力，再向本会话发出列表请求。界面禁用不等于设备端授权。
2. **共享协议**：`common/protocol.hpp` 定义帧与解码接口。两端按相同的 ERS3 格式交换报文。`common/` 不依赖 Qt，不应该读设备文件或直接弹窗。
3. **设备端入口**：`agent/main.cpp` 负责连接、身份和通道校验等共同步骤。已验证的调试请求交给 `agent/dispatch/debug.cpp`。处理器只获得本次所需的数据和服务引用，不能假定对端一定是当前版本的桌面端。
4. **具体功能**：到 `agent/coredump.cpp` 查列表和路径规则；到 `agent/dispatch/control.hpp` 查控制请求、错误和返回数据怎样表达。处理器在约定的调用期内使用请求，实际回包和审计收尾保留在外层。
5. **结果和验证**：列表展示与文件下载是两件事。下载要满足专门的范围和大小限制，不能改走普通文件接口。`tests/core_ui.cpp` 检查界面是否正确拒绝；`tests/core_audit.py` 通过临时 TLS 环回验证合成内容和审计结果。没有真实采集器时，不要将它写成实机 Core 验收通过。

## 二、读目录，不必从头读主程序

| 想改什么 | 先看哪里 | 哪些事不该一起改 |
|---|---|---|
| 窗口布局、设备切换 | `host/workspace.hpp`、`host/monitor.hpp` | 不要把不同设备的待处理请求、文件游标或凭据放到全局对象 |
| 连接凭据、任务身份 | `host/controllers/credentials.hpp`、`host/credential_store.hpp`、`host/task_owner.hpp` | 登录凭据和恢复任务的身份不是同一个值。保留明确同意、公钥与设备绑定；迟到的异步回调不得改写新连接 |
| 登录后的能力清单 | `agent/dispatch/capabilities.hpp` 从服务取值，`agent/dispatch/capability_payload.hpp` 生成响应 | 不把完整配置、凭据或握手前的发现提示当作已认证能力 |
| 调试和审计请求 | `agent/dispatch/debug.*`、`agent/dispatch/audit.*` | 不要把请求对象、套接字或审计游标移到全局。审计查询与导出仍要分别验证权限和资源限额 |
| 文件传输 | `agent/upload.cpp`、`agent/download.cpp`、`agent/checkpoint.cpp`、`agent/stage.cpp` | 确认接收与最终发布不同，不能省略校验、占用额度或原子发布步骤 |
| 帧、流量控制、采样 | `common/protocol.cpp`、`common/mux.cpp`、`common/sample.cpp` | ERS3 帧头是大端，采样字段是小端。不要直接复制内存中的 C++ 结构体 |
| 共享实现细节 | `common/detail/ers3_crc32c.hpp`、`common/detail/ack_wire.hpp` | 这是内部实现，不是新的外部 API。协议测试应校验固定字节和已知校验值，不只做同版本自收自发 |
| 构建入口与文件清单 | `CMakeLists.txt`、`cmake/StudioSources.cmake` | 不将测试入口或模拟生命周期链接到正式程序，不用递归通配符自动吸收源文件 |
| 文档、示例和安装 | `docs/README.md`、`cmake/StudioDocumentation.cmake` | 只列可公开的相对路径。不要加入实际配置、日志、证书或密钥 |

这是逐步拆分，不是所有分支都迁出了主程序。`agent/main.cpp` 仍负责其他请求分支，`host/monitor.hpp` 仍协调多种单设备操作。处理器与控制器是内部模块，不需要用户额外安装新库。旧命令、程序名、配置字段和协议号保持不变。

## 三、第一次运行模块测试

请先按[构建与安装](build-and-install.md)准备 Linux、Qt、OpenSSL、json-c、Python 和 Ninja。使用一个新目录，不覆盖已有配置。以下标准构建不启用隔离服务。

```bash
cmake -S . -B build-modules -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_TESTING=ON -DSTUDIO_TESTS=ON -DSTUDIO_STRICT_WARNINGS=ON
cmake --build build-modules --parallel 2
ctest --test-dir build-modules -N
ctest --test-dir build-modules --no-tests=error --output-on-failure \
  -R '^(protocol|stream-window|dispatch-unit|core-ui-test|module-boundaries|docs-link-contract)$'
```

这一组覆盖共享协议、流窗口、两个设备端处理器、调试界面、模块边界和文档链接。先确认列出预期的六个项目，再看是否全部通过。出现零项或少项，先看 `BUILD_TESTING`、`STUDIO_TESTS`、`STUDIO_AGENT`、`STUDIO_HOST`、Python 和 Qt 的检测结果；仅构建一端时测试清单会不同。单项检查不能替代[完整验收](acceptance.md)。

需要验证两端交互时，在另一个目录打开专用回环夹具。只在获准用于测试的本机运行；不对真实设备操作，不使用真实凭据。

```bash
cmake -S . -B build-module-lab -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DSTUDIO_LOOPBACK_FIXTURE=ON
cmake --build build-module-lab --parallel 2
ctest --test-dir build-module-lab --no-tests=error --output-on-failure \
  -R '^(fixture-core-audit|fixture-qt-task-owner)$'
```

交互测试使用独立临时文件与测试进程，不验证生产 Agent 的本地控制端点，也不操作系统真实凭据库。

## 四、怎样添加一个回归用例

假设刚修复一个「取消导出后仍保留游标」的逻辑问题：

1. 在 `tests/dispatch.cpp` 查找同类审计测试。使用其临时目录和合成记录，不要依赖用户目录。先检查正常导出，再让同一个连接取消，验证游标和额度释放。另测重复取消或新会话，防止只测成功路径。
2. 测试必须能在 Release 下失败。不要只写会被 `NDEBUG` 移除的 `assert`；沿用该文件已有的检查函数，出错应使测试返回非零。
3. 已有目标只需重新构建和执行。注意 `dispatch-unit` 是这里的测试与目标名；`protocol-test` 这个构建目标对应的 CTest 名则是 `protocol`。

```bash
cmake --build build-modules --target dispatch-unit
ctest --test-dir build-modules -R '^dispatch-unit$' --no-tests=error --output-on-failure
```

如果确实要新增测试文件，把单元测试放在 `tests/`，复用的测试组件放在 `tests/support/`，再在 `CMakeLists.txt` 的测试条件内用 `studio_agent_test` 或 `studio_qt_test` 注册。实现需要新生产源文件时，更新 `cmake/StudioSources.cmake` 中对应目标，检查 Windows 与交叉编译入口是否也使用它。测试文件不能因此进入生产源清单。

增加新指南时，在[文档导航](../README.md)添加相对链接，同步公开文档清单。运行 `python3 -B tests/documentation_contract.py`，并按[安装复查](acceptance.md)再检查一次暂存目录。该检查不会访问外部链接；它验证随附文件和本项目所用的行内相对链接及标题片段。
