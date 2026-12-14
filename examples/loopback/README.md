# 只在本机练习：Agent 配置模板

[agent.json.in](agent.json.in) 是可解析的 JSON 模板，不是部署配置。它只绑定 `127.0.0.1`，控制端口为 `19000`，数据端口为 `19001`。TLS 和 Token 认证保持开启；发现、PTY、调试和网络变更事务关闭。模板中没有证书、密钥或 Token。

**首次使用请按[本机快速上手](../../docs/guides/quickstart.md)操作。** 示例不要求修改项目中的 `deploy/agent.json`、安装目录或系统服务。

## 四个目录不要混用

在一个新建的私有实验目录中分别准备：

- `agent/`：Agent 工作目录，存放 `agent.json`、`device.crt`、`device.key`、`credential` 和运行状态。私钥和凭据仅所属用户可读写。
- `host/`：桌面端练习所需的资料。不要复制 Agent 私钥。
- `share/`：只放可丢弃的练习文件。这是文件服务唯一允许的根目录，并非只读目录。
- `downloads/`：桌面端下载文件的落点，与设备端练习文件隔开。

## 只检查配置，不启动服务

1. 先按快速上手准备测试凭据和证书，确认 `share/` 是新建的真实目录，不是符号链接。
2. 用 JSON 解析器读取模板，将 `file_service.root_whitelist` 中唯一的 `@SHARE_ROOT@` 替换为该 `share/` 的规范绝对路径。把结果另存为 `agent/agent.json`。不要填写 `/`、实验目录本身或 `agent/`，也不要删掉此字段。未替换时，Agent 会拒绝这个相对路径。
3. 在 `agent/` 内执行 `device-agent config-check agent.json`。如果程序不在 PATH 中，使用它的绝对路径。看到 `Agent configuration valid` 表示配置、凭据和证书校验通过，没有监听端口，也未验证连接。

`root_whitelist` 限制的是文件服务，不能代替操作系统级隔离。请用普通用户练习，不要用系统管理员权限运行，不要将生成的私有文件放回源码树。

[文档导航](../../docs/README.md)
