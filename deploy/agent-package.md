# EmbeddedRemoteStudio · Linux Device Agent

本包只含 Agent、示例配置、可选服务单元、网络后端示例和校验信息。**没有预置凭据，不会自动安装或启动。**

1. 在下载目录校验归档，例如 `sha256sum -c device-agent-x86_64.tar.gz.sha256`，再解压到新建空目录。在解压目录执行 `sha256sum -c SHA256SUMS`。校验值须来自可信渠道。
2. 查看 `ABI.txt`，将目标系统的架构、动态加载器、依赖库及符号版本与构建要求逐一比对。ARMv7 还需确认硬浮点 ABI。包名正确不等于已经通过真机验收。
3. 先在隔离环境用非特权账号检查配置。示例仅监听本机。为每台设备单独提供与设备名称匹配的 TLS 证书、私钥及独立高强度令牌文件；私钥与令牌只允许服务账号读取。请勿复用开发凭据或把凭据放入发布包。
4. 配置文件中的相对路径以**工作目录**而非配置文件目录为准。建议为凭据填写绝对路径，状态目录仅允许服务账号访问。核对权限和路径后，运行 `bin/device-agent config-check config/agent.json` 检查，不要跳过校验。
5. `service/device-agent.service` 仅作参考：程序路径为 `/usr/local/bin/device-agent`，配置为 `/etc/device-agent/agent.json`，工作目录为 `/var/lib/device-agent`。请按部署环境核对服务账号及权限。网络后端脚本不是启动必需项，未经独立验证不要启用。

无法满足依赖或配置校验失败时不要上线。更新前保留旧程序、配置与私有状态的可恢复副本；降级时不要将新格式日志直接交给旧版本读取。
