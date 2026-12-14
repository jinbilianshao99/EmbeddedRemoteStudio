# Phase 0 验收

| 条目 | 实现与判定 |
| --- | --- |
| 统一构建 | 根 CMake 工程构建公共库、Linux Agent 和 Qt Host。可分别关闭 Agent 或 Host |
| 公共协议 | 48 字节网络字节序帧头，增量解码，校验 v3 版本、CRC32C、标志和长度 |
| Agent 和 Host | Agent 读取配置并启动两个监听端口。Host 可填写地址、端口和 Token，选择信任证书，并查看系统信息 |
| 双通道 | 控制通道登录后获得会话 ID 与一次性票据。数据通道通过独立 TLS 连接绑定同一会话 |
| TLS 与认证 | TLS 1.2 为最低版本。Host 校验证书链和连接地址，Agent 校验 Token。票据有 10 秒有效期、绑定来源地址且只能使用一次 |
| 连接状态 | 控制连接、控制 TLS、Token 验证、数据 TLS、数据绑定、能力读取和已连接。手动断开后回到未连接，已建立的连接异常断开时自动退避重试 |
| 日志和错误码 | Agent 在标准错误输出 UTC 时间、级别和连接事件。Host 记录状态变化，并在连接错误中显示 Agent 返回的错误码 |
| 端到端 | Qt 主窗口连接真实 Agent，通过双通道认证并在系统监控表格显示 JSON 查询结果 |

## 协议接口

| 模块 | 通道 | 请求 | 参数与返回 |
| --- | --- | --- | --- |
| Auth | 控制 | LOGIN | JSON 包含 token。成功后响应帧头带 session，JSON 带 ticket |
| Auth | 数据 | BIND | 帧头带 session，JSON 带 ticket |
| Auth | 控制 | CAPABILITIES | 返回 agent_version、protocol_version 及能力字段 |
| Auth | 双通道 | PING | 成功时返回 status |
| System | 控制 | GET_SYSTEM_INFO | 返回 data，包含 hostname、architecture、kernel 等 |

请求 JSON 必须为对象，包含字符串 operation。响应关联 request 和 module。成功时 status 为 success，错误时为 error，并包含 code 和 error，帧头设置 Failed。认证失败返回错误后关闭连接。协议层无法解码的帧会关闭连接并记录原因。

| 代码 | 含义 |
| --- | --- |
| 0x1001 | 请求 JSON 或 operation 字段无效 |
| 0x2006 | Token 认证失败 |
| 0x2002 | 会话 ID 不匹配 |
| 0x1003 | 操作不受支持 |
| 0x3002 | 文件访问失败 |

## 运行验收

按 README 构建，两端同机测试连接前先生成证书和凭证。CTest 的协议测试验证拆包和非法帧，TLS 集成测试验证认证、票据重用拒绝、能力交换、错误响应及各查询。Qt 测试通过 offscreen 平台运行实际主窗口，覆盖证书名称不匹配、错误 Token、双通道连接、JSON 指标显示、手动断开和重新连接。

本轮验收平台是 Linux x86_64。Qt 自动重连、单端口降级、数据票据重签和会话接管另外经过本机集成验证。跨平台打包、ARM 真机与完整会话恢复见验收记录。
