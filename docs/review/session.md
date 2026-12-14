# EmbeddedRemoteStudio V2.0：会话、传输、发现与流控

基线：资料空间原版快照。以下文件行号对应本模块修订，合并后以函数名为准。设计依据：docs/design.md §0、§4（221–488）、§5（489–647）、§7（790–860）、§16（2418–2473）。

## 代码与验收对应

| 设计 | 本轮处理与证据 | 验收界限 |
| --- | --- | --- |
| C-01/02/03、C-12，§4.1–4.2 | 保留 ERS3 的 48 字节显式序列化、分类型先限长、CRC32C 和三态消费。common/protocol.cpp:78–145 的 Decoder 改为按需申请、按会话复用，不向外转移载荷；增长时先释放旧缓冲。agent/serial_frames.hpp:13–57、agent/serial.cpp:61,91–101 对 UART 以 48+1024 字节固定缓冲先限长，错误候选内再次寻找有效帧头。 | UART 只用于原有只读查询。TLS 仍不尝试重同步。未在真实串口上验收。 |
| §4.7 | agent/control_json.hpp:13–90、agent/main.cpp:60–66、agent/discovery.cpp:138–149：严格 UTF-8，单对象、总长上限、最多 16 层容器，params 存在时必须为对象。针对 json-c 0.18 在测试环境 signed-char 下 STRICT 误拒正常中文，4 KiB 固定缓冲将字面 Unicode 码点等价转义后增量送入原严格解析器；不关闭 STRICT、不二次宽松解析、不做路径归一化。 | 已测字面和转义字形、键、反斜杠、引号、组合重音、4 字节字符、跨块及恰好 1 MiB。未把旧式全项目平铺字段统一迁移为 params 信封，未改动各模块内的独立解析器。 |
| C-04/05、F22/F23，§5.1、§5.4 | agent/session.cpp:24–116 在替换、用票和注销时清除会话保存的票据；原 32 字节 CSPRNG、10 秒、同来源、一次性要求不变。agent/main.cpp:260–277,309,989–1004 对已认证且确有旧会话的接管，旧端通知含 new_peer，新端 LOGIN 成功含 previous_peer，成对记录 TAKEOVER_FROM 与 TAKEOVER；新业务请求复核当前绑定 FD。 | 使用本地 socketpair 验证旧数据通道关闭、再次绑定、显式接管与旧 FD 迟到关闭。未替换原任务 RESUME_SESSION 或 PTY 凭据逻辑，不额外发放 PTY 密钥。未实现全量任务、PTY 与事务交接清单。单个工作线程忙于接管时，旧控制端可能无法在 2 秒强关前送出通知。 |
| C-16/17/18、F01、F18，§4.1、§5.3、§5.5 | agent/transport.cpp:74–123 强制非阻塞，TLS 握手前及关闭后不允许应用数据，host/transport.hpp:10–32 同样仅走加密且入队前检查边界；沿用实际 SPKI、控制与数据一致性校验、具体管理地址和 Token 必选策略。agent/auth_guard.cpp:44–65、agent/main.cpp:286–296 在首次达到全局阈值时只记一次 AUTH_GLOBAL_LOCK 告警，对外不泄漏锁定原因。 | 合成计数测试验证单 IP 5 次、全局 50 次锁定及重新加载状态文件，不向任何服务发起认证测试。本模块未改变证书信任规则或添加 PSK、none 等模式。未验证 Windows、ARM 真机或真实证书轮换。 |
| F21，§4.3 | agent/discovery.cpp:41–64,106–177。兼容原 address，仅公开当前已绑定管理 IPv4 地址及接口，补 addresses、capabilities.network_manager / process_manager 与 uptime_s。应答仍要求主动请求、同管理接口、每源 1 秒、全局 30 次窗口、≤1400 字节；来源检查使用该源实际末次应答时间。 | 单元测试对纯报文函数合成验收，不发包或扫描。未扩展无 IP 引导、IPv6、mDNS。能力标志是配置可用性，不代表硬件实测。 |
| C-06/12/20，§7.3–7.4 | common/mux.cpp:84–126 每收到 8 个不同新块即允许 ACK，即便首序号尚缺；重复块不算，credit 只对连续交付字节返还。保持 100 ms 和原有 1 MiB 流窗口。未引入每连接新线程、TCP 优先级或新增依赖。 | 未将所有 PTY、HEX、日志和任务输出统一迁移为二进制流。Qt 写队列仍为 4 MiB：现有上传泵把 WouldBlock 视为失败，直接把硬阈值降为 1 MiB 会在 1 MiB 有效载荷加帧头时中断，需后续配套高低水位和可写恢复；不能把流窗口当作队列达标。 |

## 独立验证

- Linux x86_64，Agent C++11、Qt Host C++17 分别以 CMake / Ninja 构建并链接成功。
- CTest：stream-window、protocol 2/2 通过。新增 tests/session_contract.cpp:40–225 单独使用 C++11、-Wall -Wextra -Werror 链接通过并成功退出。重复以 AddressSanitizer + UndefinedBehaviorSanitizer 执行通过；容器内 LeakSanitizer 因 ptrace 限制不可用，关闭 leak 检测后验证，不能推断无泄漏。

- 以上均为本模块独立验证。综合 TLS、整机时序、端到端联调与性能以合并后测试记录为准；不把旧包历史成绩或合成测试视为当次实机验收。

> 整合说明：协议层已追加 CRC32C 分表优化与旧版兼容性测试，原代码行号有所移动。
