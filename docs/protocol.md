# ERS3 互操作速查

本文记录**当前实现**；需求基线仍为 `docs/design.md`。诊断专用环境使用 TLS、证书校验、设备公钥绑定与 Token；不因调试关闭认证。示例仅描述本地临时测试，不含真实凭据、可复用票据或目标地址。

## 1. 从字节到消息

`common/protocol.hpp`、`common/protocol.cpp` 是线格式实现，`tests/wire.py` 是独立的 Python 参考。每帧由 48 字节大端头和恰好 `length` 字节的载荷组成；不能发送 C++ 结构体内存。连接分段和粘包都应交给同一个增量解码器。

| 偏移 | 长度 | 字段及约束 |
|---:|---:|---|
|0|4|magic = 0x45525333（ERS3）|
|4、6|各 2|version=3，headerSize=48|
|8、10|各 2|type、module|
|12|4|flags：Fin=1、Failed=2、More=8、NoReply=16、AckRequested=0x80000000。Fin 与 More 互斥。|
|16|4|length：分配前检查，Chunk ≤256 KiB、Ping/Pong ≤64 B，其余 ≤1 MiB。不能把单帧上限当作整文件上限。|
|20、28|各 8|session、request；用请求号关联响应，不根据到达先后推测归属。|
|36、40|各 4|stream、sequence|
|44|4|前 44 字节 **直接拼接载荷** 的 CRC32C；不包含这里的 4 字节。|

- type 1–7：Request、Response、Event、Chunk、Ping、Pong、Error。module 1–12：Auth、System、File、Network、Command、Process、Debug、Audit、Extension、Task、Mux、Xfer。
- CRC32C 反射多项式 0x82f63b78，初值和输出异或均为 0xffffffff；`123456789` → 0xe3069283。按 8 字节分表不会改变线格式。CRC 不是身份验证，不能替代 TLS。
- Decoder 依次返回 NeedMore / Ok / BadFrame，调用方按 consumed 前进。不得跨下次 consume 保存其内部载荷指针。坏帧不在 TLS 字节流中尝试找下一个魔数。
- 控制 JSON 是单个 UTF-8 对象，最多 16 层容器；有 `params` 时须为对象。现行模块仍有顶层参数，不要只按设计文档的通用信封改写所有请求。

## 2. 连接与状态

Host 核对设备身份后，控制通道用 Auth / LOGIN 建会话；成功响应头给出新 session。双端口模式另建 TLS 数据连接，用本次一次性票据进行 Auth / BIND；旧票据不得重复提交。控制连接失效时不能再使用原数据连接。单端口模式复用控制 TLS 连接。接管须由用户明确确认；成功回复可带 `previous_peer`，被接管端收到 `SESSION_TAKEOVER` 和 `new_peer`，不应自动抢回。断线后按状态查询，不盲目重放写操作。

已认证连接的只读 JSON 示例：

| 模块 | 载荷 | 解读 |
|---|---|---|
|System| `{"operation":"GET_SYSTEM_INFO"}` | 成功时读取 `data`，不要将不可用字段解释为 0。|
|Task| `{"operation":"LIST_TASKS","status":["SUCCEEDED"],"since_rev":0,"limit":10}` | 返回的是当前实现可见的命令任务；仅保留新版本，不把未知状态当作失败重试。|
|File| `{"operation":"LIST_DIRECTORY","path":"/srv/ers-data"}` | 仅在配置允许此目录时使用。分页游标属于当前连接。|

成功与失败均先查状态；失败细分见 `common/errors.hpp`。不支持操作为 0x1003，权限不足为 0x1004；文件冲突 0x3003 可带 `version_token`，须重新读取再决定是否保存，不能拿新令牌静默覆盖。0x3006 表示拒绝符号链接，0x300a 表示路径超出策略。网络回滚失败 0x4003 需人工排查，不能用下一次提交遮盖。

## 3. 验证入口

`tests/protocol.cpp` 对照独立按位 CRC；`tests/transfer_contract.py` 比较字节、文件摘要和分块顺序；`tests/loopback_smoke.py` 的 `--single` 模式验证控制通道文件收发和续读，默认双通道验证接管、任务过滤、文本冲突。详细命令及未覆盖项见 [本轮报告](review/README.md)。

## 4. 文本、HEX 和任务事件的协商

只在已完成 TLS 校验和登录的控制连接上读取 `CAPABILITIES`。区分“内容已传完”和“变更已确认”：

1. `editor_stream` 支持文本，`editor_hex_stream` 支持普通文件 HEX。旧设备未声明对应能力时，沿用有界分页 JSON，不发送新的内容流。读页时使用 `content_stream:true`，按会话、请求编号、File 模块和 stream 5 接收连续 Chunk（每帧至多 64 KiB）。最后一帧是 FIN，随后还要核对控制响应的状态、页大小和版本，不能把 FIN 当作写入成功。
2. 保存前把读页取得的版本、位置、原始长度及本次内容字节数提交供设备预检。收到 READY / More 只表示授予这一页的传输额度，不是成功回执。未发完可放弃；FIN 后如未拿到成功响应，应重新读取并比较，不能自动重发。普通文件 HEX 必须等长；此协商不给予任何块设备权限。
3. `editor_history` 支持按获准路径列出、预览和恢复完整备份。恢复前核对目标与预览内容，手动确认后由设备同时校验当前版本和短时一次性确认；过期、版本冲突或只剩区间备份时停止。恢复会先备份当前文件，并非覆盖整个目录。
4. `task_events_v1` 的 `SUBSCRIBE_TASKS` 先给出可见快照与修订号，再在指定 Task 流推送 `TASK_UPDATED`。只接受当前会话、正确流和序列，以及更高的 `rev`。按消费的字节确认额度，收到 `TASK_RESET` 重新取快照，不重执行业务。所有者能力是敏感材料，不写日志；换设备或用户后不能继续展示旧快照。没有相应能力时不应尝试恢复其他会话的私有历史。
5. `receipt:true` 是只读状态凭据，不是可执行任务。文件提交、传输、受管程序和网络操作只能在实际状态有证据时显示完成；`UNKNOWN` 表示结果尚无法确认。禁止从回执发起自动重试、取消或覆盖。网络多口预演不是写入计划，不产生可应用的授权。

对应的可重复测试为 `text-history-test`、`editor-stream`、`fixture-task-events`、`fixture-qt-editor-stream` 与 `fixture-storage-recovery`。后四项都使用临时环回测试程序；模拟存储错误不能代替真实限容卷和硬件断电。
