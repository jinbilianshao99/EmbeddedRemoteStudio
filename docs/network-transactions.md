# 单设备网络事务：预览、确认、恢复

适用范围：`docs/design.md` §8、§9.8（F07–F09）。只在自己有管理权限、已留独立备用管理通道的测试设备上考虑开启。**默认不开启网络写入。** 本轮只做了离线验证，不能据此在生产链路上直接更改配置。

## 1. 先查看，不修改

`GET_NETWORK_DETAILS` 返回逻辑控制出口、接口、双栈地址与网关、路由、邻居、策略规则及管理器候选。控制出口不明时显示 Unknown，不把某个物理接口猜作管理口。缺失的数据用 null 或独立错误表示；sysfs 的 carrier 读取失败为 Unknown。仅在采集失败时退至 sysfs、/proc/net/dev；这些来源无法保证完整地址与路由。

每个接口的 `ethtool` 包含 `pause/eee/ring/channels/coalesce` 五组只读能力。支持时 `available=true` 且 `source` 标识 netlink、ioctl 或 ethtool_cmd，不支持时单独返回 `reason`。基础链路信息可进一步回退到 sysfs。仅在检测到合理的 32 位回绕时扩展字节计数；扩展后的条目附带原值 `rx_bytes_raw` 或 `tx_bytes_raw`。

### 1.1 旧系统的只读 ethtool 命令回退

默认关闭命令回退，不影响 Netlink、ioctl 或 sysfs。若受管实验设备缺少部分内核接口，但系统自带可信 ethtool，可由管理员在第 4 节的本机私有授权文件中为一个接口单独授权查询。下面示例仍保持关闭。只读开关不依赖网络写入权限，也不会开启事务、链路设置或虚拟接口操作。

```json
{"iface":"lab0","address":"1:020000000001","ethtool_queries":false}
```

- `ethtool_cmd` 表示只读策略已启用且检测到候选程序，**不是驱动支持证明**。仅检查固定系统目录内、可信目录链下的 root 所有、不可由组或其他用户修改的原生 ELF；不采用 PATH、软链接或脚本。能力探测不运行命令。
- 仅在 `GET_NETWORK_DETAILS` 查询时，某一项既无 Netlink 数据且 ioctl 返回“不支持”时才尝试补充。权限不足、接口消失、不能确认接口索引或 MAC 时不尝试。已由原生接口提供的数据不会被覆盖，驱动写入和事务回读绝不会使用命令行。
- 只允许基础链路查询、Pause、EEE、Ring、Channels、Coalesce 的固定只读参数。接口名来自设备清单并须与授权一致。不启动 Shell，子进程禁止获取新特权；以 root 启动的服务在执行查询前降为 65534:65534 并清空附加组，降权失败则放弃。
- 使用 C 语言环境；每个查询限 100 毫秒、16 KiB 输出，每次清单共享 300 毫秒及 6 次执行预算。仅接受可识别的完整字段，区分预设上限与当前值。超时、标准错误有内容、非零退出、输出截断、标识不匹配或重复冲突会丢弃本次命令结果，不拿 0 代替未知。基础项由命令补充时附加对应的 `speed_source`、`duplex_source` 或 `autoneg_source`。
- 此回退只做过匿名文本、管道和策略的离线测试，没有调用设备的 ethtool。老版本文本格式、BusyBox 链接程序、受限系统调用、真实驱动和 ARM 平台执行情况须在对应隔离目标上另验。

## 2. 配置约束

以下是合并到已有 Agent 配置的**片段**，不是完整配置。示例保持写入关闭，不改变 TLS、凭据和绑定地址要求。

```json
{
  "network_manager": {
    "enable_transactions": false,
    "require_preflight": true,
    "enable_auto_rollback": true,
    "rollback_on_agent_death": true,
    "rollback_timeout_ms": 90000,
    "rollback_timeout_min_ms": 30000,
    "rollback_timeout_max_ms": 300000
  }
}
```

- 由设备管理员按设备实际情况指定 `managed_backend` 和 `vendor_backend_script`。脚本使用安装后可执行的绝对路径，管理员所有，禁止组或其他用户写入。Python 适配器需设备已有 Python 3；Agent 本体未新增第三方库。旧 `network` 段同名设置可兼容，冲突时报错。
- 后端选择以设备证据为准，管理器冲突、状态不可读、所有权不明、缺少适配器时拒绝修改。残留状态也可能导致保守拒绝，切勿删除系统标记来强行运行。没有管理器时裸模式的接口修改是运行时状态，`persist:false` 不承诺重启保留。
- 对托管 DNS 不设置 `resolver_path`，由原生适配器管理；不要把管理器维护的解析器文件当普通文件编辑。路径方式仅用于管理员明确指定的独立普通文件。
- `device-agent config-check agent.json` 只验证静态配置，不证明当前设备、驱动或管理器支持实际变更。启用前必须在可还原的设备上验证服务权限、脚本、证书、独立管理通道及持久存储空间。

| 后端及适配器 | 范围 | 明确拒绝或限制 |
|---|---|---|
| NetworkManager，managed-backend.py | 专用有线 keyfile：MTU、静态地址、静态路由、IPv4 DHCP、DNS；实验口的链路参数和隔离的虚拟接口见下文 | 必须能读到当前唯一激活 UUID、接口名、原生文件名；不接管共享、桥接、绑定、无线或 802.1X 配置 |
| systemd-networkd，networkd-backend.py | 精确匹配单接口的 .network，专属 drop-in：MTU、追加地址/路由、IPv4 DHCP、DNS | 删除限于自身生成且内容完全一致的条目；额外的冲突 drop-in 或复杂地址段会拒绝 |
| ifupdown，managed-backend.py | 独立静态 IPv4 stanza：MTU、切换 DHCP、DNS | 不解释 includes、命令钩子及其他接口的复杂 stanza；生效可能中断链路 |
| ConnMan，managed-backend.py | 通过有线服务、MAC 与接口名共同校验的静态 IPv4 转 DHCP、替换现有 DNS | 不接管无线、无法还原网关或无原设置的服务；只经 connmanctl 改动对应设置 |

## 3. 双阶段确认

1. 先检查能力 `network_preflight`，DHCP 还需 `dhcp_transactions`。对单接口的 `SET_MTU`、`CHANGE_ADDRESS`、`CHANGE_ROUTE`、`SET_DNS`、`SET_LINK_SETTINGS` 或 `SET_DHCP` 附加 `dry_run:true`。预览会读取状态和原生配置，不启动变更事务或 guard。例如只读预览：
   ```json
   {"operation":"SET_MTU","iface":"lan0","mtu":1400,"dry_run":true}
   ```
2. 确认 `state:PREVIEW`、设备、接口、`diff.before/after`、`backend`、`persist`、`seconds`。不同意就停止，无需撤销。原生配置原文和适配器路径不出现在预览内。动态邻居与时间戳不参与摘要；静态参数、接口身份及原生配置受 HMAC 保护。
3. 人工同意后才可提交原参数与返回的 `plan_id`，不再带 dry_run。令牌单次使用、60 秒有效、仅驻留 Agent 内存中，最多保留 8 个。过期、重启、参数变化和原生配置变化均需重做预览。DHCP、原生 DNS、链路参数和虚拟接口强制预览；为兼容老客户端，其余旧接口需开启 `require_preflight` 才在服务端强制。
4. 返回 `INTENT` 不是已经生效。用 `NETWORK_TXN_STATUS` 核对 `AWAIT_CONFIRM`、`applied_readback` 和 `remaining_ms`，重新验证控制通道。此时才可用相同事务 ID 确认或取消。只有 `COMMITTED` 是确认成功；现场验证失败应取消或让 guard 回滚。默认 90 秒，配置和请求窗口必须落在 30–300 秒整秒范围内。
5. 状态 `ROLLED_BACK` 带回读结果；若 `ROLLBACK_FAILED` 或 `needs_attention:true`，停止进一步修改并由管理员在独立通道检查。不要清空、覆盖或手工拼接事务目录。忙返回 0x7004，后端冲突返回 0x4005，前一回滚失败返回 0x4003。

## 4. 仅限隔离测试设备：虚拟接口与链路设置

**通常不需要打开。** 这两类事务会使网卡重新协商或创建新的内核设备。仅适用于有独立管理链路、物理接线和存储均可复原的自有实验板。原有网络事务开关之外，设备管理员还需在设备上单独授权。Agent 不创建此授权文件，未配置时 Host 按钮不可用。以下示例故意保持禁用：

```json
{
  "iface": "lab0",
  "address": "1:020000000001",
  "control": "mgmt0",
  "link_settings": false,
  "topology": false,
  "target": "ers-test",
  "link_type": "vlan",
  "vlan_id": 42
}
```

- 授权文件为 `/etc/embedded-remote-studio/network-lab.json`，同 Agent 运行用户所有，普通私有文件（0600），最多 4096 字节；放在仅管理员可修改的专用目录，不应暴露给文件编辑功能。上例的 `address` 为以太网类型值 `1:` 加 12 位小写十六进制 MAC。此处的端口、MAC、控制出口、对象类型、对象名和 VLAN ID 都是精确匹配，不是通配规则。
- Host 在「网络」中选中**授权的物理测试口**，用「虚拟接口」选择创建/删除并填写目标，或用「链路设置」选择模式。必须有预演、提交、实际状态回读、限时确认四步。使用协议时，对象预演例如：
  ```json
  {"operation":"CHANGE_TOPOLOGY","iface":"lab0","target":"ers-test","action":"add","link_type":"vlan","vlan_id":42,"dry_run":true}
  ```
- 能力名分别为 `topology_transactions` 和 `link_settings_transactions`，表示已选择相应配置，不等于当前条件必然符合。授权口须为专用空闲有线网卡，不能有地址或单播路由，不能接入其他主设备，也不能是控制口。控制出口必须可确认且无桥接关系；接口、路由或地址信息不完整则拒绝。事务结束之前不要改变管理方式、接线、授权文件或其他服务。预演不会创建文件或调用配置变更命令。
- 虚拟接口只支持 NetworkManager 的 `managed-backend.py`，仅管理与预定内容、名称、UUID、文件路径和内核观察结果匹配的专属对象。要求当前有线配置为简单的独立 keyfile，IPv4、IPv6 均为 disabled；拒绝并存的额外虚拟配置或不明对象。目标名为 `ers-` 加 1–11 位小写字母或数字。仅接受 `action:add/remove` 和 `link_type:vlan/bridge/bond`。VLAN 的 `vlan_id` 是 1–4094 的整数；bridge、bond 不得带该字段，授权文件中也应省略。后两者只创建空网桥和无成员的 active-backup 绑定，不接入端口、不分配 IP、不接管第三方配置。若 NetworkManager 改写了文件、未收敛或内核未释放对象，回读失败，不能人工强制确认，需通过备用管理链路核查。
- 链路模式只改速率/双工/自协商，不写 Pause、EEE、Ring、Channels、Coalesce。需能用旧式 ethtool ioctl 准确取得可恢复模式；只允许当前驱动明确支持的模式。NetworkManager 模式采用专用地址禁用的有线配置；无管理器时只改运行时，重启后可能失效。驱动静默拒绝、能力变化、外部同时改动均会阻止确认。自动协商开启时校验广告位，实际速率和双工可能仍在协商，未报告时返回 null，不表示已达到目标带宽。
- 两类操作都走同一个事务目录、预演令牌和独立恢复进程。请勿在事务中升级 Agent 或脚本。外部改动导致无法确认所有权时，宁可报告 `ROLLBACK_FAILED`，也不删除来源不明的对象。

### 4.1 Bridge/Bond 多网口规划（只读）

**只读规划不会接入网口。** 若要核对多个空闲测试口能否组成网桥或绑定，可由管理员为 2–4 个专用物理以太网口单独授权此项检查。它独立于前文空接口的写入开关，不需要打开 `topology` 或 `link_settings`。下面仍为关闭状态的示例，不能原样当作设备身份：

```json
{
  "iface": "lab0",
  "address": "1:020000000001",
  "control": "mgmt0",
  "member_preview": false,
  "target": "ers-pair",
  "link_type": "bond",
  "lab_members": [
    {"iface":"lab0","address":"1:020000000001","profile":"abcdef01-abcd-1234-5678-abcdef012345"},
    {"iface":"lab1","address":"1:020000000002","profile":"abcdef01-abcd-1234-5678-abcdef012346"}
  ]
}
```

1. 设备侧沿用专用授权文件、事务框架和 NetworkManager 适配器。管理员确认隔离边界后才可启用 `member_preview`。每个 `profile` 必须是当前有效的 NetworkManager 独立有线配置 UUID（小写）。按授权顺序完整列出成员，第一项须与顶部网口和 MAC 一致。VLAN 只允许一个父接口，不走多口规划。
2. Host 在「网络 → 虚拟接口 → 多网口规划（只读）」选择 bridge 或 bond，填写指定目标和**除已选测试口之外**的网口名，以空格分隔。对应能力为 `topology_member_preview`，协议只接受下列字段，不接受额外选项或确认令牌：
   ```json
   {"operation":"PREVIEW_TOPOLOGY_MEMBERS","iface":"lab0","target":"ers-pair","link_type":"bond","members":["lab0","lab1"],"dry_run":true}
   ```
3. Agent 比对管理出口、网口名称、接口索引、MAC、MTU、地址、路由和活动配置。要求不存在同名目标、端口未接入其他控制器、MTU 一致、IPv4/IPv6 均禁用，且设备无其他管理器或残留 ifupdown 配置证据。适配器只读 NetworkManager 清单、专用配置文件和 sysfs，观测不一致即拒绝。
4. 成功返回 `state: PREVIEW_ONLY`、`apply_allowed: false`、正序 `steps` 与逆序 `rollback_steps`。Host 按原始请求逐项核对后展示，只提供关闭。该请求不创建事务、不写入 WAL、不返回 `plan_id`，无法通过确认接口执行。现有 `CHANGE_TOPOLOGY` 仍拒绝任何成员参数。

本轮将“创建控制器 → 按序接入成员 → 按逆序分离成员 → 移除控制器”放在临时目录的合成模型中演练，使用真实事务存储逻辑检查日志重开、索引缺失和恢复中断；读回不符合任何已规划步骤时拒绝推断缺失状态。没有运行真实网口配置、实际断电或硬件回读，不能将规划和该模型的测试结论视为真机成员编排能力。

## 5. 离线验证与验收边界

`ctest --test-dir build -R '^(network-unit|network-adapters|host-workspace-test)$' --output-on-failure`。C++ 测试使用临时 WAL、模拟管理器文件和合成驱动回复；Python 测试在隔离临时目录模拟管理器，禁止运行真实外部命令。索引丢失时只接管唯一且与原始快照一致的非终态日志；重复恢复不会清零三次总预算。冲突日志必须人工核对。

这些结果不等于真实重启持久化、硬件回读或物理断电验证。尚未覆盖 VLAN/Bridge/Bond 任意成员编排、通用接口启停、所有管理器和原生语法、全量防火墙及解析器服务恢复、所有 ethtool 版本的输出格式。真实管理器、存储介质、DHCP 租约、网卡及备用链路须另行验收。
