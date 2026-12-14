# 本机快速上手：第一次连接并下载 hello.txt

不接开发板，也不用安装系统服务。在同一台 Linux 电脑上打开两个 Bash 终端：**A 运行设备端（Agent），B 打开桌面端（Host Studio）**。两端只通过本机地址 `127.0.0.1` 通信。

这次练习要完成三件事：看到「双通道已连接」、读出这台电脑的主机名，并下载一个和原件逐字节相同的 32 字节文件。这里只练习读取，**不修改设备或网络配置**。

## 1. 准备两个程序（终端 A）

以普通用户进入**源码根目录**，确认能看到 `CMakeLists.txt` 和 `examples/loopback/agent.json.in`。本页使用 Linux 桌面、Bash、Python 3.8 及以上、OpenSSL 命令行、Ninja 和 `cmp`。编译需要 CMake 3.21 及以上、C/C++ 编译器、OpenSSL 1.1.1 及以上的开发文件、pkg-config、json-c 0.15 及以上、Qt 6.2 及以上版本的 Widgets、Network、Sql 组件和 TLS、SQLite 插件。缺依赖或只有安装包时，先看[构建与安装](build-and-install.md)。

```bash
cmake -S . -B build/quickstart -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DSTUDIO_AGENT=ON -DSTUDIO_HOST=ON
cmake --build build/quickstart --target device-agent host-studio --parallel 2
./build/quickstart/device-agent version
```

应看到 `Device Agent 2.0.0 (protocol 3)`。若构建失败，先处理第一条报错，不要继续使用上次构建留下的程序。

## 2. 建一个私有练习目录（终端 A）

下面这段代码要**整段复制**，从源码根目录执行。它在家目录里创建一个随机命名的 `ers-lab.…` 目录，生成一天有效的本机测试证书和随机 Token，再把[回环模板](../../examples/loopback/README.md)中的文件白名单换成新建的 `share/` 的绝对路径。不会修改源码中的模板。

```bash
SRC=$(pwd -P)
BIN="$SRC/build/quickstart"
LAB=$(mktemp -d "$HOME/ers-lab.XXXXXXXX")
(
  set -euo pipefail
  umask 077
  test -n "$LAB" && test -d "$LAB" || exit 1
  mkdir "$LAB/agent" "$LAB/share" "$LAB/downloads" "$LAB/host"
  printf 'Hello from EmbeddedRemoteStudio\n' > "$LAB/share/hello.txt"
  cd "$LAB/agent"
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -subj /CN=localhost -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' \
    -keyout device.key -out device.crt
  openssl rand -hex 32 > credential
  chmod 600 device.key credential

  python3 - "$LAB" "$SRC/examples/loopback/agent.json.in" <<'PY'
import json, sys
from pathlib import Path

lab = Path(sys.argv[1]).resolve(strict=True)
cfg = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
share = (lab / "share").resolve(strict=True)
cfg["file_service"]["root_whitelist"] = [str(share)]
with (lab / "agent/agent.json").open("x", encoding="utf-8") as out:
    json.dump(cfg, out, ensure_ascii=False, indent=2)
print("文件浏览路径：", share)
print("下载保存为：", lab / "downloads/hello.txt")
PY

  "$BIN/device-agent" config-check agent.json
  openssl x509 -in device.crt -noout -pubkey |
    openssl pkey -pubin -outform DER |
    python3 -c 'import sys, hashlib; der=sys.stdin.buffer.read(); assert der; print("SPKI SHA-256", hashlib.sha256(der).digest().hex(":").upper())'
  printf 'BIN=%q\nLAB=%q\n' "$BIN" "$LAB"
)
```

看到 `Agent configuration valid`，说明配置、证书和凭据检查通过，**还没有开启监听**。保留输出中的文件路径和 `SPKI SHA-256`，稍后要核对。把最后两行 `BIN=…` 和 `LAB=…` 原样复制到终端 B 并回车；它们只是本次练习的路径，不含 Token。

- `agent/` 是 Agent 的工作目录，存放配置、证书、私钥、凭据和运行状态。
- `share/` 是文件服务唯一允许访问的目录，里面只有 `hello.txt`。白名单限制路径，不等于只读权限，也不代替操作系统隔离。不要把私钥、凭据或真实项目放进去。
- `host/` 保存本次练习的桌面端档案。`downloads/` 用来接收下载，和原件分开。

## 3. 先做桌面端自检（终端 B）

粘贴过上一步的两行变量后执行：

```bash
(
  set -eu
  test -d "$LAB/host"
  export XDG_DATA_HOME="$LAB/host/data" XDG_CONFIG_HOME="$LAB/host/config"
  export XDG_CACHE_HOME="$LAB/host/cache"
  QT_QPA_PLATFORM=offscreen "$BIN/host-studio" --self-test
)
```

看到 `Host Studio startup, TLS and SQLite passed` 即可。这里的 `offscreen` 只对自检生效，不会弹出可操作的窗口。**没有图形桌面，或环境不允许本地套接字时，先停在这一步。** 自检没有验证两个程序间的连接。

## 4. 启动 Agent，再打开 Host Studio

**终端 A** 运行下面的命令，保持它在前台。先切到 `agent/` 很重要：模板中的证书、私钥、凭据和默认状态文件按进程工作目录查找，不是按配置文件所在目录查找。

```bash
( cd "$LAB/agent" && "$BIN/device-agent" start agent.json )
```

看到 `Control and data TLS listeners ready` 再继续。控制端口 `19000` 负责登录与查询，数据端口 `19001` 用来传文件。模板关闭了自动发现、交互终端、调试和网络变更事务，不需要打开它们。

**终端 B** 打开图形界面。下面的设置让练习使用独立的档案目录，不影响常用设备列表。

```bash
(
  set -eu
  test -d "$LAB/host"
  export XDG_DATA_HOME="$LAB/host/data" XDG_CONFIG_HOME="$LAB/host/config"
  export XDG_CACHE_HOME="$LAB/host/cache"
  "$BIN/host-studio"
)
```

## 5. 核对身份，建立连接

在「设备 1」中填写。若这个标签已关闭，选「设备 → 新建设备档案」。下表的 `agent/` 在第 2 步打印的 `LAB` 目录中，不在源码目录里。

| 界面位置 | 本次填什么 |
| --- | --- |
| 管理地址 | `127.0.0.1`，不要加协议名或端口 |
| 控制端口 / 数据端口 | `19000` / `19001` |
| 设备 Token | 用可信的本地编辑器打开 `agent/credential`，只输入文件里那一行的 64 个字符，不含换行。不要填文件名，不要把内容发到聊天或日志 |
| 选择信任证书 | 选择练习目录中的 `agent/device.crt`，不是 `device.key`。私钥永远留在 Agent 端 |

本次不用保存系统凭据。点「连接」。首次出现「确认设备公钥」时，先确认地址，再把弹窗中的 SHA-256 和第 2 步的 `SPKI SHA-256` **逐组比对**。设备公钥指纹是对证书中的公钥信息（SPKI）计算的摘要，不是整个证书文件的摘要。

- 完全一致才确认。若不一致，取消连接，检查证书和练习目录是否来自同一次生成。不要直接重置信任。
- 如果意外出现「接管设备会话」，先取消，确认是否另有客户端在连接。
- 看到「双通道已连接」后，切到「系统监控」，查看「主机名」。只看到「单通道已连接」不能证明本次双通道配置正常。

## 6. 下载练习文件并验证

1. 进入「文件浏览」。把路径框里的 `/` 换成第 2 步输出的**文件浏览路径**，再点「打开」。要粘贴实际的绝对路径，不要输入字面量 `$LAB/share`。根目录不在白名单内，被拒绝是正常现象。
2. 选中 `hello.txt`，点「下载选中文件」。在「保存远程文件」窗口里选第 2 步输出的**下载保存为**路径，即练习目录下的 `downloads/hello.txt`。不要覆盖原件。
3. 看到「下载完成，已校验 32 字节」后，点「断开」，关闭 Host Studio。回到终端 B，执行：

```bash
cmp -- "$LAB/share/hello.txt" "$LAB/downloads/hello.txt" && echo '校验通过：两个文件完全相同'
```

只有看到「校验通过」才说明两个文件内容完全相同。若提示找不到文件，先检查下载目录和文件名。

**收尾：** 在终端 A 按 `Ctrl+C`，等命令提示符返回。可在终端 B 用同一用户、同一份配置核对状态：

```bash
"$BIN/device-agent" status "$LAB/agent/agent.json"
```

`Device Agent not running` 表示已经停止，此时退出码 `3` 是预期结果。若仍显示进程号及 `running`，先确认对应的确实是本次练习，再执行 `"$BIN/device-agent" stop "$LAB/agent/agent.json"`，等进程退出后重新检查。确认两端均已退出后，在文件管理器中核对并删除本次生成的 `ers-lab.…` 整个目录，包括证书、私钥和凭据。下次练习重新生成即可。

## 卡在哪一步？

| 现象 | 先做什么 |
| --- | --- |
| `Cannot open credential_file` 或找不到证书 | 检查工作目录是否为同一次练习的 `agent/`，其中应有 `credential`、`device.crt` 和 `device.key`。不要扩大文件权限 |
| `Qt TLS or SQLite plugin unavailable` | 核对 Qt 运行库及 TLS、QSQLITE 插件是否齐全、版本匹配。自检通过后仍看不到窗口时，确认使用图形桌面，且没有全局设置 `QT_QPA_PLATFORM=offscreen` |
| `Cannot create AF_UNIX control socket` 或 `Cannot bind AF_UNIX control socket` | 正式 Agent 需要 Linux 本地控制套接字。受限环境中可能在开启 TLS 监听前就失败。换到获准使用本地套接字的 Linux 环境，不要关闭认证或改用测试程序部署 |
| `Local control socket in use` | 先用上面的 `status` 检查同一份配置是否已运行。不要重复启动 |
| 连接失败或只连上一个通道 | 确认 A 已显示双端口就绪，Host 与配置中的两个端口逐一对应。若端口已被占用，不要结束不明进程 |
| 证书错误或登录失败 | 核对系统时间、证书有效期、管理地址和 Token 来源。若练习证书已过期，停止旧实例后从第 2 步重新开始 |

这里的自检和回环练习只覆盖本机流程，不代表 Windows、目标板或真实网络已经验收。接下来可读 [Host 操作手册](user-guide.md)、[故障排查](troubleshooting.md)，或返回[文档导航](../README.md)。
