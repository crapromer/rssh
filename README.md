# rssh

反向 SSH 隧道。服务端部署在公网主机，客户端从内网主动连出；外网通过公网端口访问内网主机上的 `sshd`，无需在路由器上做端口映射。

工具只做 TCP 字节转发，不解析、不替代 SSH。登录认证仍由内网主机上的 `sshd` 完成。

![C++17](https://img.shields.io/badge/C%2B%2B-17-00599C?logo=cplusplus)
![CMake](https://img.shields.io/badge/CMake-3.10%2B-064F8C?logo=cmake)
![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20Windows-lightgrey)
![Dependencies](https://img.shields.io/badge/dependencies-none-success)
![License](https://img.shields.io/badge/license-MIT-blue)

## 特性

- **零第三方依赖**：仅使用操作系统自带的套接字与系统服务接口，无 Boost / OpenSSL / libuv
- **多机多端口**：每台内网机器占用一个公网端口，用法接近 frp 的 TCP 隧道
- **控制通道加密**：HMAC-SHA256 握手后，控制消息使用 ChaCha20-Poly1305
- **防重放 / 防劫持**：时间窗与一次性 nonce；数据连接绑定 session 与 `conn_id`
- **访问控制**：每客户端独立 token、独立公网端口；可选 CIDR 白名单与并发上限
- **系统服务**：Linux systemd、Windows Service（`rssh-server` / `rssh-client`）

## 工作原理

```
ssh user@VPS -p 2222  ──►  公网服务端 :2222  ──控制通道──►  内网客户端  ──►  127.0.0.1:22
ssh user@VPS -p 2223  ──►  公网服务端 :2223  ──控制通道──►  另一台 NAS ──►  127.0.0.1:22
```

1. 客户端主动连接服务端控制端口（默认 `7443/tcp`）。
2. HMAC 握手成功后，服务端在配置的公网端口上监听。
3. 每个进入的 SSH 会话再建立一条数据连接；控制通道此后使用 AEAD 加密。
4. 客户端只需出站访问公网主机，不必开放入站端口。

## 安全模型

| 机制 | 说明 |
| --- | --- |
| 独立 token | 每台客户端一条；握手为 HMAC-SHA256 |
| 时间窗 + nonce | 约 ±90 秒；一次性 nonce，防止重放 |
| 双向 MAC | 服务端回复同样带 MAC，客户端可识别假服务器 / 中间人 |
| 控制面加密 | 握手后控制消息全加密，防止伪造“打开隧道”指令 |
| 数据连接绑定 | 使用 session + `conn_id` 的 HMAC，不能随意劫持 |
| 端口隔离 | 每个 client 只能占用配置中的那个公网端口 |
| CIDR 白名单 | 可选 `allowed_cidrs`，限制谁能连接公网隧道端口 |
| 并发上限 | `max_conns` 限制单隧道同时连接数 |

请继续用内网主机自己的 SSH 密钥登录，**不要把 token 当作 SSH 密码**。SSH 流量本身已加密；本工具负责把端口反向打到内网。

## 依赖

- C++17 编译器（g++ / clang++ / MSVC）
- CMake 3.10 或更高

无 Boost、OpenSSL、libuv 等外部库。

## 编译

### Linux

```bash
sudo apt install -y g++ cmake make
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
sudo cp build/rssh /usr/local/bin/rssh
```

### Windows

已安装 Visual Studio 或 Build Tools 时：

```bat
build.bat
```

或手动：

```bat
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
```

### 自检

```bash
rssh selftest
```

应输出 `ok`。该命令校验内置 SHA-256 / HMAC / AEAD 实现。

## 快速开始

### 1. 公网服务器

安全组 / 防火墙放行：

- `7443/tcp`（控制面）
- 每台机器对应的隧道端口，例如 `2222-2223/tcp`

生成 token 与配置：

```bash
sudo mkdir -p /etc/rssh
sudo rssh init-server --out /etc/rssh --public-host 你的公网IP --id home-pc --remote-port 2222 --local 127.0.0.1:22
```

前台试跑：

```bash
sudo rssh server --config /etc/rssh/server.conf
```

安装为 systemd 服务：

```bash
sudo rssh service install --role server --config /etc/rssh/server.conf
sudo rssh service status --role server --config /etc/rssh/server.conf
```

增加第二台机器时，编辑 `server.conf`，分配不同端口：

```
client=home-pc  已生成的token  2222
client=nas      另一段token    2223
# 可选：只允许指定出口 IP 访问该隧道口
# client=nas  另一段token  2223  203.0.113.10/32
```

将对应的 `client.conf` 拷到内网主机。`min_port` / `max_port` 限制可绑定范围，默认 `2200-2299`。

也可在全局限制所有隧道口的来源：

```
allowed_cidrs=203.0.113.0/24
```

### 2. 内网客户端

把服务器上的 `client.conf` 拷到本机（Windows 可用 `C:\rssh\client.conf`），并确认：

- `server` 为 `公网IP:7443`
- `token` 与服务端该 `id` 一行一致
- `local` 指向本机 sshd，一般为 `127.0.0.1:22`

**Windows：**

```powershell
rssh.exe client --config C:\rssh\client.conf
rssh.exe service install --role client --config C:\rssh\client.conf
```

也可不写配置文件：

```powershell
rssh.exe client --server 1.2.3.4:7443 --id home-pc --token 你的token --remote-port 2222 --local 127.0.0.1:22
```

**Linux：**

```bash
sudo rssh service install --role client --config /etc/rssh/client.conf
```

客户端防火墙只需允许出站。若要暴露同一内网中的另一台主机，把 `local` 改成例如 `192.168.1.10:22`。

Windows 服务名：`rssh-client` / `rssh-server`（安装需要管理员权限）。

### 3. 连接

客户端日志出现 `online` 后：

```bash
ssh 内网用户名@公网IP -p 2222
```

第二台 NAS：

```bash
ssh user@公网IP -p 2223
```

## 配置

### `server.conf`

| 键 | 默认值 | 说明 |
| --- | --- | --- |
| `listen` | `0.0.0.0:7443` | 控制面监听地址 |
| `min_port` | `2200` | 允许绑定的最小公网端口 |
| `max_port` | `2299` | 允许绑定的最大公网端口 |
| `max_conns` | `32` | 单隧道并发连接上限 |
| `allowed_cidrs` | （空） | 全局隧道口来源白名单 |
| `client` | （必填） | `id token remote_port [cidr...]` |

示例：

```
listen=0.0.0.0:7443
min_port=2200
max_port=2299
max_conns=32
# allowed_cidrs=0.0.0.0/0
client=home-pc TOKENHEX 2222
```

### `client.conf`

| 键 | 默认值 | 说明 |
| --- | --- | --- |
| `server` | （必填） | 服务端控制面 `IP:端口` |
| `id` | `home` | 客户端标识，须与服务端 `client=` 行一致 |
| `token` | （必填） | 与服务端对应行相同的十六进制 token |
| `remote_port` | `2222` | 公网隧道端口 |
| `local` | `127.0.0.1:22` | 内网转发目标 |
| `reconnect_ms` | `1000` | 断线重连间隔（毫秒） |

示例：

```
server=1.2.3.4:7443
id=home-pc
token=TOKENHEX
remote_port=2222
local=127.0.0.1:22
reconnect_ms=1000
```

`server.conf` 与 `client.conf` 中的 token 等同口令。文件权限应保持 `0600`，不要提交到 Git。本仓库的 `.gitignore` 已忽略这两个文件名。

## 命令

| 命令 | 作用 |
| --- | --- |
| `rssh init-server` | 生成 token、`server.conf`、`client.conf` |
| `rssh token` | 生成新 token |
| `rssh selftest` | 自检 SHA-256 / HMAC / AEAD |
| `rssh server --config FILE` | 前台运行服务端 |
| `rssh client --config FILE` | 前台运行客户端（断线自动重连） |
| `rssh service install\|uninstall\|start\|stop\|restart\|status` | 系统服务 |

`init-server` 常用参数：

```
--out DIR              输出目录（默认 deploy）
--public-host HOST     公网 IP 或域名（必填）
--listen HOST:PORT     控制面监听（默认 0.0.0.0:7443）
--id NAME              客户端标识（默认 home）
--remote-port N        公网隧道端口（默认 2222）
--local HOST:PORT      内网目标（默认 127.0.0.1:22）
```

`service` 需要 `--role server|client` 与 `--config FILE`。

## 注意事项

- 这不是 VPN：只转发你配置的那个本地端口。
- 云厂商安全组、本机 sshd 的密钥登录、fail2ban 仍需自行配置。
- 客户端与服务端时钟相差不要超过约 90 秒，否则握手会失败。
- 服务端不执行远程命令，只转发 TCP。

## 许可证

[MIT](LICENSE)
