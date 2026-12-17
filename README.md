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
ssh user@VPS -p 2222  ──►  公网服务端 :2222  ──控制通道──►  内网主机 A  ──►  127.0.0.1:22
ssh user@VPS -p 2223  ──►  公网服务端 :2223  ──控制通道──►  内网主机 B  ──►  127.0.0.1:22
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
sudo cmake --install build
```

装好后可以直接执行 `rssh`。`rssh selftest` 输出 `ok` 时，内置 SHA-256 / HMAC / AEAD 校验通过。

### Windows

已安装 Visual Studio 或 Build Tools 时：

```bat
build.bat
```

或手动：

```bat
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
cmake --install build
```

## 快速开始

一台机器只做一边。`init` 记下角色。已经 init 过再执行会失败。

公网端口只能用 `2200`–`2299`。控制端口固定 `7443`。私网连上后，流量转到本机 `127.0.0.1:22`。

`add`、`list`、`remove`、`token`、`config` 都作用在本机正在运行的进程上，马上生效，成功后再写入配置文件。服务没在跑时，这些命令失败，文件保持原样。

### 1. 公网机器

安全组 / 防火墙放行 `7443/tcp`，以及每台机器的公网端口，例如 `2222/tcp`。

```bash
sudo rssh init server
sudo rssh service install
sudo rssh service start
sudo rssh add --id host-a --public-port 2222
```

`add` 会生成 token 并打印。再加一台就换一个 id 和公网端口。

```bash
sudo rssh list
sudo rssh token host-a
sudo rssh remove host-a
sudo rssh service stop
sudo rssh service restart
sudo rssh service status
```

`list` 每行是：id、公网端口、`online` 或 `offline`。`remove` 会立刻关掉该公网端口并断开这台机器。要换端口或换 token，先 `remove` 再 `add`。

### 2. 私网机器

```bash
sudo rssh init client
sudo rssh service install
sudo rssh service start
sudo rssh config --server 1.2.3.4:7443 --id host-a --token <add 打印的 token> --public-port 2222
```

四个参数都要带。公网端口必须和公网那次 `add` 的一致，token 必须是那次生成的。进程会立刻按这一套去连接。

### 3. 连接

私网日志出现 `online` 后：

```bash
ssh 内网用户名@1.2.3.4 -p 2222
```

## 配置

配置文件由进程在命令成功后写入。Linux 在 `/etc/rssh/`，Windows 在 `C:\rssh\`。下次 `start` 或 `restart` 按文件恢复。

公网是 `server.conf`，私网是 `client.conf`。同目录的 `role` 记录本机是 `server` 还是 `client`。

### `server.conf`

| 键 | 默认值 | 说明 |
| --- | --- | --- |
| `listen` | `0.0.0.0:7443` | 控制面监听地址 |
| `min_port` | `2200` | 允许使用的最小公网端口 |
| `max_port` | `2299` | 允许使用的最大公网端口 |
| `max_conns` | `32` | 单隧道并发连接上限 |
| `allowed_cidrs` | （空） | 全局隧道口来源白名单 |
| `client` | | `id token public_port [cidr...]` |

可以没有 `client` 行。服务先启动，`add` 之后才会写入机器。

### `client.conf`

| 键 | 默认值 | 说明 |
| --- | --- | --- |
| `server` | | 公网控制面 `IP:端口` |
| `id` | | 与公网 `add` 的 id 一致 |
| `token` | | 与公网这台机器的 token 一致 |
| `remote_port` | | 公网端口 |
| `local` | `127.0.0.1:22` | 转发目标 |
| `reconnect_ms` | `1000` | 断线重连间隔（毫秒） |

`init client` 之后、`config` 之前，文件里还没有 `server` 和 `token`。这时进程在等待。

## 命令

| 命令 | 哪里用 | 作用 |
| --- | --- | --- |
| `rssh init server` | 公网 | 记下角色，写下还没有机器的初始配置 |
| `rssh init client` | 私网 | 记下角色，写下还没有连接参数的初始配置 |
| `rssh service install` | 两边 | 只注册服务，不启动。还没 init 会失败 |
| `rssh service start` | 两边 | 拉起进程，并按配置文件恢复 |
| `rssh service stop` | 两边 | 停掉进程 |
| `rssh service restart` | 两边 | 停掉再拉起。正在用的 ssh 会断，私网会自己重连 |
| `rssh service status` | 两边 | 看服务在不在跑 |
| `rssh add --id NAME --public-port PORT` | 公网 | 生成 token，立刻认可这台机器。私网连上后才监听该公网端口 |
| `rssh list` | 公网 | 查询 id、公网端口、是否在线 |
| `rssh remove NAME` | 公网 | 立刻去掉这台机器，关掉端口并断开连接 |
| `rssh token NAME` | 公网 | 查询这个 id 的 token |
| `rssh config --server 地址:端口 --id NAME --token TOKEN --public-port PORT` | 私网 | 立刻断开并用这一套重新连接 |

服务名是 `rssh`。Linux 为 systemd 单元 `rssh.service`，Windows 为服务 `rssh`。安装和启停需要管理员权限。

## 注意事项

- 只把流量转到私网本机的 `127.0.0.1:22`。
- 云厂商安全组、本机 sshd 的密钥登录、fail2ban 仍需自行配置。
- 客户端与服务端时钟相差不要超过约 90 秒，否则握手会失败。
- 服务端不执行远程命令，只转发 TCP。

## 许可证

[MIT](LICENSE)
