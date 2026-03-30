# RUDP — Raw Socket TCP Disguise + UDP Relay

用 raw socket 手工复刻 TCP 三次握手，在握手建立后把 UDP 数据伪装成 TCP payload 双向中继，并可选启用 ChaCha20-Poly1305 端到端加密。

## 架构

```text
local app <-> UDP <-> client (raw TCP) <-> server (raw TCP) <-> UDP <-> target app
```

1. client 和 server 用 raw socket 完成标准 TCP 三次握手（SYN → SYN-ACK → ACK）。
2. 握手后进入 relay 模式，将 UDP payload 封装进带 `PSH|ACK` 标志的 TCP 数据段传输。
3. 双方按一定概率额外发送空 ACK 帧（默认 10%），模拟正常 TCP 流量形态。

数据阶段是"伪装优先"的最小实现，**不做 TCP 可靠性保证**：不重传、不滑动窗口、不拥塞控制。更接近 `udp2raw` 的思路。

## 加密

通过 `--psk` 参数启用 ChaCha20-Poly1305 (AEAD) 端到端加密。客户端和服务端必须使用相同的 PSK。

- **Key**: `SHA256("key:" + PSK)`，32 字节
- **Nonce**: `SHA256("nonce:" + PSK)[0..8] || tcp_seq.to_be_bytes()`，12 字节
- **Payload 格式** (protobuf):

```protobuf
message Packet {
    uint32 seq = 1;     // TCP sequence number，用于交叉验证
    bytes data = 2;     // 实际数据
    bytes padding = 3;  // 1-10 字节随机填充，改变包长特征
}
```

安全特性：

- AEAD 认证：任何篡改都会导致解密失败，直接丢包
- 防重放：跟踪 `last_seen_seq`，拒绝 `seq <= last_seen_seq`（使用 wrapping 算术处理 u32 溢出）
- Seq 交叉验证：解密后校验 protobuf 内 seq 与 TCP 头 seq 一致

不传 `--psk` 时完全向后兼容，无加密开销。

## 前提

- 仅支持 IPv4
- 需要 root 权限（或 Linux `CAP_NET_RAW`）
- 必须屏蔽内核对 raw socket 端口自动发出的 TCP RST

### Linux — iptables

```bash
# 启用 RST 过滤
sudo ./scripts/linux-rst-filter.sh enable --client-port 40000 --server-port 9000

# 查看规则
sudo ./scripts/linux-rst-filter.sh show

# 恢复
sudo ./scripts/linux-rst-filter.sh restore --client-port 40000 --server-port 9000
```

手工命令：

```bash
sudo iptables -I OUTPUT -p tcp --tcp-flags RST RST --sport 40000 -j DROP
sudo iptables -I OUTPUT -p tcp --tcp-flags RST RST --sport 9000  -j DROP
```

### macOS — pfctl

回环测试（`lo0`）：

```bash
sudo ./scripts/macos-pf.sh enable-loopback --client-port 40000 --server-port 9000
```

> 注意：如果 `/etc/pf.conf` 包含 `set skip on lo0`，脚本会自动去除该指令以确保 PF 能拦截回环包。

非回环测试（真实网卡）：

```bash
sudo ./scripts/macos-pf.sh enable-iface --iface en0 --client-port 40000 --server-port 9000
```

恢复：

```bash
sudo ./scripts/macos-pf.sh restore
```

## 构建

```bash
cargo build
cargo build --release
```

需要 Rust 工具链（edition 2024）。protobuf 编译由 `prost-build` 在构建时自动完成，无需额外安装 `protoc`。

## 单元测试

```bash
cargo test
```

覆盖项：

- 加解密 roundtrip
- 错误密钥拒绝
- 重放攻击拒绝
- seq 溢出 wrapping 处理
- 密文篡改检测
- TCP seq 推进逻辑
- peer ack 计算

## 集成测试

### 测试 1：普通 TCP 服务端 + raw client（仅握手）

```bash
# 终端 1
python3 -m http.server 8080

# 终端 2
sudo cargo run -- client \
  --remote-ip 127.0.0.1 \
  --remote-port 8080 \
  --source-port 40000
```

预期输出：`[client] handshake established, sent final ACK ...`

### 测试 2：raw server + raw client（仅握手）

```bash
# 终端 1
sudo cargo run -- server \
  --listen-ip 127.0.0.1 \
  --listen-port 9000

# 终端 2
sudo cargo run -- client \
  --remote-ip 127.0.0.1 \
  --remote-port 9000 \
  --source-port 40000
```

### 测试 3：UDP Relay + 加密（双向流量）

需要 5 个终端。使用 socat 在两端各建立一个交互式 UDP 端点，验证双向数据传输。

```bash
# 终端 1：远端 UDP 服务（socat 交互模式，可收发）
socat UDP-LISTEN:5353,fork STDIO

# 终端 2：server relay
sudo cargo run -- server \
  --listen-ip 127.0.0.1 \
  --listen-port 9000 \
  --udp-target-ip 127.0.0.1 \
  --udp-target-port 5353 \
  --accept-count 0 \
  --psk "my-secret"

# 终端 3：client relay
sudo cargo run -- client \
  --remote-ip 127.0.0.1 \
  --remote-port 9000 \
  --source-port 40000 \
  --udp-listen-ip 127.0.0.1 \
  --udp-listen-port 6000 \
  --psk "my-secret"

# 终端 4：本地 UDP 客户端（socat 交互模式，可收发）
socat STDIO UDP:127.0.0.1:6000
```

验证步骤：

1. 在终端 4 输入文字并回车 → 终端 1 应显示相同内容（正向：local → client → server → remote）
2. 在终端 1 输入文字并回车 → 终端 4 应显示相同内容（反向：remote → server → client → local）

数据流向：

```text
正向: socat:STDIO → UDP:6000 → client(加密+TCP伪装) → server(解密+转发) → UDP:5353 → socat:STDIO
反向: socat:STDIO → UDP:5353 → server(加密+TCP伪装) → client(解密+转发) → UDP:6000 → socat:STDIO
```

### 抓包验证

确认 RST 已被拦截：

```bash
sudo tcpdump -ni lo0 'tcp[tcpflags] & tcp-rst != 0 and (port 40000 or port 9000)'
```

规则生效时不应看到任何 RST 包。

## CLI 参数

### Client

| 参数 | 默认值 | 说明 |
|------|--------|------|
| `--remote-ip` | (必填) | 服务端 IP |
| `--remote-port` | (必填) | 服务端端口 |
| `--source-port` | (必填) | 本地源端口 |
| `--source-ip` | 自动探测 | 本地源 IP |
| `--udp-listen-port` | — | 设置后启用 relay 模式 |
| `--udp-listen-ip` | 127.0.0.1 | 本地 UDP 监听地址 |
| `--psk` | — | 预共享密钥，启用加密 |
| `--timeout-ms` | 1500 | 握手超时 |
| `--syn-retries` | 3 | SYN 重试次数 |
| `--window-size` | 64240 | TCP 窗口大小 |
| `--disguise-ack-percent` | 10 | 伪装 ACK 概率 (0-100) |
| `--linger-ms` | 0 | 握手后等待时间 |
| `--send-rst` | false | 握手后发送 RST 清理 |

### Server

| 参数 | 默认值 | 说明 |
|------|--------|------|
| `--listen-port` | (必填) | 监听端口 |
| `--listen-ip` | 0.0.0.0 | 监听地址 |
| `--udp-target-ip` | — | 目标 UDP IP（与 port 同时设置启用 relay） |
| `--udp-target-port` | — | 目标 UDP 端口 |
| `--psk` | — | 预共享密钥，启用加密 |
| `--poll-timeout-ms` | 250 | 轮询超时 |
| `--synack-interval-ms` | 1000 | SYN-ACK 重传间隔 |
| `--synack-retries` | 5 | SYN-ACK 重试次数 |
| `--window-size` | 64240 | TCP 窗口大小 |
| `--accept-count` | 1 | 握手成功次数后退出（0=不退出） |
| `--disguise-ack-percent` | 10 | 伪装 ACK 概率 (0-100) |

## 已知限制

- client 将服务端返回的 UDP 数据发给"最近一个给它发过 UDP 包的本地 peer"，适合单客户端场景
- server 为每个已建立连接创建独立 UDP socket，支持多客户端
- 无超时清理机制（仅在收到 RST 时清除连接状态）
- `accept_count` 主要用于纯握手模式的退出条件；relay 模式下 server 持续运行
