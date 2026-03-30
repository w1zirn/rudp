# Raw Socket TCP Handshake Demo

这个仓库演示如何只用 raw socket 手工复刻 TCP 三次握手，并在握手后继续承载后续数据。

包含两个子命令：

- `client`：手工发 `SYN`，接 `SYN-ACK`，再发最终 `ACK`。它既可以只做握手，也可以把本地 UDP 数据封装进伪装 TCP payload 发给远端。
- `server`：手工监听 `SYN` 并回 `SYN-ACK`。它既可以只完成握手，也可以把收到的伪装 TCP payload 转发到目标 UDP 服务，并把响应再回传给 client。

## 数据阶段行为

数据阶段是“伪装优先”的最小实现，不做 TCP 可靠性保证：

- 不关心丢包，不重传数据。
- 不实现滑动窗口或拥塞控制。
- `seq` 只按本端发送节奏单调递增。
- `ack` 只跟踪“当前观察到的对端实时值”，不追求严格正确。
- 每次收到带 payload 的数据包，都有 10% 概率额外回一个空的 `ACK` 帧，主要用于伪装流量形态。

这更接近 `udp2raw` 的思路，而不是实现一个真正可用的 TCP 栈。

## Relay 模式

开启 relay 模式后，整体路径如下：

```text
local app <-> UDP <-> client(raw TCP disguise) <-> server(raw TCP disguise) <-> UDP <-> target app
```

参数约定：

- `client` 传 `--udp-listen-port` 后进入 relay 模式，并在本地 `--udp-listen-ip/--udp-listen-port` 监听 UDP。
- `server` 同时传 `--udp-target-ip` 和 `--udp-target-port` 后进入 relay 模式，并把数据转发到这个固定的 UDP 目标。
- 如果不传这些参数，行为仍然和之前一样，只做握手演示。

当前实现的限制：

- `client` 会把服务端回来的 UDP 数据发给“最近一个给它发过 UDP 包的本地 peer”。
- 更适合单个本地 UDP 客户端场景。
- `server` 在 relay 模式下会为每个已建立的 raw 连接创建一个独立 UDP socket，再把目标 UDP 的响应回送给对应 client。
- `accept_count` 仍然主要用于“纯握手模式”的退出条件；relay 模式下 server 会持续运行。

## 前提

- 仅支持 IPv4。
- 需要 root 权限，或者 Linux 上具备 `CAP_NET_RAW`。
- 因为连接不在内核 TCP 栈里，内核会对“不认识”的报文发 `RST`。实验前需要手工屏蔽对应端口上的 `RST`。

Linux 常见做法：

```bash
sudo ./scripts/linux-rst-filter.sh enable --client-port 40000 --server-port 9000
```

- `--client-port 40000` 适合 raw client 用 `40000` 做源端口时。
- `--server-port 9000` 适合 raw server 监听 `9000` 时。
- 如果你只想保留其中一条规则，可以把另一端口传成 `0`，例如 `--server-port 0`。
- 实验结束后执行：

```bash
sudo ./scripts/linux-rst-filter.sh restore --client-port 40000 --server-port 9000
```

手工命令参考：

```bash
sudo iptables -I OUTPUT -p tcp --tcp-flags RST RST --sport 40000 -j DROP
sudo iptables -I OUTPUT -p tcp --tcp-flags RST RST --sport 9000 -j DROP
```

## macOS 回环 `lo0` 测试

macOS 上不用 `iptables`，而是用 `pfctl` / `pf`。但回环测试有个额外限制：

- 如果 `pf.conf` 里存在 `set skip on lo0`，那么 `lo0` 上的包会直接跳过 PF 处理。
- 这意味着你单独往 anchor 里追加规则也没用，必须先让当前加载的规则集不再 `skip` 回环接口。

下面给一套临时实验方案，适合本机 `127.0.0.1` 回环测试。

推荐直接用脚本：

```bash
sudo ./scripts/macos-pf.sh enable-loopback --client-port 40000 --server-port 9000
```

- 如果你只测试“普通 TCP 服务端 + raw client”，可以用 `--server-port 0`。
- 如果你只测试“raw server + raw client”，保留默认值即可。
- 当前生效规则可用 `./scripts/macos-pf.sh show` 查看。

下面是脚本背后的手工方案，便于你自己改规则。

### 1. 生成一份临时 `pf.conf`

下面示例假设：

- raw client 用源端口 `40000`
- raw server 监听端口 `9000`

先复制系统规则，并删除 `set skip on lo0`：

```bash
grep -v '^set skip on lo0$' /etc/pf.conf | sudo tee /tmp/rudp.pf.conf >/dev/null
```

然后把实验规则追加进去：

```bash
cat <<'EOF' | sudo tee -a /tmp/rudp.pf.conf >/dev/null

# Drop kernel-generated TCP RST for the raw client on loopback.
block drop out quick on lo0 inet proto tcp from 127.0.0.1 port 40000 to any flags R/R

# Drop kernel-generated TCP RST for the raw server on loopback.
block drop out quick on lo0 inet proto tcp from 127.0.0.1 port 9000 to any flags R/R
EOF
```

说明：

- 如果你只测试“普通 TCP 服务端 + raw client”，保留 `40000` 那条即可。
- 如果你测试“raw server + raw client”，两条都保留。
- `flags R/R` 的含义是“只要 TCP 的 `RST` 位被置上就匹配”，因此能挡住内核自动回的 `RST`。

### 2. 加载临时规则

```bash
sudo pfctl -f /tmp/rudp.pf.conf
sudo pfctl -E
```

### 3. 运行回环实验

普通 TCP 服务端 + raw client：

```bash
python3 -m http.server 8080
sudo cargo run -- client \
  --remote-ip 127.0.0.1 \
  --remote-port 8080 \
  --source-port 40000
```

raw server + raw client：

```bash
sudo cargo run -- server \
  --listen-ip 127.0.0.1 \
  --listen-port 9000
```

```bash
sudo cargo run -- client \
  --remote-ip 127.0.0.1 \
  --remote-port 9000 \
  --source-port 40000
```

### 4. 恢复系统 PF 规则

推荐直接用脚本恢复：

```bash
sudo ./scripts/macos-pf.sh restore
```

手工恢复方式：

```bash
sudo pfctl -f /etc/pf.conf
```

如果你确认实验前 PF 本来就是关闭状态，再执行：

```bash
sudo pfctl -d
```

## macOS 非回环测试

如果你不走 `127.0.0.1`，而是走本机真实网卡 IP，比如 `en0` 上的 `192.168.1.10`，流程会简单很多：

- 不需要处理 `set skip on lo0`。
- 只需要拦掉对应端口上由内核发出的 `RST`。
- 最稳妥的做法是让 client 和 server 分别运行在两台机器上；如果都在同一台机器上，也尽量通过真实 IP 而不是 `127.0.0.1` 来测。

### 1. 确认本机对目标走哪块网卡

例如目标地址是 `192.168.1.20`：

```bash
route -n get 192.168.1.20
```

通常你会在输出里看到类似：

```text
interface: en0
```

再确认这块网卡的 IPv4 地址：

```bash
ipconfig getifaddr en0
```

### 2. 生成临时 PF 规则

下面仍然假设：

- raw client 用源端口 `40000`
- raw server 监听端口 `9000`
- 出口网卡是 `en0`

推荐直接用脚本：

```bash
sudo ./scripts/macos-pf.sh enable-iface --iface en0 --client-port 40000 --server-port 9000
```

- 如果你只测试“普通 TCP 服务端 + raw client”，可以用 `--server-port 0`。
- 如果你只测试“raw server + raw client”，保留默认值即可。
- 当前生效规则可用 `./scripts/macos-pf.sh show` 查看。

下面是脚本背后的手工方案。

先复制系统规则：

```bash
sudo cp /etc/pf.conf /tmp/rudp.pf.conf
```

再追加实验规则：

```bash
cat <<'EOF' | sudo tee -a /tmp/rudp.pf.conf >/dev/null

# Drop kernel-generated TCP RST for the raw client.
block drop out quick on en0 inet proto tcp from any port 40000 to any flags R/R

# Drop kernel-generated TCP RST for the raw server.
block drop out quick on en0 inet proto tcp from any port 9000 to any flags R/R
EOF
```

说明：

- 如果你只测试“普通 TCP 服务端 + raw client”，保留 `40000` 那条即可。
- 如果你测试“raw server + raw client”，两条都保留。
- 如果出接口不是 `en0`，把规则中的 `en0` 改成实际网卡名。

### 3. 加载规则

```bash
sudo pfctl -f /tmp/rudp.pf.conf
sudo pfctl -E
```

### 4. 运行普通 TCP 服务端 + raw client

假设远端另一台机器 `192.168.1.20` 上跑着普通 TCP 服务端 `8080`：

```bash
sudo cargo run -- client \
  --remote-ip 192.168.1.20 \
  --remote-port 8080 \
  --source-ip 192.168.1.10 \
  --source-port 40000
```

这里的 `--source-ip` 最好明确传本机真实 IPv4 地址，避免多网卡时选错出口地址。

### 5. 运行 raw server + raw client

如果 raw server 就跑在本机真实 IP `192.168.1.10` 上：

```bash
sudo cargo run -- server \
  --listen-ip 192.168.1.10 \
  --listen-port 9000
```

另一侧 raw client 用对应地址去连：

```bash
sudo cargo run -- client \
  --remote-ip 192.168.1.10 \
  --remote-port 9000 \
  --source-ip 192.168.1.20 \
  --source-port 40000
```

如果 client 和 server 都在同一台机器上做“真实 IP 自连”实验，把 `remote-ip` 和 `source-ip` 都换成本机实际地址即可，但这种路径的行为会更依赖系统路由和接口选择，优先级低于双机测试。

## Relay 示例

假设：

- raw server 监听 `192.168.1.10:9000`
- 目标 UDP 服务在 `127.0.0.1:5353`
- client 本地给应用暴露一个 UDP 入口 `127.0.0.1:6000`

先启动 server：

```bash
sudo cargo run -- server \
  --listen-ip 192.168.1.10 \
  --listen-port 9000 \
  --udp-target-ip 127.0.0.1 \
  --udp-target-port 5353
```

再启动 client：

```bash
sudo cargo run -- client \
  --remote-ip 192.168.1.10 \
  --remote-port 9000 \
  --source-ip 192.168.1.20 \
  --source-port 40000 \
  --udp-listen-ip 127.0.0.1 \
  --udp-listen-port 6000
```

之后本地应用把 UDP 数据发到 `127.0.0.1:6000` 即可，client 会把这些 payload 伪装进 raw TCP 数据段发给 server，server 再把数据转给 `127.0.0.1:5353`，返回路径同理。

### 6. 可选抓包验证

如果你想确认是不是内核 `RST` 干扰了握手，可以在对应网卡上抓包：

```bash
sudo tcpdump -ni en0 'tcp[tcpflags] & tcp-rst != 0 and (port 40000 or port 9000)'
```

如果 PF 规则生效，实验时这类 `RST` 不应该继续出现在抓包结果里。

### 7. 恢复系统 PF 规则

推荐直接用脚本恢复：

```bash
sudo ./scripts/macos-pf.sh restore
```

手工恢复方式：

```bash
sudo pfctl -f /etc/pf.conf
```

如果你确认实验前 PF 本来就是关闭状态，再执行：

```bash
sudo pfctl -d
```

## 构建

```bash
cargo build
```

## 运行普通 TCP 服务端 + raw client

先起一个正常 TCP 服务端，例如：

```bash
python3 -m http.server 8080
```

再起 raw client：

```bash
sudo cargo run -- client \
  --remote-ip 127.0.0.1 \
  --remote-port 8080 \
  --source-port 40000
```

如果本机到目标地址的出接口唯一，`source_ip` 可以省略，程序会自动探测。

## 运行 raw server + raw client

先起 raw server：

```bash
sudo cargo run -- server \
  --listen-ip 0.0.0.0 \
  --listen-port 9000
```

再起 raw client：

```bash
sudo cargo run -- client \
  --remote-ip 127.0.0.1 \
  --remote-port 9000 \
  --source-port 40000
```

## 说明

- 当前实现只聚焦三次握手，不继续实现完整数据传输和挥手状态机。
- `client --send-rst` 可在握手成功后主动发一个实验性的 `RST` 做清理。
- `server --accept-count 0` 会持续运行，不在首次握手成功后退出。
