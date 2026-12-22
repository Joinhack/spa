# SPA — 基于 eBPF/XDP 的单包授权

一个用 Rust + [Aya](https://github.com/aya-rs/aya) 实现的 **单包授权（Single Packet Authorization, SPA）** 工具。

它把受保护的 TCP 端口（默认是 SSH 的 `22`）对网络隐藏：客户端必须先向一个 UDP 端口发送一个经过 HMAC-SHA256 认证的"敲门"包，服务端验证通过后，才在短时间内放行该来源 IP 到受保护端口的新连接。所有拦截都发生在内核的 XDP 层——未授权报文在进入内核协议栈之前就被丢弃，端口对扫描者不可见。

## 特性

- **XDP 层端口隐藏**：未授权的 TCP SYN 在网卡收包路径上直接 `XDP_DROP`，不影响已建立的连接（只拦截不带 ACK 的裸 SYN）。
- **两级认证**：
  - L1：XDP 中用廉价带密钥哈希快速过滤，防止洪泛流量涌入用户态。
  - L2：用户态做 HMAC-SHA256（常量时间比较）、时间戳窗口、nonce 防重放。
- **防重放**：16 字节随机 nonce + 时间戳窗口（默认 ±30 秒）；缓存写满时 fail-closed。
- **防锁死**：`--safety-ip` 可配置管理员 IP 的永久放行；默认运行在 observe 模式，只有加 `--enforce` 才真正丢包；退出时先关闭 enforcement 再卸载 XDP（fail-open）。
- **eBPF 程序编译后内嵌进用户态二进制**，运行时无需分发独立的 `.o` 文件。

## 目录结构

```
.
├── Cargo.toml            # workspace 定义与依赖版本
├── spa/                  # 服务端 CLI + 守护进程（serve / knock / keygen），仅 Linux
│   ├── src/main.rs
│   └── build.rs          # 通过 aya-build 编译并内嵌 spa-ebpf
├── spa-client/           # 独立客户端 crate（spa-knock），纯用户态、跨平台
│   ├── src/lib.rs        # 组包 / 密钥加载 / 发送，供 spa-client 与 spa 复用
│   └── src/main.rs       # spa-knock 二进制入口
├── spa-common/           # no_std 共享协议定义：报文布局、常量、L1 tag、事件结构
│   └── src/lib.rs
├── spa-ebpf/             # XDP 程序（no_std / no_main）
│   ├── src/main.rs
│   └── build.rs
├── Dockerfile            # 多阶段构建：nightly + bpf-linker，产出精简运行镜像
└── docker-compose.yml    # 以 host 网络 / privileged 方式运行守护进程
```

## 工作原理

1. 服务端 `spa serve` 将 XDP 程序挂载到指定网卡，并把端口、enforce 开关、L1 密钥写入 `SPA_CONFIG` map。
2. 客户端 `spa knock` 构造一个 80 字节的 UDP 报文（内含时间戳、随机 nonce、目标 IP、有效期、L1 tag、HMAC-SHA256），发往 SPA 端口。
3. XDP 程序截获发往 SPA 端口的 UDP 包（无论合法与否都丢弃，绝不进入协议栈），校验 magic/version 和 L1 tag 后写入 ring buffer。
4. 用户态守护进程从 ring buffer 读取事件，做完整的 L2 校验：HMAC、时间戳、访问 IP 与 UDP 源地址一致性、nonce 防重放。
5. 验证通过后，把源 IP 和到期时间写入 `SPA_ALLOWED` map。超时前该 IP 发往受保护端口的 TCP SYN 被放行；到期后由清理任务删除。

### 报文格式（UDP payload，固定 80 字节）

| 偏移 | 长度 | 字段 | 说明 |
|---|---|---|---|
| `0..4` | 4 | magic | `SPX1` |
| `4` | 1 | version | `1` |
| `5` | 1 | message type | `1` = knock |
| `6..14` | 8 | timestamp | u64，大端，Unix 秒 |
| `14..30` | 16 | nonce | 随机值，防重放 |
| `30..34` | 4 | access_ip | u32，大端；`0` 表示授权 UDP 源地址本身 |
| `34..36` | 2 | duration | u16，大端，请求的有效期（秒），会被服务端上限截断 |
| `36..40` | 4 | reserved | 必须为 0 |
| `40..48` | 8 | l1_tag | 小端，仅用于抗洪泛，不是认证机制 |
| `48..80` | 32 | hmac | HMAC-SHA256，覆盖 `0..48` 字节 |

### eBPF map

- `SPA_CONFIG`：`Array<u32>`，存放 SPA 端口、受保护端口、enforce 标志、L1 密钥高低 32 位。
- `SPA_ALLOWED`：`HashMap<u32, u64>`，键为网络序源 IP，值为单调时钟下的到期纳秒；`u64::MAX` 表示永久放行。
- `SPA_EVENTS`：`RingBuf`，256 KiB，XDP → 用户态事件通道。

## 构建

项目分为**服务端**（`spa`，依赖 XDP/eBPF，仅 Linux）和**独立客户端**（`spa-knock`，纯用户态，跨平台）。

### 客户端 `spa-knock`（macOS / Linux / Windows 均可）

客户端只做组包 + HMAC + UDP 发送，不依赖 `aya` 或 eBPF 工具链，可直接在本机构建：

```bash
cargo build --release --package spa-client
# 产物：target/release/spa-knock
```

### 服务端 `spa`（仅 Linux）

需要 **Linux** 环境（XDP 是 Linux 内核特性）、Rust nightly 工具链与 `bpf-linker`：

```bash
rustup toolchain install nightly --profile minimal --component rust-src
cargo install bpf-linker

cargo build --release --package spa
```

构建产物为 `target/release/spa`；`spa/build.rs` 会自动调用 nightly 编译 eBPF crate 并把结果嵌入二进制。

> 在 macOS 上无法构建服务端 `spa`（`aya` 依赖 Linux netlink 常量且 eBPF 需 `bpf-linker`），但客户端 `spa-knock` 可以原生构建并运行。服务端运行需要 Linux 主机且内核支持 XDP 与 BTF。

## 使用

### 1. 生成密钥

```bash
spa keygen > /etc/spa/spa.key     # 输出 64 个十六进制字符（32 字节）
chmod 600 /etc/spa/spa.key
```

服务端和客户端必须使用同一个密钥文件。文件权限不是 `600` 时程序会告警。

### 2. 启动服务端（守护进程）

先以 observe 模式验证 packet 能正常到达：

```bash
sudo spa serve \
  --iface eth0 \
  --spa-port 55555 \
  --protected-port 22 \
  --key-file /etc/spa/spa.key \
  --safety-ip <你的管理机公网 IP>
```

确认日志出现 `SPA grant issued` 后，加上 `--enforce` 使其真正丢弃未授权流量：

```bash
sudo spa serve ... --enforce
```

主要参数：

| 参数 | 默认值 | 说明 |
|---|---|---|
| `--iface` | `eth0` | 挂载 XDP 的网卡 |
| `--spa-port` | `55555` | 承载 SPA 报文的 UDP 端口 |
| `--protected-port` | `22` | 被隐藏的 TCP 端口 |
| `--key-file` | `/etc/spa/spa.key` | 密钥文件路径 |
| `--enforce` | 关闭 | 开启后才真正丢弃未授权流量 |
| `--safety-ip` | 无 | 永久放行的 IP，可重复指定，防锁死 |
| `--grant-ttl` | `30` | 授权最长有效期（秒） |
| `--max-skew` | `30` | 允许的时间戳偏差（秒） |
| `--replay-capacity` | `4096` | 最多记住的 nonce 数，满则拒绝新 SPA |
| `--xdp-mode` | `default` | `default` / `skb` / `driver` / `hardware` |

### 3. 客户端敲门

在客户端机器（含 macOS）上用独立的 `spa-knock`：

```bash
spa-knock \
  --server <服务端 IP> \
  --spa-port 55555 \
  --key-file /etc/spa/spa.key \
  --duration 30
```

Linux 服务端二进制上的 `spa knock` 子命令行为完全相同（两者共用同一份客户端逻辑）。

随后在有效期内连接受保护端口即可：

```bash
ssh <服务端 IP>
```

`--access-ip` 可指定要授权的 IP（须与 UDP 源地址一致，否则会被拒绝）；不指定则自动授权本机出口 IP。

## Docker 部署

`docker-compose.yml` 以 `privileged` + `network_mode: host` + `pid: host` 运行，因为 XDP 程序作用于**宿主内核**和宿主网卡。部署前请：

1. 用 `spa keygen` 在项目根目录生成 `spa.key` 并 `chmod 600`（已被 `.gitignore` 排除）。
2. 把 `command` 中的 `--iface=enp0s8` 改为实际网卡名。
3. 把 `--safety-ip=192.0.2.10` 改为你的管理机 IP，避免把自己锁在外面。

```bash
docker compose up -d --build
docker compose logs -f
```

镜像构建使用预编译的 `bpf-linker`，无需在镜像内安装 LLVM。

## 安全说明

- HMAC 密钥同时是 L1 tag 的密钥来源，泄露即丧失全部保护，请妥善保管并限制权限。
- 生产环境务必配置 `--safety-ip`，并在切换 `--enforce` 前先在 observe 模式下验证敲门流程正常。
- 时间同步很重要：客户端与服务端时钟偏差超过 `--max-skew` 会被拒绝。
- 该方案只隐藏配置的单个 TCP 端口的入站新连接，不替代主机防火墙；请按需配合 `iptables`/`nftables` 使用。
- 容器部署需要高权限，请理解其影响后再用于生产环境。

## 许可证

`MIT OR Apache-2.0`
