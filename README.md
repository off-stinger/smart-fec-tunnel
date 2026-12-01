# Smart FEC Tunnel

一个用 Rust 写的纯 UDP 加密抗丢包隧道，单二进制（musl 静态编译约 2.2 MB），主要跑在 OpenWrt 旁路由和 Linux VPS 之间，用来给 TUIC / WireGuard 这类 UDP 流量兜底。

写这个项目的初衷很简单：`udpspeeder` 这类老工具虽然轻，但只能填死参数（比如 `-f 20:10`），网络好的时候白白多发一堆包，晚高峰真堵了又会雪上加霜，而且多设备得起一堆进程；反过来把 sing-box、WARP、QUIC 套娃全揉在一起又太重。所以这里只做一件事——把纯 UDP 加密、自适应前向纠错（FEC）、限速整形和多设备管理做好，分流和代理依然交给 sing-box 自己管。

## 工作原理

简单来说，就是发包前把几个 UDP 包攒成一组，按当前链路丢包情况动态算几个 Reed-Solomon 冗余包，整包用 `XChaCha20-Poly1305` 加密后经过平滑限速发出去；对端收到后，就算中间丢了一两个包也能当场算回来，不用等重传，同时把实测丢包率和连续丢包情况每 2 秒回传给发送端，用来动态加减冗余。

```mermaid
flowchart LR
    subgraph Client["客户端 (OpenWrt)"]
        App["TUIC / sing-box"] -->|本地 UDP| Enc["分片 + RS-FEC 编码"]
        Enc -->|V3 加密| Pacer["时间槽 Pacer 平滑发送"]
        Ctrl["自适应控制器<br/>动态调节 0~4 冗余"] -.->|调整 parity| Enc
    end

    Pacer ==>|"公网 UDP (V3 密文)"| Dec

    subgraph Server["服务端 (Linux VPS)"]
        Dec["Keyring 鉴权 + 解密"] --> FecDec["RS 解码还原丢包"]
        FecDec -->|还原后的 UDP| Up["127.0.0.1:4443<br/>sing-box"]
        FecDec --> Stat["统计丢包率 / 最大连丢 / RTT"]
    end

    Stat -.->|"16B 链路报告 (免限速高优回传)"| Ctrl
```

几个实际跑起来比较关键的设计：

- **只占一个公网 UDP 端口**（默认 `UDP/443`），不碰 `TCP/443` 上原本的 Reality/VLESS/HTTPS；内部转发端口都只绑在 `127.0.0.1`。
- **加密不留明文头**：采用 V3 格式，把帧类型、会话号、序号、FEC 分组信息连同负载一起做 `XChaCha20-Poly1305` AEAD 加密，包外面只留 8 字节不透明的密钥定位前缀（4 字节哈希 + 4 字节随机）和 24 字节随机 Nonce。
- **自适应不是死查表**：两端用 16 字节报告互传丢包率、最大连续丢包长度（`max_burst`）和时间戳（顺带算 RTT）。零散随机丢包会很快加冗余；如果连续丢包很长或者总丢包持续超过 30%，说明链路已经拥塞或被 QoS 限速了，这时会主动停掉 FEC 旁路让路，等丢包降到 22% 以下再试探着恢复，不会在 0 和 4 之间来回抽风。
- **限速不卡收包**：发送和接收是拆开跑的，令牌桶只用极短的同步锁算一个发送时间点就放锁，不会出现一个会话限速把全服拖死的情况。
- **按运维习惯来**：支持 TOML 配置文件、`--check` 启动前检查、单服务端 `keyring` 带多台设备，改完密钥文件发个 `SIGHUP`（`systemctl reload`）就能生效，不断在线连接；需要看状态时可以开一个只监听本机的 `/metrics` JSON 接口。

## 快速上手

### 服务端（Linux）

先建一个密钥文件 `/etc/smart-fec/server.keys`（每行 `设备ID 密钥`，权限必须是 `0600`）：

```text
1 replace-with-at-least-32-char-random-secret
```

参考 [configs/server.example.toml](configs/server.example.toml) 写一份 `/etc/smart-fec/server.toml`：

```toml
listen = "0.0.0.0:443"
upstream = "127.0.0.1:4443"
keyring = "/etc/smart-fec/server.keys"
rate_mbps = 30.0
flush_ms = 5
# 需要看状态再打开，只监听本机
# metrics_listen = "127.0.0.1:9099"
```

先检查配置没问题再启动（也可以直接用 `deploy/server-install.sh` 配成 systemd 服务）：

```sh
./smart-fec-tunnel server --config /etc/smart-fec/server.toml --check
./smart-fec-tunnel server --config /etc/smart-fec/server.toml
```

### 客户端（OpenWrt）

参考 [configs/client.example.toml](configs/client.example.toml) 写一份 `/etc/smart-fec/client.toml`：

```toml
listen = "127.0.0.1:3333"
server = "203.0.113.10:443"
key_id = 1
key = "replace-with-at-least-32-char-random-secret"
rate_mbps = 30.0
flush_ms = 5
```

校验并运行（OpenWrt 上可用 `deploy/openwrt-install.sh` 装成 procd 服务），然后把 Passwall 或 sing-box 里 TUIC 节点的服务器地址改成 `127.0.0.1:3333` 就行（TLS SNI 照旧填域名）：

```sh
./smart-fec-tunnel client --config /etc/smart-fec/client.toml --check
./smart-fec-tunnel client --config /etc/smart-fec/client.toml
```

## 更多文档

- [原理与内部实现（docs/ARCHITECTURE.zh-CN.md）](docs/ARCHITECTURE.zh-CN.md)：帧结构、RS-FEC 分组与内存控制、自适应状态机和并发模型。
- [部署、配置与排障（docs/DEPLOYMENT.zh-CN.md）](docs/DEPLOYMENT.zh-CN.md)：完整配置表、systemd/procd 脚本用法、`SIGHUP` 热重载、`/metrics` 字段含义和常见问题。

## 编译和测试

```sh
cargo fmt -- --check
cargo clippy --all-targets -- -D warnings
cargo test

# 全静态编译（编出来的二进制直接丢到任意 x86_64 Linux / OpenWrt 就能跑）
cargo build --release --target x86_64-unknown-linux-musl

# 回环与多设备集成测试
SMART_FEC_BIN=./target/x86_64-unknown-linux-musl/release/smart-fec-tunnel python3 tests/integration_loopback.py
SMART_FEC_BIN=./target/x86_64-unknown-linux-musl/release/smart-fec-tunnel python3 tests/integration_multiuser.py
```

注意别把真实的 `.env`、TOML 密钥或 `server.keys` 提交到仓库里。
