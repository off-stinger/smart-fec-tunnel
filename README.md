# Smart FEC Tunnel

轻量、智能、可直接产品化的纯 UDP 加密自适应 FEC 隧道（Rust 单二进制）。专注于数据面抗丢包、速率整形与多设备隔离，**不介入 sing-box / 分流 / WARP 编排**（sing-box 归 sing-box）。

## 数据路径

```text
Passwall / sing-box (OpenWrt) -> 127.0.0.1:3333 smart-fec client
  --[纯 UDP · V3 XChaCha20-Poly1305 全加密 + 自适应 RS-FEC]-->
  0.0.0.0:443 smart-fec server (Linux) -> 127.0.0.1:4443 sing-box
```

## 核心特性

- **纯 V3 全加密线缆协议**：`XChaCha20-Poly1305` 加密全部内部元数据，外层仅保留 8 字节不透明 selector + 24 字节随机 nonce，无明文协议头特征。
- **智能自适应 RS-FEC**：
  - 时间 + 包数双触发反馈窗口，兼顾高吞吐流与低速交互流量（游戏/SSH）。
  - 区分随机丢包与突发连丢（`max_burst`），连续严重丢包或长突发自动触发旁路并带退出滞回，防止 `0 ↔ 4` 锯齿震荡。
  - 首包触发的延迟感知 Flush 与小分组冗余控制，预缓存 `ReedSolomon` 编码矩阵，`parity == 0` 零缓冲直通。
- **无阻塞时间槽 Pacer**：短同步锁预留发送时间槽（绝不跨 `.await` 持锁），收发队列解耦，控制包走高优先级通道，多用户并发互不卡死。
- **产品级运维**：
  - 支持 TOML 配置文件（见 [configs/server.example.toml](configs/server.example.toml) / [configs/client.example.toml](configs/client.example.toml)）与 `--check` 启动前校验，CLI 参数可覆盖配置项。
  - 服务端原生多设备 `keyring`（`chmod 0600`），支持 `SIGHUP`（`systemctl reload smart-fec-server`）在线热重载而不踢出已有会话。
  - 可选极简本地 JSON 状态端点（`--metrics-listen 127.0.0.1:9099`），实时查看每设备丢包率、最大连丢、FEC 恢复数、RTT 与吞吐。

## 快速开始

### 服务端（Linux / systemd）

```sh
SMART_FEC_KEY_ID=1 SMART_FEC_KEY='<至少32字符随机密钥>' \
  sh deploy/server-install.sh ./target/release/smart-fec-tunnel 30 127.0.0.1:4443
```

### 客户端（OpenWrt / procd）

```sh
SMART_FEC_KEY_ID=1 SMART_FEC_KEY='<与服务端相同的密钥>' \
  sh deploy/openwrt-install.sh ./smart-fec-tunnel 203.0.113.10:443 30
```

## 构建与测试

```sh
cargo fmt -- --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
SMART_FEC_BIN=./target/release/smart-fec-tunnel python3 tests/integration_loopback.py
SMART_FEC_BIN=./target/release/smart-fec-tunnel python3 tests/integration_multiuser.py
```
