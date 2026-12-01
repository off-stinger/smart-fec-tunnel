# 部署与使用手册

这里整理了服务端和客户端的完整配置项、安装步骤、日常运维（热重载密钥、看指标）以及常见排查方法。

## 1. 配置项说明

客户端和服务端都支持 TOML 配置文件、环境变量和命令行参数，同时指定时的生效顺序是：

`命令行参数 > 环境变量 > TOML 配置文件 > 默认值`

改完配置后，建议先用 `--check` 跑一遍，它只检查语法、端口格式和密钥权限，通过就返回 `0`：

```sh
smart-fec-tunnel server --config /etc/smart-fec/server.toml --check
smart-fec-tunnel client --config /etc/smart-fec/client.toml --check
```

### 服务端（`server.toml` / `server`）

| TOML 字段 | CLI 参数 | 环境变量 | 默认值 | 用途 |
| :--- | :--- | :--- | :--- | :--- |
| `listen` | `--listen` | — | `0.0.0.0:443` | 公网 UDP 监听地址 |
| `upstream` | `--upstream` | — | `127.0.0.1:4443` | 解密后转发的本地目标（如 sing-box TUIC inbound） |
| `keyring` | `--keyring` | `SMART_FEC_KEYRING` | 必填 | 设备密钥文件，Unix 下权限必须为 `0600` |
| `max_sessions` | `--max-sessions` | — | `1024` | 最大并发会话数（`1..=65536`） |
| `session_idle_secs` | `--session-idle-secs` | — | `120` | 空闲会话回收时间（秒，`10..=86400`） |
| `rate_mbps` | `--rate-mbps` | — | `30.0` | 全局公网发送速率上限（Mbps，`1.0..=1000.0`） |
| `flush_ms` | `--flush-ms` | — | `5` | 首包进组后的最大等待攒包时间（ms，`1..=100`） |
| `metrics_listen` | `--metrics-listen` | — | 不开启 | 可选本机 JSON 状态端口（如 `127.0.0.1:9099`） |

### 客户端（`client.toml` / `client`）

| TOML 字段 | CLI 参数 | 环境变量 | 默认值 | 用途 |
| :--- | :--- | :--- | :--- | :--- |
| `listen` | `--listen` | — | `127.0.0.1:3333` | 本地监听地址，给 Passwall / sing-box 连 |
| `server` | `--server` | — | 必填 | 服务端公网地址（如 `203.0.113.10:443`） |
| `key_id` | `--key-id` | `SMART_FEC_KEY_ID` | 必填 | 非零整数设备 ID，需在服务端 `keyring` 里存在 |
| `key` | `--key` | `SMART_FEC_KEY` | 必填 | 设备密钥（建议 ≥32 位随机字符，不含空格） |
| `rate_mbps` | `--rate-mbps` | — | `30.0` | 发送速率上限（Mbps） |
| `flush_ms` | `--flush-ms` | — | `5` | 首包最大攒包时间（ms） |
| `metrics_listen` | `--metrics-listen` | — | 不开启 | 可选本机 JSON 状态端口（如 `127.0.0.1:9098`） |

## 2. Linux 服务端安装

直接跑仓库里的安装脚本就行：

```sh
SMART_FEC_KEY_ID=1 SMART_FEC_KEY='<至少32字符随机密钥>' \
  sh deploy/server-install.sh ./smart-fec-tunnel 30 127.0.0.1:4443
```

脚本会备份旧文件到 `/root/smart-fec-backup-*`，生成 `0600` 权限的 `/etc/smart-fec/server.keys` 和 `/etc/smart-fec/server.toml`，跑完 `--check` 后把服务注册成 `smart-fec-server.service`。

**怎么和 sing-box 配合**：sing-box 那边不需要改源码，也不需要合并配置，只要把 TUIC（或其他 UDP）inbound 监听在 `127.0.0.1:4443` 即可：

```json
{
  "type": "tuic",
  "tag": "tuic-in",
  "listen": "127.0.0.1",
  "listen_port": 4443
}
```

WARP、直连分流这些照常在 sing-box 自己的配置里写。

## 3. OpenWrt 客户端安装

```sh
SMART_FEC_KEY_ID=1 SMART_FEC_KEY='<与服务端一致的密钥>' \
  sh deploy/openwrt-install.sh ./smart-fec-tunnel 203.0.113.10:443 30
```

装好后服务脚本在 `/etc/init.d/smart-fec-client`，配置在 `/etc/smart-fec/client.toml`。
接着去 Passwall 或 sing-box 里，把对应 TUIC 节点的服务器地址改成 `127.0.0.1`，端口改成 `3333`，TLS 域名（SNI）保持原来的不变。

## 4. 多设备密钥管理与热重载

`/etc/smart-fec/server.keys` 一行一台设备，支持 `#` 注释：

```text
1 openwrt-home-secret-32chars...
2 laptop-secret-32chars...
```

加减设备不用重启服务，改完文件后先 `--check` 再 reload，在线的连接不会断：

```sh
chmod 0600 /etc/smart-fec/server.keys
smart-fec-tunnel server --config /etc/smart-fec/server.toml --check
systemctl reload smart-fec-server
```

万一文件改错了格式或权限，服务端只会在日志里打一条警告，继续用内存里原来的密钥表，不会崩。

## 5. 查看实时链路指标

在配置里加上一行 `metrics_listen = "127.0.0.1:9099"` 并重启后，随时可以 `curl` 看状态：

```sh
curl -s http://127.0.0.1:9099/metrics
```

返回的是按设备 ID 分组的 JSON：

```json
{
  "role": "server",
  "active_sessions": 1,
  "devices": {
    "1": {
      "tx_parity": 2,
      "bypassed": false,
      "loss_ppm": 62500,
      "max_burst": 2,
      "rtt_ms": 148,
      "fec_recovered_total": 312,
      "tx_bytes": 18492011,
      "rx_bytes": 2419204
    }
  }
}
```

- `tx_parity`：当前发送方向每组加了几个冗余包（`0~4`）。
- `bypassed`：`true` 表示链路丢包太严重，FEC 暂时旁路让路了。
- `loss_ppm`：对端回报的丢包率，除以 10000 就是百分比（`62500` = `6.25%`）。
- `max_burst`：最近窗口里最多一连丢了几个包，用来判断是不是突发拥塞。
- `rtt_ms`：平滑后的双向 RTT（毫秒）。
- `fec_recovered_total`：累计靠 RS-FEC 直接救回来的包数量。

## 6. 调优与排障

- **`rate_mbps` 怎么填**：填 VPS 晚高峰实际能跑稳带宽的 80%~90% 最合适（比如 30M 带宽填 `25~30`），宁可让本地 Pacer 提前压住突发，也别等运营商粗暴丢包。
- **`flush_ms` 怎么填**：平时看视频/网页用默认的 `5` 就够；如果主要用来打 FPS 游戏，可以调成 `2` 或 `3`。
- **大带宽 VPS 建议调大内核 UDP 缓冲上限**（程序启动时会自动申请 2 MiB，但受限于系统 `rmem_max`）：
  ```sh
  sysctl -w net.core.rmem_max=4194304 net.core.wmem_max=4194304
  ```
- **常见报错**：
  - 提示 `keyring ... must not be group/world accessible`：执行 `chmod 0600 /etc/smart-fec/server.keys`。
  - 两端不通且无明显报错：检查 `key_id` 和 `key` 是否完全一致，以及两端是否都是 `0.3.x` 版本（旧版 4 字节报告和新版 16 字节报告不互通）。
  - 看日志：Linux 用 `journalctl -u smart-fec-server -f`，OpenWrt 用 `logread -f | grep smart-fec`；想看更细的日志可以加环境变量 `RUST_LOG=smart_fec_tunnel=debug`。

## 7. 卸载

```sh
sh deploy/uninstall.sh
```

只会停掉并删除 systemd / procd 服务，二进制和 `/etc/smart-fec` 里的配置会留着，方便反悔或备份。
