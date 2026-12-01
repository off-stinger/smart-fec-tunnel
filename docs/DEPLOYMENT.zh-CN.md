# 部署与运维指南

本文档覆盖 **Smart FEC Tunnel (`0.3.x`)** 的服务端（Linux/systemd）、客户端（OpenWrt/procd）部署、密钥热重载以及可观测性配置。项目仅负责纯 UDP 加密与自适应 FEC 数据面，**sing-box / 分流 / WARP 由用户自行在 sing-box 中配置**。

## 1. 服务端部署（Linux / systemd）

### 一键安装

```sh
SMART_FEC_KEY_ID=1 SMART_FEC_KEY='<至少32字符随机密钥>' \
  sh deploy/server-install.sh ./smart-fec-tunnel 30 127.0.0.1:4443
```

安装脚本会自动：
1. 生成权限为 `0600` 的 `/etc/smart-fec/server.keys` 与 `/etc/smart-fec/server.toml`；
2. 执行 `smart-fec-tunnel server --config /etc/smart-fec/server.toml --check` 做启动前校验；
3. 安装并启用 `smart-fec-server.service`（已配置 `ExecReload=/bin/kill -HUP $MAINPID`）。

### 在线增删设备（SIGHUP 热重载）

编辑 `/etc/smart-fec/server.keys`（每行一条 `<非零整数 key_id> <密钥>`，保持 `chmod 0600`）：

```text
1 device-router-main-secret-key...
2 device-laptop-secret-key...
```

先校验配置，再热重载（**不会断开已在线的会话**）：

```sh
smart-fec-tunnel server --config /etc/smart-fec/server.toml --check
systemctl reload smart-fec-server
```

## 2. 客户端部署（OpenWrt / procd）

```sh
SMART_FEC_KEY_ID=1 SMART_FEC_KEY='<与服务端一致的密钥>' \
  sh deploy/openwrt-install.sh ./smart-fec-tunnel 203.0.113.10:443 30
```

安装后在 OpenWrt 的 Passwall / sing-box 中将 TUIC 节点的目标地址指向 `127.0.0.1:3333`（服务端将解密后的流量转发到 `127.0.0.1:4443` 的 sing-box TUIC inbound）。

## 3. 可观测性（可选 JSON 指标）

在 `server.toml` 或 `client.toml` 中取消注释：

```toml
metrics_listen = "127.0.0.1:9099"
```

重启后可随时查询链路状态（零外部依赖，仅监听本机回环）：

```sh
curl -s http://127.0.0.1:9099/metrics
```

返回字段包含每个 `key_id` 的 `tx_parity`（当前冗余档）、`bypassed`（是否处于高丢包旁路）、`loss_ppm`、`max_burst`（最大连续丢包）、`rtt_ms`、`fec_recovered_total`、`tx_bytes`、`rx_bytes`。

## 4. 卸载

```sh
sh deploy/uninstall.sh
```

卸载脚本仅移除 systemd/procd 服务单元，保留二进制与 `/etc/smart-fec` 以便回滚。
