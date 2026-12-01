//! Zero-dependency lightweight JSON metrics snapshot endpoint over local TCP.

use anyhow::{Context, Result};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing::{info, warn};

#[derive(Clone, Debug, Default)]
pub struct DeviceMetrics {
    pub tx_parity: usize,
    pub bypassed: bool,
    pub loss_ppm: u32,
    pub max_burst: u16,
    pub rtt_ms: Option<u32>,
    pub fec_recovered_total: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

#[derive(Debug)]
pub struct MetricsRegistry {
    role: &'static str,
    active_sessions: AtomicUsize,
    devices: Mutex<BTreeMap<u64, DeviceMetrics>>,
}

impl MetricsRegistry {
    pub fn new(role: &'static str) -> Arc<Self> {
        Arc::new(Self {
            role,
            active_sessions: AtomicUsize::new(0),
            devices: Mutex::new(BTreeMap::new()),
        })
    }

    pub fn set_active_sessions(&self, count: usize) {
        self.active_sessions.store(count, Ordering::Relaxed);
    }

    pub fn update_device<F>(&self, key_id: u64, f: F)
    where
        F: FnOnce(&mut DeviceMetrics),
    {
        if let Ok(mut map) = self.devices.lock() {
            f(map.entry(key_id).or_default());
        }
    }

    pub fn render_json(&self) -> String {
        let active = self.active_sessions.load(Ordering::Relaxed);
        let devices = self.devices.lock().map(|m| m.clone()).unwrap_or_default();

        let mut out = String::with_capacity(256 + devices.len() * 140);
        let _ = write!(
            out,
            "{{\"role\":\"{}\",\"active_sessions\":{},\"devices\":{{",
            self.role, active
        );
        for (idx, (key_id, m)) in devices.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let rtt = match m.rtt_ms {
                Some(v) => v.to_string(),
                None => "null".to_string(),
            };
            let _ = write!(
                out,
                "\"{}\":{{\"tx_parity\":{},\"bypassed\":{},\"loss_ppm\":{},\"max_burst\":{},\"rtt_ms\":{},\"fec_recovered_total\":{},\"tx_bytes\":{},\"rx_bytes\":{}}}",
                key_id,
                m.tx_parity,
                m.bypassed,
                m.loss_ppm,
                m.max_burst,
                rtt,
                m.fec_recovered_total,
                m.tx_bytes,
                m.rx_bytes
            );
        }
        out.push_str("}}\n");
        out
    }
}

pub async fn spawn_metrics_server(
    listen: SocketAddr,
    registry: Arc<MetricsRegistry>,
) -> Result<tokio::task::JoinHandle<()>> {
    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("bind metrics listener {listen}"))?;
    info!(%listen, "metrics endpoint started");
    Ok(tokio::spawn(async move {
        loop {
            let (mut stream, _) = match listener.accept().await {
                Ok(pair) => pair,
                Err(error) => {
                    warn!(%error, "metrics accept failed");
                    continue;
                }
            };
            let reg = registry.clone();
            tokio::spawn(async move {
                let mut req = [0u8; 512];
                let _ =
                    tokio::time::timeout(std::time::Duration::from_secs(1), stream.read(&mut req))
                        .await;
                let body = reg.render_json();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_valid_json_snapshot() {
        let reg = MetricsRegistry::new("server");
        reg.set_active_sessions(2);
        reg.update_device(7, |d| {
            d.tx_parity = 2;
            d.loss_ppm = 35_000;
            d.max_burst = 2;
            d.rtt_ms = Some(42);
            d.fec_recovered_total = 15;
            d.tx_bytes = 1024;
            d.rx_bytes = 2048;
        });
        let json = reg.render_json();
        assert!(json.contains("\"role\":\"server\""));
        assert!(json.contains("\"active_sessions\":2"));
        assert!(json.contains("\"7\":{"));
        assert!(json.contains("\"rtt_ms\":42"));
    }
}
