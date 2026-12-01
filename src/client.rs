//! Decoupled client loop: separate non-blocking sender task with priority control lane,
//! first-shard-anchored flush timer, RTT/burst link reporting, and graceful shutdown.

use crate::config::ClientConfig;
use crate::fec::{Decoder, Encoder};
use crate::metrics::{spawn_metrics_server, MetricsRegistry};
use crate::pacer::SharedPacer;
use crate::protocol::{
    bind_udp_tuned, derive_key, Frame, LinkReport, KIND_REPORT, LOSS_SAMPLE_UNAVAILABLE,
    MAX_V3_WIRE_LEN,
};
use anyhow::{Context, Result};
use rand::Rng;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio::time;
use tracing::{info, warn};

const DATA_QUEUE_CAPACITY: usize = 2048;
const CTRL_QUEUE_CAPACITY: usize = 64;

fn elapsed_ms(start: Instant) -> u32 {
    (start.elapsed().as_millis() as u64 & 0xFFFF_FFFF) as u32
}

pub async fn run(config: ClientConfig) -> Result<()> {
    config.validate()?;
    let key = derive_key(&config.key);
    let session = rand::thread_rng().gen::<u64>();
    let flush_interval = Duration::from_millis(config.flush_ms);

    let local = bind_udp_tuned(config.listen)
        .with_context(|| format!("bind client listen {}", config.listen))?;
    let tunnel = Arc::new(bind_udp_tuned("0.0.0.0:0".parse().unwrap())?);
    tunnel
        .connect(config.server)
        .await
        .with_context(|| format!("connect client tunnel to {}", config.server))?;

    let pacer = Arc::new(SharedPacer::new(config.rate_mbps)?);
    let metrics = MetricsRegistry::new("client");
    metrics.set_active_sessions(1);
    let metrics_task = match config.metrics_listen {
        Some(addr) => Some(spawn_metrics_server(addr, metrics.clone()).await?),
        None => None,
    };

    // Decoupled sender task: control frames bypass pacer; data frames pace without blocking recv.
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<Vec<u8>>(CTRL_QUEUE_CAPACITY);
    let (data_tx, mut data_rx) = mpsc::channel::<Vec<u8>>(DATA_QUEUE_CAPACITY);
    let tx_socket = tunnel.clone();
    let tx_pacer = pacer.clone();
    let tx_metrics = metrics.clone();
    let tx_key_id = config.key_id;
    let sender_task = tokio::spawn(async move {
        loop {
            let (bytes, paced) = tokio::select! {
                biased;
                Some(b) = ctrl_rx.recv() => (b, false),
                Some(b) = data_rx.recv() => (b, true),
                else => break,
            };
            if paced {
                tx_pacer.pace(bytes.len()).await;
            }
            match tx_socket.send(&bytes).await {
                Ok(n) => tx_metrics.update_device(tx_key_id, |d| d.tx_bytes += n as u64),
                Err(error) => warn!(%error, "client udp send failed"),
            }
        }
    });

    let mut encoder = Encoder::new(session, config.key_id);
    let mut decoder = Decoder::new(session);
    let mut app_peer = None;
    let mut local_buf = vec![0u8; 65_535];
    let mut net_buf = vec![0u8; MAX_V3_WIRE_LEN + 256];
    let mut report_tick = time::interval(Duration::from_secs(2));
    let start = Instant::now();
    let mut last_peer_ts_ms: u32 = 0;

    info!(
        listen = %config.listen,
        server = %config.server,
        key_id = config.key_id,
        rate_mbps = config.rate_mbps,
        flush_ms = config.flush_ms,
        session,
        "client started"
    );

    let result = loop {
        let flush_sleep = async {
            match encoder.flush_deadline(flush_interval) {
                Some(deadline) => time::sleep_until(time::Instant::from_std(deadline)).await,
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            _ = shutdown_signal() => {
                info!("client received shutdown signal");
                break Ok(());
            }
            r = local.recv_from(&mut local_buf), if data_tx.capacity() > 16 => {
                let (n, peer) = match r {
                    Ok(v) => v,
                    Err(error) => {
                        warn!(%error, "local receive failed");
                        continue;
                    }
                };
                app_peer = Some(peer);
                match encoder.encode_datagram(&local_buf[..n]) {
                    Ok(frames) => enqueue_frames(&data_tx, frames, &key),
                    Err(error) => warn!(%error, "client encode failed"),
                }
            }
            r = tunnel.recv(&mut net_buf) => {
                let n = match r {
                    Ok(n) => n,
                    Err(error) => {
                        warn!(%error, "tunnel receive failed");
                        continue;
                    }
                };
                metrics.update_device(config.key_id, |d| d.rx_bytes += n as u64);
                match Frame::decode_v3(&net_buf[..n], config.key_id, &key) {
                    Ok(f) if f.session != session => {
                        warn!("discard frame for different session");
                    }
                    Ok(f) if f.kind == KIND_REPORT => {
                        if decoder.observe_seq(f.sequence) {
                            if let Ok(rep) = LinkReport::decode(&f.payload) {
                                if rep.tx_ts_ms != 0 {
                                    last_peer_ts_ms = rep.tx_ts_ms;
                                }
                                if rep.echo_ts_ms != 0 {
                                    let rtt = elapsed_ms(start).wrapping_sub(rep.echo_ts_ms);
                                    encoder.adaptive.update_rtt(rtt);
                                }
                                encoder.adaptive.report(rep);
                                metrics.update_device(config.key_id, |d| {
                                    d.tx_parity = encoder.adaptive.parity;
                                    d.bypassed = encoder.adaptive.bypassed;
                                    d.loss_ppm = encoder.adaptive.last_loss_ppm;
                                    d.max_burst = encoder.adaptive.last_max_burst;
                                    d.rtt_ms = encoder.adaptive.smoothed_rtt_ms;
                                });
                            }
                        }
                    }
                    Ok(f) => match decoder.frame(f) {
                        Ok(datagrams) => {
                            if let Some(peer) = app_peer {
                                for d in datagrams {
                                    if let Err(error) = local.send_to(&d, peer).await {
                                        warn!(%error, "local send failed");
                                    }
                                }
                            }
                        }
                        Err(error) => warn!(%error, "discard invalid fec frame"),
                    },
                    Err(error) => warn!(%error, "discard invalid v3 frame"),
                }
            }
            _ = flush_sleep, if encoder.has_pending() => {
                match encoder.flush() {
                    Ok(frames) => enqueue_frames(&data_tx, frames, &key),
                    Err(error) => warn!(%error, "client flush failed"),
                }
            }
            _ = report_tick.tick() => {
                let sample = decoder.sequence_report();
                let link_report = match sample {
                    Some(s) => {
                        metrics.update_device(config.key_id, |d| {
                            d.fec_recovered_total += s.recovered as u64;
                        });
                        info!(
                            loss_ppm = s.sequence_gap_ppm,
                            max_burst = s.max_burst,
                            recovered = s.recovered,
                            expected = s.expected,
                            missing = s.missing,
                            tx_parity = encoder.adaptive.parity,
                            rtt_ms = ?encoder.adaptive.smoothed_rtt_ms,
                            "link report"
                        );
                        LinkReport {
                            loss_ppm: s.sequence_gap_ppm,
                            max_burst: s.max_burst,
                            recovered: s.recovered,
                            echo_ts_ms: last_peer_ts_ms,
                            tx_ts_ms: elapsed_ms(start).max(1),
                        }
                    }
                    None => LinkReport {
                        loss_ppm: LOSS_SAMPLE_UNAVAILABLE,
                        max_burst: 0,
                        recovered: 0,
                        echo_ts_ms: last_peer_ts_ms,
                        tx_ts_ms: elapsed_ms(start).max(1),
                    },
                };
                let frame = encoder.report_frame(link_report);
                if let Ok(bytes) = frame.encode_wire(&key) {
                    let _ = ctrl_tx.try_send(bytes);
                }
            }
        }
    };

    drop(ctrl_tx);
    drop(data_tx);
    sender_task.abort();
    if let Some(t) = metrics_task {
        t.abort();
    }
    result
}

fn enqueue_frames(tx: &mpsc::Sender<Vec<u8>>, frames: Vec<Frame>, key: &[u8; 32]) {
    for frame in frames {
        match frame.encode_wire(key) {
            Ok(bytes) => {
                // Bounded queue intentionally sheds excess packets under extreme saturation.
                let _ = tx.try_send(bytes);
            }
            Err(error) => warn!(%error, "frame encryption failed"),
        }
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
