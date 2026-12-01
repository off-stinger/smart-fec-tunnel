//! Multi-user V3 server with decoupled per-session senders, shared non-blocking pacer,
//! SIGHUP hot-reloading keyring, and graceful shutdown.

use crate::config::{Keyring, ServerConfig};
use crate::fec::{Decoder, Encoder};
use crate::metrics::{spawn_metrics_server, MetricsRegistry};
use crate::pacer::SharedPacer;
use crate::protocol::{
    bind_udp_tuned, decode_server_frame, Frame, LinkReport, KIND_REPORT, LOSS_SAMPLE_UNAVAILABLE,
    MAX_V3_WIRE_LEN,
};
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time;
use tracing::{info, warn};

const MAX_SESSIONS_PER_DEVICE: usize = 16;
const SESSION_TAKEOVER_MAX_SEQUENCE: u64 = 32;
const SESSION_INBOUND_CAPACITY: usize = 2048;
const SESSION_OUTBOUND_DATA_CAPACITY: usize = 2048;
const SESSION_OUTBOUND_CTRL_CAPACITY: usize = 64;

struct SessionPacket {
    frame: Frame,
    peer: SocketAddr,
}

struct OutboundDatagram {
    peer: SocketAddr,
    bytes: Vec<u8>,
}

struct SessionEntry {
    sender: mpsc::Sender<SessionPacket>,
    last_seen: Arc<std::sync::Mutex<Instant>>,
    task: tokio::task::JoinHandle<()>,
}

struct SessionRuntime {
    public: Arc<UdpSocket>,
    upstream: SocketAddr,
    key: [u8; 32],
    key_id: u64,
    session: u64,
    flush_interval: Duration,
    pacer: Arc<SharedPacer>,
    metrics: Arc<MetricsRegistry>,
    last_seen: Arc<std::sync::Mutex<Instant>>,
}

fn elapsed_ms(start: Instant) -> u32 {
    (start.elapsed().as_millis() as u64 & 0xFFFF_FFFF) as u32
}

pub fn superseded_sessions<T>(
    sessions: &HashMap<(u64, u64), T>,
    key_id: u64,
    session: u64,
    sequence: u64,
) -> Option<Vec<(u64, u64)>> {
    let existing: Vec<_> = sessions
        .keys()
        .filter(|(id, current)| *id == key_id && *current != session)
        .copied()
        .collect();
    if existing.is_empty() {
        return Some(existing);
    }
    (sequence <= SESSION_TAKEOVER_MAX_SEQUENCE).then_some(existing)
}

async fn run_server_session(
    runtime: SessionRuntime,
    mut input: mpsc::Receiver<SessionPacket>,
) -> Result<()> {
    let upstream_socket = bind_udp_tuned("127.0.0.1:0".parse().unwrap())?;
    upstream_socket.connect(runtime.upstream).await?;

    // Per-session decoupled sender: never blocks `input.recv()` or `upstream_socket.recv()`.
    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<OutboundDatagram>(SESSION_OUTBOUND_CTRL_CAPACITY);
    let (data_tx, mut data_rx) = mpsc::channel::<OutboundDatagram>(SESSION_OUTBOUND_DATA_CAPACITY);
    let tx_socket = runtime.public.clone();
    let tx_pacer = runtime.pacer.clone();
    let tx_metrics = runtime.metrics.clone();
    let tx_key_id = runtime.key_id;
    let sender_task = tokio::spawn(async move {
        loop {
            let (pkt, paced) = tokio::select! {
                biased;
                Some(p) = ctrl_rx.recv() => (p, false),
                Some(p) = data_rx.recv() => (p, true),
                else => break,
            };
            if paced {
                tx_pacer.pace(pkt.bytes.len()).await;
            }
            match tx_socket.send_to(&pkt.bytes, pkt.peer).await {
                Ok(n) => tx_metrics.update_device(tx_key_id, |d| d.tx_bytes += n as u64),
                Err(error) => warn!(%error, "session send failed"),
            }
        }
    });

    let mut decoder = Decoder::new(runtime.session);
    let mut encoder = Encoder::new(runtime.session, runtime.key_id);
    let mut peer: Option<SocketAddr> = None;
    let mut upstream_buf = vec![0u8; 65_535];
    let mut report_tick = time::interval(Duration::from_secs(2));
    let mut last_logged_parity = 0usize;
    let start = Instant::now();
    let mut last_peer_ts_ms: u32 = 0;

    let res = loop {
        let flush_sleep = async {
            match encoder.flush_deadline(runtime.flush_interval) {
                Some(deadline) => time::sleep_until(time::Instant::from_std(deadline)).await,
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            packet = input.recv() => {
                let Some(packet) = packet else { break Ok(()) };
                peer = Some(packet.peer);
                let frame = packet.frame;
                if frame.session != runtime.session || frame.key_id != runtime.key_id {
                    continue;
                }
                if frame.kind == KIND_REPORT {
                    if decoder.observe_seq(frame.sequence) {
                        if let Ok(rep) = LinkReport::decode(&frame.payload) {
                            if rep.tx_ts_ms != 0 {
                                last_peer_ts_ms = rep.tx_ts_ms;
                            }
                            if rep.echo_ts_ms != 0 {
                                let rtt = elapsed_ms(start).wrapping_sub(rep.echo_ts_ms);
                                encoder.adaptive.update_rtt(rtt);
                            }
                            encoder.adaptive.report(rep);
                            runtime.metrics.update_device(runtime.key_id, |d| {
                                d.tx_parity = encoder.adaptive.parity;
                                d.bypassed = encoder.adaptive.bypassed;
                                d.loss_ppm = encoder.adaptive.last_loss_ppm;
                                d.max_burst = encoder.adaptive.last_max_burst;
                                d.rtt_ms = encoder.adaptive.smoothed_rtt_ms;
                            });
                        }
                    }
                } else {
                    match decoder.frame(frame) {
                        Ok(datagrams) => {
                            for datagram in datagrams {
                                if let Err(error) = upstream_socket.send(&datagram).await {
                                    warn!(%error, "session upstream send failed");
                                }
                            }
                        }
                        Err(error) => warn!(%error, "discard invalid session frame"),
                    }
                }
            }
            received = upstream_socket.recv(&mut upstream_buf), if peer.is_some() && data_tx.capacity() > 16 => {
                let n = match received {
                    Ok(n) => n,
                    Err(error) => {
                        warn!(%error, "session upstream receive failed");
                        continue;
                    }
                };
                if let Ok(mut last_seen) = runtime.last_seen.lock() {
                    *last_seen = Instant::now();
                }
                match encoder.encode_datagram(&upstream_buf[..n]) {
                    Ok(frames) => enqueue_session_frames(&data_tx, peer.unwrap(), frames, &runtime.key),
                    Err(error) => warn!(%error, "session encode failed"),
                }
            }
            _ = flush_sleep, if peer.is_some() && encoder.has_pending() => {
                match encoder.flush() {
                    Ok(frames) => enqueue_session_frames(&data_tx, peer.unwrap(), frames, &runtime.key),
                    Err(error) => warn!(%error, "session flush failed"),
                }
            }
            _ = report_tick.tick(), if peer.is_some() => {
                let sample = decoder.sequence_report();
                let parity = encoder.adaptive.parity;
                if parity != last_logged_parity {
                    info!(
                        key_id = runtime.key_id,
                        tx_parity = parity,
                        bypassed = encoder.adaptive.bypassed,
                        "server FEC parity changed"
                    );
                    last_logged_parity = parity;
                }
                let link_report = match sample {
                    Some(s) => {
                        runtime.metrics.update_device(runtime.key_id, |d| {
                            d.fec_recovered_total += s.recovered as u64;
                        });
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
                if let Ok(bytes) = frame.encode_wire(&runtime.key) {
                    let _ = ctrl_tx.try_send(OutboundDatagram {
                        peer: peer.unwrap(),
                        bytes,
                    });
                }
            }
        }
    };

    drop(ctrl_tx);
    drop(data_tx);
    sender_task.abort();
    res
}

fn enqueue_session_frames(
    tx: &mpsc::Sender<OutboundDatagram>,
    peer: SocketAddr,
    frames: Vec<Frame>,
    key: &[u8; 32],
) {
    for frame in frames {
        match frame.encode_wire(key) {
            Ok(bytes) => {
                let _ = tx.try_send(OutboundDatagram { peer, bytes });
            }
            Err(error) => warn!(%error, "session encryption failed"),
        }
    }
}

pub async fn run(config: ServerConfig) -> Result<()> {
    let initial_keyring = config.validate()?;
    let keyring = Arc::new(RwLock::new(initial_keyring));
    let key_count = keyring.read().unwrap().len();

    let public = Arc::new(
        bind_udp_tuned(config.listen)
            .with_context(|| format!("bind server listen {}", config.listen))?,
    );
    let pacer = Arc::new(SharedPacer::new(config.rate_mbps)?);
    let metrics = MetricsRegistry::new("server");
    let metrics_task = match config.metrics_listen {
        Some(addr) => Some(spawn_metrics_server(addr, metrics.clone()).await?),
        None => None,
    };

    let mut sessions: HashMap<(u64, u64), SessionEntry> = HashMap::new();
    let mut net_buf = vec![0u8; MAX_V3_WIRE_LEN + 256];
    let mut cleanup = time::interval(Duration::from_secs(5));
    let idle = Duration::from_secs(config.session_idle_secs);
    let flush_interval = Duration::from_millis(config.flush_ms);

    #[cfg(unix)]
    let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        .context("register SIGHUP handler")?;

    info!(
        listen = %config.listen,
        upstream = %config.upstream,
        keys = key_count,
        max_sessions = config.max_sessions,
        rate_mbps = config.rate_mbps,
        flush_ms = config.flush_ms,
        "server started"
    );

    let result = loop {
        #[cfg(unix)]
        let reload_fut = sighup.recv();
        #[cfg(not(unix))]
        let reload_fut = std::future::pending::<Option<()>>();

        tokio::select! {
            _ = shutdown_signal() => {
                info!("server received shutdown signal");
                break Ok(());
            }
            Some(()) = reload_fut => {
                match Keyring::load(&config.keyring) {
                    Ok(new_keyring) => {
                        let count = new_keyring.len();
                        *keyring.write().unwrap() = new_keyring;
                        info!(keys = count, path = %config.keyring.display(), "keyring hot-reloaded");
                    }
                    Err(error) => {
                        warn!(%error, path = %config.keyring.display(), "keyring reload failed; keeping previous keyring");
                    }
                }
            }
            received = public.recv_from(&mut net_buf) => {
                let (n, peer) = match received {
                    Ok(v) => v,
                    Err(error) => {
                        warn!(%error, "public receive failed");
                        continue;
                    }
                };
                let decoded = {
                    let guard = keyring.read().unwrap();
                    decode_server_frame(&net_buf[..n], &guard.selectors)
                };
                let (frame, device_key) = match decoded {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                metrics.update_device(frame.key_id, |d| d.rx_bytes += n as u64);

                let session_key = (frame.key_id, frame.session);
                if !sessions.contains_key(&session_key) {
                    let Some(superseded) = superseded_sessions(
                        &sessions,
                        frame.key_id,
                        frame.session,
                        frame.sequence,
                    ) else {
                        continue;
                    };
                    for id in superseded {
                        if let Some(entry) = sessions.remove(&id) {
                            entry.task.abort();
                            info!(key_id = id.0, session = id.1, "session superseded");
                        }
                    }
                    if sessions.len() >= config.max_sessions {
                        continue;
                    }
                    if sessions
                        .keys()
                        .filter(|(id, _)| *id == frame.key_id)
                        .count()
                        >= MAX_SESSIONS_PER_DEVICE
                    {
                        continue;
                    }
                    let (sender, receiver) = mpsc::channel(SESSION_INBOUND_CAPACITY);
                    let last_seen = Arc::new(std::sync::Mutex::new(Instant::now()));
                    let runtime = SessionRuntime {
                        public: public.clone(),
                        upstream: config.upstream,
                        key: device_key,
                        key_id: frame.key_id,
                        session: frame.session,
                        flush_interval,
                        pacer: pacer.clone(),
                        metrics: metrics.clone(),
                        last_seen: last_seen.clone(),
                    };
                    let task = tokio::spawn(async move {
                        if let Err(error) = run_server_session(runtime, receiver).await {
                            warn!(%error, "session worker stopped");
                        }
                    });
                    sessions.insert(
                        session_key,
                        SessionEntry {
                            sender,
                            last_seen,
                            task,
                        },
                    );
                    metrics.set_active_sessions(sessions.len());
                    info!(key_id = frame.key_id, session = frame.session, "session started");
                }

                if let Some(entry) = sessions.get_mut(&session_key) {
                    if let Ok(mut last_seen) = entry.last_seen.lock() {
                        *last_seen = Instant::now();
                    }
                    let _ = entry.sender.try_send(SessionPacket { frame, peer });
                }
            }
            _ = cleanup.tick() => {
                let now = Instant::now();
                let expired: Vec<_> = sessions
                    .iter()
                    .filter(|(_, entry)| {
                        entry.task.is_finished()
                            || entry
                                .last_seen
                                .lock()
                                .map_or(true, |last| now.duration_since(*last) >= idle)
                    })
                    .map(|(id, _)| *id)
                    .collect();
                for id in expired {
                    if let Some(entry) = sessions.remove(&id) {
                        entry.task.abort();
                        info!(key_id = id.0, session = id.1, "session expired");
                    }
                }
                metrics.set_active_sessions(sessions.len());
            }
        }
    };

    for (_, entry) in sessions.drain() {
        entry.task.abort();
    }
    if let Some(t) = metrics_task {
        t.abort();
    }
    result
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
