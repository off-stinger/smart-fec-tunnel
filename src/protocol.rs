//! Pure V3 encrypted wire protocol (XChaCha20-Poly1305) and structured link feedback.

use anyhow::{anyhow, bail, Result};
use blake3::Hasher;
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use rand::RngCore;
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::net::SocketAddr;

/// Best-effort 2 MiB UDP socket buffer size to absorb bursts without kernel drops.
pub const UDP_SOCKET_BUF_BYTES: usize = 2 * 1024 * 1024;

/// Bind a Tokio UDP socket with best-effort enlarged send/receive buffers.
pub fn bind_udp_tuned(addr: SocketAddr) -> Result<tokio::net::UdpSocket> {
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    let _ = sock.set_recv_buffer_size(UDP_SOCKET_BUF_BYTES);
    let _ = sock.set_send_buffer_size(UDP_SOCKET_BUF_BYTES);
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    let std_sock: std::net::UdpSocket = sock.into();
    Ok(tokio::net::UdpSocket::from_std(std_sock)?)
}

pub const VERSION_V3: u8 = 3;
pub const KIND_DATA: u8 = 1;
pub const KIND_PARITY: u8 = 2;
pub const KIND_REPORT: u8 = 3;

/// V3 outer selector: 4-byte deterministic key_id hash prefix + 4-byte random suffix.
pub const V3_SELECTOR_PREFIX: usize = 4;
pub const V3_SELECTOR: usize = 8;
pub const V3_NONCE: usize = 24;
pub const V3_INNER_HEADER: usize = 31;
pub const TAG: usize = 16;

/// Total V3 overhead around a shard payload (79 bytes).
pub const V3_OVERHEAD: usize = V3_SELECTOR + V3_NONCE + V3_INNER_HEADER + TAG;

/// Maximum shard size (1340 bytes -> 1419-byte UDP payload -> 1447 bytes with IPv4/UDP).
pub const SHARD: usize = 1340;
pub const FRAGMENT_HEADER: usize = 14;
pub const CHUNK: usize = SHARD - FRAGMENT_HEADER;
pub const MAX_V3_WIRE_LEN: usize = V3_OVERHEAD + SHARD;

/// Reserved loss value when the observation window has too few samples.
pub const LOSS_SAMPLE_UNAVAILABLE: u32 = u32::MAX;

/// Compact 16-byte feedback payload carried by `KIND_REPORT`.
pub const LINK_REPORT_LEN: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkReport {
    /// Observed loss rate in parts-per-million (`LOSS_SAMPLE_UNAVAILABLE` when idle).
    pub loss_ppm: u32,
    /// Longest contiguous run of missing sequences in the window (burst detector).
    pub max_burst: u16,
    /// Number of shards recovered by Reed-Solomon in the window.
    pub recovered: u16,
    /// Echoed sender timestamp (ms, wrapping u32) for RTT estimation, or 0 if none.
    pub echo_ts_ms: u32,
    /// Sender's own timestamp (ms, wrapping u32) for the peer to echo back.
    pub tx_ts_ms: u32,
}

impl LinkReport {
    pub fn encode(&self) -> [u8; LINK_REPORT_LEN] {
        let mut out = [0u8; LINK_REPORT_LEN];
        out[0..4].copy_from_slice(&self.loss_ppm.to_be_bytes());
        out[4..6].copy_from_slice(&self.max_burst.to_be_bytes());
        out[6..8].copy_from_slice(&self.recovered.to_be_bytes());
        out[8..12].copy_from_slice(&self.echo_ts_ms.to_be_bytes());
        out[12..16].copy_from_slice(&self.tx_ts_ms.to_be_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() != LINK_REPORT_LEN {
            bail!("invalid link report length: {}", buf.len());
        }
        Ok(Self {
            loss_ppm: u32::from_be_bytes(buf[0..4].try_into().unwrap()),
            max_burst: u16::from_be_bytes(buf[4..6].try_into().unwrap()),
            recovered: u16::from_be_bytes(buf[6..8].try_into().unwrap()),
            echo_ts_ms: u32::from_be_bytes(buf[8..12].try_into().unwrap()),
            tx_ts_ms: u32::from_be_bytes(buf[12..16].try_into().unwrap()),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub key_id: u64,
    pub kind: u8,
    pub session: u64,
    pub sequence: u64,
    pub group: u64,
    pub index: u16,
    pub data: u8,
    pub parity: u8,
    pub payload: Vec<u8>,
}

pub fn derive_key(raw: &str) -> [u8; 32] {
    *blake3::hash(raw.as_bytes()).as_bytes()
}

pub fn v3_selector_prefix(key_id: u64) -> [u8; V3_SELECTOR_PREFIX] {
    let mut hasher = Hasher::new();
    hasher.update(b"smart-fec-v3-selector");
    hasher.update(&key_id.to_be_bytes());
    hasher.finalize().as_bytes()[..V3_SELECTOR_PREFIX]
        .try_into()
        .unwrap()
}

impl Frame {
    pub fn encode_wire(&self, key: &[u8; 32]) -> Result<Vec<u8>> {
        if self.payload.len() > u16::MAX as usize {
            bail!("frame payload too large");
        }
        let mut inner = Vec::with_capacity(V3_INNER_HEADER + self.payload.len());
        inner.push(self.kind);
        inner.extend_from_slice(&self.session.to_be_bytes());
        inner.extend_from_slice(&self.sequence.to_be_bytes());
        inner.extend_from_slice(&self.group.to_be_bytes());
        inner.extend_from_slice(&self.index.to_be_bytes());
        inner.push(self.data);
        inner.push(self.parity);
        inner.extend_from_slice(&(self.payload.len() as u16).to_be_bytes());
        inner.extend_from_slice(&self.payload);

        let mut nonce = [0u8; V3_NONCE];
        let mut rng = rand::thread_rng();
        rng.fill_bytes(&mut nonce);

        let cipher = XChaCha20Poly1305::new(key.into());
        let ciphertext = cipher
            .encrypt(XNonce::from_slice(&nonce), inner.as_ref())
            .map_err(|_| anyhow!("v3 encryption failed"))?;

        let mut out = Vec::with_capacity(V3_SELECTOR + V3_NONCE + ciphertext.len());
        out.extend_from_slice(&v3_selector_prefix(self.key_id));
        let mut random_suffix = [0u8; V3_SELECTOR_PREFIX];
        rng.fill_bytes(&mut random_suffix);
        out.extend_from_slice(&random_suffix);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    pub fn decode_v3(buf: &[u8], key_id: u64, key: &[u8; 32]) -> Result<Self> {
        if buf.len() < V3_OVERHEAD || buf[..V3_SELECTOR_PREFIX] != v3_selector_prefix(key_id) {
            bail!("invalid v3 envelope");
        }
        let nonce = XNonce::from_slice(&buf[V3_SELECTOR..V3_SELECTOR + V3_NONCE]);
        let cipher = XChaCha20Poly1305::new(key.into());
        let inner = cipher
            .decrypt(nonce, &buf[V3_SELECTOR + V3_NONCE..])
            .map_err(|_| anyhow!("v3 authentication failed"))?;
        if inner.len() < V3_INNER_HEADER {
            bail!("short v3 payload");
        }
        let payload_len = u16::from_be_bytes(inner[29..31].try_into().unwrap()) as usize;
        if V3_INNER_HEADER + payload_len != inner.len() {
            bail!("bad v3 length");
        }
        Ok(Self {
            key_id,
            kind: inner[0],
            session: u64::from_be_bytes(inner[1..9].try_into().unwrap()),
            sequence: u64::from_be_bytes(inner[9..17].try_into().unwrap()),
            group: u64::from_be_bytes(inner[17..25].try_into().unwrap()),
            index: u16::from_be_bytes(inner[25..27].try_into().unwrap()),
            data: inner[27],
            parity: inner[28],
            payload: inner[V3_INNER_HEADER..].to_vec(),
        })
    }
}

/// Server-side selector lookup + authenticated V3 frame decoding.
pub fn decode_server_frame(
    buf: &[u8],
    selectors: &HashMap<[u8; V3_SELECTOR_PREFIX], (u64, [u8; 32])>,
) -> Result<(Frame, [u8; 32])> {
    if buf.len() < V3_OVERHEAD {
        bail!("short v3 frame");
    }
    let prefix: [u8; V3_SELECTOR_PREFIX] = buf[..V3_SELECTOR_PREFIX].try_into().unwrap();
    let &(key_id, key) = selectors
        .get(&prefix)
        .ok_or_else(|| anyhow!("unknown v3 selector"))?;
    let frame = Frame::decode_v3(buf, key_id, &key)?;
    Ok((frame, key))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v3_frame_roundtrip_and_tamper_rejection() {
        let key = derive_key("super-secret-device-key-32-chars!!");
        let frame = Frame {
            key_id: 42,
            kind: KIND_DATA,
            session: 999,
            sequence: 7,
            group: 3,
            index: 1,
            data: 10,
            parity: 2,
            payload: b"hello-v3-tunnel".to_vec(),
        };
        let wire = frame.encode_wire(&key).unwrap();
        assert_eq!(wire.len(), V3_OVERHEAD + frame.payload.len());

        let decoded = Frame::decode_v3(&wire, 42, &key).unwrap();
        assert_eq!(decoded, frame);

        // Wrong key_id or tampered byte must fail.
        assert!(Frame::decode_v3(&wire, 43, &key).is_err());
        let mut tampered = wire.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(Frame::decode_v3(&tampered, 42, &key).is_err());
    }

    #[test]
    fn link_report_roundtrip() {
        let r = LinkReport {
            loss_ppm: 42_500,
            max_burst: 3,
            recovered: 12,
            echo_ts_ms: 123_456,
            tx_ts_ms: 123_500,
        };
        let encoded = r.encode();
        assert_eq!(LinkReport::decode(&encoded).unwrap(), r);
        assert!(LinkReport::decode(&[0u8; 4]).is_err());
    }
}
