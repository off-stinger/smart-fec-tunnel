//! Adaptive Reed-Solomon FEC engine with RS matrix caching, burst/RTT awareness,
//! zero-buffer parity=0 fast path, and throttled pruning.

use crate::protocol::{
    Frame, LinkReport, CHUNK, FRAGMENT_HEADER, KIND_DATA, KIND_PARITY, KIND_REPORT,
    LOSS_SAMPLE_UNAVAILABLE, SHARD,
};
use anyhow::{bail, Result};
use reed_solomon_erasure::galois_8::ReedSolomon;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::{Duration, Instant};

pub const DATA_SHARDS: usize = 10;
pub const MAX_PARITY: usize = 4;
pub const GROUP_TTL: Duration = Duration::from_secs(2);
pub const REASSEMBLY_TTL: Duration = Duration::from_secs(3);
pub const REORDER_WINDOW: u64 = 64;
pub const LOW_RATE_REORDER_WINDOW: u64 = 4;
pub const LOW_RATE_REPORT_WINDOW: Duration = Duration::from_millis(500);
pub const MAX_GROUPS: usize = 2048;
pub const MAX_REASSEMBLIES: usize = 4096;
pub const PRUNE_INTERVAL: Duration = Duration::from_millis(250);
pub const PRUNE_FRAME_STRIDE: u32 = 64;

/// Enter FEC bypass when loss stays >= 30% (or severe burst congestion).
pub const FEC_BYPASS_LOSS_PPM: u32 = 300_000;
/// Exit FEC bypass only after loss drops below 22% (hysteresis prevents 0 <-> 4 oscillation).
pub const FEC_BYPASS_EXIT_LOSS_PPM: u32 = 220_000;
/// Contiguous missing sequence run considered severe burst congestion.
pub const SEVERE_BURST_LEN: u16 = 6;

/// Cache of pre-built Reed-Solomon codecs keyed by `(data_shards, parity_shards)`.
#[derive(Default)]
pub struct RsCache {
    codecs: HashMap<(usize, usize), ReedSolomon>,
}

impl std::fmt::Debug for RsCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RsCache")
            .field("cached_pairs", &self.codecs.len())
            .finish()
    }
}

impl RsCache {
    pub fn get_or_create(&mut self, data: usize, parity: usize) -> Result<&ReedSolomon> {
        use std::collections::hash_map::Entry;
        match self.codecs.entry((data, parity)) {
            Entry::Occupied(entry) => Ok(entry.into_mut()),
            Entry::Vacant(entry) => Ok(entry.insert(ReedSolomon::new(data, parity)?)),
        }
    }
}

#[derive(Debug, Default)]
pub struct Adaptive {
    pub parity: usize,
    bad: u8,
    good: u16,
    pub last_loss_ppm: u32,
    pub smoothed_loss_ppm: u32,
    pub last_max_burst: u16,
    pub smoothed_rtt_ms: Option<u32>,
    unavailable_reports: u8,
    bypass_streak: u8,
    pub bypassed: bool,
}

impl Adaptive {
    pub fn target(loss_ppm: u32) -> usize {
        match loss_ppm {
            0..=9_999 => 0,         // < 1%
            10_000..=49_999 => 1,   // 1% - 5%
            50_000..=99_999 => 2,   // 5% - 10%
            100_000..=199_999 => 3, // 10% - 20%
            _ => 4,                 // >= 20%
        }
    }

    pub fn update_rtt(&mut self, rtt_ms: u32) {
        if rtt_ms == 0 || rtt_ms > 30_000 {
            return;
        }
        self.smoothed_rtt_ms = Some(match self.smoothed_rtt_ms {
            Some(prev) => ((prev as u64 * 3 + rtt_ms as u64) / 4) as u32,
            None => rtt_ms,
        });
    }

    pub fn report(&mut self, report: LinkReport) {
        let loss = report.loss_ppm;
        if loss == LOSS_SAMPLE_UNAVAILABLE {
            self.unavailable_reports = self.unavailable_reports.saturating_add(1);
            // Reports arrive every 2s. After 30s idle, step down stale parity by 1.
            if self.unavailable_reports >= 15 {
                self.parity = self.parity.saturating_sub(1);
                self.unavailable_reports = 0;
                if self.parity == 0 {
                    self.smoothed_loss_ppm = 0;
                    self.last_loss_ppm = 0;
                    self.last_max_burst = 0;
                }
            }
            return;
        }

        self.unavailable_reports = 0;
        self.last_loss_ppm = loss;
        self.last_max_burst = report.max_burst;
        self.smoothed_loss_ppm = ((self.smoothed_loss_ppm as u64 * 3 + loss as u64) / 4) as u32;

        // Severe loss or heavy burst congestion -> accumulate streak before bypass.
        let severe_congestion = loss >= FEC_BYPASS_LOSS_PPM
            || (report.max_burst >= SEVERE_BURST_LEN && loss >= 200_000);
        if severe_congestion {
            self.bypass_streak = self.bypass_streak.saturating_add(1);
            self.good = 0;
            if self.bypass_streak >= 3 {
                self.parity = 0;
                self.bad = 0;
                self.good = 0;
                self.unavailable_reports = 0;
                self.bypassed = true;
            }
            return;
        }

        self.bypass_streak = 0;

        if self.bypassed {
            // Hysteresis: remain bypassed until loss clearly recedes below 22%.
            if loss >= FEC_BYPASS_EXIT_LOSS_PPM || report.max_burst >= SEVERE_BURST_LEN {
                return;
            }
            // Probe recovery conservatively (at most parity=2) and reset EWMA so we
            // never snap straight from 0 -> 4 and re-trigger congestion collapse.
            self.smoothed_loss_ppm = loss;
            let target = Self::target(loss);
            self.parity = target.min(2);
            self.bad = 0;
            self.good = 0;
            self.bypassed = false;
            return;
        }

        let target = Self::target(self.smoothed_loss_ppm);
        if target > self.parity {
            self.bad = self.bad.saturating_add(1);
            self.good = 0;
            // Random/scattered loss (max_burst <= 2) responds quickly to RS-FEC:
            // escalate on the first sample when loss >= 5%, otherwise require 2 samples.
            let needed = if report.max_burst <= 2 && loss >= 50_000 {
                1
            } else {
                2
            };
            if self.bad >= needed {
                self.parity = (self.parity + 1).min(MAX_PARITY);
                self.bad = 0;
            }
        } else if target < self.parity {
            self.good = self.good.saturating_add(1);
            self.bad = self.bad.saturating_sub(1);
            if self.good >= 12 {
                self.parity -= 1;
                self.good = 0;
            }
        } else {
            self.bad = self.bad.saturating_sub(1);
            self.good = 0;
        }
    }
}

#[derive(Debug)]
pub struct Encoder {
    key_id: u64,
    session: u64,
    sequence: u64,
    packet: u64,
    group: u64,
    shards: Vec<Vec<u8>>,
    first_shard_at: Option<Instant>,
    pub adaptive: Adaptive,
    rs_cache: RsCache,
    /// Debug-only hook to pin parity for deterministic FEC recovery benchmarks.
    force_parity: Option<usize>,
}

impl Encoder {
    pub fn new(session: u64, key_id: u64) -> Self {
        #[cfg(debug_assertions)]
        let force_parity = std::env::var("SMART_FEC_FORCE_PARITY")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .map(|p| p.min(MAX_PARITY));
        #[cfg(not(debug_assertions))]
        let force_parity = None;

        Self {
            key_id,
            session,
            sequence: 1,
            packet: 1,
            group: 1,
            shards: Vec::with_capacity(DATA_SHARDS),
            first_shard_at: None,
            adaptive: Adaptive::default(),
            rs_cache: RsCache::default(),
            force_parity,
        }
    }

    pub fn has_pending(&self) -> bool {
        !self.shards.is_empty()
    }

    /// Returns the deadline at which pending shards should be flushed, anchored to
    /// the arrival of the first shard in the group rather than a fixed global tick.
    pub fn flush_deadline(&self, flush_interval: Duration) -> Option<Instant> {
        self.first_shard_at.map(|t| t + flush_interval)
    }

    pub fn report_frame(&mut self, report: LinkReport) -> Frame {
        let f = Frame {
            key_id: self.key_id,
            kind: KIND_REPORT,
            session: self.session,
            sequence: self.sequence,
            group: 0,
            index: 0,
            data: 0,
            parity: 0,
            payload: report.encode().to_vec(),
        };
        self.sequence += 1;
        f
    }

    pub fn encode_datagram(&mut self, payload: &[u8]) -> Result<Vec<Frame>> {
        let packet_id = self.packet;
        self.packet += 1;
        let count = payload.len().max(1).div_ceil(CHUNK);
        if count > u16::MAX as usize {
            bail!("datagram too large");
        }
        let mut frames = Vec::new();
        let chunks: Vec<&[u8]> = if payload.is_empty() {
            vec![&[]]
        } else {
            payload.chunks(CHUNK).collect()
        };
        for (idx, chunk) in chunks.into_iter().enumerate() {
            let mut shard = vec![0u8; FRAGMENT_HEADER + chunk.len()];
            shard[0..8].copy_from_slice(&packet_id.to_be_bytes());
            shard[8..10].copy_from_slice(&(idx as u16).to_be_bytes());
            shard[10..12].copy_from_slice(&(count as u16).to_be_bytes());
            shard[12..14].copy_from_slice(&(chunk.len() as u16).to_be_bytes());
            shard[14..14 + chunk.len()].copy_from_slice(chunk);
            if self.shards.is_empty() {
                self.first_shard_at = Some(Instant::now());
            }
            self.shards.push(shard);
            if self.shards.len() == DATA_SHARDS {
                frames.extend(self.flush()?);
            }
        }
        Ok(frames)
    }

    pub fn flush(&mut self) -> Result<Vec<Frame>> {
        if self.shards.is_empty() {
            return Ok(Vec::new());
        }
        let data = self.shards.len();
        let parity = if let Some(p) = self.force_parity {
            p.min(data)
        } else if self.adaptive.parity == 0 {
            0
        } else if data <= 2 && self.adaptive.smoothed_loss_ppm < 150_000 {
            // Avoid blind 100% overhead on tiny 1-2 shard partial groups under moderate loss.
            1
        } else if data < DATA_SHARDS {
            self.adaptive.parity.min(data)
        } else {
            (data * self.adaptive.parity).div_ceil(DATA_SHARDS)
        }
        .min(MAX_PARITY);

        let shard_len = self
            .shards
            .iter()
            .map(Vec::len)
            .max()
            .unwrap_or(FRAGMENT_HEADER);

        if parity > 0 {
            for shard in &mut self.shards {
                shard.resize(shard_len, 0);
            }
        }

        let mut frames = Vec::with_capacity(data + parity);
        if parity == 0 {
            for (index, shard) in self.shards.drain(..).enumerate() {
                frames.push(Frame {
                    key_id: self.key_id,
                    kind: KIND_DATA,
                    session: self.session,
                    sequence: self.sequence,
                    group: self.group,
                    index: index as u16,
                    data: data as u8,
                    parity: 0,
                    payload: shard,
                });
                self.sequence += 1;
            }
        } else {
            for (index, shard) in self.shards.iter().enumerate() {
                frames.push(Frame {
                    key_id: self.key_id,
                    kind: KIND_DATA,
                    session: self.session,
                    sequence: self.sequence,
                    group: self.group,
                    index: index as u16,
                    data: data as u8,
                    parity: parity as u8,
                    payload: shard.clone(),
                });
                self.sequence += 1;
            }
            let rs = self.rs_cache.get_or_create(data, parity)?;
            let mut all = std::mem::take(&mut self.shards);
            all.extend((0..parity).map(|_| vec![0u8; shard_len]));
            rs.encode(&mut all)?;
            for (p, parity_shard) in all.into_iter().skip(data).enumerate() {
                frames.push(Frame {
                    key_id: self.key_id,
                    kind: KIND_PARITY,
                    session: self.session,
                    sequence: self.sequence,
                    group: self.group,
                    index: (data + p) as u16,
                    data: data as u8,
                    parity: parity as u8,
                    payload: parity_shard,
                });
                self.sequence += 1;
            }
        }

        self.shards.clear();
        self.first_shard_at = None;
        self.group += 1;
        Ok(frames)
    }
}

#[derive(Debug)]
struct Group {
    created: Instant,
    data: usize,
    parity: usize,
    shards: Vec<Option<Vec<u8>>>,
    delivered: Vec<bool>,
}

#[derive(Debug)]
struct Reassembly {
    created: Instant,
    parts: Vec<Option<Vec<u8>>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SequenceReport {
    pub expected: u64,
    pub received: u64,
    pub missing: u64,
    pub sequence_gap_ppm: u32,
    pub max_burst: u16,
    pub recovered: u16,
    pub late: u64,
    pub duplicates: u64,
}

#[derive(Debug)]
pub struct Decoder {
    session: u64,
    highest_sequence: u64,
    finalized_sequence: u64,
    seen_sequences: BTreeSet<u64>,
    late_sequences: u64,
    duplicate_sequences: u64,
    recovered_shards: u64,
    last_report_at: Instant,
    last_prune_at: Instant,
    frames_since_prune: u32,
    groups: BTreeMap<u64, Group>,
    packets: HashMap<u64, Reassembly>,
    rs_cache: RsCache,
}

impl Decoder {
    pub fn new(session: u64) -> Self {
        let now = Instant::now();
        Self {
            session,
            highest_sequence: 0,
            finalized_sequence: 0,
            seen_sequences: BTreeSet::new(),
            late_sequences: 0,
            duplicate_sequences: 0,
            recovered_shards: 0,
            last_report_at: now,
            last_prune_at: now,
            frames_since_prune: 0,
            groups: BTreeMap::new(),
            packets: HashMap::new(),
            rs_cache: RsCache::default(),
        }
    }

    pub fn observe_seq(&mut self, seq: u64) -> bool {
        if self.highest_sequence == 0
            && self.finalized_sequence == 0
            && self.seen_sequences.is_empty()
        {
            self.finalized_sequence = seq.saturating_sub(1);
        }
        if seq <= self.finalized_sequence {
            self.late_sequences = self.late_sequences.saturating_add(1);
            return false;
        }
        self.highest_sequence = self.highest_sequence.max(seq);
        if !self.seen_sequences.insert(seq) {
            self.duplicate_sequences = self.duplicate_sequences.saturating_add(1);
            return false;
        }
        true
    }

    /// Dual-trigger sequence report:
    /// - High-rate path: >= 32 finalized sequences behind the 64-frame reorder window.
    /// - Low-rate path: >= 500ms elapsed and >= 8 finalized sequences behind a 4-frame window.
    pub fn sequence_report(&mut self) -> Option<SequenceReport> {
        self.sequence_report_at(Instant::now())
    }

    pub fn sequence_report_at(&mut self, now: Instant) -> Option<SequenceReport> {
        let high_cutoff = self.highest_sequence.saturating_sub(REORDER_WINDOW);
        let cutoff = if high_cutoff > self.finalized_sequence
            && (high_cutoff - self.finalized_sequence) >= 32
        {
            high_cutoff
        } else if now.duration_since(self.last_report_at) >= LOW_RATE_REPORT_WINDOW {
            let low_cutoff = self
                .highest_sequence
                .saturating_sub(LOW_RATE_REORDER_WINDOW);
            if low_cutoff > self.finalized_sequence && (low_cutoff - self.finalized_sequence) >= 8 {
                low_cutoff
            } else {
                return None;
            }
        } else {
            return None;
        };

        let start = self.finalized_sequence + 1;
        let expected = cutoff - self.finalized_sequence;

        // Single pass over seen_sequences in [start..=cutoff] to count received & max_burst.
        let mut received: u64 = 0;
        let mut max_burst: u64 = 0;
        let mut prev_seen = self.finalized_sequence;
        for &seq in self.seen_sequences.range(start..=cutoff) {
            received += 1;
            let gap = seq.saturating_sub(prev_seen + 1);
            if gap > max_burst {
                max_burst = gap;
            }
            prev_seen = seq;
        }
        let tail_gap = cutoff.saturating_sub(prev_seen);
        if tail_gap > max_burst {
            max_burst = tail_gap;
        }

        let missing = expected.saturating_sub(received);
        let gap_ppm = ((missing as u128 * 1_000_000) / expected as u128) as u32;

        self.seen_sequences = self.seen_sequences.split_off(&(cutoff + 1));
        self.finalized_sequence = cutoff;
        self.last_report_at = now;

        Some(SequenceReport {
            expected,
            received,
            missing,
            sequence_gap_ppm: gap_ppm.min(1_000_000),
            max_burst: max_burst.min(u16::MAX as u64) as u16,
            recovered: std::mem::take(&mut self.recovered_shards).min(u16::MAX as u64) as u16,
            late: std::mem::take(&mut self.late_sequences),
            duplicates: std::mem::take(&mut self.duplicate_sequences),
        })
    }

    fn fragment(&mut self, shard: &[u8]) -> Vec<Vec<u8>> {
        if shard.len() < FRAGMENT_HEADER || shard.len() > SHARD {
            return vec![];
        }
        let packet = u64::from_be_bytes(shard[0..8].try_into().unwrap());
        let idx = u16::from_be_bytes(shard[8..10].try_into().unwrap()) as usize;
        let count = u16::from_be_bytes(shard[10..12].try_into().unwrap()) as usize;
        let len = u16::from_be_bytes(shard[12..14].try_into().unwrap()) as usize;
        if count == 0
            || count > 64
            || idx >= count
            || len > CHUNK
            || FRAGMENT_HEADER + len > shard.len()
        {
            return vec![];
        }
        // Fast path for single-fragment datagrams (most TUIC/UDP packets): zero HashMap churn.
        if count == 1 {
            return vec![shard[14..14 + len].to_vec()];
        }
        let entry = self.packets.entry(packet).or_insert_with(|| Reassembly {
            created: Instant::now(),
            parts: vec![None; count],
        });
        if entry.parts.len() != count {
            return vec![];
        }
        entry.parts[idx] = Some(shard[14..14 + len].to_vec());
        if entry.parts.iter().all(Option::is_some) {
            let mut out = Vec::new();
            for p in &mut entry.parts {
                out.extend_from_slice(p.take().unwrap().as_slice());
            }
            self.packets.remove(&packet);
            return vec![out];
        }
        vec![]
    }

    pub fn frame(&mut self, frame: Frame) -> Result<Vec<Vec<u8>>> {
        if self.session != frame.session {
            bail!("session mismatch");
        }
        if !self.observe_seq(frame.sequence) {
            return Ok(vec![]);
        }
        if frame.kind == KIND_REPORT || !matches!(frame.kind, KIND_DATA | KIND_PARITY) {
            return Ok(vec![]);
        }

        let data = frame.data as usize;
        let parity = frame.parity as usize;
        if data == 0
            || data > 32
            || parity > 16
            || frame.index as usize >= data + parity
            || frame.payload.len() < FRAGMENT_HEADER
            || frame.payload.len() > SHARD
        {
            bail!("invalid fec frame");
        }

        self.maybe_prune();

        // Fast path: parity == 0 never needs RS reconstruction, so bypass `self.groups`
        // entirely. Deduplication is already enforced by `observe_seq(frame.sequence)`.
        if parity == 0 {
            return Ok(self.fragment(&frame.payload));
        }

        if !self.groups.contains_key(&frame.group) && self.groups.len() >= MAX_GROUPS {
            self.prune_now();
            if self.groups.len() >= MAX_GROUPS {
                bail!("too many fec groups");
            }
        }

        let pos = frame.index as usize;
        let (immediate, recovered) = {
            let g = self.groups.entry(frame.group).or_insert_with(|| Group {
                created: Instant::now(),
                data,
                parity,
                shards: vec![None; data + parity],
                delivered: vec![false; data],
            });
            if g.data != data || g.parity != parity {
                bail!("group mismatch");
            }
            let immediate = if pos < data && !g.delivered[pos] {
                g.delivered[pos] = true;
                Some(frame.payload.clone())
            } else {
                None
            };
            if g.shards[pos].is_none() {
                g.shards[pos] = Some(frame.payload);
            }
            let present = g.shards.iter().filter(|x| x.is_some()).count();
            let mut recovered = Vec::new();
            if present >= data && g.delivered.iter().any(|x| !*x) {
                let rs = self.rs_cache.get_or_create(data, parity)?;
                rs.reconstruct(&mut g.shards)?;
                for i in 0..data {
                    if !g.delivered[i] {
                        if let Some(shard) = g.shards[i].clone() {
                            recovered.push(shard);
                            self.recovered_shards = self.recovered_shards.saturating_add(1);
                        }
                        g.delivered[i] = true;
                    }
                }
            }
            (immediate, recovered)
        };

        let mut output = Vec::new();
        if let Some(s) = immediate {
            output.extend(self.fragment(&s));
        }
        for s in recovered {
            output.extend(self.fragment(&s));
        }
        Ok(output)
    }

    fn maybe_prune(&mut self) {
        self.frames_since_prune = self.frames_since_prune.saturating_add(1);
        if self.frames_since_prune >= PRUNE_FRAME_STRIDE
            || self.last_prune_at.elapsed() >= PRUNE_INTERVAL
        {
            self.prune_now();
        }
    }

    pub fn prune_now(&mut self) {
        let now = Instant::now();
        self.frames_since_prune = 0;
        self.last_prune_at = now;
        // Keep completed parity groups as short-lived tombstones so a late extra parity
        // shard cannot recreate the group and duplicate the inner datagram.
        self.groups
            .retain(|_, g| now.duration_since(g.created) < GROUP_TTL);
        self.packets
            .retain(|_, p| now.duration_since(p.created) < REASSEMBLY_TTL);
        if self.packets.len() > MAX_REASSEMBLIES {
            let mut oldest: Vec<_> = self
                .packets
                .iter()
                .map(|(id, p)| (*id, p.created))
                .collect();
            oldest.sort_unstable_by_key(|(_, created)| *created);
            for (id, _) in oldest
                .into_iter()
                .take(self.packets.len() - MAX_REASSEMBLIES)
            {
                self.packets.remove(&id);
            }
        }
    }

    #[cfg(test)]
    pub fn group_count(&self) -> usize {
        self.groups.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_report(loss_ppm: u32, max_burst: u16) -> LinkReport {
        LinkReport {
            loss_ppm,
            max_burst,
            recovered: 0,
            echo_ts_ms: 0,
            tx_ts_ms: 0,
        }
    }

    #[test]
    fn parity_zero_never_fills_groups_at_high_pps() {
        let mut enc = Encoder::new(1, 1);
        let mut dec = Decoder::new(1);
        assert_eq!(enc.adaptive.parity, 0);

        // 5000 distinct 1-shard groups (> MAX_GROUPS = 2048) must all pass cleanly.
        for i in 0..5000u32 {
            let payload = i.to_be_bytes();
            let mut frames = enc.encode_datagram(&payload).unwrap();
            frames.extend(enc.flush().unwrap());
            assert_eq!(frames.len(), 1);
            let out = dec.frame(frames.pop().unwrap()).unwrap();
            assert_eq!(out, vec![payload.to_vec()]);
        }
        assert_eq!(dec.group_count(), 0);
    }

    #[test]
    fn adaptive_bypass_hysteresis_prevents_zero_to_four_oscillation() {
        let mut a = Adaptive::default();
        // Drive parity up first.
        for _ in 0..6 {
            a.report(mk_report(120_000, 1));
        }
        assert!(a.parity >= 2);

        // 3 consecutive severe samples trigger bypass.
        for _ in 0..3 {
            a.report(mk_report(320_000, 3));
        }
        assert!(a.bypassed);
        assert_eq!(a.parity, 0);

        // Slight dip to 28% must stay bypassed (hysteresis < 22%).
        a.report(mk_report(280_000, 2));
        assert!(a.bypassed);
        assert_eq!(a.parity, 0);

        // Once below 22%, recover conservatively (<= 2, never snap to 4).
        a.report(mk_report(180_000, 2));
        assert!(!a.bypassed);
        assert!(a.parity <= 2 && a.parity >= 1);
    }

    #[test]
    fn adaptive_severe_burst_triggers_bypass() {
        let mut a = Adaptive {
            parity: 3,
            ..Default::default()
        };
        for _ in 0..3 {
            a.report(mk_report(220_000, SEVERE_BURST_LEN));
        }
        assert!(a.bypassed);
        assert_eq!(a.parity, 0);
    }

    #[test]
    fn low_rate_dual_trigger_produces_report_and_max_burst() {
        let mut dec = Decoder::new(7);
        // Receive sequences 1..=16, dropping 5, 6, 7 (a 3-packet burst).
        for seq in 1..=16u64 {
            if matches!(seq, 5..=7) {
                continue;
            }
            assert!(dec.observe_seq(seq));
        }
        // Immediately: below 32-packet high-rate window and < 500ms -> None.
        assert!(dec.sequence_report_at(dec.last_report_at).is_none());

        // After 600ms: low-rate trigger activates (cutoff = 16 - 4 = 12, expected = 12 >= 8).
        let later = dec.last_report_at + Duration::from_millis(600);
        let rep = dec.sequence_report_at(later).expect("low-rate report");
        assert_eq!(rep.expected, 12);
        assert_eq!(rep.missing, 3);
        assert_eq!(rep.max_burst, 3);
        assert_eq!(rep.sequence_gap_ppm, 250_000);
    }

    #[test]
    fn rs_cache_recovers_missing_shards() {
        let mut enc = Encoder::new(9, 1);
        enc.adaptive.parity = 2;
        enc.adaptive.smoothed_loss_ppm = 80_000;
        let mut dec = Decoder::new(9);

        let mut all_frames = Vec::new();
        for i in 0..DATA_SHARDS {
            let msg = vec![i as u8; 200];
            all_frames.extend(enc.encode_datagram(&msg).unwrap());
        }
        assert_eq!(all_frames.len(), DATA_SHARDS + 2);

        // Drop 2 data shards (indices 0 and 5).
        let mut recovered_msgs = Vec::new();
        for (idx, f) in all_frames.into_iter().enumerate() {
            if idx == 0 || idx == 5 {
                continue;
            }
            recovered_msgs.extend(dec.frame(f).unwrap());
        }
        assert_eq!(recovered_msgs.len(), DATA_SHARDS);
    }

    #[test]
    fn multi_fragment_large_datagram_roundtrip() {
        let mut enc = Encoder::new(11, 1);
        enc.adaptive.parity = 2;
        enc.adaptive.smoothed_loss_ppm = 80_000;
        let mut dec = Decoder::new(11);

        for size in [4096usize, 8192] {
            let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let mut frames = enc.encode_datagram(&payload).unwrap();
            frames.extend(enc.flush().unwrap());
            assert!(frames.len() >= 5);
            // Drop the first fragment to verify RS recovery + multi-fragment reassembly.
            let mut out = Vec::new();
            for (i, f) in frames.into_iter().enumerate() {
                if i == 0 {
                    continue;
                }
                out.extend(dec.frame(f).unwrap());
            }
            assert_eq!(out, vec![payload]);
        }
    }
}
