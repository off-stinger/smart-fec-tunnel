//! Non-blocking slot-reservation token-bucket pacer.
//!
//! Uses a short synchronous mutex purely to compute the next send instant,
//! never holding a lock across `.await`. This eliminates cross-session head-of-line
//! stalls and keeps socket receive loops completely responsive.

use crate::config::validate_rate_mbps;
use crate::protocol::MAX_V3_WIRE_LEN;
use anyhow::Result;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug)]
struct PacerState {
    bytes_per_second: f64,
    capacity: f64,
    tokens: f64,
    updated: Instant,
}

#[derive(Debug)]
pub struct SharedPacer {
    inner: Mutex<PacerState>,
}

impl SharedPacer {
    pub fn new(rate_mbps: f64) -> Result<Self> {
        validate_rate_mbps(rate_mbps)?;
        let bytes_per_second = rate_mbps * 1_000_000.0 / 8.0;
        // 4 ms burst budget matches OpenWrt timer granularity while ensuring one
        // maximum-size V3 wire frame (1419 B) always fits without going negative.
        let capacity = (bytes_per_second * 0.004).max(MAX_V3_WIRE_LEN as f64);
        Ok(Self {
            inner: Mutex::new(PacerState {
                bytes_per_second,
                capacity,
                tokens: capacity,
                updated: Instant::now(),
            }),
        })
    }

    /// Reserve bandwidth for `bytes` and return the instant when the caller may send.
    /// Never blocks or sleeps while holding the mutex.
    pub fn reserve(&self, bytes: usize) -> Option<Instant> {
        let mut st = self.inner.lock().expect("pacer mutex poisoned");
        let now = Instant::now();
        if now > st.updated {
            let elapsed = now.duration_since(st.updated).as_secs_f64();
            st.tokens = (st.tokens + elapsed * st.bytes_per_second).min(st.capacity);
            st.updated = now;
        }

        let needed = (bytes as f64).min(st.capacity);
        if st.tokens >= needed {
            st.tokens -= needed;
            return None;
        }

        // Sleep only for the actual deficit (not a full bucket refill), preventing
        // artificial 3-4 ms jitter spikes on small deficits.
        let deficit = needed - st.tokens;
        let delay = Duration::from_secs_f64(deficit / st.bytes_per_second);
        let send_at = st.updated + delay;
        st.updated = send_at;
        st.tokens = 0.0;

        (send_at > now).then_some(send_at)
    }

    /// Async helper that waits outside the lock until the reserved send slot arrives.
    pub async fn pace(&self, bytes: usize) {
        if let Some(until) = self.reserve(bytes) {
            tokio::time::sleep_until(tokio::time::Instant::from_std(until)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn low_rate_v3_max_frame_fits_without_negative_tokens() {
        let pacer = SharedPacer::new(1.0).unwrap();
        // First full V3 frame fits in initial capacity with zero wait.
        assert!(pacer.reserve(MAX_V3_WIRE_LEN).is_none());
        let st = pacer.inner.lock().unwrap();
        assert!(st.tokens >= 0.0);
        assert!(st.capacity >= MAX_V3_WIRE_LEN as f64);
    }

    #[test]
    fn concurrent_reservations_spread_slots_without_blocking() {
        let pacer = SharedPacer::new(10.0).unwrap();
        // Drain initial 4 ms burst (~5000 B).
        for _ in 0..4 {
            let _ = pacer.reserve(MAX_V3_WIRE_LEN);
        }
        let t1 = pacer.reserve(MAX_V3_WIRE_LEN).expect("first delayed slot");
        let t2 = pacer.reserve(MAX_V3_WIRE_LEN).expect("second delayed slot");
        assert!(t2 > t1);
        // Each 1419 B frame at 10 Mbps (~1.25 MB/s) is ~1.135 ms apart, not a full 4 ms bucket.
        let delta = t2.duration_since(t1);
        assert!(delta < Duration::from_millis(2));
    }
}
