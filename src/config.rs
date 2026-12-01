//! Configuration model (TOML + CLI merge), validation, and keyring management.

use crate::protocol::{derive_key, v3_selector_prefix, V3_SELECTOR_PREFIX};
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

pub const MAX_DEVICE_KEYS: usize = 65_536;

#[derive(Clone, Debug)]
pub struct ClientConfig {
    pub listen: SocketAddr,
    pub server: SocketAddr,
    pub key_id: u64,
    pub key: String,
    pub rate_mbps: f64,
    pub flush_ms: u64,
    pub metrics_listen: Option<SocketAddr>,
}

#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub listen: SocketAddr,
    pub upstream: SocketAddr,
    pub keyring: PathBuf,
    pub max_sessions: usize,
    pub session_idle_secs: u64,
    pub rate_mbps: f64,
    pub flush_ms: u64,
    pub metrics_listen: Option<SocketAddr>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientFileConfig {
    pub listen: Option<SocketAddr>,
    pub server: Option<SocketAddr>,
    pub key_id: Option<u64>,
    pub key: Option<String>,
    pub rate_mbps: Option<f64>,
    pub flush_ms: Option<u64>,
    pub metrics_listen: Option<SocketAddr>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerFileConfig {
    pub listen: Option<SocketAddr>,
    pub upstream: Option<SocketAddr>,
    pub keyring: Option<PathBuf>,
    pub max_sessions: Option<usize>,
    pub session_idle_secs: Option<u64>,
    pub rate_mbps: Option<f64>,
    pub flush_ms: Option<u64>,
    pub metrics_listen: Option<SocketAddr>,
}

impl ClientFileConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("read client config {}", path.display()))?;
        toml::from_str(&text).with_context(|| format!("parse client config {}", path.display()))
    }
}

impl ServerFileConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("read server config {}", path.display()))?;
        toml::from_str(&text).with_context(|| format!("parse server config {}", path.display()))
    }
}

impl ClientConfig {
    pub fn validate(&self) -> Result<()> {
        if self.key_id == 0 {
            bail!("key_id must be non-zero");
        }
        if self.key.is_empty() || self.key.chars().any(char::is_whitespace) {
            bail!("key must be non-empty and contain no whitespace");
        }
        validate_rate_mbps(self.rate_mbps)?;
        validate_flush_ms(self.flush_ms)?;
        Ok(())
    }
}

impl ServerConfig {
    pub fn validate(&self) -> Result<Keyring> {
        if self.max_sessions == 0 || self.max_sessions > 65_536 {
            bail!("max_sessions must be between 1 and 65536");
        }
        if !(10..=86_400).contains(&self.session_idle_secs) {
            bail!("session_idle_secs must be between 10 and 86400");
        }
        validate_rate_mbps(self.rate_mbps)?;
        validate_flush_ms(self.flush_ms)?;
        Keyring::load(&self.keyring)
    }
}

pub fn validate_rate_mbps(rate_mbps: f64) -> Result<()> {
    if !rate_mbps.is_finite() || !(1.0..=1_000.0).contains(&rate_mbps) {
        bail!("rate_mbps must be between 1.0 and 1000.0");
    }
    Ok(())
}

pub fn validate_flush_ms(flush_ms: u64) -> Result<()> {
    if !(1..=100).contains(&flush_ms) {
        bail!("flush_ms must be between 1 and 100");
    }
    Ok(())
}

/// Loaded device keyring with precomputed V3 selector lookup table.
#[derive(Clone, Debug)]
pub struct Keyring {
    pub keys: HashMap<u64, [u8; 32]>,
    pub selectors: HashMap<[u8; V3_SELECTOR_PREFIX], (u64, [u8; 32])>,
}

impl Keyring {
    pub fn load(path: &Path) -> Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(path)
                .with_context(|| format!("stat keyring {}", path.display()))?
                .permissions()
                .mode();
            if mode & 0o077 != 0 {
                bail!(
                    "keyring {} must not be group/world accessible (chmod 0600)",
                    path.display()
                );
            }
        }
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("read keyring {}", path.display()))?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self> {
        let mut keys = HashMap::new();
        for (line_no, raw_line) in text.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.split_whitespace();
            let id_raw = parts
                .next()
                .ok_or_else(|| anyhow::anyhow!("keyring line {}: missing key_id", line_no + 1))?;
            let secret = parts
                .next()
                .ok_or_else(|| anyhow::anyhow!("keyring line {}: missing secret", line_no + 1))?;
            if parts.next().is_some() {
                bail!("keyring line {}: unexpected extra fields", line_no + 1);
            }
            let key_id: u64 = id_raw
                .parse()
                .with_context(|| format!("keyring line {}: invalid key_id", line_no + 1))?;
            if key_id == 0 {
                bail!("keyring line {}: key_id 0 is reserved", line_no + 1);
            }
            if keys.len() >= MAX_DEVICE_KEYS {
                bail!("keyring exceeds maximum {MAX_DEVICE_KEYS} device keys");
            }
            if keys.insert(key_id, derive_key(secret)).is_some() {
                bail!("keyring line {}: duplicate key_id {key_id}", line_no + 1);
            }
        }
        if keys.is_empty() {
            bail!("keyring contains no device keys");
        }
        let mut selectors = HashMap::with_capacity(keys.len());
        for (&key_id, &device_key) in &keys {
            if selectors
                .insert(v3_selector_prefix(key_id), (key_id, device_key))
                .is_some()
            {
                bail!("keyring contains a V3 selector collision for key_id {key_id}");
            }
        }
        Ok(Self { keys, selectors })
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_keyring_valid_and_errors() {
        let kr = Keyring::parse("# comment\n1 secret-a\n2 secret-b\n").unwrap();
        assert_eq!(kr.len(), 2);
        assert!(Keyring::parse("").is_err());
        assert!(Keyring::parse("0 secret-a\n").is_err());
        assert!(Keyring::parse("1 secret-a\n1 secret-b\n").is_err());
        assert!(Keyring::parse("1 secret-a extra\n").is_err());
    }

    #[test]
    fn toml_file_config_parses_and_rejects_unknown_fields() {
        let cfg: ClientFileConfig = toml::from_str(
            r#"
            listen = "127.0.0.1:3333"
            server = "203.0.113.10:443"
            key_id = 7
            key = "my-secret-key"
            rate_mbps = 30.0
            flush_ms = 5
            "#,
        )
        .unwrap();
        assert_eq!(cfg.key_id, Some(7));
        assert!(toml::from_str::<ClientFileConfig>("unknown_key = 1\n").is_err());
    }
}
