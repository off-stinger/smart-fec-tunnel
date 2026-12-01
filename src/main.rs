use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use smart_fec_tunnel::config::{ClientConfig, ClientFileConfig, ServerConfig, ServerFileConfig};
use smart_fec_tunnel::{client, server};
use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(version, about = "Lightweight, adaptive, encrypted UDP FEC tunnel")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Run the UDP FEC tunnel client (e.g. on OpenWrt)
    Client {
        /// Optional TOML configuration file (CLI flags override file values)
        #[arg(long)]
        config: Option<PathBuf>,
        /// Validate configuration and exit without starting
        #[arg(long)]
        check: bool,
        #[arg(long)]
        listen: Option<SocketAddr>,
        #[arg(long)]
        server: Option<SocketAddr>,
        #[arg(long, env = "SMART_FEC_KEY")]
        key: Option<String>,
        #[arg(long, env = "SMART_FEC_KEY_ID")]
        key_id: Option<u64>,
        #[arg(long)]
        rate_mbps: Option<f64>,
        #[arg(long)]
        flush_ms: Option<u64>,
        /// Optional local JSON metrics endpoint (e.g. 127.0.0.1:9099)
        #[arg(long)]
        metrics_listen: Option<SocketAddr>,
    },
    /// Run the multi-user UDP FEC tunnel server (e.g. on Linux VPS)
    Server {
        /// Optional TOML configuration file (CLI flags override file values)
        #[arg(long)]
        config: Option<PathBuf>,
        /// Validate configuration and keyring, then exit without starting
        #[arg(long)]
        check: bool,
        #[arg(long)]
        listen: Option<SocketAddr>,
        #[arg(long)]
        upstream: Option<SocketAddr>,
        /// Device keyring file: one `key_id secret` per line (chmod 0600)
        #[arg(long, env = "SMART_FEC_KEYRING")]
        keyring: Option<PathBuf>,
        #[arg(long)]
        max_sessions: Option<usize>,
        #[arg(long)]
        session_idle_secs: Option<u64>,
        #[arg(long)]
        rate_mbps: Option<f64>,
        #[arg(long)]
        flush_ms: Option<u64>,
        /// Optional local JSON metrics endpoint (e.g. 127.0.0.1:9099)
        #[arg(long)]
        metrics_listen: Option<SocketAddr>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "smart_fec_tunnel=info".into()),
        )
        .init();

    let cli = Cli::parse();
    match cli.command {
        Command::Client {
            config,
            check,
            listen,
            server: server_addr,
            key,
            key_id,
            rate_mbps,
            flush_ms,
            metrics_listen,
        } => {
            let file = match config {
                Some(path) => ClientFileConfig::load(&path)?,
                None => ClientFileConfig::default(),
            };
            let cfg = ClientConfig {
                listen: listen
                    .or(file.listen)
                    .unwrap_or_else(|| "127.0.0.1:3333".parse().unwrap()),
                server: server_addr
                    .or(file.server)
                    .context("missing --server (or `server` in config file)")?,
                key_id: key_id
                    .or(file.key_id)
                    .context("missing --key-id / SMART_FEC_KEY_ID (or `key_id` in config file)")?,
                key: key
                    .or(file.key)
                    .context("missing --key / SMART_FEC_KEY (or `key` in config file)")?,
                rate_mbps: rate_mbps.or(file.rate_mbps).unwrap_or(30.0),
                flush_ms: flush_ms.or(file.flush_ms).unwrap_or(5),
                metrics_listen: metrics_listen.or(file.metrics_listen),
            };
            cfg.validate()?;
            if check {
                println!(
                    "client config OK: listen={} server={} key_id={} rate_mbps={} flush_ms={}",
                    cfg.listen, cfg.server, cfg.key_id, cfg.rate_mbps, cfg.flush_ms
                );
                return Ok(());
            }
            client::run(cfg).await
        }
        Command::Server {
            config,
            check,
            listen,
            upstream,
            keyring,
            max_sessions,
            session_idle_secs,
            rate_mbps,
            flush_ms,
            metrics_listen,
        } => {
            let file = match config {
                Some(path) => ServerFileConfig::load(&path)?,
                None => ServerFileConfig::default(),
            };
            let cfg = ServerConfig {
                listen: listen
                    .or(file.listen)
                    .unwrap_or_else(|| "0.0.0.0:443".parse().unwrap()),
                upstream: upstream
                    .or(file.upstream)
                    .unwrap_or_else(|| "127.0.0.1:4443".parse().unwrap()),
                keyring: keyring.or(file.keyring).context(
                    "missing --keyring / SMART_FEC_KEYRING (or `keyring` in config file)",
                )?,
                max_sessions: max_sessions.or(file.max_sessions).unwrap_or(1024),
                session_idle_secs: session_idle_secs.or(file.session_idle_secs).unwrap_or(120),
                rate_mbps: rate_mbps.or(file.rate_mbps).unwrap_or(30.0),
                flush_ms: flush_ms.or(file.flush_ms).unwrap_or(5),
                metrics_listen: metrics_listen.or(file.metrics_listen),
            };
            let kr = cfg.validate()?;
            if check {
                println!(
                    "server config OK: listen={} upstream={} keys={} max_sessions={} rate_mbps={} flush_ms={}",
                    cfg.listen,
                    cfg.upstream,
                    kr.len(),
                    cfg.max_sessions,
                    cfg.rate_mbps,
                    cfg.flush_ms
                );
                return Ok(());
            }
            server::run(cfg).await
        }
    }
}
