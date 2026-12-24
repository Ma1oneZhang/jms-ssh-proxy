use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use russh::client::{self, AuthResult, KeyboardInteractiveAuthResponse};
use russh::keys::PublicKey;
use russh::keys::known_hosts;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_socks::tcp::Socks5Stream;
use tracing::warn;
use url::Url;

use crate::config::Config;
use crate::jms::ConnectionToken;

pub struct KokoClientHandler {
    host: String,
    port: u16,
    known_hosts: Option<std::path::PathBuf>,
}

impl client::Handler for KokoClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKey,
    ) -> std::result::Result<bool, Self::Error> {
        let Some(kh_path) = &self.known_hosts else {
            return Ok(true);
        };
        match known_hosts::check_known_hosts_path(&self.host, self.port, server_public_key, kh_path)
        {
            Ok(true) => Ok(true),
            Ok(false) => {
                warn!(
                    "KoKo host key for [{}:{}] not found in {}; accepting because connection token authenticates session (set JMS_KNOWN_HOSTS or add host key to pin)",
                    self.host,
                    self.port,
                    kh_path.display()
                );
                Ok(true)
            }
            Err(e) => {
                warn!(
                    "known_hosts check error for [{}:{}] against {}: {e}",
                    self.host,
                    self.port,
                    kh_path.display()
                );
                Ok(false)
            }
        }
    }
}

async fn dial_tcp_or_socks(cfg: &Config) -> Result<TcpStream> {
    let dest = (cfg.koko_host.as_str(), cfg.koko_port);
    if let Some(proxy_str) = &cfg.socks_proxy {
        let url = Url::parse(proxy_str)
            .with_context(|| format!("invalid JMS_SOCKS_PROXY {proxy_str:?}"))?;
        let proxy_host = url
            .host_str()
            .ok_or_else(|| anyhow::anyhow!("SOCKS proxy URL missing host"))?;
        let proxy_port = url.port().unwrap_or(1080);
        let proxy_addr = format!("{proxy_host}:{proxy_port}");

        let stream = timeout(
            cfg.connect_timeout,
            Socks5Stream::connect(proxy_addr.as_str(), dest),
        )
        .await
        .with_context(|| {
            format!(
                "timed out connecting to {}:{} via SOCKS5 {}",
                cfg.koko_host, cfg.koko_port, proxy_addr
            )
        })?
        .with_context(|| {
            format!(
                "SOCKS5 connect to {}:{} via {} failed",
                cfg.koko_host, cfg.koko_port, proxy_addr
            )
        })?;
        Ok(stream.into_inner())
    } else {
        let stream = timeout(cfg.connect_timeout, TcpStream::connect(dest))
            .await
            .with_context(|| {
                format!(
                    "timed out connecting directly to {}:{}",
                    cfg.koko_host, cfg.koko_port
                )
            })?
            .with_context(|| {
                format!("TCP connect to {}:{} failed", cfg.koko_host, cfg.koko_port)
            })?;
        Ok(stream)
    }
}

pub async fn connect_koko(
    cfg: &Config,
    token: &ConnectionToken,
) -> Result<client::Handle<KokoClientHandler>> {
    let stream = dial_tcp_or_socks(cfg).await?;
    let _ = stream.set_nodelay(true);

    let ssh_cfg = Arc::new(client::Config {
        window_size: 8 * 1024 * 1024,
        maximum_packet_size: 32768,
        channel_buffer_size: 1024,
        nodelay: true,
        keepalive_interval: Some(Duration::from_secs(30)),
        keepalive_max: 3,
        ..Default::default()
    });
    let handler = KokoClientHandler {
        host: cfg.koko_host.clone(),
        port: cfg.koko_port,
        known_hosts: cfg.known_hosts.clone(),
    };

    let mut handle = timeout(
        cfg.connect_timeout,
        client::connect_stream(ssh_cfg, stream, handler),
    )
    .await
    .context("SSH handshake with KoKo timed out")?
    .context("SSH handshake with KoKo failed")?;

    let koko_user = format!("JMS-{}", token.id);
    let auth_res = handle
        .authenticate_password(koko_user.clone(), token.value.clone())
        .await
        .context("KoKo password auth error")?;

    if matches!(auth_res, AuthResult::Success) {
        return Ok(handle);
    }

    // Fallback: some KoKo configurations accept token value via keyboard-interactive.
    let mut ki = handle
        .authenticate_keyboard_interactive_start(koko_user, None)
        .await
        .context("KoKo keyboard-interactive start failed")?;
    for _ in 0..4 {
        match ki {
            KeyboardInteractiveAuthResponse::Success => return Ok(handle),
            KeyboardInteractiveAuthResponse::Failure { .. } => {
                bail!("KoKo rejected connection token JMS-{}", token.id);
            }
            KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                let responses = vec![token.value.clone(); prompts.len()];
                ki = handle
                    .authenticate_keyboard_interactive_respond(responses)
                    .await
                    .context("KoKo keyboard-interactive respond failed")?;
            }
        }
    }

    bail!("KoKo authentication did not complete for JMS-{}", token.id)
}
