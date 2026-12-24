mod config;
mod jms;
mod koko;
mod proxy;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use russh::ChannelMsg;
use russh::server::{self, Server};
use serde_json::Value;
use tokio::io::{AsyncWriteExt, stderr, stdout};
use tokio::net::TcpListener;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

use crate::config::{
    Config, SftpMode, default_env_path, default_host_key_path, ensure_host_key,
    load_authorized_keys,
};
use crate::jms::JumpServerClient;
use crate::koko::connect_koko;
use crate::proxy::ProxyServerFactory;

#[derive(Parser)]
#[command(
    name = "jms-ssh-proxy",
    version,
    about = "Fast local SSH-to-JumpServer-KoKo proxy using JumpServer API Token / Access Key"
)]
struct Cli {
    /// Credentials env file path (default: ~/.jms.env)
    #[arg(long, default_value_os_t = default_env_path())]
    env: PathBuf,

    /// Enable verbose debug logs
    #[arg(short, long)]
    verbose: bool,

    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run local SSH forwarding daemon (socat-like local listener)
    Serve {
        /// Listen host (default: JMS_LISTEN_HOST or 127.0.0.1)
        #[arg(long)]
        host: Option<String>,
        /// Listen port (default: JMS_LISTEN_PORT or 22220)
        #[arg(long)]
        port: Option<u16>,
        /// Local Ed25519 SSH host key path
        #[arg(long, default_value_os_t = default_host_key_path())]
        host_key: PathBuf,
        /// Disable local public-key auth (only use when bound to 127.0.0.1)
        #[arg(long)]
        no_client_auth: bool,
        /// SFTP handling mode: "exec" (native sftp-server over exec, default) or "koko"
        #[arg(long)]
        sftp_mode: Option<String>,
    },
    /// End-to-end probe: API auth -> asset lookup -> connection-token -> KoKo SSH
    Probe {
        /// Target asset IP, hostname, or UUID (e.g. 192.0.2.10)
        target: String,
        /// Asset account (default: JMS_DEFAULT_ACCOUNT or root)
        #[arg(long)]
        account: Option<String>,
    },
    /// One-shot non-interactive command execution via KoKo
    Exec {
        /// Target asset IP, hostname, or UUID (e.g. 192.0.2.10)
        target: String,
        /// Asset account (default: JMS_DEFAULT_ACCOUNT or root)
        #[arg(long)]
        account: Option<String>,
        /// Remote command (prefix with --)
        #[arg(trailing_var_arg = true, required = true)]
        command: Vec<String>,
    },
    /// List permitted JumpServer assets
    Assets {
        /// Optional search filter (IP or name)
        #[arg(default_value = "")]
        query: String,
        /// Max number of results
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let filter = if cli.verbose {
        EnvFilter::new("jms_ssh_proxy=debug,russh=info")
    } else {
        EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| EnvFilter::new("jms_ssh_proxy=info,russh=warn"))
    };
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_writer(std::io::stderr)
        .init();

    match run(cli).await {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(1)
        }
    }
}

async fn run(cli: Cli) -> Result<ExitCode> {
    let mut cfg = Config::load(&cli.env)?;

    match cli.cmd {
        Command::Serve {
            host,
            port,
            host_key,
            no_client_auth,
            sftp_mode,
        } => {
            cfg.validate_ready(&cli.env)?;
            if no_client_auth {
                cfg.allow_no_client_auth = true;
            }
            if let Some(mode) = sftp_mode {
                cfg.sftp_mode = SftpMode::parse(&mode)?;
            }
            let listen_host = host.unwrap_or_else(|| cfg.listen_host.clone());
            let listen_port = port.unwrap_or(cfg.listen_port);
            let cfg = Arc::new(cfg);

            let key = ensure_host_key(&host_key)?;
            let authorized_keys = if cfg.allow_no_client_auth {
                Vec::new()
            } else {
                let keys = load_authorized_keys(&cfg.authorized_keys);
                if keys.is_empty() {
                    warn!(
                        "no local authorized_keys found; falling back to localhost unauthenticated mode"
                    );
                }
                keys
            };

            let jms = JumpServerClient::new(cfg.clone())?;
            let mut factory = ProxyServerFactory {
                cfg: cfg.clone(),
                jms,
                authorized_keys: Arc::new(authorized_keys),
            };

            let server_cfg = Arc::new(server::Config {
                keys: vec![key],
                window_size: 8 * 1024 * 1024,
                maximum_packet_size: 32768,
                channel_buffer_size: 1024,
                nodelay: true,
                auth_rejection_time: Duration::from_millis(50),
                auth_rejection_time_initial: Some(Duration::from_millis(0)),
                inactivity_timeout: Some(Duration::from_secs(3600)),
                keepalive_interval: Some(Duration::from_secs(30)),
                keepalive_max: 3,
                ..Default::default()
            });

            let bind_addr = format!("{listen_host}:{listen_port}");
            let listener = TcpListener::bind(&bind_addr)
                .await
                .with_context(|| format!("failed to bind {bind_addr}"))?;

            info!(
                "jms-ssh-proxy listening on {} -> {} (KoKo {}:{}, auth={}, sftp={}, socks={})",
                bind_addr,
                cfg.base_url,
                cfg.koko_host,
                cfg.koko_port,
                cfg.auth.mode_name(),
                cfg.sftp_mode.as_str(),
                cfg.socks_proxy.as_deref().unwrap_or("direct"),
            );

            let server_fut = factory.run_on_socket(server_cfg, &listener);
            let handle = server_fut.handle();
            tokio::select! {
                res = server_fut => {
                    res.context("SSH server loop error")?;
                }
                _ = shutdown_signal() => {
                    info!("shutdown signal received, closing listener");
                    handle.shutdown("shutdown".to_string());
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Probe { target, account } => {
            let account = account.unwrap_or_else(|| cfg.default_account.clone());
            println!("Base URL   : {}", cfg.base_url);
            println!("KoKo       : {}:{}", cfg.koko_host, cfg.koko_port);
            println!(
                "SOCKS proxy: {}",
                cfg.socks_proxy.as_deref().unwrap_or("(direct)")
            );
            println!("Auth mode  : {}", cfg.auth.mode_name());
            println!(
                "Org ID     : {}",
                if cfg.org_id.is_empty() {
                    "(default)"
                } else {
                    cfg.org_id.as_str()
                }
            );
            cfg.validate_ready(&cli.env)?;

            let cfg = Arc::new(cfg);
            let jms = JumpServerClient::new(cfg.clone())?;
            let prof = jms.profile().await?;
            println!(
                "[1/4] Profile OK   : username={} name={}",
                prof.get("username").and_then(Value::as_str).unwrap_or(""),
                prof.get("name").and_then(Value::as_str).unwrap_or("")
            );

            let asset = jms.resolve_asset(&target).await?;
            let acc_list: Vec<&str> = asset
                .accounts
                .iter()
                .map(|a| {
                    if !a.username.is_empty() {
                        a.username.as_str()
                    } else {
                        a.alias.as_str()
                    }
                })
                .collect();
            println!(
                "[2/4] Asset OK     : {} ({}, id={}, accounts={:?})",
                asset.address, asset.name, asset.asset_id, acc_list
            );

            let token = jms.create_connection_token(&target, &account, "ssh").await?;
            println!(
                "[3/4] Token OK     : JMS-{} (account={})",
                token.id, token.account
            );

            let res = run_oneshot_exec(&cfg, &token, "echo CHANNEL_OK && hostname", true).await;
            jms.expire_connection_token(&token.id).await;
            let (rc, out, err) = res?;
            println!(
                "[4/4] KoKo SSH OK  : rc={rc} out={:?}{}",
                out.trim(),
                if err.trim().is_empty() {
                    String::new()
                } else {
                    format!(" err={:?}", err.trim())
                }
            );
            if out.contains("CHANNEL_OK") {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(1))
            }
        }
        Command::Exec {
            target,
            account,
            command,
        } => {
            cfg.validate_ready(&cli.env)?;
            let account = account.unwrap_or_else(|| cfg.default_account.clone());
            let cmd_str = if command.len() == 1 {
                command[0].clone()
            } else {
                command.join(" ")
            };
            let cfg = Arc::new(cfg);
            let jms = JumpServerClient::new(cfg.clone())?;
            let token = jms.create_connection_token(&target, &account, "ssh").await?;
            let res = run_oneshot_exec(&cfg, &token, &cmd_str, false).await;
            jms.expire_connection_token(&token.id).await;
            let (rc, _, _) = res?;
            Ok(ExitCode::from(u8::try_from(rc).unwrap_or(1)))
        }
        Command::Assets { query, limit } => {
            cfg.validate_ready(&cli.env)?;
            let cfg = Arc::new(cfg);
            let jms = JumpServerClient::new(cfg)?;
            let assets = jms.list_assets(&query, limit).await?;
            for item in &assets {
                let addr = item
                    .get("address")
                    .or_else(|| item.get("ip"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let name = item.get("name").and_then(Value::as_str).unwrap_or("");
                let id = item.get("id").and_then(Value::as_str).unwrap_or("");
                println!("{addr:<18}  {name:<36}  {id}");
            }
            eprintln!("\nTotal: {} asset(s)", assets.len());
            Ok(ExitCode::SUCCESS)
        }
    }
}

async fn run_oneshot_exec(
    cfg: &Config,
    token: &jms::ConnectionToken,
    command: &str,
    capture: bool,
) -> Result<(u32, String, String)> {
    let handle = connect_koko(cfg, token).await?;
    let mut channel = handle.channel_open_session().await?;
    channel.exec(true, command.as_bytes()).await?;

    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let mut exit_code: u32 = 0;
    let mut out_w = stdout();
    let mut err_w = stderr();

    while let Some(msg) = channel.wait().await {
        match msg {
            ChannelMsg::Data { data } => {
                if capture {
                    out_buf.extend_from_slice(&data);
                } else {
                    out_w.write_all(&data).await?;
                    out_w.flush().await?;
                }
            }
            ChannelMsg::ExtendedData { data, ext } => {
                if ext == 1 {
                    if capture {
                        err_buf.extend_from_slice(&data);
                    } else {
                        err_w.write_all(&data).await?;
                        err_w.flush().await?;
                    }
                }
            }
            ChannelMsg::ExitStatus { exit_status } => {
                exit_code = exit_status;
            }
            ChannelMsg::Close => break,
            _ => {}
        }
    }
    let _ = handle
        .disconnect(russh::Disconnect::ByApplication, "", "en")
        .await;
    Ok((
        exit_code,
        String::from_utf8_lossy(&out_buf).into_owned(),
        String::from_utf8_lossy(&err_buf).into_owned(),
    ))
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
