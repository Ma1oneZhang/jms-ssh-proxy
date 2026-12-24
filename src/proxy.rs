use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Result;
use russh::keys::PublicKey;
use russh::server::{self, Auth, Handle as ServerHandle, Msg, Server, Session};
use russh::{Channel, ChannelId, ChannelMsg, ChannelWriteHalf, CryptoVec, Pty, Sig, client};
use tokio::io::{AsyncWriteExt, copy_bidirectional};
use tokio::sync::{Mutex, mpsc};
use tracing::{debug, error, info, warn};

use crate::config::{Config, SftpMode, parse_ssh_target};
use crate::jms::{ConnectionToken, JumpServerClient};
use crate::koko::{KokoClientHandler, connect_koko};

#[derive(Clone)]
pub struct ProxyServerFactory {
    pub cfg: Arc<Config>,
    pub jms: JumpServerClient,
    pub authorized_keys: Arc<Vec<PublicKey>>,
}

impl Server for ProxyServerFactory {
    type Handler = ProxyClientSession;

    fn new_client(&mut self, peer_addr: Option<SocketAddr>) -> Self::Handler {
        ProxyClientSession {
            peer_addr,
            cfg: self.cfg.clone(),
            jms: self.jms.clone(),
            authorized_keys: self.authorized_keys.clone(),
            account: self.cfg.default_account.clone(),
            target: String::new(),
            upstream: Arc::new(Mutex::new(None)),
            channels: HashMap::new(),
        }
    }

    fn handle_session_error(&mut self, error: russh::Error) {
        debug!("local SSH session ended with error: {error}");
    }
}

struct UpstreamState {
    handle: client::Handle<KokoClientHandler>,
    token: ConnectionToken,
}

enum UpCmd {
    Data(Vec<u8>),
    ExtendedData(u32, Vec<u8>),
    Pty {
        term: String,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
        modes: Vec<(Pty, u32)>,
        down_handle: ServerHandle,
        down_id: ChannelId,
    },
    Env {
        name: String,
        value: String,
        down_handle: ServerHandle,
        down_id: ChannelId,
    },
    Shell {
        down_handle: ServerHandle,
        down_id: ChannelId,
    },
    Exec {
        command: Vec<u8>,
        down_handle: ServerHandle,
        down_id: ChannelId,
    },
    Subsystem {
        name: String,
        down_handle: ServerHandle,
        down_id: ChannelId,
    },
    WindowChange {
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
    },
    Signal(Sig),
    Eof,
    Close,
}

struct BridgedChannel {
    tx: mpsc::Sender<UpCmd>,
    reader_task: tokio::task::JoinHandle<()>,
    writer_task: tokio::task::JoinHandle<()>,
}

pub struct ProxyClientSession {
    peer_addr: Option<SocketAddr>,
    cfg: Arc<Config>,
    jms: JumpServerClient,
    authorized_keys: Arc<Vec<PublicKey>>,
    account: String,
    target: String,
    upstream: Arc<Mutex<Option<UpstreamState>>>,
    channels: HashMap<ChannelId, BridgedChannel>,
}

impl Drop for ProxyClientSession {
    fn drop(&mut self) {
        for (_, ch) in self.channels.drain() {
            ch.reader_task.abort();
            ch.writer_task.abort();
        }
        let upstream = self.upstream.clone();
        let jms = self.jms.clone();
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let state = upstream.lock().await.take();
                if let Some(st) = state {
                    let _ = st
                        .handle
                        .disconnect(russh::Disconnect::ByApplication, "", "en")
                        .await;
                    jms.expire_connection_token(&st.token.id).await;
                }
            });
        }
    }
}

impl ProxyClientSession {
    fn record_target(&mut self, user: &str) {
        let (account, target) = parse_ssh_target(user, &self.cfg.default_account);
        self.account = account;
        self.target = target;
    }

    async fn open_upstream_session(&self) -> Result<Channel<client::Msg>> {
        let mut guard = self.upstream.lock().await;
        if let Some(st) = guard.as_ref() {
            match st.handle.channel_open_session().await {
                Ok(ch) => return Ok(ch),
                Err(e) => {
                    warn!("existing KoKo session failed to open channel ({e}); reconnecting");
                }
            }
        }
        if let Some(old) = guard.take() {
            let jms = self.jms.clone();
            tokio::spawn(async move {
                jms.expire_connection_token(&old.token.id).await;
            });
        }
        let token = self
            .jms
            .create_connection_token(&self.target, &self.account, "ssh")
            .await?;
        info!(
            "minted JumpServer token JMS-{} for {}@{} (asset={}, peer={:?})",
            token.id, token.account, self.target, token.asset_id, self.peer_addr
        );
        let handle = connect_koko(&self.cfg, &token).await?;
        let ch = handle.channel_open_session().await?;
        *guard = Some(UpstreamState { handle, token });
        Ok(ch)
    }

    async fn open_upstream_direct_tcpip(
        &self,
        dest_host: &str,
        dest_port: u32,
        orig_host: &str,
        orig_port: u32,
    ) -> Result<Channel<client::Msg>> {
        let mut guard = self.upstream.lock().await;
        if let Some(st) = guard.as_ref()
            && let Ok(ch) = st
                .handle
                .channel_open_direct_tcpip(dest_host, dest_port, orig_host, orig_port)
                .await
        {
            return Ok(ch);
        }
        let token = self
            .jms
            .create_connection_token(&self.target, &self.account, "ssh")
            .await?;
        let handle = connect_koko(&self.cfg, &token).await?;
        let ch = handle
            .channel_open_direct_tcpip(dest_host, dest_port, orig_host, orig_port)
            .await?;
        *guard = Some(UpstreamState { handle, token });
        Ok(ch)
    }

    fn spawn_upstream_writer(
        up_write: ChannelWriteHalf<client::Msg>,
        mut rx: mpsc::Receiver<UpCmd>,
        cfg: Arc<Config>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut up_sink = up_write.make_writer();
            while let Some(cmd) = rx.recv().await {
                match cmd {
                    UpCmd::Data(buf) => {
                        if !buf.is_empty() && up_sink.write_all(&buf).await.is_err() {
                            break;
                        }
                    }
                    UpCmd::ExtendedData(code, buf) => {
                        if !buf.is_empty()
                            && up_write
                                .make_writer_ext(Some(code))
                                .write_all(&buf)
                                .await
                                .is_err()
                        {
                            break;
                        }
                    }
                    UpCmd::Pty {
                        term,
                        col_width,
                        row_height,
                        pix_width,
                        pix_height,
                        modes,
                        down_handle,
                        down_id,
                    } => {
                        let ok = up_write
                            .request_pty(
                                true,
                                &term,
                                col_width,
                                row_height,
                                pix_width,
                                pix_height,
                                &modes,
                            )
                            .await
                            .is_ok();
                        let _ = if ok {
                            down_handle.channel_success(down_id).await
                        } else {
                            down_handle.channel_failure(down_id).await
                        };
                    }
                    UpCmd::Env {
                        name,
                        value,
                        down_handle,
                        down_id,
                    } => {
                        let ok = up_write.set_env(false, name, value).await.is_ok();
                        let _ = if ok {
                            down_handle.channel_success(down_id).await
                        } else {
                            down_handle.channel_failure(down_id).await
                        };
                    }
                    UpCmd::Shell {
                        down_handle,
                        down_id,
                    } => match up_write.request_shell(true).await {
                        Ok(()) => {
                            let _ = down_handle.channel_success(down_id).await;
                        }
                        Err(e) => {
                            let _ = down_handle.channel_failure(down_id).await;
                            send_async_error(&down_handle, down_id, &e.to_string()).await;
                            break;
                        }
                    },
                    UpCmd::Exec {
                        command,
                        down_handle,
                        down_id,
                    } => match up_write.exec(true, command).await {
                        Ok(()) => {
                            let _ = down_handle.channel_success(down_id).await;
                        }
                        Err(e) => {
                            let _ = down_handle.channel_failure(down_id).await;
                            send_async_error(&down_handle, down_id, &e.to_string()).await;
                            break;
                        }
                    },
                    UpCmd::Subsystem {
                        name,
                        down_handle,
                        down_id,
                    } => {
                        let res = if name == "sftp" && cfg.sftp_mode == SftpMode::Exec {
                            debug!("rewriting sftp subsystem to exec native sftp-server");
                            match up_write.exec(true, cfg.sftp_exec_cmd.as_bytes()).await {
                                Ok(()) => Ok(()),
                                Err(exec_err) => {
                                    warn!(
                                        "exec sftp-server rejected ({exec_err}); falling back to KoKo sftp subsystem"
                                    );
                                    up_write.request_subsystem(true, name).await
                                }
                            }
                        } else {
                            up_write.request_subsystem(true, name).await
                        };
                        match res {
                            Ok(()) => {
                                let _ = down_handle.channel_success(down_id).await;
                            }
                            Err(e) => {
                                let _ = down_handle.channel_failure(down_id).await;
                                send_async_error(&down_handle, down_id, &e.to_string()).await;
                                break;
                            }
                        }
                    }
                    UpCmd::WindowChange {
                        col_width,
                        row_height,
                        pix_width,
                        pix_height,
                    } => {
                        let _ = up_write
                            .window_change(col_width, row_height, pix_width, pix_height)
                            .await;
                    }
                    UpCmd::Signal(sig) => {
                        let _ = up_write.signal(sig).await;
                    }
                    UpCmd::Eof => {
                        let _ = up_write.eof().await;
                    }
                    UpCmd::Close => {
                        let _ = up_write.close().await;
                        break;
                    }
                }
            }
        })
    }

    fn spawn_upstream_reader(
        mut up_read: russh::ChannelReadHalf,
        down_write: ChannelWriteHalf<Msg>,
        down_handle: ServerHandle,
        down_id: ChannelId,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut down_sink = down_write.make_writer();
            let mut sent_eof = false;
            while let Some(msg) = up_read.wait().await {
                match msg {
                    ChannelMsg::Data { data } => {
                        if !data.is_empty() && down_sink.write_all(data.as_ref()).await.is_err() {
                            break;
                        }
                    }
                    ChannelMsg::ExtendedData { data, ext } => {
                        if !data.is_empty()
                            && down_write
                                .make_writer_ext(Some(ext))
                                .write_all(data.as_ref())
                                .await
                                .is_err()
                        {
                            break;
                        }
                    }
                    ChannelMsg::Eof => {
                        sent_eof = true;
                        let _ = down_write.eof().await;
                    }
                    ChannelMsg::ExitStatus { exit_status } => {
                        let _ = down_write.exit_status(exit_status).await;
                    }
                    ChannelMsg::ExitSignal {
                        signal_name,
                        core_dumped,
                        error_message,
                        lang_tag,
                    } => {
                        let _ = down_handle
                            .exit_signal_request(
                                down_id,
                                signal_name,
                                core_dumped,
                                error_message,
                                lang_tag,
                            )
                            .await;
                    }
                    ChannelMsg::Close => {
                        break;
                    }
                    _ => {}
                }
            }
            if !sent_eof {
                let _ = down_write.eof().await;
            }
            let _ = down_write.close().await;
        })
    }
}

async fn send_async_error(down_handle: &ServerHandle, down_id: ChannelId, err: &str) {
    let msg = format!("jms-ssh-proxy: {err}\r\n");
    let _ = down_handle
        .extended_data(down_id, 1, CryptoVec::from_slice(msg.as_bytes()))
        .await;
    let _ = down_handle.exit_status_request(down_id, 255).await;
    let _ = down_handle.eof(down_id).await;
    let _ = down_handle.close(down_id).await;
}

impl server::Handler for ProxyClientSession {
    type Error = russh::Error;

    async fn auth_none(&mut self, user: &str) -> std::result::Result<Auth, Self::Error> {
        self.record_target(user);
        if self.cfg.allow_no_client_auth || self.authorized_keys.is_empty() {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        public_key: &PublicKey,
    ) -> std::result::Result<Auth, Self::Error> {
        self.record_target(user);
        if self.cfg.allow_no_client_auth
            || self.authorized_keys.is_empty()
            || self
                .authorized_keys
                .iter()
                .any(|k| k.key_data() == public_key.key_data())
        {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        public_key: &PublicKey,
    ) -> std::result::Result<Auth, Self::Error> {
        self.record_target(user);
        if self.cfg.allow_no_client_auth
            || self.authorized_keys.is_empty()
            || self
                .authorized_keys
                .iter()
                .any(|k| k.key_data() == public_key.key_data())
        {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        session: &mut Session,
    ) -> std::result::Result<bool, Self::Error> {
        let down_id = channel.id();
        let (_down_read, down_write) = channel.split();
        drop(_down_read);
        match self.open_upstream_session().await {
            Ok(up_ch) => {
                let (up_read, up_write) = up_ch.split();
                let (tx, rx) = mpsc::channel(256);
                let writer_task = Self::spawn_upstream_writer(up_write, rx, self.cfg.clone());
                let reader_task =
                    Self::spawn_upstream_reader(up_read, down_write, session.handle(), down_id);
                self.channels.insert(
                    down_id,
                    BridgedChannel {
                        tx,
                        reader_task,
                        writer_task,
                    },
                );
                Ok(true)
            }
            Err(e) => {
                error!(
                    "failed to open KoKo session for {}@{}: {e:#}",
                    self.account, self.target
                );
                Ok(false)
            }
        }
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        originator_address: &str,
        originator_port: u32,
        _session: &mut Session,
    ) -> std::result::Result<bool, Self::Error> {
        match self
            .open_upstream_direct_tcpip(
                host_to_connect,
                port_to_connect,
                originator_address,
                originator_port,
            )
            .await
        {
            Ok(up_ch) => {
                tokio::spawn(async move {
                    let mut down_stream = channel.into_stream();
                    let mut up_stream = up_ch.into_stream();
                    let _ = copy_bidirectional(&mut down_stream, &mut up_stream).await;
                });
                Ok(true)
            }
            Err(e) => {
                error!(
                    "direct-tcpip {}:{} failed via {}@{}: {e:#}",
                    host_to_connect, port_to_connect, self.account, self.target
                );
                Ok(false)
            }
        }
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
        modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        if let Some(ch) = self.channels.get(&channel) {
            let _ = ch
                .tx
                .send(UpCmd::Pty {
                    term: term.to_string(),
                    col_width,
                    row_height,
                    pix_width,
                    pix_height,
                    modes: modes.to_vec(),
                    down_handle: session.handle(),
                    down_id: channel,
                })
                .await;
        } else {
            let _ = session.channel_failure(channel);
        }
        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        variable_name: &str,
        variable_value: &str,
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        if let Some(ch) = self.channels.get(&channel) {
            let _ = ch
                .tx
                .send(UpCmd::Env {
                    name: variable_name.to_string(),
                    value: variable_value.to_string(),
                    down_handle: session.handle(),
                    down_id: channel,
                })
                .await;
        }
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        if let Some(ch) = self.channels.get(&channel) {
            let _ = ch
                .tx
                .send(UpCmd::Shell {
                    down_handle: session.handle(),
                    down_id: channel,
                })
                .await;
        } else {
            let _ = session.channel_failure(channel);
        }
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        if let Some(ch) = self.channels.get(&channel) {
            let _ = ch
                .tx
                .send(UpCmd::Exec {
                    command: data.to_vec(),
                    down_handle: session.handle(),
                    down_id: channel,
                })
                .await;
        } else {
            let _ = session.channel_failure(channel);
        }
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        if let Some(ch) = self.channels.get(&channel) {
            let _ = ch
                .tx
                .send(UpCmd::Subsystem {
                    name: name.to_string(),
                    down_handle: session.handle(),
                    down_id: channel,
                })
                .await;
        } else {
            let _ = session.channel_failure(channel);
        }
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        if let Some(ch) = self.channels.get(&channel) {
            let _ = ch
                .tx
                .send(UpCmd::WindowChange {
                    col_width,
                    row_height,
                    pix_width,
                    pix_height,
                })
                .await;
        }
        Ok(())
    }

    async fn signal(
        &mut self,
        channel: ChannelId,
        signal: Sig,
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        if let Some(ch) = self.channels.get(&channel) {
            let _ = ch.tx.send(UpCmd::Signal(signal)).await;
        }
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        if let Some(ch) = self.channels.get(&channel) {
            let _ = ch.tx.send(UpCmd::Data(data.to_vec())).await;
        }
        Ok(())
    }

    async fn extended_data(
        &mut self,
        channel: ChannelId,
        code: u32,
        data: &[u8],
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        if let Some(ch) = self.channels.get(&channel) {
            let _ = ch.tx.send(UpCmd::ExtendedData(code, data.to_vec())).await;
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        if let Some(ch) = self.channels.get(&channel) {
            let _ = ch.tx.send(UpCmd::Eof).await;
        }
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        if let Some(ch) = self.channels.remove(&channel) {
            let _ = ch.tx.send(UpCmd::Close).await;
            ch.reader_task.abort();
        }
        Ok(())
    }
}
