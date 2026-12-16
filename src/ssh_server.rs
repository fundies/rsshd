use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use russh::server::{
    Auth, ChannelOpenHandle, Handler, Msg, PublicKeyOffer, Session, VerifiedPublicKey,
};
use russh::{Channel, ChannelId, ChannelOpenFailure, MethodKind, MethodSet, Pty, Sig};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::config::AppConfig;
use crate::lockout::LockoutGuard;
use crate::policy::{
    allowed_env_name, build_exec_cmdline, build_russh_config, is_pre_auth_denied, ConnLimiter,
};
use crate::win_auth::{self, AuthenticatedUser};
use crate::win_proc::{spawn_pipe_process, spawn_pty_process, ActiveChannel};
use crate::{log_err, log_info, log_warn};

pub struct ServerState {
    pub cfg: AppConfig,
    pub lockout: LockoutGuard,
    limiter: Mutex<ConnLimiter>,
}

impl ServerState {
    pub fn new(cfg: AppConfig) -> Self {
        let lockout = LockoutGuard::load(
            &cfg.state_dir,
            cfg.max_password_failures_per_window,
            cfg.lockout_window_secs,
        );
        let limiter = ConnLimiter::new(cfg.max_connections_per_ip, cfg.max_unauth_connections);
        Self {
            cfg,
            lockout,
            limiter: Mutex::new(limiter),
        }
    }

    fn try_admit(&self, ip: IpAddr) -> bool {
        self.limiter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .try_admit(ip)
    }

    fn mark_authenticated(&self) {
        self.limiter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .mark_authenticated();
    }

    fn release(&self, ip: IpAddr, was_authed: bool) {
        self.limiter
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .release(ip, was_authed);
    }
}

pub async fn run_ssh_server(
    cfg: AppConfig,
    mut stop_rx: watch::Receiver<bool>,
    on_bound: Option<Box<dyn FnOnce() + Send>>,
) -> Result<()> {
    let russh_cfg = build_russh_config(&cfg)?;
    let listen_addr = cfg.listen_addr.clone();
    let listener = TcpListener::bind(&listen_addr)
        .await
        .with_context(|| format!("binding TCP listener on {listen_addr}"))?;
    log_info!("rsshd listening on {listen_addr}");

    if let Some(cb) = on_bound {
        cb();
    }

    let state = Arc::new(ServerState::new(cfg));

    loop {
        tokio::select! {
            changed = stop_rx.changed() => {
                if changed.is_err() || *stop_rx.borrow() {
                    log_info!("shutdown signal received; stopping listener");
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        let ip = peer.ip();
                        if !state.try_admit(ip) {
                            log_warn!("rate/connection limit rejected peer {peer}");
                            drop(stream);
                            continue;
                        }
                        let _ = stream.set_nodelay(true);
                        let local_addr = stream.local_addr().ok();
                        let state_clone = Arc::clone(&state);
                        let rcfg = Arc::clone(&russh_cfg);
                        tokio::spawn(async move {
                            let handler = SshSessionHandler::new(peer, local_addr, state_clone);
                            match russh::server::run_stream(rcfg, stream, handler).await {
                                Ok(session) => {
                                    if let Err(e) = session.await {
                                        log_info!("session {peer} ended: {e}");
                                    }
                                }
                                Err(e) => {
                                    log_info!("handshake failed for {peer}: {e}");
                                }
                            }
                        });
                    }
                    Err(e) => {
                        log_err!("accept error: {e}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        }
    }

    Ok(())
}

#[derive(Debug, Clone)]
struct PtySpec {
    term: String,
    cols: u32,
    rows: u32,
}

struct SshSessionHandler {
    peer: SocketAddr,
    local_addr: Option<SocketAddr>,
    state: Arc<ServerState>,
    user: Option<Arc<AuthenticatedUser>>,
    password_attempts: usize,
    channels: HashMap<ChannelId, ActiveChannel>,
    pending_pty: HashMap<ChannelId, PtySpec>,
    pending_env: HashMap<ChannelId, Vec<(String, String)>>,
    marked_authed: bool,
}

impl SshSessionHandler {
    fn new(peer: SocketAddr, local_addr: Option<SocketAddr>, state: Arc<ServerState>) -> Self {
        Self {
            peer,
            local_addr,
            state,
            user: None,
            password_attempts: 0,
            channels: HashMap::new(),
            pending_pty: HashMap::new(),
            pending_env: HashMap::new(),
            marked_authed: false,
        }
    }

    fn base_env(&self, channel: ChannelId, pty: Option<&PtySpec>) -> Vec<(String, String)> {
        let mut env = self.pending_env.get(&channel).cloned().unwrap_or_default();
        let lport = self.local_addr.map(|a| a.port()).unwrap_or(22);
        let lip = self
            .local_addr
            .map(|a| a.ip().to_string())
            .unwrap_or_else(|| "127.0.0.1".to_string());
        env.push((
            "SSH_CLIENT".to_string(),
            format!("{} {} {}", self.peer.ip(), self.peer.port(), lport),
        ));
        env.push((
            "SSH_CONNECTION".to_string(),
            format!("{} {} {} {}", self.peer.ip(), self.peer.port(), lip, lport),
        ));
        if let Some(p) = pty {
            env.push(("SSH_TTY".to_string(), "windows-pty".to_string()));
            if !p.term.is_empty() {
                env.push(("TERM".to_string(), p.term.clone()));
            }
        }
        env
    }

    fn methods_remaining(&self) -> MethodSet {
        if self.password_attempts < self.state.cfg.max_password_attempts_per_conn {
            MethodSet::from(&[MethodKind::PublicKey, MethodKind::Password][..])
        } else {
            MethodSet::from(&[MethodKind::PublicKey][..])
        }
    }
}

impl Drop for SshSessionHandler {
    fn drop(&mut self) {
        self.channels.clear();
        self.state.release(self.peer.ip(), self.marked_authed);
    }
}

impl Handler for SshSessionHandler {
    type Error = russh::Error;

    async fn authentication_banner(&mut self) -> Result<Option<String>, Self::Error> {
        Ok(self.state.cfg.banner.clone())
    }

    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Reject {
            proceed_with_methods: Some(self.methods_remaining()),
            partial_success: false,
        })
    }

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        let user_s = user.to_string();
        let key_clone = offer.public_key.clone();
        let state = Arc::clone(&self.state);
        let ok = tokio::task::spawn_blocking(move || {
            let acct = match win_auth::resolve_account(&user_s) {
                Some(a) => a,
                None => return false,
            };
            if is_pre_auth_denied(&state.cfg, &user_s, Some(&acct.sam_user), Some(&acct.sid)) {
                return false;
            }
            win_auth::candidate_pubkey_matches(&state.cfg, &acct, &key_clone)
        })
        .await
        .unwrap_or(false);

        if ok {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::Reject {
                proceed_with_methods: Some(self.methods_remaining()),
                partial_success: false,
            })
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let user_s = user.to_string();
        let key_clone = key.public_key.clone();
        let state = Arc::clone(&self.state);
        let peer = self.peer;

        let res = tokio::task::spawn_blocking(move || {
            win_auth::authenticate_publickey(&state.cfg, &user_s, &key_clone)
        })
        .await;

        match res {
            Ok(Ok(authed)) => {
                self.user = Some(Arc::new(authed));
                if !self.marked_authed {
                    self.marked_authed = true;
                    self.state.mark_authenticated();
                }
                Ok(Auth::Accept)
            }
            Ok(Err(e)) => {
                log_warn!("pubkey auth rejected for '{user}' from {peer}: {e}");
                Ok(Auth::Reject {
                    proceed_with_methods: Some(self.methods_remaining()),
                    partial_success: false,
                })
            }
            Err(e) => {
                log_err!("pubkey auth task panic for '{user}' from {peer}: {e}");
                Ok(Auth::reject())
            }
        }
    }

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if self.password_attempts >= self.state.cfg.max_password_attempts_per_conn {
            log_warn!(
                "password attempt cap reached for '{user}' from {}",
                self.peer
            );
            return Ok(Auth::Reject {
                proceed_with_methods: Some(MethodSet::from(&[MethodKind::PublicKey][..])),
                partial_success: false,
            });
        }
        self.password_attempts += 1;

        let user_s = user.to_string();
        let pass_s = password.to_string();
        let state = Arc::clone(&self.state);
        let peer = self.peer;

        let res = tokio::task::spawn_blocking(move || {
            win_auth::authenticate_password(&state.cfg, &state.lockout, &user_s, &pass_s)
        })
        .await;

        match res {
            Ok(Ok(authed)) => {
                self.user = Some(Arc::new(authed));
                if !self.marked_authed {
                    self.marked_authed = true;
                    self.state.mark_authenticated();
                }
                Ok(Auth::Accept)
            }
            Ok(Err(e)) => {
                log_warn!("password auth rejected for '{user}' from {peer}: {e}");
                Ok(Auth::Reject {
                    proceed_with_methods: Some(self.methods_remaining()),
                    partial_success: false,
                })
            }
            Err(e) => {
                log_err!("password auth task panic for '{user}' from {peer}: {e}");
                Ok(Auth::reject())
            }
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.user.is_none() {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        reply.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.pending_pty.insert(
            channel,
            PtySpec {
                term: term.to_string(),
                cols: if col_width == 0 { 80 } else { col_width },
                rows: if row_height == 0 { 24 } else { row_height },
            },
        );
        session.channel_success(channel)?;
        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        variable_name: &str,
        variable_value: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if allowed_env_name(variable_name) {
            self.pending_env
                .entry(channel)
                .or_default()
                .push((variable_name.to_string(), variable_value.to_string()));
            session.channel_success(channel)?;
        } else {
            session.channel_failure(channel)?;
        }
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let user = match &self.user {
            Some(u) => Arc::clone(u),
            None => {
                session.channel_failure(channel)?;
                return Ok(());
            }
        };
        let pty = self.pending_pty.remove(&channel);
        let env = self.base_env(channel, pty.as_ref());
        let shell = self.state.cfg.default_shell.clone();
        let ssh_handle = session.handle();
        let rt = tokio::runtime::Handle::current();

        let spawned = if let Some(spec) = pty {
            spawn_pty_process(
                user.token(),
                &shell,
                &format!("\"{shell}\""),
                &user.profile_dir,
                &env,
                spec.cols,
                spec.rows,
                channel,
                ssh_handle,
                rt,
            )
        } else {
            spawn_pipe_process(
                user.token(),
                &shell,
                &format!("\"{shell}\""),
                &user.profile_dir,
                &env,
                channel,
                ssh_handle,
                rt,
            )
        };

        match spawned {
            Ok(active) => {
                self.channels.insert(channel, active);
                session.channel_success(channel)?;
                log_info!(
                    "shell started for {}\\{} from {} (channel {:?})",
                    user.domain,
                    user.username,
                    self.peer,
                    channel
                );
            }
            Err(e) => {
                log_err!(
                    "shell_request failed for {}\\{}: {e}",
                    user.domain,
                    user.username
                );
                session.channel_failure(channel)?;
            }
        }
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let user = match &self.user {
            Some(u) => Arc::clone(u),
            None => {
                session.channel_failure(channel)?;
                return Ok(());
            }
        };
        let cmd = String::from_utf8_lossy(data).into_owned();
        let (app, cmdline) = build_exec_cmdline(&self.state.cfg.default_shell, &cmd);
        let pty = self.pending_pty.remove(&channel);
        let env = self.base_env(channel, pty.as_ref());
        let ssh_handle = session.handle();
        let rt = tokio::runtime::Handle::current();

        let spawned = if let Some(spec) = pty {
            spawn_pty_process(
                user.token(),
                &app,
                &cmdline,
                &user.profile_dir,
                &env,
                spec.cols,
                spec.rows,
                channel,
                ssh_handle,
                rt,
            )
        } else {
            spawn_pipe_process(
                user.token(),
                &app,
                &cmdline,
                &user.profile_dir,
                &env,
                channel,
                ssh_handle,
                rt,
            )
        };

        match spawned {
            Ok(active) => {
                self.channels.insert(channel, active);
                session.channel_success(channel)?;
                log_info!(
                    "exec started for {}\\{} from {} (channel {:?})",
                    user.domain,
                    user.username,
                    self.peer,
                    channel
                );
            }
            Err(e) => {
                log_err!(
                    "exec_request failed for {}\\{}: {e}",
                    user.domain,
                    user.username
                );
                session.channel_failure(channel)?;
            }
        }
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let user = match &self.user {
            Some(u) => Arc::clone(u),
            None => {
                session.channel_failure(channel)?;
                return Ok(());
            }
        };
        if name != "sftp" {
            log_warn!(
                "unsupported subsystem '{name}' requested by {}\\{}",
                user.domain,
                user.username
            );
            session.channel_failure(channel)?;
            return Ok(());
        }
        let sftp_exe = self.state.cfg.sftp_server.clone();
        let env = self.base_env(channel, None);
        let ssh_handle = session.handle();
        let rt = tokio::runtime::Handle::current();

        match spawn_pipe_process(
            user.token(),
            &sftp_exe,
            &format!("\"{sftp_exe}\""),
            &user.profile_dir,
            &env,
            channel,
            ssh_handle,
            rt,
        ) {
            Ok(active) => {
                self.channels.insert(channel, active);
                session.channel_success(channel)?;
                log_info!(
                    "sftp subsystem started for {}\\{} from {}",
                    user.domain,
                    user.username,
                    self.peer
                );
            }
            Err(e) => {
                log_err!(
                    "sftp subsystem failed for {}\\{}: {e}",
                    user.domain,
                    user.username
                );
                session.channel_failure(channel)?;
            }
        }
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(active) = self.channels.get(&channel) {
            active.write_stdin(data);
        }
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(active) = self.channels.get_mut(&channel) {
            active.send_eof();
        }
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.pending_pty.remove(&channel);
        self.pending_env.remove(&channel);
        if let Some(active) = self.channels.remove(&channel) {
            active.kill();
        }
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(active) = self.channels.get(&channel) {
            active.resize(col_width, row_height);
        } else if let Some(spec) = self.pending_pty.get_mut(&channel) {
            spec.cols = if col_width == 0 { 80 } else { col_width };
            spec.rows = if row_height == 0 { 24 } else { row_height };
        }
        session.channel_success(channel)?;
        Ok(())
    }

    async fn signal(
        &mut self,
        channel: ChannelId,
        signal: Sig,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(active) = self.channels.get(&channel) {
            let hard_kill = matches!(signal, Sig::KILL | Sig::TERM | Sig::QUIT);
            active.send_ctrl_c_or_kill(hard_kill);
        }
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.user.is_none() || !self.state.cfg.allow_port_forwarding {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        let target = format!("{host_to_connect}:{port_to_connect}");
        match tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&target)).await {
            Ok(Ok(mut tcp)) => {
                let _ = tcp.set_nodelay(true);
                reply.accept().await;
                tokio::spawn(async move {
                    let mut ssh_stream = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut ssh_stream, &mut tcp).await;
                });
            }
            _ => {
                reply.reject(ChannelOpenFailure::ConnectFailed).await;
            }
        }
        Ok(())
    }
}
