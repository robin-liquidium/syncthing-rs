use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rand::Rng;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, ReadHalf, WriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch, Notify, Semaphore};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use walkdir::WalkDir;

use crate::clock::{
    ClockOrder, ConflictCandidate, ConflictSide, VersionVector, count_existing_conflicts,
    is_conflict_file, resolve_conflict, unique_conflict_path,
};
use crate::config::{expand_tilde, Config, FolderConfig};
use crate::db::{EntryKind, FileEntry, FolderStats, StateDb};
use crate::hasher::{
    is_likely_incompressible, open_regular_file_nofollow, MAX_BLOCK_SIZE, MIN_BLOCK_SIZE,
};
use crate::identity::{DeviceId, Identity};
use crate::ignore::IgnoreMatcher;
use crate::protocol::{read_frame, write_frame, FolderHello, WireMsg, PROTOCOL_VERSION};
use crate::scanner::{
    check_root, compare_root, normalize_rel_path, record_root, scan_folder, scan_paths, ScanError,
};
use crate::versioning::{self, ensure_no_symlink_ancestors};
use crate::watcher::{FolderWatcher, WatchBatch};
use crate::{log_debug, log_error, log_info, log_warn};

const INDEX_BATCH_MAX_ENTRIES: usize = 250;
/// Cap each IndexBatch to ~2 MiB estimated encoded payload so huge blocklists never hit MAX_FRAME_LEN.
const INDEX_BATCH_MAX_BYTES: usize = 2 * 1024 * 1024;
/// Maximum un-acked incoming IndexBatches queued per peer before disconnecting abusive peers.
const MAX_QUEUED_INCOMING_BATCHES: usize = 16;
const MAX_HANDSHAKES_PER_IP: usize = 4;
const WRITE_FRAME_TIMEOUT_S: u64 = 30;
const KEEPALIVE_INTERVAL_S: u64 = 30;
const KEEPALIVE_TIMEOUT_S: u64 = 90;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub device_id: String,
    pub device_name: String,
    pub short_id: String,
    pub uptime_s: u64,
    pub rss_kib: u64,
    pub db_bytes: u64,
    pub peers: Vec<PeerStatus>,
    pub folders: Vec<FolderStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerStatus {
    pub name: String,
    pub device_id: String,
    pub connected: bool,
    pub address: Option<String>,
    pub bytes_sent: u64,
    pub bytes_recv: u64,
    pub connected_for_s: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FolderStatus {
    pub id: String,
    pub path: String,
    pub paused: bool,
    pub state: String,
    pub files: u64,
    pub dirs: u64,
    pub symlinks: u64,
    pub deleted: u64,
    pub bytes: u64,
    pub local_seq: u64,
    pub last_error: Option<String>,
}

struct Outbound {
    msg: WireMsg,
    compress: bool,
}

struct ActivePeer {
    conn_id: u64,
    incoming: bool,
    remote_addr: String,
    connected_at: Instant,
    tx: mpsc::Sender<Outbound>,
    pending_blocks: Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Vec<u8>, String>>>>>,
    bytes_sent: Arc<AtomicU64>,
    bytes_recv: Arc<AtomicU64>,
    last_pong: Arc<AtomicU64>,
    /// Notified whenever an IndexAck arrives (drives credit-based index flow control).
    ack_notify: Arc<Notify>,
    /// Tracks folders whose contiguous applied frontier stalled due to an error in `epoch`.
    /// Subsequent batches will not advance `recv_max_seq` / send `IndexAck` until a full sync succeeds.
    stalled_frontier: Mutex<HashMap<String, u64>>,
    /// Deduplicated exponential-backoff retry state per folder: `(attempts, retry_in_flight)`.
    retry_backoff: Mutex<HashMap<String, (u32, bool)>>,
    abort_tx: watch::Sender<bool>,
}

struct FolderRuntime {
    cfg: FolderConfig,
    root: PathBuf,
    ignore: Arc<Mutex<IgnoreMatcher>>,
    ignore_valid: Mutex<bool>,
    state: Mutex<String>,
    last_error: Mutex<Option<String>>,
    watcher: Mutex<Option<FolderWatcher>>,
}

struct IncomingBatch {
    folder_id: String,
    epoch: u64,
    entries: Vec<FileEntry>,
    max_seq: u64,
    is_full: bool,
}

pub struct SyncEngine {
    pub config: Config,
    pub state_dir: PathBuf,
    pub db_path: PathBuf,
    pub identity: Arc<Identity>,
    pub short_id: String,
    pub local_u64: u64,
    started_at: Instant,
    db: Arc<Mutex<StateDb>>,
    folders: HashMap<String, Arc<FolderRuntime>>,
    peer_configs: HashMap<DeviceId, crate::config::PeerConfig>,
    peers_online: Mutex<HashMap<DeviceId, Arc<ActivePeer>>>,
    next_conn_id: AtomicU64,
    next_req_id: AtomicU64,
    block_serve_sem: Arc<Semaphore>,
    accept_sem: Arc<Semaphore>,
    handshakes_per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
    watch_tx: mpsc::Sender<WatchBatch>,
    watch_rx: Mutex<Option<mpsc::Receiver<WatchBatch>>>,
}

impl SyncEngine {
    pub fn new(config: Config, state_dir: PathBuf) -> Result<Arc<Self>, Box<dyn std::error::Error + Send + Sync>> {
        fs::create_dir_all(&state_dir)?;
        let identity = Arc::new(Identity::load_or_generate(&state_dir)?);
        let short_id = config
            .device
            .short_id
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| identity.device_id.short_str());
        let local_u64 = identity.device_id.short_u64();

        let db_path = state_dir.join("state.db");
        let db = StateDb::open(&db_path, config.options.db_cache_kib)?;

        let mut peer_configs = HashMap::new();
        for p in &config.peers {
            if p.paused {
                continue;
            }
            let did = DeviceId::parse(&p.device_id)?;
            if did == identity.device_id {
                continue;
            }
            peer_configs.insert(did, p.clone());
        }

        let mut folders = HashMap::new();
        for f in &config.folders {
            let root = expand_tilde(&f.path);
            let (ignore, ignore_valid, mut init_err) = match IgnoreMatcher::load_for_folder(&root) {
                Ok(ig) => (ig, true, None),
                Err(e) => (IgnoreMatcher::default(), false, Some(format!("ignore load error: {e}"))),
            };
            db.ensure_folder(&f.id)?;
            // Treat a folder whose path changed as paused, so nothing is scanned, sent or received.
            let mut cfg = f.clone();
            if !f.paused
                && let Err(e @ ScanError::PathChanged { .. }) = check_root(&db, f)
            {
                log_error!("folder={}: {e}", f.id);
                init_err = Some(e.to_string());
                cfg.paused = true;
            }
            let init_state = if f.paused {
                "paused"
            } else if cfg.paused || !ignore_valid {
                "error"
            } else {
                "idle"
            };
            folders.insert(
                f.id.clone(),
                Arc::new(FolderRuntime {
                    cfg,
                    root,
                    ignore: Arc::new(Mutex::new(ignore)),
                    ignore_valid: Mutex::new(ignore_valid),
                    state: Mutex::new(init_state.to_string()),
                    last_error: Mutex::new(init_err),
                    watcher: Mutex::new(None),
                }),
            );
        }

        let (watch_tx, watch_rx) = mpsc::channel(128);

        Ok(Arc::new(Self {
            config,
            state_dir,
            db_path,
            identity,
            short_id,
            local_u64,
            started_at: Instant::now(),
            db: Arc::new(Mutex::new(db)),
            folders,
            peer_configs,
            peers_online: Mutex::new(HashMap::new()),
            next_conn_id: AtomicU64::new(1),
            next_req_id: AtomicU64::new(1),
            block_serve_sem: Arc::new(Semaphore::new(16)),
            accept_sem: Arc::new(Semaphore::new(32)),
            handshakes_per_ip: Arc::new(Mutex::new(HashMap::new())),
            watch_tx,
            watch_rx: Mutex::new(Some(watch_rx)),
        }))
    }

    pub fn local_device_id(&self) -> DeviceId {
        self.identity.device_id
    }

    pub async fn run(
        self: Arc<Self>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<SocketAddr, Box<dyn std::error::Error + Send + Sync>> {
        log_info!(
            "starting syncthing-rs device={} ({}) listen={}",
            self.config.device.name,
            self.identity.device_id,
            self.config.device.listen
        );

        // 1. Start local Unix socket control server FIRST so `status` responds even during initial cold scan.
        let control_sock = self.state_dir.join("control.sock");
        let ctrl_engine = self.clone();
        let ctrl_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            if let Err(e) =
                crate::control::serve_control_socket(control_sock, ctrl_engine, ctrl_shutdown).await
            {
                log_warn!("control socket exited: {e}");
            }
        });

        // 2. Initial scan of every active folder.
        for (fid, fr) in &self.folders {
            if fr.cfg.paused {
                continue;
            }
            self.clone().scan_full_folder(fid).await;
            if fr.cfg.fs_watcher_enabled {
                match FolderWatcher::start(
                    fid.clone(),
                    fr.root.clone(),
                    fr.cfg.auto_normalize,
                    fr.cfg.fs_watcher_delay_s,
                    fr.ignore.clone(),
                    self.watch_tx.clone(),
                ) {
                    Ok(w) => {
                        *fr.watcher.lock().unwrap() = Some(w);
                        log_info!("watching folder={fid} path={}", fr.root.display());
                    }
                    Err(e) => {
                        log_warn!("failed to watch folder={fid}: {e}");
                        *fr.last_error.lock().unwrap() = Some(format!("watcher error: {e}"));
                    }
                }
            }
        }

        // 3. Bind TCP mTLS listener.
        let allowed: HashSet<DeviceId> = self.peer_configs.keys().copied().collect();
        let server_cfg = self.identity.make_server_config(allowed)?;
        let acceptor = TlsAcceptor::from(server_cfg);
        let listener = TcpListener::bind(&self.config.device.listen).await?;
        let bound_addr = listener.local_addr()?;
        log_info!("listening on {bound_addr}");

        // 4. Spawn FS watcher batch consumer.
        let mut watch_rx = self
            .watch_rx
            .lock()
            .unwrap()
            .take()
            .expect("run called twice");
        let watch_engine = self.clone();
        let mut watch_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = watch_shutdown.changed() => break,
                    maybe_batch = watch_rx.recv() => {
                        let Some(batch) = maybe_batch else { break };
                        watch_engine.clone().handle_watch_batch(batch).await;
                    }
                }
            }
        });

        // 5. Spawn periodic fallback rescan + versioning cleanup + tombstone GC loops.
        for (fid, fr) in &self.folders {
            if fr.cfg.paused {
                continue;
            }
            if fr.cfg.rescan_interval_s > 0 {
                let eng = self.clone();
                let fid = fid.clone();
                let interval = Duration::from_secs(fr.cfg.rescan_interval_s.max(5));
                let mut sd = shutdown_rx.clone();
                tokio::spawn(async move {
                    let mut tick = tokio::time::interval(interval);
                    tick.tick().await;
                    loop {
                        tokio::select! {
                            _ = sd.changed() => break,
                            _ = tick.tick() => {
                                eng.clone().scan_full_folder(&fid).await;
                            }
                        }
                    }
                });
            }
            let stag = fr.cfg.versioning.to_staggered();
            if stag.enabled && stag.cleanup_interval_s > 0 {
                let root = fr.root.clone();
                let fid = fid.clone();
                let interval = Duration::from_secs(stag.cleanup_interval_s.max(60));
                let mut sd = shutdown_rx.clone();
                tokio::spawn(async move {
                    let mut tick = tokio::time::interval(interval);
                    tick.tick().await;
                    loop {
                        tokio::select! {
                            _ = sd.changed() => break,
                            _ = tick.tick() => {
                                let s = stag.clone();
                                let r = root.clone();
                                if let Ok(Ok(n)) = tokio::task::spawn_blocking(move || {
                                    versioning::cleanup_versions(&s, &r)
                                }).await && n > 0 {
                                    log_info!("versioning cleanup folder={fid} removed={n}");
                                }
                            }
                        }
                    }
                });
            }
        }

        // Tombstone GC loop (every 30 minutes).
        {
            let eng = self.clone();
            let mut sd = shutdown_rx.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(1800));
                tick.tick().await;
                loop {
                    tokio::select! {
                        _ = sd.changed() => break,
                        _ = tick.tick() => {
                            eng.run_tombstone_gc().await;
                        }
                    }
                }
            });
        }

        // 6. Spawn outbound dialer loop for each configured peer with a static address.
        for (&peer_id, pcfg) in &self.peer_configs {
            let Some(addr) = pcfg.address.clone().filter(|a| !a.is_empty()) else {
                continue;
            };
            let eng = self.clone();
            let mut sd = shutdown_rx.clone();
            tokio::spawn(async move {
                let mut backoff_s = 1u64;
                let max_backoff = eng.config.options.reconnect_interval_s.max(5);
                loop {
                    if *sd.borrow() {
                        break;
                    }
                    let already_connected = eng.peers_online.lock().unwrap().contains_key(&peer_id);
                    if !already_connected {
                        match eng.clone().dial_peer(peer_id, &addr).await {
                            Ok(()) => {
                                backoff_s = 1;
                            }
                            Err(e) => {
                                log_debug!("dial peer={} ({addr}) failed: {e}", peer_id.short_str());
                                backoff_s = (backoff_s * 2).min(max_backoff);
                            }
                        }
                    } else {
                        backoff_s = 2;
                    }
                    tokio::select! {
                        _ = sd.changed() => break,
                        _ = tokio::time::sleep(Duration::from_secs(backoff_s)) => {}
                    }
                }
            });
        }

        // 7. Accept loop with bounded handshake admission (released right after TLS handshake!)
        // and per-IP handshake limit so unauthenticated clients cannot starve legitimate peers.
        let accept_engine = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        log_info!("shutdown signal received, closing listener");
                        break;
                    }
                    res = listener.accept() => {
                        let Ok((stream, addr)) = res else { continue };
                        let Ok(permit) = accept_engine.accept_sem.clone().try_acquire_owned() else {
                            log_debug!("dropping connection from {addr}: handshake limit reached");
                            continue;
                        };
                        let ip = addr.ip();
                        {
                            let mut counts = accept_engine.handshakes_per_ip.lock().unwrap();
                            let entry = counts.entry(ip).or_insert(0);
                            if *entry >= MAX_HANDSHAKES_PER_IP {
                                log_debug!("dropping connection from {addr}: per-IP handshake limit");
                                continue;
                            }
                            *entry += 1;
                        }
                        let _ = stream.set_nodelay(true);
                        let acc = acceptor.clone();
                        let eng = accept_engine.clone();
                        tokio::spawn(async move {
                            let tls_res = tokio::time::timeout(
                                Duration::from_secs(10),
                                acc.accept(stream),
                            )
                            .await;
                            // Release BOTH handshake permits BEFORE entering long-lived peer session!
                            drop(permit);
                            {
                                let mut counts = eng.handshakes_per_ip.lock().unwrap();
                                if let Some(c) = counts.get_mut(&ip) {
                                    *c = c.saturating_sub(1);
                                    if *c == 0 {
                                        counts.remove(&ip);
                                    }
                                }
                            }
                            match tls_res {
                                Ok(Ok(tls)) => {
                                    let peer_id = {
                                        let (_, conn) = tls.get_ref();
                                        conn.peer_certificates()
                                            .and_then(|c| c.first())
                                            .map(|c| DeviceId::from_cert_der(c.as_ref()))
                                    };
                                    if let Some(pid) = peer_id {
                                        eng.handle_peer_stream(pid, addr.to_string(), true, tls).await;
                                    }
                                }
                                Ok(Err(e)) => {
                                    log_debug!("incoming TLS handshake from {addr} failed: {e}");
                                }
                                Err(_) => {
                                    log_debug!("incoming TLS handshake from {addr} timed out");
                                }
                            }
                        });
                    }
                }
            }
            let peers: Vec<Arc<ActivePeer>> =
                accept_engine.peers_online.lock().unwrap().values().cloned().collect();
            for p in peers {
                let _ = p.abort_tx.send(true);
            }
            if let Ok(db) = accept_engine.db.lock() {
                db.checkpoint_truncate();
            }
        });

        Ok(bound_addr)
    }

    async fn dial_peer(self: Arc<Self>, peer_id: DeviceId, addr: &str) -> Result<(), String> {
        let client_cfg = self
            .identity
            .make_client_config(peer_id)
            .map_err(|e| e.to_string())?;
        let connector = TlsConnector::from(client_cfg);
        let tcp = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(addr))
            .await
            .map_err(|_| "TCP connect timeout".to_string())?
            .map_err(|e| e.to_string())?;
        let _ = tcp.set_nodelay(true);
        let server_name = ServerName::try_from("syncthing-rs".to_string()).unwrap();
        let tls = tokio::time::timeout(Duration::from_secs(10), connector.connect(server_name, tcp))
            .await
            .map_err(|_| "TLS handshake timeout".to_string())?
            .map_err(|e| e.to_string())?;

        let addr_s = addr.to_string();
        tokio::spawn(async move {
            self.handle_peer_stream(peer_id, addr_s, false, tls).await;
        });
        Ok(())
    }

    async fn handle_peer_stream<S>(
        self: Arc<Self>,
        peer_id: DeviceId,
        remote_addr: String,
        incoming: bool,
        stream: S,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        if !self.peer_configs.contains_key(&peer_id) {
            log_warn!("rejecting unconfigured peer={}", peer_id);
            return;
        }

        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let (tx, mut rx) = mpsc::channel::<Outbound>(64);
        let (abort_tx, mut abort_rx) = watch::channel(false);
        let pending_blocks = Arc::new(Mutex::new(HashMap::new()));
        let bytes_sent = Arc::new(AtomicU64::new(0));
        let bytes_recv = Arc::new(AtomicU64::new(0));
        let now_s = now_unix_s();
        let last_pong = Arc::new(AtomicU64::new(now_s));
        let ack_notify = Arc::new(Notify::new());

        let peer = Arc::new(ActivePeer {
            conn_id,
            incoming,
            remote_addr: remote_addr.clone(),
            connected_at: Instant::now(),
            tx: tx.clone(),
            pending_blocks: pending_blocks.clone(),
            bytes_sent: bytes_sent.clone(),
            bytes_recv: bytes_recv.clone(),
            last_pong: last_pong.clone(),
            ack_notify: ack_notify.clone(),
            stalled_frontier: Mutex::new(HashMap::new()),
            retry_backoff: Mutex::new(HashMap::new()),
            abort_tx: abort_tx.clone(),
        });

        {
            let mut map = self.peers_online.lock().unwrap();
            if let Some(existing) = map.get(&peer_id) {
                let prefer_incoming = self.identity.device_id > peer_id;
                let existing_healthy =
                    now_s.saturating_sub(existing.last_pong.load(Ordering::Relaxed)) < 45;
                if existing_healthy && existing.incoming == prefer_incoming && incoming != prefer_incoming {
                    log_debug!(
                        "dropping duplicate {} connection to peer={}",
                        if incoming { "incoming" } else { "outgoing" },
                        peer_id.short_str()
                    );
                    return;
                }
                let _ = existing.abort_tx.send(true);
            }
            map.insert(peer_id, peer.clone());
        }

        let peer_name = self
            .peer_configs
            .get(&peer_id)
            .map(|p| p.name.clone())
            .unwrap_or_else(|| peer_id.short_str());
        log_info!(
            "connected peer={} ({}) via {} ({})",
            peer_name,
            peer_id.short_str(),
            remote_addr,
            if incoming { "inbound" } else { "outbound" }
        );

        let (mut reader, mut writer): (ReadHalf<S>, WriteHalf<S>) = tokio::io::split(stream);

        let mut writer_abort = abort_tx.subscribe();
        let writer_abort_tx = abort_tx.clone();
        let sent_counter = bytes_sent.clone();
        let writer_handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = writer_abort.changed() => break,
                    maybe_out = rx.recv() => {
                        let Some(out) = maybe_out else { break };
                        match tokio::time::timeout(
                            Duration::from_secs(WRITE_FRAME_TIMEOUT_S),
                            write_frame(&mut writer, &out.msg, out.compress),
                        )
                        .await
                        {
                            Ok(Ok(n)) => { sent_counter.fetch_add(n as u64, Ordering::Relaxed); }
                            Ok(Err(e)) => {
                                log_debug!("write error: {e}");
                                let _ = writer_abort_tx.send(true);
                                break;
                            }
                            Err(_) => {
                                log_warn!("write timed out (stalled peer), closing connection");
                                let _ = writer_abort_tx.send(true);
                                break;
                            }
                        }
                    }
                }
            }
        });

        let ping_tx = tx.clone();
        let ping_abort_tx = abort_tx.clone();
        let mut ping_abort = abort_tx.subscribe();
        let ping_last_pong = last_pong.clone();
        let ping_handle = tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(KEEPALIVE_INTERVAL_S));
            tick.tick().await;
            let mut seq = 1u64;
            loop {
                tokio::select! {
                    _ = ping_abort.changed() => break,
                    _ = tick.tick() => {
                        let age = now_unix_s().saturating_sub(ping_last_pong.load(Ordering::Relaxed));
                        if age > KEEPALIVE_TIMEOUT_S {
                            let _ = ping_abort_tx.send(true);
                            break;
                        }
                        // Non-blocking try_send so a full outbound queue NEVER stalls keepalive timeout!
                        match ping_tx.try_send(Outbound { msg: WireMsg::Ping(seq), compress: false }) {
                            Ok(()) => {}
                            Err(mpsc::error::TrySendError::Full(_)) => {}
                            Err(mpsc::error::TrySendError::Closed(_)) => break,
                        }
                        seq += 1;
                    }
                }
            }
        });

        // Bounded queue with non-blocking try_send:
        // - Reader task NEVER blocks enqueuing IndexBatch (zero deadlock with BlockResponse!).
        // - Any abusive peer flooding > MAX_QUEUED_INCOMING_BATCHES un-acked batches is disconnected (zero OOM!).
        let (batch_tx, mut batch_rx) = mpsc::channel::<IncomingBatch>(MAX_QUEUED_INCOMING_BATCHES);
        let pull_engine = self.clone();
        let pull_peer = peer.clone();
        let mut pull_abort = abort_tx.subscribe();
        let pull_handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = pull_abort.changed() => break,
                    maybe_b = batch_rx.recv() => {
                        let Some(b) = maybe_b else { break };
                        pull_engine
                            .clone()
                            .apply_remote_batch(peer_id, pull_peer.clone(), b)
                            .await;
                    }
                }
            }
        });

        // Send Hello immediately.
        let hello = self.build_hello(peer_id.short_u64());
        let _ = tx
            .send(Outbound {
                msg: hello,
                compress: false,
            })
            .await;

        let mut hello_received = false;
        let peer_push_sem = Arc::new(Semaphore::new(4));

        // Reader loop
        loop {
            let frame_res = tokio::select! {
                _ = abort_rx.changed() => break,
                res = read_frame(&mut reader) => res,
            };
            let (msg, n) = match frame_res {
                Ok(v) => v,
                Err(e) => {
                    log_debug!("peer={} read closed: {e}", peer_id.short_str());
                    break;
                }
            };
            bytes_recv.fetch_add(n as u64, Ordering::Relaxed);
            last_pong.store(now_unix_s(), Ordering::Relaxed);

            match msg {
                WireMsg::Hello {
                    protocol_version,
                    device_name,
                    short_id: _,
                    folders,
                } => {
                    if hello_received {
                        log_warn!("duplicate Hello from peer={}, disconnecting", peer_id.short_str());
                        break;
                    }
                    hello_received = true;
                    if protocol_version != PROTOCOL_VERSION {
                        log_warn!(
                            "protocol mismatch with {device_name}: remote={protocol_version} local={PROTOCOL_VERSION}"
                        );
                        break;
                    }
                    log_info!(
                        "handshake ok peer={device_name} shared_folders={}",
                        folders.len()
                    );
                    let eng = self.clone();
                    let p = peer.clone();
                    let psem = peer_push_sem.clone();
                    tokio::spawn(async move {
                        let Ok(_permit) = psem.acquire_owned().await else { return };
                        for fh in folders {
                            if let Some(fr) = eng.folders.get(&fh.folder_id)
                                && !fr.cfg.paused
                                && *fr.ignore_valid.lock().unwrap()
                            {
                                let start_seq = {
                                    let db = eng.db.lock().unwrap();
                                    match db.get_folder_meta(&fh.folder_id).ok().flatten() {
                                        Some(m) if m.epoch == fh.peer_remote_epoch => fh.peer_recv_seq,
                                        _ => 0,
                                    }
                                };
                                eng.clone()
                                    .push_index_to_peer(peer_id, p.clone(), &fh.folder_id, start_seq)
                                    .await;
                            }
                        }
                    });
                }
                WireMsg::IndexBatch {
                    folder_id,
                    epoch,
                    entries,
                    max_seq,
                    is_full,
                } => {
                    match batch_tx.try_send(IncomingBatch {
                        folder_id,
                        epoch,
                        entries,
                        max_seq,
                        is_full,
                    }) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            log_warn!(
                                "peer={} exceeded inbound IndexBatch credit window ({MAX_QUEUED_INCOMING_BATCHES}), disconnecting",
                                peer_id.short_str()
                            );
                            break;
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => break,
                    }
                }
                WireMsg::IndexAck { folder_id, ack_seq } => {
                    if self.folders.contains_key(&folder_id)
                        && let Ok(db) = self.db.lock()
                    {
                        let _ = db.set_peer_sent_ack(&folder_id, peer_id.short_u64(), ack_seq);
                    }
                    ack_notify.notify_waiters();
                }
                WireMsg::RequestFullIndex { folder_id } => {
                    if !self.folders.contains_key(&folder_id) {
                        continue;
                    }
                    if let Ok(permit) = peer_push_sem.clone().try_acquire_owned() {
                        let eng = self.clone();
                        let p = peer.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            eng.push_index_to_peer(peer_id, p, &folder_id, 0).await;
                        });
                    }
                }
                WireMsg::BlockRequest {
                    req_id,
                    folder_id,
                    path,
                    offset,
                    length,
                    expected_hash,
                } => {
                    // Bounded admission BEFORE spawning; release permit BEFORE awaiting channel send
                    // so one stalled peer can NEVER starve global block_serve_sem!
                    match self.block_serve_sem.clone().try_acquire_owned() {
                        Ok(permit) => {
                            let eng = self.clone();
                            let tx_resp = tx.clone();
                            tokio::spawn(async move {
                                let compress =
                                    eng.config.options.compression && !is_likely_incompressible(&path);
                                let resp = eng
                                    .serve_block_request(
                                        req_id,
                                        &folder_id,
                                        &path,
                                        offset,
                                        length,
                                        expected_hash,
                                    )
                                    .await;
                                drop(permit);
                                let _ = tx_resp
                                    .send(Outbound {
                                        msg: resp,
                                        compress,
                                    })
                                    .await;
                            });
                        }
                        Err(_) => {
                            let _ = tx.try_send(Outbound {
                                msg: WireMsg::BlockResponse {
                                    req_id,
                                    data: Vec::new(),
                                    error: Some("server busy: too many concurrent block requests".into()),
                                },
                                compress: false,
                            });
                        }
                    }
                }
                WireMsg::BlockResponse {
                    req_id,
                    data,
                    error,
                } => {
                    if let Some(waiter) = pending_blocks.lock().unwrap().remove(&req_id) {
                        let res = match error {
                            Some(err) => Err(err),
                            None => Ok(data),
                        };
                        let _ = waiter.send(res);
                    }
                }
                WireMsg::Ping(seq) => {
                    let _ = tx.try_send(Outbound {
                        msg: WireMsg::Pong(seq),
                        compress: false,
                    });
                }
                WireMsg::Pong(_) => {}
            }
        }

        // Cleanup on disconnect.
        let _ = abort_tx.send(true);
        ack_notify.notify_waiters();
        writer_handle.abort();
        ping_handle.abort();
        pull_handle.abort();
        {
            let mut pending = pending_blocks.lock().unwrap();
            for (_, waiter) in pending.drain() {
                let _ = waiter.send(Err("peer disconnected".to_string()));
            }
        }
        {
            let mut map = self.peers_online.lock().unwrap();
            if let Some(cur) = map.get(&peer_id)
                && cur.conn_id == conn_id
            {
                map.remove(&peer_id);
            }
        }
        log_info!("disconnected peer={} ({})", peer_name, peer_id.short_str());
    }

    fn build_hello(&self, peer_u64: u64) -> WireMsg {
        let db = self.db.lock().unwrap();
        let mut folders = Vec::new();
        for (fid, fr) in &self.folders {
            if fr.cfg.paused || !*fr.ignore_valid.lock().unwrap() {
                continue;
            }
            if let Ok(meta) = db.ensure_folder(fid) {
                let (_, recv_max_seq, remote_epoch) =
                    db.get_peer_progress(fid, peer_u64).unwrap_or((0, 0, 0));
                folders.push(FolderHello {
                    folder_id: fid.clone(),
                    epoch: meta.epoch,
                    local_seq: meta.local_seq,
                    peer_recv_seq: recv_max_seq,
                    peer_remote_epoch: remote_epoch,
                });
            }
        }
        WireMsg::Hello {
            protocol_version: PROTOCOL_VERSION,
            device_name: self.config.device.name.clone(),
            short_id: self.short_id.clone(),
            folders,
        }
    }

    /// Credit-based index streaming: caps each batch by both entry count AND estimated encoded
    /// byte size, filters out currently-ignored paths, and waits for peer `IndexAck` between
    /// consecutive batches so the receiver queue stays bounded and never deadlocks.
    async fn push_index_to_peer(
        self: Arc<Self>,
        peer_id: DeviceId,
        peer: Arc<ActivePeer>,
        folder_id: &str,
        mut cursor: u64,
    ) {
        let Some(fr) = self.folders.get(folder_id).cloned() else {
            return;
        };
        if fr.cfg.paused || !*fr.ignore_valid.lock().unwrap() {
            return;
        }
        let peer_u64 = peer_id.short_u64();
        let mut is_first_full = cursor == 0;
        let epoch = {
            let db = self.db.lock().unwrap();
            match db.get_folder_meta(folder_id).ok().flatten() {
                Some(m) => m.epoch,
                None => return,
            }
        };

        let mut abort_rx = peer.abort_tx.subscribe();
        loop {
            if *abort_rx.borrow() {
                break;
            }
            let raw_entries = {
                let db = self.db.lock().unwrap();
                match db.list_entries_since_for_peer(
                    folder_id,
                    cursor,
                    peer_u64,
                    INDEX_BATCH_MAX_ENTRIES,
                ) {
                    Ok(v) => v,
                    Err(e) => {
                        log_error!("db index query failed folder={folder_id}: {e}");
                        return;
                    }
                }
            };
            if raw_entries.is_empty() {
                break;
            }

            // Filter by current ignore rules AND cap encoded byte size below MAX_FRAME_LEN.
            let ig = fr.ignore.lock().unwrap().clone();
            let mut batch = Vec::new();
            let mut est_bytes = 0usize;
            let mut max_seq = cursor;
            let mut truncated_by_bytes = false;
            let raw_len = raw_entries.len();

            for e in raw_entries {
                let entry_bytes = 128 + e.path.len() + e.blocks.len() * 32 + e.clock.counters.len() * 16;
                if !batch.is_empty() && est_bytes + entry_bytes > INDEX_BATCH_MAX_BYTES {
                    truncated_by_bytes = true;
                    break;
                }
                max_seq = e.local_seq;
                if !ig.match_path(&e.path).is_ignored() {
                    est_bytes += entry_bytes;
                    batch.push(e);
                }
            }
            let has_more = truncated_by_bytes || raw_len == INDEX_BATCH_MAX_ENTRIES;
            cursor = max_seq;

            if batch.is_empty() {
                if !has_more {
                    break;
                }
                continue;
            }

            let notified = peer.ack_notify.notified();
            let msg = WireMsg::IndexBatch {
                folder_id: folder_id.to_string(),
                epoch,
                entries: batch,
                max_seq,
                is_full: is_first_full,
            };
            is_first_full = false;

            if peer
                .tx
                .send(Outbound {
                    msg,
                    compress: self.config.options.compression,
                })
                .await
                .is_err()
            {
                break;
            }

            if !has_more {
                break;
            }

            // Credit-based backpressure: only wait for IndexAck when more batches remain.
            tokio::select! {
                _ = abort_rx.changed() => break,
                _ = notified => {}
                _ = tokio::time::sleep(Duration::from_secs(30)) => {}
            }
        }
    }

    async fn push_folder_updates_to_all_peers(
        self: Arc<Self>,
        folder_id: &str,
        exclude_peer: Option<DeviceId>,
    ) {
        let online: Vec<(DeviceId, Arc<ActivePeer>)> = self
            .peers_online
            .lock()
            .unwrap()
            .iter()
            .filter(|(pid, _)| Some(**pid) != exclude_peer)
            .map(|(pid, p)| (*pid, p.clone()))
            .collect();

        for (pid, peer) in online {
            let start_seq = {
                let db = self.db.lock().unwrap();
                db.get_peer_progress(folder_id, pid.short_u64())
                    .map(|(sent_ack, _, _)| sent_ack)
                    .unwrap_or(0)
            };
            let eng = self.clone();
            let fid = folder_id.to_string();
            tokio::spawn(async move {
                eng.push_index_to_peer(pid, peer, &fid, start_seq).await;
            });
        }
    }

    async fn request_full_index_from_all_peers(self: Arc<Self>, folder_id: &str) {
        let online: Vec<(DeviceId, Arc<ActivePeer>)> = self
            .peers_online
            .lock()
            .unwrap()
            .iter()
            .map(|(pid, p)| (*pid, p.clone()))
            .collect();
        for (pid, peer) in online {
            if let Ok(db) = self.db.lock() {
                let _ = db.reset_peer_recv_progress(folder_id, pid.short_u64());
            }
            let _ = peer
                .tx
                .send(Outbound {
                    msg: WireMsg::RequestFullIndex {
                        folder_id: folder_id.to_string(),
                    },
                    compress: false,
                })
                .await;
        }
    }

    pub async fn scan_full_folder(self: Arc<Self>, folder_id: &str) {
        let Some(fr) = self.folders.get(folder_id).cloned() else {
            return;
        };
        if fr.cfg.paused {
            return;
        }
        *fr.state.lock().unwrap() = "scanning".to_string();

        let db_arc = self.db.clone();
        let cfg = fr.cfg.clone();
        let local_u64 = self.local_u64;
        let keep_temps_h = self.config.options.keep_temporaries_h;
        let res = tokio::task::spawn_blocking(move || {
            let db = db_arc.lock().unwrap();
            let out = scan_folder(&db, &cfg, local_u64, keep_temps_h);
            db.shrink_memory();
            out
        })
        .await;

        match res {
            Ok(Ok((report, fresh_ignore))) => {
                trim_heap_memory();
                *fr.ignore.lock().unwrap() = fresh_ignore.clone();
                *fr.ignore_valid.lock().unwrap() = true;
                if let Some(w) = fr.watcher.lock().unwrap().as_ref() {
                    w.refresh_watches(&fresh_ignore);
                }
                if report.unreadable_dirs > 0 {
                    *fr.last_error.lock().unwrap() = Some(format!(
                        "{} unreadable path(s) skipped during scan",
                        report.unreadable_dirs
                    ));
                } else {
                    *fr.last_error.lock().unwrap() = None;
                }
                *fr.state.lock().unwrap() = "idle".to_string();
                if report.changed > 0 || report.deleted > 0 || report.forgotten_ignored > 0 {
                    log_info!(
                        "scan folder={folder_id} scanned={} changed={} deleted={} forgotten={}",
                        report.scanned,
                        report.changed,
                        report.deleted,
                        report.forgotten_ignored
                    );
                    self.clone()
                        .push_folder_updates_to_all_peers(folder_id, None)
                        .await;
                }
                if report.ignore_changed {
                    log_info!("ignore rules changed folder={folder_id}, requesting full peer index");
                    self.clone().request_full_index_from_all_peers(folder_id).await;
                }
            }
            Ok(Err(e)) => {
                log_error!("scan failed folder={folder_id}: {e}");
                *fr.last_error.lock().unwrap() = Some(e.to_string());
                *fr.state.lock().unwrap() = "error".to_string();
            }
            Err(e) => {
                log_error!("scan task panicked folder={folder_id}: {e}");
                *fr.state.lock().unwrap() = "error".to_string();
            }
        }
    }

    async fn handle_watch_batch(self: Arc<Self>, batch: WatchBatch) {
        let Some(fr) = self.folders.get(&batch.folder_id).cloned() else {
            return;
        };
        if fr.cfg.paused {
            return;
        }
        if batch.ignore_touched || batch.full_rescan || !*fr.ignore_valid.lock().unwrap() {
            self.clone().scan_full_folder(&batch.folder_id).await;
            return;
        }

        let db_arc = self.db.clone();
        let cfg = fr.cfg.clone();
        let mut ignore_clone = fr.ignore.lock().unwrap().clone();
        let local_u64 = self.local_u64;
        let paths = batch.paths;

        let res = tokio::task::spawn_blocking(move || {
            let db = db_arc.lock().unwrap();
            let rep = scan_paths(&db, &cfg, &mut ignore_clone, local_u64, &paths)?;
            Ok::<_, ScanError>((rep, ignore_clone))
        })
        .await;

        match res {
            Ok(Ok((report, updated_ignore))) => {
                *fr.ignore.lock().unwrap() = updated_ignore.clone();
                if report.ignore_changed {
                    if let Some(w) = fr.watcher.lock().unwrap().as_ref() {
                        w.refresh_watches(&updated_ignore);
                    }
                    self.clone()
                        .request_full_index_from_all_peers(&batch.folder_id)
                        .await;
                }
                if report.changed > 0 || report.deleted > 0 {
                    log_debug!(
                        "watch-scan folder={} changed={} deleted={}",
                        batch.folder_id,
                        report.changed,
                        report.deleted
                    );
                    self.clone()
                        .push_folder_updates_to_all_peers(&batch.folder_id, None)
                        .await;
                }
            }
            Ok(Err(e)) => {
                log_error!("watch-scan failed folder={}: {e}", batch.folder_id);
                *fr.last_error.lock().unwrap() = Some(e.to_string());
            }
            Err(e) => {
                log_error!("watch-scan task panicked: {e}");
            }
        }
    }

    async fn apply_remote_batch(
        self: Arc<Self>,
        peer_id: DeviceId,
        peer: Arc<ActivePeer>,
        batch: IncomingBatch,
    ) {
        let IncomingBatch {
            folder_id,
            epoch,
            entries,
            max_seq,
            is_full,
        } = batch;

        let Some(fr) = self.folders.get(&folder_id).cloned() else {
            return;
        };
        if fr.cfg.paused || !*fr.ignore_valid.lock().unwrap() {
            return;
        }
        let recorded = self.db.lock().unwrap().get_folder_root(&folder_id);
        let root_check = recorded
            .map_err(ScanError::from)
            .and_then(|r| compare_root(&fr.cfg, r))
            .and_then(|new_root| match new_root {
                Some(root) => Ok(record_root(&self.db.lock().unwrap(), &fr.cfg, &root)?),
                None => Ok(()),
            });
        if let Err(e) = root_check {
            log_error!("refusing pull folder={folder_id}: {e}");
            *fr.last_error.lock().unwrap() = Some(e.to_string());
            *fr.state.lock().unwrap() = "error".to_string();
            return;
        }

        // If this batch starts a fresh full-index sync, clear any previous stalled frontier.
        if is_full {
            peer.stalled_frontier.lock().unwrap().remove(&folder_id);
        }

        *fr.state.lock().unwrap() = "syncing".to_string();
        let ignore = fr.ignore.lock().unwrap().clone();
        let peer_u64 = peer_id.short_u64();

        // Partition entries for optimal safety & zero-copy rename reuse:
        // 1. Live files needed hashes: if a deleted file has a hash needed by a live file in this
        //    same batch AND does not collide case-insensitively with any live entry, defer its
        //    deletion until AFTER live entries finish pulling so local hash reuse hits!
        // 2. Other deleted files run FIRST (so case-only renames `Readme.md -> README.md` work!).
        // 3. Live entries (dirs shallowest-first, then files/symlinks).
        // 4. Deferred rename-source deleted files.
        // 5. Deleted dirs deepest-first LAST.
        let mut live_entries = Vec::new();
        let mut raw_del_files = Vec::new();
        let mut del_dirs = Vec::new();
        for e in entries {
            if e.deleted {
                if e.kind == EntryKind::Dir {
                    del_dirs.push(e);
                } else {
                    raw_del_files.push(e);
                }
            } else {
                live_entries.push(e);
            }
        }

        let live_lower_paths: HashSet<String> = live_entries
            .iter()
            .map(|e| e.path.to_lowercase())
            .collect();
        let needed_hashes: HashSet<[u8; 32]> = live_entries
            .iter()
            .filter(|e| e.kind == EntryKind::File && e.size > 0)
            .map(|e| e.hash)
            .collect();

        let mut del_files_first = Vec::new();
        let mut del_files_after = Vec::new();
        {
            let db = self.db.lock().unwrap();
            for de in raw_del_files {
                let collides_ci = live_lower_paths.contains(&de.path.to_lowercase());
                let reuse_source = !collides_ci
                    && db
                        .get_entry(&folder_id, &de.path)
                        .ok()
                        .flatten()
                        .is_some_and(|loc| !loc.deleted && loc.kind == EntryKind::File && needed_hashes.contains(&loc.hash));
                if reuse_source {
                    del_files_after.push(de);
                } else {
                    del_files_first.push(de);
                }
            }
        }

        live_entries.sort_by(|a, b| {
            let da = (a.kind != EntryKind::Dir) as u8;
            let db = (b.kind != EntryKind::Dir) as u8;
            da.cmp(&db).then_with(|| a.path.len().cmp(&b.path.len()))
        });
        del_dirs.sort_by(|a, b| b.path.len().cmp(&a.path.len()));

        let mut all_ok = true;
        let mut local_winners_to_push: Vec<FileEntry> = Vec::new();
        let mut conflicts_created: Vec<String> = Vec::new();
        let mut paths_needing_rescan: Vec<String> = Vec::new();
        let mut pulled_any_for_other_peers = false;
        let mut merged_any_clocks = false;

        let ordered = del_files_first
            .into_iter()
            .chain(live_entries.into_iter())
            .chain(del_files_after.into_iter())
            .chain(del_dirs.into_iter());

        for remote in ordered {
            if !is_safe_rel_path(&remote.path) {
                log_warn!("ignoring unsafe remote path={:?}", remote.path);
                continue;
            }
            let norm_path = if fr.cfg.auto_normalize {
                normalize_rel_path(Path::new(&remote.path), true).unwrap_or(remote.path.clone())
            } else {
                remote.path.clone()
            };

            // Asymmetric ignore: NEVER pull or delete locally-ignored paths!
            if ignore.match_path(&norm_path).is_ignored() {
                continue;
            }

            // Symlink ancestor containment check (P0 security/safety).
            if let Err(e) = ensure_no_symlink_ancestors(&fr.root, &norm_path) {
                log_warn!("path containment rejected folder={folder_id} path={norm_path}: {e}");
                *fr.last_error.lock().unwrap() = Some(format!("{norm_path}: {e}"));
                all_ok = false;
                continue;
            }

            let local_opt = {
                let db = self.db.lock().unwrap();
                db.get_entry(&folder_id, &norm_path).ok().flatten()
            };

            let mut need_conflict_copy = false;
            let mut merged_clock: Option<VersionVector> = None;

            if let Some(local) = &local_opt {
                let identical = (local.deleted && remote.deleted)
                    || (!local.deleted
                        && !remote.deleted
                        && local.kind == remote.kind
                        && match local.kind {
                            EntryKind::Dir => true,
                            EntryKind::Symlink => local.symlink_target == remote.symlink_target,
                            EntryKind::File => local.size == remote.size && local.hash == remote.hash,
                        });
                match local.clock.compare(&remote.clock) {
                    ClockOrder::Equal => continue,
                    ClockOrder::Greater => {
                        local_winners_to_push.push(local.clone());
                        continue;
                    }
                    ClockOrder::Less => {
                        // Zero-IO fast path when the peer strictly dominates our clock (e.g.
                        // after an initial-migration identical-content clock merge) and our
                        // on-disk content already matches: adopt the peer's clock directly with
                        // `origin_peer = peer_u64` (no temp file, no block copy, no echo).
                        let on_disk_matches = if !identical {
                            false
                        } else if remote.deleted {
                            !path_exists_exact_case(&fr.root, &norm_path)
                        } else {
                            let target = fr.root.join(&norm_path);
                            match remote.kind {
                                EntryKind::Dir => {
                                    path_exists_exact_case(&fr.root, &norm_path)
                                        && fs::symlink_metadata(&target)
                                            .is_ok_and(|m| m.file_type().is_dir())
                                }
                                EntryKind::Symlink => {
                                    path_exists_exact_case(&fr.root, &norm_path)
                                        && fs::read_link(&target).ok().map(|p| {
                                            p.to_string_lossy().into_owned()
                                        }) == remote.symlink_target
                                }
                                EntryKind::File => {
                                    path_exists_exact_case(&fr.root, &norm_path)
                                        && fs::symlink_metadata(&target).is_ok_and(|m| {
                                            m.is_file()
                                                && !local_file_changed_since_index(&m, Some(local))
                                        })
                                }
                            }
                        };
                        if on_disk_matches {
                            let mut updated = remote.clone();
                            updated.path = norm_path.clone();
                            let target = fr.root.join(&norm_path);
                            // Keep on-disk mtime and DB mtime strictly in sync so subsequent scans
                            // never re-hash unchanged files and remote deletes never false-positive
                            // on `local_file_changed_since_index`!
                            if !remote.deleted && remote.kind == EntryKind::File {
                                if remote.mtime_ns != local.mtime_ns {
                                    let _ = set_path_mtime_nofollow(&target, remote.mtime_ns);
                                }
                                if let Ok(m) = fs::symlink_metadata(&target) {
                                    updated.mtime_ns = m.mtime() * 1_000_000_000 + m.mtime_nsec();
                                } else {
                                    updated.mtime_ns = local.mtime_ns;
                                }
                            }
                            if !fr.cfg.ignore_perms
                                && !remote.deleted
                                && remote.kind != EntryKind::Symlink
                                && local.mode != remote.mode
                                && remote.mode != 0
                            {
                                let safe_mode = sanitize_remote_mode(remote.mode, remote.kind);
                                if fs::symlink_metadata(&target)
                                    .is_ok_and(|m| !m.file_type().is_symlink())
                                {
                                    updated.mode = safe_mode;
                                    let _ = fs::set_permissions(
                                        &target,
                                        fs::Permissions::from_mode(safe_mode),
                                    );
                                }
                            }
                            if remote.kind == EntryKind::Symlink {
                                updated.mode = 0o777;
                            } else if fr.cfg.ignore_perms {
                                updated.mode = if remote.kind == EntryKind::Dir { 0o755 } else { 0o644 };
                            } else if !remote.deleted
                                && let Ok(m) = fs::symlink_metadata(&target)
                            {
                                updated.mode = m.mode() & 0o777;
                            }
                            let db = self.db.lock().unwrap();
                            if let Ok(seq) = db.next_seq_only(&folder_id) {
                                updated.local_seq = seq;
                                let _ = db.upsert_entry_with_origin(&folder_id, &updated, peer_u64);
                                pulled_any_for_other_peers = true;
                                continue;
                            }
                        }
                    }
                    ClockOrder::Concurrent => {
                        if identical {
                            let merged = local.clock.merge(&remote.clock);
                            let mut updated = local.clone();
                            updated.clock = merged;
                            let target_mtime = local.mtime_ns.max(remote.mtime_ns);
                            let target = fr.root.join(&norm_path);
                            if !local.deleted && local.kind == EntryKind::File {
                                if target_mtime != local.mtime_ns {
                                    let _ = set_path_mtime_nofollow(&target, target_mtime);
                                }
                                if let Ok(m) = fs::symlink_metadata(&target) {
                                    updated.mtime_ns = m.mtime() * 1_000_000_000 + m.mtime_nsec();
                                } else {
                                    updated.mtime_ns = local.mtime_ns;
                                }
                            } else {
                                updated.mtime_ns = target_mtime;
                            }
                            // If permissions matter and modes differ on a non-symlink entry,
                            // apply the deterministic winner's SAFE masked mode (never chmod symlinks,
                            // never set setuid/setgid/sticky bits, always keep owner rw).
                            if !fr.cfg.ignore_perms
                                && !local.deleted
                                && local.kind != EntryKind::Symlink
                                && local.mode != remote.mode
                            {
                                let side = resolve_conflict(
                                    ConflictCandidate {
                                        deleted: local.deleted,
                                        mtime_ns: local.mtime_ns,
                                        modified_by: local.modified_by,
                                        hash: &local.hash,
                                    },
                                    ConflictCandidate {
                                        deleted: remote.deleted,
                                        mtime_ns: remote.mtime_ns,
                                        modified_by: remote.modified_by,
                                        hash: &remote.hash,
                                    },
                                );
                                if side == ConflictSide::RemoteWins && remote.mode != 0 {
                                    let safe_mode = sanitize_remote_mode(remote.mode, local.kind);
                                    if fs::symlink_metadata(&target)
                                        .is_ok_and(|m| !m.file_type().is_symlink())
                                    {
                                        updated.mode = safe_mode;
                                        let _ = fs::set_permissions(
                                            &target,
                                            fs::Permissions::from_mode(safe_mode),
                                        );
                                    }
                                }
                            }
                            if local.kind == EntryKind::Symlink {
                                updated.mode = 0o777;
                            } else if fr.cfg.ignore_perms {
                                updated.mode = if local.kind == EntryKind::Dir { 0o755 } else { 0o644 };
                            } else if !local.deleted
                                && let Ok(m) = fs::symlink_metadata(&target)
                            {
                                updated.mode = m.mode() & 0o777;
                            }
                            // The merged clock `{local, remote}` is strictly greater than `remote.clock`.
                            // Store with a fresh `local_seq` and `origin_peer = 0` so `peer_u64` learns
                            // the merged clock; otherwise a subsequent edit on `peer_u64` would still
                            // lack our clock component and trigger a spurious conflict!
                            let db = self.db.lock().unwrap();
                            if let Ok(seq) = db.next_seq_only(&folder_id) {
                                updated.local_seq = seq;
                                let _ = db.upsert_entry_with_origin(&folder_id, &updated, 0);
                                merged_any_clocks = true;
                            }
                            continue;
                        }

                        let side = resolve_conflict(
                            ConflictCandidate {
                                deleted: local.deleted,
                                mtime_ns: local.mtime_ns,
                                modified_by: local.modified_by,
                                hash: &local.hash,
                            },
                            ConflictCandidate {
                                deleted: remote.deleted,
                                mtime_ns: remote.mtime_ns,
                                modified_by: remote.modified_by,
                                hash: &remote.hash,
                            },
                        );
                        match side {
                            ConflictSide::LocalWins => {
                                log_info!(
                                    "conflict folder={folder_id} path={norm_path}: local wins (remote will create conflict copy)"
                                );
                                local_winners_to_push.push(local.clone());
                                continue;
                            }
                            ConflictSide::RemoteWins => {
                                log_info!(
                                    "conflict folder={folder_id} path={norm_path}: remote wins, preserving local conflict copy"
                                );
                                need_conflict_copy = !local.deleted && local.kind == EntryKind::File;
                                merged_clock = Some(remote.clock.clone());
                            }
                        }
                    }
                }
            }

            // Preserve losing local file as Syncthing conflict copy BEFORE overwriting;
            // if preservation fails, ABORT this entry rather than silently overwriting!
            if need_conflict_copy
                && let Some(local) = &local_opt
            {
                match preserve_conflict_copy(&fr, &norm_path, local.mtime_ns, &self.short_id) {
                    Ok(Some(rel_c)) => conflicts_created.push(rel_c),
                    Ok(None) => {}
                    Err(e) => {
                        log_error!("aborting overwrite: conflict copy failed for {norm_path}: {e}");
                        *fr.last_error.lock().unwrap() = Some(format!("{norm_path}: {e}"));
                        all_ok = false;
                        continue;
                    }
                }
            }

            let mut to_apply = remote;
            to_apply.path = norm_path.clone();
            if let Some(mc) = merged_clock {
                to_apply.clock = mc;
            }

            match self
                .clone()
                .apply_single_remote(&fr, peer.clone(), peer_u64, &ignore, &to_apply, local_opt.as_ref())
                .await
            {
                Ok(extra_conflict) => {
                    if let Some(c) = extra_conflict {
                        conflicts_created.push(c);
                    }
                    pulled_any_for_other_peers = true;
                }
                Err(e) => {
                    log_warn!("failed to apply folder={folder_id} path={norm_path}: {e}");
                    *fr.last_error.lock().unwrap() = Some(format!("{norm_path}: {e}"));
                    if e.contains("local file changed since index") {
                        paths_needing_rescan.push(norm_path);
                    }
                    all_ok = false;
                }
            }
        }

        if !paths_needing_rescan.is_empty() {
            let db_arc = self.db.clone();
            let cfg = fr.cfg.clone();
            let mut ig = fr.ignore.lock().unwrap().clone();
            let local_u64 = self.local_u64;
            let _ = tokio::task::spawn_blocking(move || {
                let db = db_arc.lock().unwrap();
                let _ = scan_paths(&db, &cfg, &mut ig, local_u64, &paths_needing_rescan);
            })
            .await;
            self.clone()
                .push_folder_updates_to_all_peers(&folder_id, None)
                .await;
        }

        if !conflicts_created.is_empty() {
            let db_arc = self.db.clone();
            let cfg = fr.cfg.clone();
            let mut ig = fr.ignore.lock().unwrap().clone();
            let local_u64 = self.local_u64;
            let _ = tokio::task::spawn_blocking(move || {
                let db = db_arc.lock().unwrap();
                let _ = scan_paths(&db, &cfg, &mut ig, local_u64, &conflicts_created);
            })
            .await;
            self.clone()
                .push_folder_updates_to_all_peers(&folder_id, None)
                .await;
        }

        if !local_winners_to_push.is_empty() {
            let local_epoch = self
                .db
                .lock()
                .unwrap()
                .get_folder_meta(&folder_id)
                .ok()
                .flatten()
                .map(|m| m.epoch)
                .unwrap_or(0);
            let mut chunk: Vec<FileEntry> = Vec::new();
            let mut chunk_bytes: usize = 0;
            for entry in local_winners_to_push {
                let est = 128
                    + entry.path.len()
                    + entry.blocks.len() * 32
                    + entry.clock.counters.len() * 16;
                if !chunk.is_empty()
                    && (chunk.len() >= INDEX_BATCH_MAX_ENTRIES
                        || chunk_bytes + est > INDEX_BATCH_MAX_BYTES)
                {
                    let _ = peer
                        .tx
                        .send(Outbound {
                            msg: WireMsg::IndexBatch {
                                folder_id: folder_id.clone(),
                                epoch: local_epoch,
                                entries: std::mem::take(&mut chunk),
                                max_seq: 0,
                                is_full: false,
                            },
                            compress: self.config.options.compression,
                        })
                        .await;
                    chunk_bytes = 0;
                }
                chunk_bytes += est;
                chunk.push(entry);
            }
            if !chunk.is_empty() {
                let _ = peer
                    .tx
                    .send(Outbound {
                        msg: WireMsg::IndexBatch {
                            folder_id: folder_id.clone(),
                            epoch: local_epoch,
                            entries: chunk,
                            max_seq: 0,
                            is_full: false,
                        },
                        compress: self.config.options.compression,
                    })
                    .await;
            }
        }

        // Contiguous applied frontier tracking:
        // If any entry in this batch failed, stall the frontier for `(folder_id, epoch)` so later
        // batches CANNOT advance `recv_max_seq` / send `IndexAck` past the unapplied failure!
        if all_ok {
            let is_stalled = peer
                .stalled_frontier
                .lock()
                .unwrap()
                .get(&folder_id)
                .copied()
                == Some(epoch);
            if !is_stalled && max_seq > 0 {
                {
                    let db = self.db.lock().unwrap();
                    let _ = db.set_peer_recv_progress(&folder_id, peer_u64, max_seq, epoch);
                }
                let _ = peer
                    .tx
                    .send(Outbound {
                        msg: WireMsg::IndexAck {
                            folder_id: folder_id.clone(),
                            ack_seq: max_seq,
                        },
                        compress: false,
                    })
                    .await;
            }
            if !is_stalled {
                *fr.last_error.lock().unwrap() = None;
                peer.retry_backoff.lock().unwrap().remove(&folder_id);
            }
        } else {
            peer.stalled_frontier
                .lock()
                .unwrap()
                .insert(folder_id.clone(), epoch);
            let delay_secs = {
                let mut map = peer.retry_backoff.lock().unwrap();
                let entry = map.entry(folder_id.clone()).or_insert((0, false));
                if entry.1 {
                    None
                } else {
                    let delay = match entry.0 {
                        0 => 5,
                        1 => 15,
                        2 => 60,
                        _ => 300,
                    };
                    entry.0 = entry.0.saturating_add(1);
                    entry.1 = true;
                    Some(delay)
                }
            };
            if let Some(delay) = delay_secs {
                let fid_retry = folder_id.clone();
                let peer_retry = peer.clone();
                let mut abort_rx = peer.abort_tx.subscribe();
                tokio::spawn(async move {
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(delay)) => {
                            if let Some(e) = peer_retry.retry_backoff.lock().unwrap().get_mut(&fid_retry) {
                                e.1 = false;
                            }
                            let _ = peer_retry
                                .tx
                                .send(Outbound {
                                    msg: WireMsg::RequestFullIndex {
                                        folder_id: fid_retry,
                                    },
                                    compress: false,
                                })
                                .await;
                        }
                        _ = abort_rx.changed() => {}
                    }
                });
            }
        }

        if pulled_any_for_other_peers
            && let Some(w) = fr.watcher.lock().unwrap().as_ref()
        {
            w.refresh_watches(&ignore);
        }
        if merged_any_clocks || pulled_any_for_other_peers {
            let exclude = if merged_any_clocks {
                None
            } else {
                Some(peer_id)
            };
            self.clone()
                .push_folder_updates_to_all_peers(&folder_id, exclude)
                .await;
        }

        *fr.state.lock().unwrap() = "idle".to_string();
    }

    async fn apply_single_remote(
        self: Arc<Self>,
        fr: &Arc<FolderRuntime>,
        peer: Arc<ActivePeer>,
        peer_u64: u64,
        ignore: &IgnoreMatcher,
        remote: &FileEntry,
        expected_local: Option<&FileEntry>,
    ) -> Result<Option<String>, String> {
        ensure_no_symlink_ancestors(&fr.root, &remote.path).map_err(|e| e.to_string())?;
        let target = fr.root.join(&remote.path);
        let stag = fr.cfg.versioning.to_staggered();

        if remote.deleted {
            // Revalidate on-disk state right before deleting so we never silently delete a
            // newly edited local file that the watcher hasn't scanned yet!
            if path_exists_exact_case(&fr.root, &remote.path)
                && let Ok(meta) = fs::symlink_metadata(&target)
            {
                if meta.is_file() && local_file_changed_since_index(&meta, expected_local) {
                    return Err("local file changed since index; refusing remote delete until rescan".into());
                }
                if meta.file_type().is_symlink() {
                    fs::remove_file(&target).map_err(|e| e.to_string())?;
                } else if meta.is_file() {
                    if stag.enabled {
                        versioning::archive_file(&stag, &fr.root, &remote.path)
                            .map_err(|e| e.to_string())?;
                    } else {
                        fs::remove_file(&target).map_err(|e| e.to_string())?;
                    }
                } else if meta.is_dir() {
                    let removed = remove_dir_respecting_ignores(&fr.root, &target, &fr.cfg, ignore)
                        .map_err(|e| e.to_string())?;
                    if !removed {
                        return Err(
                            "directory not empty: contains non-deletable ignored files".into(),
                        );
                    }
                }
            }
            let db = self.db.lock().unwrap();
            let seq = db.next_seq_only(&fr.cfg.id).map_err(|e| e.to_string())?;
            let mut stored = remote.clone();
            stored.local_seq = seq;
            db.upsert_entry_with_origin(&fr.cfg.id, &stored, peer_u64)
                .map_err(|e| e.to_string())?;
            return Ok(None);
        }

        // On macOS case-insensitive APFS, reject creating a live entry if a DIFFERENT-cased
        // file already exists at that path (prevents silently collapsing two Linux files).
        if fs::symlink_metadata(&target).is_ok() && !path_exists_exact_case(&fr.root, &remote.path) {
            return Err(format!(
                "case-only filename collision on case-insensitive filesystem: {}",
                remote.path
            ));
        }

        let mut extra_conflict: Option<String> = None;

        match remote.kind {
            EntryKind::Dir => {
                if let Ok(meta) = fs::symlink_metadata(&target)
                    && !meta.is_dir()
                {
                    if stag.enabled && meta.is_file() {
                        versioning::archive_file(&stag, &fr.root, &remote.path)
                            .map_err(|e| e.to_string())?;
                    } else {
                        fs::remove_file(&target).map_err(|e| e.to_string())?;
                    }
                }
                fs::create_dir_all(&target).map_err(|e| e.to_string())?;
                if !fr.cfg.ignore_perms && remote.mode != 0 {
                    let safe_mode = sanitize_remote_mode(remote.mode, EntryKind::Dir);
                    if fs::symlink_metadata(&target).is_ok_and(|m| m.file_type().is_dir()) {
                        let _ = fs::set_permissions(&target, fs::Permissions::from_mode(safe_mode));
                    }
                }
            }
            EntryKind::Symlink => {
                let link_target = remote.symlink_target.as_deref().unwrap_or("");
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                if let Ok(meta) = fs::symlink_metadata(&target) {
                    if meta.is_dir() {
                        let removed =
                            remove_dir_respecting_ignores(&fr.root, &target, &fr.cfg, ignore)
                                .map_err(|e| e.to_string())?;
                        if !removed {
                            return Err("cannot replace non-empty directory with symlink".into());
                        }
                    } else if stag.enabled && meta.is_file() {
                        versioning::archive_file(&stag, &fr.root, &remote.path)
                            .map_err(|e| e.to_string())?;
                    } else {
                        fs::remove_file(&target).map_err(|e| e.to_string())?;
                    }
                }
                let tmp = make_temp_path(&target);
                let _ = fs::remove_file(&tmp);
                symlink(link_target, &tmp).map_err(|e| e.to_string())?;
                fs::rename(&tmp, &target).map_err(|e| {
                    let _ = fs::remove_file(&tmp);
                    e.to_string()
                })?;
                let _ = set_path_mtime_nofollow(&target, remote.mtime_ns);
            }
            EntryKind::File => {
                if fr.cfg.min_disk_free_pct > 0.0 {
                    check_disk_free(&fr.root, fr.cfg.min_disk_free_pct, remote.size)?;
                }
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                }
                ensure_no_symlink_ancestors(&fr.root, &remote.path).map_err(|e| e.to_string())?;

                // Snapshot destination metadata before download for commit-time revalidation.
                let pre_stat = fs::symlink_metadata(&target).ok();

                let tmp = make_temp_path(&target);
                let pull_res = self
                    .clone()
                    .pull_file_to_temp(fr, peer, remote, &target, &tmp)
                    .await;
                if let Err(e) = pull_res {
                    let _ = fs::remove_file(&tmp);
                    return Err(e);
                }

                set_path_mtime_nofollow(&tmp, remote.mtime_ns).map_err(|e| {
                    let _ = fs::remove_file(&tmp);
                    e.to_string()
                })?;
                if !fr.cfg.ignore_perms && remote.mode != 0 {
                    let safe_mode = sanitize_remote_mode(remote.mode, EntryKind::File);
                    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(safe_mode));
                }

                // Commit-time revalidation: check if a concurrent local edit happened on disk
                // OR in the DB while we were downloading! If so, preserve it as a conflict copy
                // instead of silently clobbering it!
                let cur_db = self
                    .db
                    .lock()
                    .unwrap()
                    .get_entry(&fr.cfg.id, &remote.path)
                    .ok()
                    .flatten();
                let db_changed = cur_db.as_ref().map(|e| &e.clock)
                    != expected_local.map(|e| &e.clock);
                let cur_stat = fs::symlink_metadata(&target).ok();
                let disk_changed = match (&pre_stat, &cur_stat) {
                    (None, Some(m)) if m.is_file() => true,
                    (Some(a), Some(b)) if b.is_file() => {
                        a.len() != b.len()
                            || a.mtime() != b.mtime()
                            || a.mtime_nsec() != b.mtime_nsec()
                    }
                    _ => false,
                };
                if (db_changed || disk_changed)
                    && let Some(m) = &cur_stat
                    && m.is_file()
                {
                    let mtime_ns = m.mtime() * 1_000_000_000 + m.mtime_nsec();
                    log_info!(
                        "detected concurrent local edit during pull folder={} path={}, preserving conflict copy",
                        fr.cfg.id,
                        remote.path
                    );
                    match preserve_conflict_copy(fr, &remote.path, mtime_ns, &self.short_id) {
                        Ok(c) => extra_conflict = c,
                        Err(e) => {
                            let _ = fs::remove_file(&tmp);
                            return Err(format!("failed to preserve concurrent local edit: {e}"));
                        }
                    }
                }

                // Archive existing file into staggered versions before replacing (if still present).
                if let Ok(meta) = fs::symlink_metadata(&target) {
                    if meta.is_dir() {
                        let removed =
                            remove_dir_respecting_ignores(&fr.root, &target, &fr.cfg, ignore)
                                .map_err(|e| {
                                    let _ = fs::remove_file(&tmp);
                                    e.to_string()
                                })?;
                        if !removed {
                            let _ = fs::remove_file(&tmp);
                            return Err("cannot replace non-empty directory with file".into());
                        }
                    } else if stag.enabled && meta.is_file() {
                        versioning::archive_file(&stag, &fr.root, &remote.path).map_err(|e| {
                            let _ = fs::remove_file(&tmp);
                            e.to_string()
                        })?;
                    }
                }

                fs::rename(&tmp, &target).map_err(|e| {
                    let _ = fs::remove_file(&tmp);
                    e.to_string()
                })?;
            }
        }

        let mut stored = remote.clone();
        if let Ok(meta) = fs::symlink_metadata(&target) {
            stored.mtime_ns = meta.mtime() * 1_000_000_000 + meta.mtime_nsec();
            if stored.kind == EntryKind::Symlink {
                stored.mode = 0o777;
            } else if fr.cfg.ignore_perms {
                stored.mode = if stored.kind == EntryKind::Dir { 0o755 } else { 0o644 };
            } else {
                stored.mode = meta.mode() & 0o777;
            }
        }

        let db = self.db.lock().unwrap();
        let seq = db.next_seq_only(&fr.cfg.id).map_err(|e| e.to_string())?;
        stored.local_seq = seq;
        db.upsert_entry_with_origin(&fr.cfg.id, &stored, peer_u64)
            .map_err(|e| e.to_string())?;
        Ok(extra_conflict)
    }

    async fn pull_file_to_temp(
        self: Arc<Self>,
        fr: &Arc<FolderRuntime>,
        peer: Arc<ActivePeer>,
        remote: &FileEntry,
        target: &Path,
        tmp: &Path,
    ) -> Result<(), String> {
        if remote.size == 0 {
            let f = File::create(tmp).map_err(|e| e.to_string())?;
            if !fr.cfg.disable_fsync {
                let _ = f.sync_all();
            }
            return Ok(());
        }

        // Whole-file local copy/rename reuse fast path (zero network transfer!).
        let local_match = {
            let db = self.db.lock().unwrap();
            db.find_live_by_hash(&fr.cfg.id, &remote.hash).ok().flatten()
        };
        if let Some(src_rel) = local_match
            && ensure_no_symlink_ancestors(&fr.root, &src_rel).is_ok()
        {
            let src_abs = fr.root.join(&src_rel);
            let tmp_p = tmp.to_path_buf();
            let expected = remote.hash;
            let disable_fsync = fr.cfg.disable_fsync;
            let copied_ok = tokio::task::spawn_blocking(move || -> bool {
                if fs::copy(&src_abs, &tmp_p).is_err() {
                    return false;
                }
                let Ok(mut f) = File::open(&tmp_p) else { return false };
                let mut hasher = blake3::Hasher::new();
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    match f.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => { hasher.update(&buf[..n]); }
                        Err(_) => return false,
                    }
                }
                if *hasher.finalize().as_bytes() != expected {
                    return false;
                }
                if !disable_fsync {
                    let _ = f.sync_all();
                }
                true
            })
            .await
            .unwrap_or(false);
            if copied_ok {
                log_debug!("local hash reuse folder={} path={}", fr.cfg.id, remote.path);
                return Ok(());
            }
        }

        // Strict validation of remote.block_size and remote.blocks against remote.size BEFORE
        // allocating any buffers or calling tmp_file.set_len() (prevents 4 GiB OOM & TB sparse DoS!).
        let bs_u32 = if remote.block_size == 0 {
            MIN_BLOCK_SIZE
        } else {
            remote.block_size
        };
        if !(MIN_BLOCK_SIZE..=MAX_BLOCK_SIZE).contains(&bs_u32) {
            return Err(format!(
                "invalid remote block_size {bs_u32} (allowed {MIN_BLOCK_SIZE}..={MAX_BLOCK_SIZE})"
            ));
        }
        let bs = bs_u32 as u64;
        let expected_block_count = remote.size.div_ceil(bs);
        let blocks: Vec<(u64, u32, [u8; 32])> = if remote.blocks.is_empty() {
            if remote.size > bs {
                return Err(format!(
                    "missing block list for multi-block file: size={} > block_size={bs}",
                    remote.size
                ));
            }
            vec![(0, remote.size as u32, remote.hash)]
        } else {
            if remote.blocks.len() as u64 != expected_block_count {
                return Err(format!(
                    "block list length {} does not match expected {} for size={} block_size={bs}",
                    remote.blocks.len(),
                    expected_block_count,
                    remote.size
                ));
            }
            remote
                .blocks
                .iter()
                .enumerate()
                .map(|(i, h)| {
                    let off = (i as u64) * bs;
                    let len = (remote.size.saturating_sub(off)).min(bs) as u32;
                    (off, len, *h)
                })
                .collect()
        };

        // Never follow a leaf symlink when reading existing blocks for delta reuse (prevents
        // arbitrary host file read oracle via symlink leaf!).
        let target_is_real_file =
            fs::symlink_metadata(target).is_ok_and(|m| m.file_type().is_file());
        let existing_blocks: HashMap<[u8; 32], (u64, u32)> =
            if blocks.len() > 1 && target_is_real_file {
                let target_p = target.to_path_buf();
                let bs_usize = bs as usize;
                tokio::task::spawn_blocking(move || {
                    let mut map = HashMap::new();
                    if let Ok(mut f) = open_regular_file_nofollow(&target_p) {
                        let mut buf = vec![0u8; bs_usize];
                        let mut off = 0u64;
                        loop {
                            let mut filled = 0;
                            while filled < buf.len() {
                                match f.read(&mut buf[filled..]) {
                                    Ok(0) => break,
                                    Ok(n) => filled += n,
                                    Err(_) => return map,
                                }
                            }
                            if filled == 0 {
                                break;
                            }
                            let h = *blake3::hash(&buf[..filled]).as_bytes();
                            map.entry(h).or_insert((off, filled as u32));
                            off += filled as u64;
                        }
                    }
                    map
                })
                .await
                .unwrap_or_default()
            } else {
                HashMap::new()
            };

        let tmp_file = OpenOptions::new()
            .create(true)
            .write(true)
            .read(true)
            .truncate(true)
            .open(tmp)
            .map_err(|e| e.to_string())?;
        tmp_file.set_len(remote.size).map_err(|e| e.to_string())?;
        let tmp_file = Arc::new(Mutex::new(tmp_file));

        let mut remote_needed = Vec::new();
        if !existing_blocks.is_empty() {
            let mut src_f = open_regular_file_nofollow(target).ok();
            let mut buf = vec![0u8; bs as usize];
            for (off, len, expected_hash) in &blocks {
                let mut reused = false;
                if let Some(&(src_off, src_len)) = existing_blocks.get(expected_hash)
                    && src_len == *len
                    && let Some(sf) = src_f.as_mut()
                    && sf.seek(SeekFrom::Start(src_off)).is_ok()
                    && sf.read_exact(&mut buf[..(*len as usize)]).is_ok()
                    && *blake3::hash(&buf[..(*len as usize)]).as_bytes() == *expected_hash
                {
                    let mut tf = tmp_file.lock().unwrap();
                    tf.seek(SeekFrom::Start(*off)).map_err(|e| e.to_string())?;
                    tf.write_all(&buf[..(*len as usize)])
                        .map_err(|e| e.to_string())?;
                    reused = true;
                }
                if !reused {
                    remote_needed.push((*off, *len, *expected_hash));
                }
            }
        } else {
            remote_needed = blocks;
        }

        let max_inflight = self.config.options.max_inflight_blocks.max(1);
        let mut inflight = tokio::task::JoinSet::new();

        for (off, len, expected_hash) in remote_needed {
            while inflight.len() >= max_inflight {
                if let Some(res) = inflight.join_next().await {
                    res.map_err(|e| e.to_string())??;
                }
            }
            let req_id = self.next_req_id.fetch_add(1, Ordering::Relaxed);
            let (resp_tx, resp_rx) = oneshot::channel();
            peer.pending_blocks.lock().unwrap().insert(req_id, resp_tx);
            let msg = WireMsg::BlockRequest {
                req_id,
                folder_id: fr.cfg.id.clone(),
                path: remote.path.clone(),
                offset: off,
                length: len,
                expected_hash,
            };
            if peer
                .tx
                .send(Outbound {
                    msg,
                    compress: false,
                })
                .await
                .is_err()
            {
                peer.pending_blocks.lock().unwrap().remove(&req_id);
                return Err("peer connection closed during pull".to_string());
            }

            let tf = tmp_file.clone();
            let pending_map = peer.pending_blocks.clone();
            inflight.spawn(async move {
                let data = match tokio::time::timeout(Duration::from_secs(60), resp_rx).await {
                    Ok(Ok(Ok(d))) => d,
                    Ok(Ok(Err(e))) => return Err(format!("remote block error: {e}")),
                    Ok(Err(_)) => return Err("block response channel closed".to_string()),
                    Err(_) => {
                        pending_map.lock().unwrap().remove(&req_id);
                        return Err("block request timed out".to_string());
                    }
                };
                if data.len() != len as usize {
                    return Err(format!(
                        "block length mismatch: got {} expected {}",
                        data.len(),
                        len
                    ));
                }
                if *blake3::hash(&data).as_bytes() != expected_hash {
                    return Err("block BLAKE3 hash mismatch".to_string());
                }
                tokio::task::spawn_blocking(move || -> Result<(), String> {
                    let mut f = tf.lock().unwrap();
                    f.seek(SeekFrom::Start(off)).map_err(|e| e.to_string())?;
                    f.write_all(&data).map_err(|e| e.to_string())?;
                    Ok(())
                })
                .await
                .map_err(|e| e.to_string())?
            });
        }

        while let Some(res) = inflight.join_next().await {
            res.map_err(|e| e.to_string())??;
        }

        let expected_file_hash = remote.hash;
        let disable_fsync = fr.cfg.disable_fsync;
        tokio::task::spawn_blocking(move || -> Result<(), String> {
            let mut f = tmp_file.lock().unwrap();
            f.flush().map_err(|e| e.to_string())?;
            f.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
            let mut hasher = blake3::Hasher::new();
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                match f.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        hasher.update(&buf[..n]);
                    }
                    Err(e) => return Err(e.to_string()),
                }
            }
            if *hasher.finalize().as_bytes() != expected_file_hash {
                return Err("assembled file BLAKE3 hash mismatch".to_string());
            }
            if !disable_fsync {
                f.sync_all().map_err(|e| e.to_string())?;
            }
            Ok(())
        })
        .await
        .map_err(|e| e.to_string())??;

        Ok(())
    }

    async fn serve_block_request(
        &self,
        req_id: u64,
        folder_id: &str,
        path: &str,
        offset: u64,
        length: u32,
        expected_hash: [u8; 32],
    ) -> WireMsg {
        let Some(fr) = self.folders.get(folder_id) else {
            return WireMsg::BlockResponse {
                req_id,
                data: Vec::new(),
                error: Some("unknown folder".to_string()),
            };
        };
        if fr.cfg.paused || !*fr.ignore_valid.lock().unwrap() || !is_safe_rel_path(path) {
            return WireMsg::BlockResponse {
                req_id,
                data: Vec::new(),
                error: Some("invalid, paused, or unready folder/path".to_string()),
            };
        }
        if length == 0 || length > MAX_BLOCK_SIZE {
            return WireMsg::BlockResponse {
                req_id,
                data: Vec::new(),
                error: Some("block length out of allowed range".to_string()),
            };
        }
        let norm_path = if fr.cfg.auto_normalize {
            match normalize_rel_path(Path::new(path), true) {
                Some(p) => p,
                None => {
                    return WireMsg::BlockResponse {
                        req_id,
                        data: Vec::new(),
                        error: Some("invalid path".to_string()),
                    };
                }
            }
        } else {
            path.to_string()
        };
        if let Err(e) = ensure_no_symlink_ancestors(&fr.root, &norm_path) {
            return WireMsg::BlockResponse {
                req_id,
                data: Vec::new(),
                error: Some(e.to_string()),
            };
        }
        // Check ignore rules on normalized path AND verify the requested (offset, length, hash)
        // matches a live indexed regular file in StateDb (eliminates 1-byte brute-force oracle!).
        if fr.ignore.lock().unwrap().match_path(&norm_path).is_ignored() {
            return WireMsg::BlockResponse {
                req_id,
                data: Vec::new(),
                error: Some("requested path is ignored".to_string()),
            };
        }
        let authorized_block = {
            let db = self.db.lock().unwrap();
            match db.get_entry(folder_id, &norm_path).ok().flatten() {
                Some(e) if !e.deleted && e.kind == EntryKind::File => {
                    let bs = if e.block_size == 0 { MIN_BLOCK_SIZE } else { e.block_size } as u64;
                    if e.blocks.is_empty() {
                        offset == 0 && length as u64 == e.size && expected_hash == e.hash
                    } else if bs > 0 && offset % bs == 0 {
                        let idx = (offset / bs) as usize;
                        let exp_len = e.size.saturating_sub(offset).min(bs) as u32;
                        e.blocks.get(idx) == Some(&expected_hash) && length == exp_len
                    } else {
                        false
                    }
                }
                _ => false,
            }
        };
        if !authorized_block {
            return WireMsg::BlockResponse {
                req_id,
                data: Vec::new(),
                error: Some("requested block not in live folder index".to_string()),
            };
        }

        let full_path = fr.root.join(&norm_path);
        let res = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, String> {
            // Open with O_NOFOLLOW | O_NONBLOCK and fstat regular-file check (eliminates TOCTOU!).
            let mut f = open_regular_file_nofollow(&full_path).map_err(|e| e.to_string())?;
            f.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
            let mut buf = vec![0u8; length as usize];
            f.read_exact(&mut buf).map_err(|e| e.to_string())?;
            if *blake3::hash(&buf).as_bytes() != expected_hash {
                return Err("file changed locally while serving block".to_string());
            }
            Ok(buf)
        })
        .await;

        match res {
            Ok(Ok(data)) => WireMsg::BlockResponse {
                req_id,
                data,
                error: None,
            },
            Ok(Err(e)) => WireMsg::BlockResponse {
                req_id,
                data: Vec::new(),
                error: Some(e),
            },
            Err(e) => WireMsg::BlockResponse {
                req_id,
                data: Vec::new(),
                error: Some(e.to_string()),
            },
        }
    }

    async fn run_tombstone_gc(&self) {
        let peer_ids: Vec<u64> = self.peer_configs.keys().map(|d| d.short_u64()).collect();
        let min_age = self.config.options.tombstone_gc_after_s;
        let folder_ids: Vec<String> = self.folders.keys().cloned().collect();
        let db_arc = self.db.clone();
        let _ = tokio::task::spawn_blocking(move || {
            let db = db_arc.lock().unwrap();
            for fid in folder_ids {
                if let Ok(n) = db.gc_tombstones(&fid, &peer_ids, min_age)
                    && n > 0
                {
                    log_info!("tombstone GC folder={fid} purged={n}");
                }
            }
        })
        .await;
    }

    pub fn status(&self) -> DaemonStatus {
        let db_bytes = fs::metadata(&self.db_path).map(|m| m.len()).unwrap_or(0)
            + fs::metadata(self.db_path.with_extension("db-wal"))
                .map(|m| m.len())
                .unwrap_or(0);

        let peers_online = self.peers_online.lock().unwrap();
        let mut peers = Vec::new();
        for (pid, pcfg) in &self.peer_configs {
            if let Some(active) = peers_online.get(pid) {
                peers.push(PeerStatus {
                    name: pcfg.name.clone(),
                    device_id: pid.to_formatted_string(),
                    connected: true,
                    address: Some(active.remote_addr.clone()),
                    bytes_sent: active.bytes_sent.load(Ordering::Relaxed),
                    bytes_recv: active.bytes_recv.load(Ordering::Relaxed),
                    connected_for_s: active.connected_at.elapsed().as_secs(),
                });
            } else {
                peers.push(PeerStatus {
                    name: pcfg.name.clone(),
                    device_id: pid.to_formatted_string(),
                    connected: false,
                    address: pcfg.address.clone(),
                    bytes_sent: 0,
                    bytes_recv: 0,
                    connected_for_s: 0,
                });
            }
        }
        drop(peers_online);

        let db = self.db.lock().unwrap();
        let mut folders = Vec::new();
        let mut fids: Vec<&String> = self.folders.keys().collect();
        fids.sort();
        for fid in fids {
            let fr = &self.folders[fid];
            let st: FolderStats = db.folder_stats(fid).unwrap_or_default();
            folders.push(FolderStatus {
                id: fid.clone(),
                path: fr.root.display().to_string(),
                paused: fr.cfg.paused,
                state: fr.state.lock().unwrap().clone(),
                files: st.files,
                dirs: st.dirs,
                symlinks: st.symlinks,
                deleted: st.deleted,
                bytes: st.bytes,
                local_seq: st.local_seq,
                last_error: fr.last_error.lock().unwrap().clone(),
            });
        }

        DaemonStatus {
            device_id: self.identity.device_id.to_formatted_string(),
            device_name: self.config.device.name.clone(),
            short_id: self.short_id.clone(),
            uptime_s: self.started_at.elapsed().as_secs(),
            rss_kib: current_rss_kib(),
            db_bytes,
            peers,
            folders,
        }
    }

    pub fn list_conflicts(&self, folder_filter: Option<&str>) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for (fid, fr) in &self.folders {
            if let Some(want) = folder_filter
                && fid != want
            {
                continue;
            }
            let ignore = fr.ignore.lock().unwrap().clone();
            let mut it = WalkDir::new(&fr.root).min_depth(1).follow_links(false).into_iter();
            while let Some(Ok(ent)) = it.next() {
                let p = ent.path();
                let Ok(rel_raw) = p.strip_prefix(&fr.root) else { continue };
                let Some(rel) = normalize_rel_path(rel_raw, fr.cfg.auto_normalize) else { continue };
                if ent.file_type().is_dir() && ignore.can_skip_dir(&rel) {
                    it.skip_current_dir();
                    continue;
                }
                if ent.file_type().is_file() && is_conflict_file(&rel) {
                    out.push((fid.clone(), rel));
                }
            }
        }
        out.sort();
        out
    }
}

fn preserve_conflict_copy(
    fr: &FolderRuntime,
    norm_path: &str,
    mtime_ns: i64,
    short_id: &str,
) -> Result<Option<String>, std::io::Error> {
    let max_c = fr.cfg.max_conflicts;
    let allow_copy = if max_c == 0 {
        false
    } else if max_c < 0 {
        true
    } else {
        (count_existing_conflicts(&fr.root, norm_path) as i32) < max_c
    };
    if !allow_copy {
        return Ok(None);
    }
    let src = fr.root.join(norm_path);
    if !src.exists() {
        return Ok(None);
    }
    let dst = unique_conflict_path(&fr.root, norm_path, mtime_ns, short_id);
    fs::rename(&src, &dst)?;
    if let Ok(rel_c) = dst.strip_prefix(&fr.root)
        && let Some(rel_s) = normalize_rel_path(rel_c, fr.cfg.auto_normalize)
    {
        log_info!("created conflict copy folder={} path={rel_s}", fr.cfg.id);
        return Ok(Some(rel_s));
    }
    Ok(None)
}

fn local_file_changed_since_index(meta: &fs::Metadata, expected: Option<&FileEntry>) -> bool {
    let Some(exp) = expected else {
        return true;
    };
    if exp.deleted || exp.kind != EntryKind::File {
        return true;
    }
    let mtime_ns = meta.mtime() * 1_000_000_000 + meta.mtime_nsec();
    meta.len() != exp.size || mtime_ns != exp.mtime_ns
}

/// Mask remote POSIX mode to standard rwxrwxrwx bits (stripping setuid/setgid/sticky!)
/// and guarantee owner rw (files) / rwx (dirs) so a peer can never lock out the daemon.
fn sanitize_remote_mode(mode: u32, kind: EntryKind) -> u32 {
    let base = mode & 0o777;
    match kind {
        EntryKind::Dir => base | 0o700,
        EntryKind::File => base | 0o600,
        EntryKind::Symlink => 0o777,
    }
}

fn is_safe_rel_path(rel: &str) -> bool {
    if rel.is_empty() || rel.starts_with('/') || rel.contains('\0') {
        return false;
    }
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return false;
        }
    }
    true
}

fn make_temp_path(target: &Path) -> PathBuf {
    let fname = target
        .file_name()
        .map(|s| s.to_string_lossy())
        .unwrap_or_default();
    let rnd: u32 = rand::rng().random();
    let tmp_name = format!(".syncthing-rs.{fname}.{rnd:08x}.tmp");
    target.with_file_name(tmp_name)
}

fn set_path_mtime_nofollow(path: &Path, mtime_ns: i64) -> std::io::Result<()> {
    use std::ffi::CString;
    let c_path = CString::new(path.to_string_lossy().as_bytes())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let secs = mtime_ns.div_euclid(1_000_000_000) as libc::time_t;
    let nanos = mtime_ns.rem_euclid(1_000_000_000) as libc::c_long;
    let times = [
        libc::timespec {
            tv_sec: secs,
            tv_nsec: nanos,
        },
        libc::timespec {
            tv_sec: secs,
            tv_nsec: nanos,
        },
    ];
    let rc = unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            c_path.as_ptr(),
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Returns `Ok(true)` if directory was removed, `Ok(false)` if blocked by non-`(?d)` files.
fn remove_dir_respecting_ignores(
    folder_root: &Path,
    dir: &Path,
    cfg: &FolderConfig,
    ignore: &IgnoreMatcher,
) -> std::io::Result<bool> {
    if fs::remove_dir(dir).is_ok() {
        return Ok(true);
    }
    let mut all_deletable = true;
    let mut entries = Vec::new();
    for ent_res in WalkDir::new(dir).min_depth(1).follow_links(false) {
        let ent = ent_res.map_err(|e| {
            std::io::Error::other(format!("failed walking directory {}: {e}", dir.display()))
        })?;
        let p = ent.path().to_path_buf();
        if let Ok(rel_raw) = p.strip_prefix(folder_root)
            && let Some(rel) = normalize_rel_path(rel_raw, cfg.auto_normalize)
        {
            if !ignore.match_path(&rel).is_deletable() {
                all_deletable = false;
                break;
            }
            entries.push((ent.file_type().is_dir(), p));
        } else {
            all_deletable = false;
            break;
        }
    }
    if !all_deletable {
        return Ok(false);
    }
    for (is_dir, p) in &entries {
        if !is_dir {
            fs::remove_file(p)?;
        }
    }
    let mut dirs: Vec<PathBuf> = entries.into_iter().filter(|(d, _)| *d).map(|(_, p)| p).collect();
    dirs.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
    for d in dirs {
        fs::remove_dir(d)?;
    }
    fs::remove_dir(dir)?;
    Ok(true)
}

fn check_disk_free(path: &Path, min_pct: f64, incoming_bytes: u64) -> Result<(), String> {
    use std::ffi::CString;
    let c_path = CString::new(path.to_string_lossy().as_bytes()).map_err(|e| e.to_string())?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return Ok(());
    }
    let total = (stat.f_blocks as u64).saturating_mul(stat.f_frsize as u64);
    let avail = (stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64);
    if total == 0 {
        return Ok(());
    }
    let after = avail.saturating_sub(incoming_bytes);
    let pct = (after as f64 / total as f64) * 100.0;
    if pct < min_pct {
        return Err(format!(
            "insufficient disk space: {pct:.2}% free < required {min_pct:.2}%"
        ));
    }
    Ok(())
}

fn now_unix_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// On macOS case-insensitive APFS, verifies EVERY path component from `root` to leaf
/// matches exact case on disk (handles both file and directory case-only renames).
fn path_exists_exact_case(root: &Path, rel: &str) -> bool {
    let target = root.join(rel);
    if fs::symlink_metadata(&target).is_err() {
        return false;
    }
    #[cfg(not(target_os = "macos"))]
    {
        true
    }
    #[cfg(target_os = "macos")]
    {
        use unicode_normalization::UnicodeNormalization;
        let mut cur = root.to_path_buf();
        for seg in rel.split('/').filter(|s| !s.is_empty()) {
            let Ok(entries) = fs::read_dir(&cur) else { return false };
            let mut found = false;
            for ent in entries.filter_map(|e| e.ok()) {
                if let Some(name) = ent.file_name().to_str()
                    && (name == seg
                        || ((!name.is_ascii() || !seg.is_ascii()) && name.nfc().eq(seg.nfc())))
                {
                    found = true;
                    break;
                }
            }
            if !found {
                return false;
            }
            cur.push(seg);
        }
        true
    }
}

fn trim_heap_memory() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        unsafe extern "C" {
            fn malloc_trim(pad: libc::size_t) -> libc::c_int;
        }
        malloc_trim(0);
    }
    #[cfg(target_os = "macos")]
    unsafe {
        unsafe extern "C" {
            fn malloc_zone_pressure_relief(
                zone: *mut libc::c_void,
                goal: libc::size_t,
            ) -> libc::size_t;
        }
        malloc_zone_pressure_relief(std::ptr::null_mut(), 0);
    }
}

pub fn current_rss_kib() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(s) = fs::read_to_string("/proc/self/status") {
            for line in s.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:") {
                    if let Some(val) = rest.split_whitespace().next() {
                        return val.parse().unwrap_or(0);
                    }
                }
            }
        }
        0
    }
    #[cfg(target_os = "macos")]
    {
        let mut info: libc::rusage_info_v4 = unsafe { std::mem::zeroed() };
        let pid = std::process::id() as libc::c_int;
        let rc = unsafe {
            libc::proc_pid_rusage(
                pid,
                libc::RUSAGE_INFO_V4,
                (&mut info as *mut libc::rusage_info_v4).cast(),
            )
        };
        if rc == 0 && info.ri_phys_footprint > 0 {
            info.ri_phys_footprint / 1024
        } else {
            let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
            if unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) } == 0 {
                (usage.ru_maxrss as u64) / 1024
            } else {
                0
            }
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        0
    }
}
