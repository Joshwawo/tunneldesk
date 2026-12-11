use crate::config::{ReconnectPolicy, TunnelProfile};
use crate::process::ManagedSshProcess;
use crate::ssh::{
    build_ssh_args, classify_ssh_error_detail, is_authenticated_session_line,
    is_session_established_line, resolve_ssh_executable, sanitize_log_line,
};
use crate::storage::{AttemptResult, Storage};
use crate::tcp::{find_conflicting_listener_pid, is_port_owned_by_pid};
use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelState {
    Disconnected,
    Connecting,
    Connected,
    Reconnecting,
    Error,
}

impl TunnelState {
    pub fn label_es(self) -> &'static str {
        match self {
            Self::Disconnected => "Desconectado",
            Self::Connecting => "Conectando...",
            Self::Connected => "Conectado",
            Self::Reconnecting => "Reintentando...",
            Self::Error => "Error",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelSnapshot {
    pub profile_id: i64,
    pub state: TunnelState,
    pub last_error: Option<String>,
    pub pid: Option<u32>,
    pub retry_attempt: Option<u32>,
    pub retry_max: Option<u32>,
}

impl Default for TunnelSnapshot {
    fn default() -> Self {
        Self {
            profile_id: 0,
            state: TunnelState::Disconnected,
            last_error: None,
            pid: None,
            retry_attempt: None,
            retry_max: None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ReconnectConfig {
    pub max_attempts: u32,
    pub initial_delay: Duration,
    pub max_delay: Duration,
}

impl Default for ReconnectConfig {
    fn default() -> Self {
        Self {
            max_attempts: 5,
            initial_delay: Duration::from_secs(2),
            max_delay: Duration::from_secs(30),
        }
    }
}

impl ReconnectConfig {
    pub fn delay_for_attempt(self, attempt_1_based: u32) -> Duration {
        let shift = attempt_1_based.saturating_sub(1).min(10);
        let factor = 1u32 << shift;
        self.initial_delay
            .saturating_mul(factor)
            .min(self.max_delay)
    }
}

pub type SnapshotCallback = Arc<dyn Fn(TunnelSnapshot) + Send + Sync>;

struct ProfileWorker {
    tx: mpsc::Sender<WorkerCommand>,
    cancel_flag: Arc<AtomicBool>,
    resume_flag: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

enum WorkerCommand {
    Connect(TunnelProfile),
    Shutdown,
}

enum SessionOutcome {
    UserDisconnected,
    FatalError(String),
    RecoverableError {
        message: String,
        was_connected: bool,
    },
}

/// Manages multiple concurrent SSH tunnel profiles (one `ssh.exe` + Job Object per active profile),
/// automatic reconnection with exponential backoff, Windows suspend/resume verification, and
/// SQLite attempt history off the UI thread.
pub struct MultiTunnelManager {
    workers: HashMap<i64, ProfileWorker>,
    snapshots: Arc<Mutex<HashMap<i64, TunnelSnapshot>>>,
    storage: Option<Arc<Mutex<Storage>>>,
    reconnect_config: ReconnectConfig,
    on_update: SnapshotCallback,
}

impl MultiTunnelManager {
    pub fn new(storage: Option<Arc<Mutex<Storage>>>, on_update: SnapshotCallback) -> Self {
        Self::with_reconnect_config(storage, ReconnectConfig::default(), on_update)
    }

    pub fn with_reconnect_config(
        storage: Option<Arc<Mutex<Storage>>>,
        reconnect_config: ReconnectConfig,
        on_update: SnapshotCallback,
    ) -> Self {
        Self {
            workers: HashMap::new(),
            snapshots: Arc::new(Mutex::new(HashMap::new())),
            storage,
            reconnect_config,
            on_update,
        }
    }

    pub fn connect(&mut self, profile: TunnelProfile) {
        let profile_id = profile.id.unwrap_or(0);
        if let Some(existing) = self.workers.get(&profile_id) {
            existing.cancel_flag.store(false, Ordering::SeqCst);
            existing.resume_flag.store(false, Ordering::SeqCst);
            let _ = existing.tx.send(WorkerCommand::Connect(profile));
            return;
        }

        let (tx, rx) = mpsc::channel::<WorkerCommand>();
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let resume_flag = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancel_flag);
        let worker_resume = Arc::clone(&resume_flag);
        let worker_storage = self.storage.clone();
        let worker_snapshots = Arc::clone(&self.snapshots);
        let worker_cb = Arc::clone(&self.on_update);
        let reconnect_cfg = self.reconnect_config;

        let handle = thread::Builder::new()
            .name(format!("tunneldesk-ssh-{profile_id}"))
            .spawn(move || {
                profile_worker_loop(
                    profile_id,
                    rx,
                    worker_cancel,
                    worker_resume,
                    worker_storage,
                    worker_snapshots,
                    reconnect_cfg,
                    worker_cb,
                );
            })
            .expect("No se pudo iniciar el hilo del gestor SSH");

        let _ = tx.send(WorkerCommand::Connect(profile));
        self.workers.insert(
            profile_id,
            ProfileWorker {
                tx,
                cancel_flag,
                resume_flag,
                handle: Some(handle),
            },
        );
    }

    pub fn disconnect_or_cancel(&self, profile_id: i64) {
        if let Some(worker) = self.workers.get(&profile_id) {
            worker.cancel_flag.store(true, Ordering::SeqCst);
        }
    }

    pub fn disconnect_all(&self) {
        for worker in self.workers.values() {
            worker.cancel_flag.store(true, Ordering::SeqCst);
        }
    }

    /// Triggered on `WM_POWERBROADCAST` (`PBT_APMRESUMEAUTOMATIC` / `PBT_APMRESUMESUSPEND`):
    /// instructs active workers to immediately verify their `ssh.exe` processes and ports.
    pub fn handle_system_resume(&self) {
        for worker in self.workers.values() {
            worker.resume_flag.store(true, Ordering::SeqCst);
        }
    }

    pub fn snapshot(&self, profile_id: i64) -> TunnelSnapshot {
        self.snapshots
            .lock()
            .ok()
            .and_then(|map| map.get(&profile_id).cloned())
            .unwrap_or(TunnelSnapshot {
                profile_id,
                ..TunnelSnapshot::default()
            })
    }

    pub fn shutdown(&mut self) {
        for worker in self.workers.values() {
            worker.cancel_flag.store(true, Ordering::SeqCst);
            let _ = worker.tx.send(WorkerCommand::Shutdown);
        }
        for (_, mut worker) in self.workers.drain() {
            if let Some(handle) = worker.handle.take() {
                let _ = handle.join();
            }
        }
    }
}

impl Drop for MultiTunnelManager {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Single-profile convenience wrapper (preserves Phase 1 API and tests).
pub struct TunnelManager {
    inner: MultiTunnelManager,
}

impl TunnelManager {
    pub fn new(on_update: SnapshotCallback) -> Self {
        Self {
            inner: MultiTunnelManager::new(None, on_update),
        }
    }

    pub fn connect(&mut self, profile: TunnelProfile) {
        self.inner.connect(profile);
    }

    pub fn disconnect_or_cancel(&self) {
        self.inner.disconnect_all();
    }

    pub fn shutdown(&mut self) {
        self.inner.shutdown();
    }
}

#[allow(clippy::too_many_arguments)]
fn emit(
    profile_id: i64,
    snapshots: &Arc<Mutex<HashMap<i64, TunnelSnapshot>>>,
    cb: &SnapshotCallback,
    state: TunnelState,
    last_error: Option<String>,
    pid: Option<u32>,
    retry_attempt: Option<u32>,
    retry_max: Option<u32>,
) {
    let snap = TunnelSnapshot {
        profile_id,
        state,
        last_error,
        pid,
        retry_attempt,
        retry_max,
    };
    if let Ok(mut guard) = snapshots.lock() {
        guard.insert(profile_id, snap.clone());
    }
    cb(snap);
}

#[allow(clippy::too_many_arguments)]
fn profile_worker_loop(
    profile_id: i64,
    rx: mpsc::Receiver<WorkerCommand>,
    cancel_flag: Arc<AtomicBool>,
    resume_flag: Arc<AtomicBool>,
    storage: Option<Arc<Mutex<Storage>>>,
    snapshots: Arc<Mutex<HashMap<i64, TunnelSnapshot>>>,
    reconnect_cfg: ReconnectConfig,
    on_update: SnapshotCallback,
) {
    while let Ok(cmd) = rx.recv() {
        match cmd {
            WorkerCommand::Shutdown => break,
            WorkerCommand::Connect(profile) => {
                run_profile_with_policy(
                    profile_id,
                    profile,
                    &cancel_flag,
                    &resume_flag,
                    storage.as_ref(),
                    &snapshots,
                    reconnect_cfg,
                    &on_update,
                );
                cancel_flag.store(false, Ordering::SeqCst);
                resume_flag.store(false, Ordering::SeqCst);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_profile_with_policy(
    profile_id: i64,
    profile: TunnelProfile,
    cancel_flag: &Arc<AtomicBool>,
    resume_flag: &Arc<AtomicBool>,
    storage: Option<&Arc<Mutex<Storage>>>,
    snapshots: &Arc<Mutex<HashMap<i64, TunnelSnapshot>>>,
    reconnect_cfg: ReconnectConfig,
    on_update: &SnapshotCallback,
) {
    let mut retries_used: u32 = 0;

    loop {
        let outcome = run_single_session(
            profile_id,
            &profile,
            cancel_flag,
            resume_flag,
            storage,
            snapshots,
            on_update,
        );

        match outcome {
            SessionOutcome::UserDisconnected => {
                emit(
                    profile_id,
                    snapshots,
                    on_update,
                    TunnelState::Disconnected,
                    None,
                    None,
                    None,
                    None,
                );
                return;
            }
            SessionOutcome::FatalError(err) => {
                emit(
                    profile_id,
                    snapshots,
                    on_update,
                    TunnelState::Error,
                    Some(err),
                    None,
                    None,
                    None,
                );
                return;
            }
            SessionOutcome::RecoverableError {
                message,
                was_connected,
            } => {
                if was_connected {
                    retries_used = 0;
                }
                if profile.reconnect_policy != ReconnectPolicy::Auto
                    || cancel_flag.load(Ordering::SeqCst)
                    || retries_used >= reconnect_cfg.max_attempts
                {
                    let final_msg = if profile.reconnect_policy == ReconnectPolicy::Auto
                        && retries_used >= reconnect_cfg.max_attempts
                    {
                        format!(
                            "{message} (se alcanzó el límite de {} reintentos).",
                            reconnect_cfg.max_attempts
                        )
                    } else {
                        message
                    };
                    emit(
                        profile_id,
                        snapshots,
                        on_update,
                        TunnelState::Error,
                        Some(final_msg),
                        None,
                        None,
                        None,
                    );
                    return;
                }

                retries_used += 1;
                let delay = reconnect_cfg.delay_for_attempt(retries_used);
                emit(
                    profile_id,
                    snapshots,
                    on_update,
                    TunnelState::Reconnecting,
                    Some(format!(
                        "{message} Reintentando ({retries_used}/{})...",
                        reconnect_cfg.max_attempts
                    )),
                    None,
                    Some(retries_used),
                    Some(reconnect_cfg.max_attempts),
                );

                // Interruptible backoff wait: Disconnect/Cancel stops retries immediately.
                let wait_until = Instant::now() + delay;
                while Instant::now() < wait_until {
                    if cancel_flag.load(Ordering::SeqCst) {
                        emit(
                            profile_id,
                            snapshots,
                            on_update,
                            TunnelState::Disconnected,
                            None,
                            None,
                            None,
                            None,
                        );
                        return;
                    }
                    thread::sleep(Duration::from_millis(50));
                }
            }
        }
    }
}

fn record_start(storage: Option<&Arc<Mutex<Storage>>>, profile: &TunnelProfile) -> Option<i64> {
    storage.and_then(|s| {
        s.lock()
            .ok()
            .and_then(|db| db.record_attempt_start(profile).ok())
    })
}

fn record_connected(storage: Option<&Arc<Mutex<Storage>>>, attempt_id: Option<i64>) {
    if let (Some(s), Some(id)) = (storage, attempt_id)
        && let Ok(db) = s.lock()
    {
        let _ = db.record_attempt_connected(id);
    }
}

fn record_finished(
    storage: Option<&Arc<Mutex<Storage>>>,
    attempt_id: Option<i64>,
    result: AttemptResult,
    reason: Option<&str>,
) {
    if let (Some(s), Some(id)) = (storage, attempt_id)
        && let Ok(db) = s.lock()
    {
        let _ = db.record_attempt_finished(id, result, reason);
    }
}

fn run_single_session(
    profile_id: i64,
    profile: &TunnelProfile,
    cancel_flag: &Arc<AtomicBool>,
    resume_flag: &Arc<AtomicBool>,
    storage: Option<&Arc<Mutex<Storage>>>,
    snapshots: &Arc<Mutex<HashMap<i64, TunnelSnapshot>>>,
    on_update: &SnapshotCallback,
) -> SessionOutcome {
    emit(
        profile_id,
        snapshots,
        on_update,
        TunnelState::Connecting,
        None,
        None,
        None,
        None,
    );

    let attempt_id = record_start(storage, profile);

    if let Err(err) = profile.validate() {
        record_finished(storage, attempt_id, AttemptResult::Failed, Some(&err));
        return SessionOutcome::FatalError(err);
    }

    let mut local_endpoints: Vec<(Ipv4Addr, u16)> = Vec::with_capacity(profile.forwards.len());
    for fwd in &profile.forwards {
        let ip = match fwd.local_ipv4() {
            Ok(ip) => ip,
            Err(err) => {
                record_finished(storage, attempt_id, AttemptResult::Failed, Some(&err));
                return SessionOutcome::FatalError(err);
            }
        };
        match find_conflicting_listener_pid(ip, fwd.local_port) {
            Ok(Some(other_pid)) => {
                let err = format!(
                    "Conflicto de puerto: {}:{} ya está ocupado por el proceso PID {}.",
                    ip, fwd.local_port, other_pid
                );
                record_finished(storage, attempt_id, AttemptResult::Failed, Some(&err));
                return SessionOutcome::FatalError(err);
            }
            Ok(None) => local_endpoints.push((ip, fwd.local_port)),
            Err(err) => {
                record_finished(storage, attempt_id, AttemptResult::Failed, Some(&err));
                return SessionOutcome::FatalError(err);
            }
        }
    }

    let local_ports: Vec<u16> = local_endpoints.iter().map(|(_, p)| *p).collect();

    let ssh_exe = match resolve_ssh_executable() {
        Ok(path) => path,
        Err(err) => {
            record_finished(storage, attempt_id, AttemptResult::Failed, Some(&err));
            return SessionOutcome::FatalError(err);
        }
    };

    let args = match build_ssh_args(profile) {
        Ok(args) => args,
        Err(err) => {
            record_finished(storage, attempt_id, AttemptResult::Failed, Some(&err));
            return SessionOutcome::FatalError(err);
        }
    };

    if cancel_flag.load(Ordering::SeqCst) {
        record_finished(
            storage,
            attempt_id,
            AttemptResult::Cancelled,
            Some("Cancelado por el usuario."),
        );
        return SessionOutcome::UserDisconnected;
    }

    let mut proc = match ManagedSshProcess::spawn(&ssh_exe, &args) {
        Ok(p) => p,
        Err(err) => {
            record_finished(storage, attempt_id, AttemptResult::Failed, Some(&err));
            return SessionOutcome::FatalError(err);
        }
    };

    let pid = proc.pid();
    let stderr_lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let session_ready = Arc::new(AtomicBool::new(false));
    let auth_ready = Arc::new(AtomicBool::new(false));

    let reader_handle = proc.take_stderr().map(|stderr_file| {
        let lines_ref = Arc::clone(&stderr_lines);
        let session_ref = Arc::clone(&session_ready);
        let auth_ref = Arc::clone(&auth_ready);
        thread::Builder::new()
            .name(format!("tunneldesk-stderr-{profile_id}"))
            .spawn(move || {
                let reader = BufReader::new(stderr_file);
                for line in reader.lines().map_while(Result::ok) {
                    if is_session_established_line(&line) {
                        session_ref.store(true, Ordering::SeqCst);
                    }
                    if is_authenticated_session_line(&line) {
                        auth_ref.store(true, Ordering::SeqCst);
                    }
                    if let Some(sanitized) = sanitize_log_line(&line)
                        && let Ok(mut guard) = lines_ref.lock()
                    {
                        if guard.len() >= 128 {
                            guard.remove(0);
                        }
                        guard.push(sanitized);
                    }
                }
            })
            .ok()
    });

    let mut connected = false;
    let connect_deadline =
        Instant::now() + Duration::from_secs(u64::from(profile.connect_timeout_secs) + 10);

    loop {
        if cancel_flag.load(Ordering::SeqCst) {
            proc.terminate();
            if let Some(Some(handle)) = reader_handle {
                let _ = handle.join();
            }
            if connected {
                record_finished(
                    storage,
                    attempt_id,
                    AttemptResult::Completed,
                    Some("Desconectado por el usuario."),
                );
            } else {
                record_finished(
                    storage,
                    attempt_id,
                    AttemptResult::Cancelled,
                    Some("Cancelado durante la conexión."),
                );
            }
            return SessionOutcome::UserDisconnected;
        }

        match proc.try_wait() {
            Ok(Some(exit_code)) => {
                if let Some(Some(handle)) = reader_handle {
                    let _ = handle.join();
                }
                let captured = stderr_lines.lock().map(|g| g.clone()).unwrap_or_default();
                let (msg, requires_user) =
                    classify_ssh_error_detail(&captured, &local_ports, Some(exit_code));
                record_finished(storage, attempt_id, AttemptResult::Failed, Some(&msg));
                if requires_user {
                    return SessionOutcome::FatalError(msg);
                }
                return SessionOutcome::RecoverableError {
                    message: msg,
                    was_connected: connected,
                };
            }
            Ok(None) => {}
            Err(err) => {
                proc.terminate();
                if let Some(Some(handle)) = reader_handle {
                    let _ = handle.join();
                }
                record_finished(storage, attempt_id, AttemptResult::Failed, Some(&err));
                return SessionOutcome::RecoverableError {
                    message: err,
                    was_connected: connected,
                };
            }
        }

        if connected && resume_flag.swap(false, Ordering::SeqCst) {
            let ports_still_ok = local_endpoints
                .iter()
                .all(|&(ip, port)| matches!(is_port_owned_by_pid(ip, port, pid), Ok(true)));
            if !ports_still_ok {
                proc.terminate();
                if let Some(Some(handle)) = reader_handle {
                    let _ = handle.join();
                }
                let msg = "Se perdió el túnel tras reanudar Windows desde suspensión.".to_string();
                record_finished(storage, attempt_id, AttemptResult::Failed, Some(&msg));
                return SessionOutcome::RecoverableError {
                    message: msg,
                    was_connected: true,
                };
            }
        }

        if !connected {
            let ssh_session_ok =
                auth_ready.load(Ordering::SeqCst) && session_ready.load(Ordering::SeqCst);
            let all_ports_owned = ssh_session_ok
                && local_endpoints
                    .iter()
                    .all(|&(ip, port)| matches!(is_port_owned_by_pid(ip, port, pid), Ok(true)));

            if all_ports_owned {
                connected = true;
                record_connected(storage, attempt_id);
                emit(
                    profile_id,
                    snapshots,
                    on_update,
                    TunnelState::Connected,
                    None,
                    Some(pid),
                    None,
                    None,
                );
            } else if Instant::now() >= connect_deadline {
                proc.terminate();
                if let Some(Some(handle)) = reader_handle {
                    let _ = handle.join();
                }
                let msg = "Tiempo de espera agotado al establecer el túnel SSH.".to_string();
                record_finished(storage, attempt_id, AttemptResult::Failed, Some(&msg));
                return SessionOutcome::RecoverableError {
                    message: msg,
                    was_connected: false,
                };
            }
        }

        thread::sleep(Duration::from_millis(50));
    }
}
