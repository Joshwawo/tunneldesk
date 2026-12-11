use russh::keys::{Algorithm, PrivateKey, PublicKey};
use russh::server::{Auth, Handler, Msg, Server as _, Session};
use russh::{Channel, ChannelId, CryptoVec};
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener as StdTcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tunneldesk::config::{ForwardRule, ReconnectPolicy, StrictHostKeyChecking, TunnelProfile};
use tunneldesk::process::ManagedSshProcess;
use tunneldesk::ssh::{build_ssh_args, resolve_ssh_executable};
use tunneldesk::storage::{AttemptResult, HistoryFilter, Storage};
use tunneldesk::tcp::is_port_owned_by_pid;
use tunneldesk::tunnel::{
    MultiTunnelManager, ReconnectConfig, TunnelManager, TunnelSnapshot, TunnelState,
};

const KNOWN_BODY: &str = "TUNNELDESK_OK_RESPONSE";
const KNOWN_HTTP_RESPONSE: &str = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 22\r\nConnection: close\r\n\r\nTUNNELDESK_OK_RESPONSE";

#[derive(Clone)]
struct TestSshServer {
    authorized_key: PublicKey,
    expected_user: String,
    expected_remote_host: String,
    expected_remote_port: u16,
    auth_delay: Duration,
}

struct TestSshHandler {
    authorized_key: PublicKey,
    expected_user: String,
    expected_remote_host: String,
    expected_remote_port: u16,
    auth_delay: Duration,
    open_channels: HashMap<ChannelId, bool>,
}

impl russh::server::Server for TestSshServer {
    type Handler = TestSshHandler;

    fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> Self::Handler {
        TestSshHandler {
            authorized_key: self.authorized_key.clone(),
            expected_user: self.expected_user.clone(),
            expected_remote_host: self.expected_remote_host.clone(),
            expected_remote_port: self.expected_remote_port,
            auth_delay: self.auth_delay,
            open_channels: HashMap::new(),
        }
    }
}

impl Handler for TestSshHandler {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        user: &str,
        public_key: &PublicKey,
    ) -> Result<Auth, Self::Error> {
        if !self.auth_delay.is_zero() {
            tokio::time::sleep(self.auth_delay).await;
        }
        if user == self.expected_user && public_key.key_data() == self.authorized_key.key_data() {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            })
        }
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        if host_to_connect == self.expected_remote_host
            && port_to_connect == u32::from(self.expected_remote_port)
        {
            self.open_channels.insert(channel.id(), true);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        _data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.open_channels.remove(&channel).is_some() {
            session.data(
                channel,
                CryptoVec::from_slice(KNOWN_HTTP_RESPONSE.as_bytes()),
            )?;
            session.eof(channel)?;
            session.close(channel)?;
        }
        Ok(())
    }
}

struct RunningTestServer {
    ssh_port: u16,
    temp_dir: PathBuf,
    identity_file: PathBuf,
    known_hosts_file: PathBuf,
    _rt: tokio::runtime::Runtime,
}

impl Drop for RunningTestServer {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.temp_dir);
    }
}

fn start_test_server(
    test_name: &str,
    expected_remote_port: u16,
    auth_delay: Duration,
    custom_known_hosts_key: Option<&PrivateKey>,
    write_known_hosts: bool,
) -> RunningTestServer {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    let temp_dir = std::env::temp_dir().join(format!(
        "tunneldesk-test-{test_name}-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&temp_dir);
    fs::create_dir_all(&temp_dir).expect("create temp dir");

    let host_key = PrivateKey::random(
        &mut russh::keys::ssh_key::rand_core::OsRng,
        Algorithm::Ed25519,
    )
    .expect("host key");
    let client_key = PrivateKey::random(
        &mut russh::keys::ssh_key::rand_core::OsRng,
        Algorithm::Ed25519,
    )
    .expect("client key");

    let identity_file = temp_dir.join("test_id_ed25519");
    let pem = client_key
        .to_openssh(russh::keys::ssh_key::LineEnding::LF)
        .expect("openssh pem");
    fs::write(&identity_file, pem.as_bytes()).expect("write identity");
    restrict_private_key_acl(&identity_file);

    let listener = rt
        .block_on(TcpListener::bind(("127.0.0.1", 0)))
        .expect("bind test ssh");
    let ssh_port = listener.local_addr().expect("addr").port();

    let known_hosts_file = temp_dir.join("known_hosts");
    if write_known_hosts {
        let key_to_write = custom_known_hosts_key.unwrap_or(&host_key);
        let pub_line = key_to_write
            .public_key()
            .to_openssh()
            .expect("host pub openssh");
        fs::write(
            &known_hosts_file,
            format!("[127.0.0.1]:{ssh_port} {pub_line}\n"),
        )
        .expect("write known_hosts");
    } else {
        fs::write(&known_hosts_file, "").expect("write empty known_hosts");
    }

    let config = Arc::new(russh::server::Config {
        inactivity_timeout: Some(Duration::from_secs(60)),
        auth_rejection_time: Duration::from_millis(50),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        keys: vec![host_key],
        ..Default::default()
    });

    let mut server = TestSshServer {
        authorized_key: client_key.public_key().clone(),
        expected_user: "testuser".to_string(),
        expected_remote_host: "127.0.0.1".to_string(),
        expected_remote_port,
        auth_delay,
    };

    rt.spawn(async move {
        let _ = server.run_on_socket(config, &listener).await;
    });

    RunningTestServer {
        ssh_port,
        temp_dir,
        identity_file,
        known_hosts_file,
        _rt: rt,
    }
}

fn find_free_loopback_port() -> u16 {
    let listener = StdTcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind ephemeral");
    listener.local_addr().expect("addr").port()
}

fn build_profile(
    ssh_port: u16,
    local_port: u16,
    remote_port: u16,
    identity: &Path,
    known_hosts: &Path,
) -> TunnelProfile {
    TunnelProfile {
        name: "Perfil de prueba".to_string(),
        host: "127.0.0.1".to_string(),
        user: Some("testuser".to_string()),
        ssh_port,
        forwards: vec![ForwardRule::new(local_port, "127.0.0.1", remote_port)],
        identity_file: Some(identity.to_path_buf()),
        known_hosts_file: Some(known_hosts.to_path_buf()),
        strict_host_key_checking: StrictHostKeyChecking::Yes,
        connect_timeout_secs: 10,
        ..TunnelProfile::default()
    }
}

fn wait_for_state(
    rx: &mpsc::Receiver<TunnelSnapshot>,
    target: TunnelState,
    timeout: Duration,
) -> TunnelSnapshot {
    let deadline = Instant::now() + timeout;
    let mut seen = Vec::new();
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(remaining.min(Duration::from_millis(200))) {
            Ok(snap) => {
                let matched = snap.state == target;
                seen.push(snap.clone());
                if matched {
                    return snap;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    panic!("No se alcanzó el estado {target:?} a tiempo. Estados observados: {seen:?}");
}

#[test]
fn end_to_end_tunnel_connect_transfer_and_disconnect() {
    let local_port = find_free_loopback_port();
    let server = start_test_server("e2e", 3000, Duration::ZERO, None, true);
    let profile = build_profile(
        server.ssh_port,
        local_port,
        3000,
        &server.identity_file,
        &server.known_hosts_file,
    );

    let (tx, rx) = mpsc::channel();
    let mut manager = TunnelManager::new(Arc::new(move |snap| {
        let _ = tx.send(snap);
    }));

    manager.connect(profile);
    let connected = wait_for_state(&rx, TunnelState::Connected, Duration::from_secs(12));
    let ssh_pid = connected.pid.expect("debe reportar PID de ssh.exe");
    assert!(
        is_port_owned_by_pid(Ipv4Addr::LOCALHOST, local_port, ssh_pid).expect("tcp check"),
        "El puerto local debe pertenecer al PID de ssh.exe administrado"
    );

    // Send HTTP request through the forwarded local port and verify known response.
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, local_port)).expect("connect tunnel");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .expect("write request");
    let mut response = String::new();
    stream.read_to_string(&mut response).expect("read response");
    assert!(
        response.contains(KNOWN_BODY),
        "Respuesta inesperada a través del túnel: {response}"
    );

    // Disconnect and verify port is freed.
    manager.disconnect_or_cancel();
    wait_for_state(&rx, TunnelState::Disconnected, Duration::from_secs(8));
    assert!(
        !is_port_owned_by_pid(Ipv4Addr::LOCALHOST, local_port, ssh_pid).expect("tcp check"),
        "El puerto local debe quedar libre tras desconectar"
    );
    manager.shutdown();
}

#[test]
fn detects_occupied_local_port_conflict() {
    let blocker = StdTcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind blocker");
    let occupied_port = blocker.local_addr().expect("addr").port();
    let server = start_test_server("occupied", 3000, Duration::ZERO, None, true);
    let profile = build_profile(
        server.ssh_port,
        occupied_port,
        3000,
        &server.identity_file,
        &server.known_hosts_file,
    );

    let (tx, rx) = mpsc::channel();
    let mut manager = TunnelManager::new(Arc::new(move |snap| {
        let _ = tx.send(snap);
    }));

    manager.connect(profile);
    let err_snap = wait_for_state(&rx, TunnelState::Error, Duration::from_secs(8));
    let msg = err_snap.last_error.unwrap_or_default();
    assert!(
        msg.contains("ocupado") && msg.contains(&occupied_port.to_string()),
        "Mensaje de error esperado por puerto ocupado, recibido: {msg}"
    );

    drop(blocker);
    manager.shutdown();
}

#[test]
fn rejects_unknown_host_key_strictly() {
    let local_port = find_free_loopback_port();
    let server = start_test_server("unknown-host", 3000, Duration::ZERO, None, false);
    let profile = build_profile(
        server.ssh_port,
        local_port,
        3000,
        &server.identity_file,
        &server.known_hosts_file,
    );

    let (tx, rx) = mpsc::channel();
    let mut manager = TunnelManager::new(Arc::new(move |snap| {
        let _ = tx.send(snap);
    }));

    manager.connect(profile);
    let err_snap = wait_for_state(&rx, TunnelState::Error, Duration::from_secs(12));
    let msg = err_snap.last_error.unwrap_or_default();
    assert!(
        msg.contains("desconocido") || msg.contains("known_hosts"),
        "Debe rechazar servidor desconocido, recibido: {msg}"
    );
    manager.shutdown();
}

#[test]
fn rejects_changed_host_key_fingerprint() {
    let local_port = find_free_loopback_port();
    let stale_host_key = PrivateKey::random(
        &mut russh::keys::ssh_key::rand_core::OsRng,
        Algorithm::Ed25519,
    )
    .expect("stale key");
    let server = start_test_server(
        "changed-host",
        3000,
        Duration::ZERO,
        Some(&stale_host_key),
        true,
    );
    let profile = build_profile(
        server.ssh_port,
        local_port,
        3000,
        &server.identity_file,
        &server.known_hosts_file,
    );

    let (tx, rx) = mpsc::channel();
    let mut manager = TunnelManager::new(Arc::new(move |snap| {
        let _ = tx.send(snap);
    }));

    manager.connect(profile);
    let err_snap = wait_for_state(&rx, TunnelState::Error, Duration::from_secs(12));
    let msg = err_snap.last_error.unwrap_or_default();
    assert!(
        msg.contains("huella") && msg.contains("cambió"),
        "Debe detectar huella cambiada, recibido: {msg}"
    );
    manager.shutdown();
}

#[test]
fn cancels_during_slow_connection_and_cleans_up() {
    let local_port = find_free_loopback_port();
    let server = start_test_server("cancel", 3000, Duration::from_secs(8), None, true);
    let profile = build_profile(
        server.ssh_port,
        local_port,
        3000,
        &server.identity_file,
        &server.known_hosts_file,
    );

    let (tx, rx) = mpsc::channel();
    let mut manager = TunnelManager::new(Arc::new(move |snap| {
        let _ = tx.send(snap);
    }));

    manager.connect(profile);
    wait_for_state(&rx, TunnelState::Connecting, Duration::from_secs(5));
    std::thread::sleep(Duration::from_millis(400));
    manager.disconnect_or_cancel();
    wait_for_state(&rx, TunnelState::Disconnected, Duration::from_secs(5));
    manager.shutdown();
}

#[test]
fn cleanup_does_not_affect_independent_ssh_session() {
    let managed_port = find_free_loopback_port();
    let external_port = find_free_loopback_port();
    let server = start_test_server("isolation", 3000, Duration::ZERO, None, true);

    // Launch an independent ssh.exe outside TunnelManager (simulating a user's own SSH session).
    let ext_profile = build_profile(
        server.ssh_port,
        external_port,
        3000,
        &server.identity_file,
        &server.known_hosts_file,
    );
    let ssh_exe = resolve_ssh_executable().expect("ssh.exe");
    let ext_args = build_ssh_args(&ext_profile).expect("ext args");
    let external_ssh = ManagedSshProcess::spawn(&ssh_exe, &ext_args).expect("spawn external ssh");
    let external_pid = external_ssh.pid();

    // Wait until external SSH binds its port.
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if matches!(
            is_port_owned_by_pid(Ipv4Addr::LOCALHOST, external_port, external_pid),
            Ok(true)
        ) {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        is_port_owned_by_pid(Ipv4Addr::LOCALHOST, external_port, external_pid).expect("ext port"),
        "La sesión SSH externa debe estar activa"
    );

    // Connect and disconnect TunnelManager on a separate port.
    let managed_profile = build_profile(
        server.ssh_port,
        managed_port,
        3000,
        &server.identity_file,
        &server.known_hosts_file,
    );
    let (tx, rx) = mpsc::channel();
    let mut manager = TunnelManager::new(Arc::new(move |snap| {
        let _ = tx.send(snap);
    }));
    manager.connect(managed_profile);
    let connected = wait_for_state(&rx, TunnelState::Connected, Duration::from_secs(12));
    let managed_pid = connected.pid.expect("managed pid");

    manager.disconnect_or_cancel();
    wait_for_state(&rx, TunnelState::Disconnected, Duration::from_secs(8));
    manager.shutdown();

    // Managed port is free, external session is STILL alive and serving!
    assert!(
        !is_port_owned_by_pid(Ipv4Addr::LOCALHOST, managed_port, managed_pid)
            .expect("managed free")
    );
    assert!(
        is_port_owned_by_pid(Ipv4Addr::LOCALHOST, external_port, external_pid)
            .expect("external still alive"),
        "La sesión SSH externa debe seguir funcionando tras cerrar TunnelDesk"
    );

    external_ssh.terminate();
}

#[test]
fn verifies_ssh_askpass_with_openssh_for_windows() {
    let temp_dir =
        std::env::temp_dir().join(format!("tunneldesk-askpass-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp_dir);
    fs::create_dir_all(&temp_dir).expect("create temp dir");

    let key_path = temp_dir.join("id_ed25519_enc");
    let pub_path = temp_dir.join("id_ed25519_enc.pub");
    let passphrase = "ephemeral-test-passphrase";

    let keygen = std::process::Command::new(r"C:\Windows\System32\OpenSSH\ssh-keygen.exe")
        .args(["-t", "ed25519", "-N", passphrase, "-f"])
        .arg(&key_path)
        .arg("-q")
        .output()
        .expect("run ssh-keygen");
    assert!(keygen.status.success(), "ssh-keygen falló");
    restrict_private_key_acl(&key_path);

    let pub_content = fs::read_to_string(&pub_path).expect("read pub");
    let authorized_pub = PublicKey::from_openssh(&pub_content).expect("parse openssh pub");

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio rt");
    let host_key = PrivateKey::random(
        &mut russh::keys::ssh_key::rand_core::OsRng,
        Algorithm::Ed25519,
    )
    .expect("host key");
    let listener = rt
        .block_on(TcpListener::bind(("127.0.0.1", 0)))
        .expect("bind");
    let ssh_port = listener.local_addr().expect("addr").port();

    let known_hosts_file = temp_dir.join("known_hosts");
    let host_pub_line = host_key.public_key().to_openssh().expect("host pub");
    fs::write(
        &known_hosts_file,
        format!("[127.0.0.1]:{ssh_port} {host_pub_line}\n"),
    )
    .expect("write known_hosts");

    let config = Arc::new(russh::server::Config {
        inactivity_timeout: Some(Duration::from_secs(30)),
        auth_rejection_time: Duration::from_millis(50),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        keys: vec![host_key],
        ..Default::default()
    });
    let mut server = TestSshServer {
        authorized_key: authorized_pub,
        expected_user: "testuser".to_string(),
        expected_remote_host: "127.0.0.1".to_string(),
        expected_remote_port: 3000,
        auth_delay: Duration::ZERO,
    };
    rt.spawn(async move {
        let _ = server.run_on_socket(config, &listener).await;
    });

    let marker_file = temp_dir.join("askpass_invoked.txt");
    let askpass_cmd = temp_dir.join("askpass.cmd");
    let script = format!(
        "@echo off\r\necho invoked > \"{}\"\r\necho {passphrase}\r\n",
        marker_file.display()
    );
    fs::write(&askpass_cmd, script).expect("write askpass.cmd");

    let local_port = find_free_loopback_port();
    let ssh_exe = resolve_ssh_executable().expect("ssh.exe");
    let mut child = std::process::Command::new(&ssh_exe)
        .args([
            "-N",
            "-T",
            "-o",
            "ExitOnForwardFailure=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            &format!("UserKnownHostsFile={}", known_hosts_file.display()),
            "-i",
            &key_path.to_string_lossy(),
            "-o",
            "IdentitiesOnly=yes",
            "-L",
            &format!("127.0.0.1:{local_port}:127.0.0.1:3000"),
            "-p",
            &ssh_port.to_string(),
            "--",
            "testuser@127.0.0.1",
        ])
        .env("SSH_ASKPASS", &askpass_cmd)
        .env("SSH_ASKPASS_REQUIRE", "force")
        .env("DISPLAY", "tunneldesk:0")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn ssh with SSH_ASKPASS");

    let pid = child.id();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut connected = false;
    while Instant::now() < deadline {
        if matches!(
            is_port_owned_by_pid(Ipv4Addr::LOCALHOST, local_port, pid),
            Ok(true)
        ) {
            connected = true;
            break;
        }
        if child.try_wait().expect("try_wait").is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    let _ = child.kill();
    let _ = child.wait();
    let askpass_was_called = marker_file.is_file();
    let _ = fs::remove_dir_all(&temp_dir);

    assert!(
        askpass_was_called,
        "OpenSSH_for_Windows_9.5p2 debe invocar SSH_ASKPASS con SSH_ASKPASS_REQUIRE=force"
    );
    assert!(
        connected,
        "ssh.exe debe establecer el túnel usando la frase de paso entregada por SSH_ASKPASS"
    );
}

#[test]
fn authenticates_using_windows_ssh_agent() {
    let temp_dir =
        std::env::temp_dir().join(format!("tunneldesk-ssh-agent-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp_dir);
    fs::create_dir_all(&temp_dir).expect("create temp dir");

    let key_path = temp_dir.join("id_ed25519_agent");
    let pub_path = temp_dir.join("id_ed25519_agent.pub");

    let keygen = std::process::Command::new(r"C:\Windows\System32\OpenSSH\ssh-keygen.exe")
        .args(["-t", "ed25519", "-N", "", "-f"])
        .arg(&key_path)
        .arg("-q")
        .output()
        .expect("run ssh-keygen");
    assert!(keygen.status.success(), "ssh-keygen falló");
    restrict_private_key_acl(&key_path);

    // Load the ephemeral test identity into Windows ssh-agent.
    let add = std::process::Command::new(r"C:\Windows\System32\OpenSSH\ssh-add.exe")
        .arg(&key_path)
        .output()
        .expect("run ssh-add");
    assert!(
        add.status.success(),
        "ssh-add falló (¿está activo el servicio ssh-agent?): {}",
        String::from_utf8_lossy(&add.stderr)
    );

    // Guard to always remove the ephemeral key from ssh-agent and clean temp_dir.
    struct AgentCleanup {
        pub_path: PathBuf,
        temp_dir: PathBuf,
    }
    impl Drop for AgentCleanup {
        fn drop(&mut self) {
            let _ = std::process::Command::new(r"C:\Windows\System32\OpenSSH\ssh-add.exe")
                .arg("-d")
                .arg(&self.pub_path)
                .output();
            let _ = fs::remove_dir_all(&self.temp_dir);
        }
    }
    let _cleanup = AgentCleanup {
        pub_path: pub_path.clone(),
        temp_dir: temp_dir.clone(),
    };

    let pub_content = fs::read_to_string(&pub_path).expect("read pub");
    let authorized_pub = PublicKey::from_openssh(&pub_content).expect("parse openssh pub");

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio rt");
    let host_key = PrivateKey::random(
        &mut russh::keys::ssh_key::rand_core::OsRng,
        Algorithm::Ed25519,
    )
    .expect("host key");
    let listener = rt
        .block_on(TcpListener::bind(("127.0.0.1", 0)))
        .expect("bind");
    let ssh_port = listener.local_addr().expect("addr").port();

    let known_hosts_file = temp_dir.join("known_hosts");
    let host_pub_line = host_key.public_key().to_openssh().expect("host pub");
    fs::write(
        &known_hosts_file,
        format!("[127.0.0.1]:{ssh_port} {host_pub_line}\n"),
    )
    .expect("write known_hosts");

    let config = Arc::new(russh::server::Config {
        inactivity_timeout: Some(Duration::from_secs(30)),
        auth_rejection_time: Duration::from_millis(50),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        keys: vec![host_key],
        ..Default::default()
    });
    let mut server = TestSshServer {
        authorized_key: authorized_pub,
        expected_user: "testuser".to_string(),
        expected_remote_host: "127.0.0.1".to_string(),
        expected_remote_port: 3000,
        auth_delay: Duration::ZERO,
    };
    rt.spawn(async move {
        let _ = server.run_on_socket(config, &listener).await;
    });

    // Connect WITHOUT specifying identity_file so ssh.exe must authenticate via ssh-agent.
    let local_port = find_free_loopback_port();
    let profile = TunnelProfile {
        name: "Agente Windows".to_string(),
        host: "127.0.0.1".to_string(),
        user: Some("testuser".to_string()),
        ssh_port,
        forwards: vec![ForwardRule::new(local_port, "127.0.0.1", 3000)],
        identity_file: None,
        known_hosts_file: Some(known_hosts_file),
        strict_host_key_checking: StrictHostKeyChecking::Yes,
        connect_timeout_secs: 10,
        ..TunnelProfile::default()
    };

    let (tx, rx) = mpsc::channel();
    let mut manager = TunnelManager::new(Arc::new(move |snap| {
        let _ = tx.send(snap);
    }));

    manager.connect(profile);
    let connected = wait_for_state(&rx, TunnelState::Connected, Duration::from_secs(12));
    let ssh_pid = connected.pid.expect("debe reportar PID de ssh.exe");
    assert!(
        is_port_owned_by_pid(Ipv4Addr::LOCALHOST, local_port, ssh_pid).expect("tcp check"),
        "El puerto local debe pertenecer al PID de ssh.exe administrado"
    );

    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, local_port)).expect("connect tunnel");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .expect("write request");
    let mut response = String::new();
    stream.read_to_string(&mut response).expect("read response");
    assert!(
        response.contains(KNOWN_BODY),
        "Respuesta inesperada vía ssh-agent: {response}"
    );

    manager.disconnect_or_cancel();
    wait_for_state(&rx, TunnelState::Disconnected, Duration::from_secs(8));
    manager.shutdown();
}

#[test]
fn phase2_two_profiles_same_server_multiport_conflict_and_history() {
    let server = start_test_server("phase2-mvp", 3000, Duration::ZERO, None, true);
    let slow_server = start_test_server("phase2-slow", 3000, Duration::from_secs(8), None, true);

    let db_path = server.temp_dir.join("tunneldesk.db");
    let port_a = find_free_loopback_port();
    let port_b = find_free_loopback_port();

    // 1. Save two profiles for the same server and simulate app restart by reopening Storage.
    let (id_a, id_b) = {
        let mut db = Storage::open(&db_path).expect("open db");
        let mut p_a = build_profile(
            server.ssh_port,
            port_a,
            3000,
            &server.identity_file,
            &server.known_hosts_file,
        );
        p_a.name = "Web Principal".to_string();

        let mut p_b = build_profile(
            server.ssh_port,
            port_b,
            3000,
            &server.identity_file,
            &server.known_hosts_file,
        );
        p_b.name = "API Secundaria".to_string();

        let id_a = db.save_profile(&p_a).expect("save A");
        let id_b = db.save_profile(&p_b).expect("save B");
        (id_a, id_b)
    };

    let storage = Arc::new(Mutex::new(Storage::open(&db_path).expect("reopen db")));
    let loaded = storage.lock().expect("lock").list_profiles().expect("list");
    assert_eq!(loaded.len(), 2);

    let prof_a = storage
        .lock()
        .expect("lock")
        .get_profile(id_a)
        .expect("get A")
        .expect("exists A");
    let prof_b = storage
        .lock()
        .expect("lock")
        .get_profile(id_b)
        .expect("get B")
        .expect("exists B");

    let (tx, rx) = mpsc::channel();
    let mut manager = MultiTunnelManager::new(
        Some(Arc::clone(&storage)),
        Arc::new(move |snap| {
            let _ = tx.send(snap);
        }),
    );

    // 2. Connect both profiles concurrently and verify both pass data.
    manager.connect(prof_a.clone());
    manager.connect(prof_b.clone());

    let wait_profile_state =
        |rx: &mpsc::Receiver<TunnelSnapshot>, target_id: i64, target_state: TunnelState| {
            let deadline = Instant::now() + Duration::from_secs(12);
            while Instant::now() < deadline {
                if let Ok(snap) = rx.recv_timeout(Duration::from_millis(200))
                    && snap.profile_id == target_id
                    && snap.state == target_state
                {
                    return snap;
                }
            }
            panic!("Timeout esperando {target_state:?} para perfil {target_id}");
        };

    let mut a_connected = false;
    let mut b_connected = false;
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline && !(a_connected && b_connected) {
        if let Ok(snap) = rx.recv_timeout(Duration::from_millis(200)) {
            if snap.profile_id == id_a && snap.state == TunnelState::Connected {
                a_connected = true;
            }
            if snap.profile_id == id_b && snap.state == TunnelState::Connected {
                b_connected = true;
            }
        }
    }
    assert!(
        a_connected && b_connected,
        "Ambos perfiles deben conectarse"
    );

    for port in [port_a, port_b] {
        let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).expect("connect");
        s.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("to");
        s.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .expect("write");
        let mut resp = String::new();
        s.read_to_string(&mut resp).expect("read");
        assert!(resp.contains(KNOWN_BODY));
    }

    // 3. Disconnect profile A -> profile B MUST keep passing data!
    manager.disconnect_or_cancel(id_a);
    wait_profile_state(&rx, id_a, TunnelState::Disconnected);

    {
        let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, port_b)).expect("connect B");
        s.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("to");
        s.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .expect("write B");
        let mut resp = String::new();
        s.read_to_string(&mut resp).expect("read B");
        assert!(
            resp.contains(KNOWN_BODY),
            "El perfil B debe seguir pasando datos tras desconectar el perfil A"
        );
    }

    manager.disconnect_or_cancel(id_b);
    wait_profile_state(&rx, id_b, TunnelState::Disconnected);

    // 4. Multi-port conflict rule: 3 ports, 1 occupied -> entire profile fails identifying that port.
    let blocker = StdTcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("blocker");
    let blocked_port = blocker.local_addr().expect("addr").port();
    let free1 = find_free_loopback_port();
    let free2 = find_free_loopback_port();
    let mut multi_prof = build_profile(
        server.ssh_port,
        free1,
        3000,
        &server.identity_file,
        &server.known_hosts_file,
    );
    multi_prof.name = "Tres Puertos".to_string();
    multi_prof.forwards = vec![
        ForwardRule::new(free1, "127.0.0.1", 3000),
        ForwardRule::new(blocked_port, "127.0.0.1", 3000),
        ForwardRule::new(free2, "127.0.0.1", 3000),
    ];
    let id_multi = storage
        .lock()
        .expect("lock")
        .save_profile(&multi_prof)
        .expect("save multi");
    multi_prof.id = Some(id_multi);

    manager.connect(multi_prof);
    let err_snap = wait_profile_state(&rx, id_multi, TunnelState::Error);
    assert!(
        err_snap
            .last_error
            .as_deref()
            .unwrap_or("")
            .contains(&blocked_port.to_string()),
        "Debe identificar el puerto ocupado {blocked_port}: {:?}",
        err_snap.last_error
    );
    drop(blocker);

    // 5. Cancelled attempt against slow server.
    let cancel_port = find_free_loopback_port();
    let mut cancel_prof = build_profile(
        slow_server.ssh_port,
        cancel_port,
        3000,
        &slow_server.identity_file,
        &slow_server.known_hosts_file,
    );
    cancel_prof.name = "Lento".to_string();
    let id_cancel = storage
        .lock()
        .expect("lock")
        .save_profile(&cancel_prof)
        .expect("save cancel");
    cancel_prof.id = Some(id_cancel);

    manager.connect(cancel_prof);
    wait_profile_state(&rx, id_cancel, TunnelState::Connecting);
    std::thread::sleep(Duration::from_millis(300));
    manager.disconnect_or_cancel(id_cancel);
    wait_profile_state(&rx, id_cancel, TunnelState::Disconnected);

    manager.shutdown();

    // 6. Query paginated history and verify Completed, Failed, and Cancelled are all distinguished.
    let db = storage.lock().expect("lock");
    let completed = db
        .query_history_page(
            &HistoryFilter {
                result: Some(AttemptResult::Completed),
                ..Default::default()
            },
            0,
            10,
        )
        .expect("completed");
    let failed = db
        .query_history_page(
            &HistoryFilter {
                result: Some(AttemptResult::Failed),
                ..Default::default()
            },
            0,
            10,
        )
        .expect("failed");
    let cancelled = db
        .query_history_page(
            &HistoryFilter {
                result: Some(AttemptResult::Cancelled),
                ..Default::default()
            },
            0,
            10,
        )
        .expect("cancelled");

    assert_eq!(completed.total_count, 2);
    assert_eq!(failed.total_count, 1);
    assert_eq!(cancelled.total_count, 1);
}

#[test]
fn phase3_auto_reconnect_respects_limit_history_and_fatal_errors() {
    // 1. Recoverable failure (closed SSH port) triggers bounded exponential retries,
    //    each producing its own row in connection_attempts.
    let closed_ssh_port = find_free_loopback_port();
    let local_port = find_free_loopback_port();
    let temp_dir = std::env::temp_dir().join(format!(
        "tunneldesk-phase3-reconnect-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&temp_dir);
    fs::create_dir_all(&temp_dir).expect("temp dir");
    let db_path = temp_dir.join("tunneldesk.db");
    let known_hosts = temp_dir.join("known_hosts");
    fs::write(&known_hosts, "").expect("kh");

    let storage = Arc::new(Mutex::new(Storage::open(&db_path).expect("open db")));
    let mut profile = TunnelProfile {
        name: "AutoReconnect".to_string(),
        host: "127.0.0.1".to_string(),
        user: Some("testuser".to_string()),
        ssh_port: closed_ssh_port,
        forwards: vec![ForwardRule::new(local_port, "127.0.0.1", 3000)],
        known_hosts_file: Some(known_hosts),
        reconnect_policy: ReconnectPolicy::Auto,
        connect_timeout_secs: 5,
        ..TunnelProfile::default()
    };
    let pid = storage
        .lock()
        .expect("lock")
        .save_profile(&profile)
        .expect("save");
    profile.id = Some(pid);

    let (tx, rx) = mpsc::channel();
    let fast_cfg = ReconnectConfig {
        max_attempts: 2,
        initial_delay: Duration::from_millis(120),
        max_delay: Duration::from_millis(400),
    };
    let mut manager = MultiTunnelManager::with_reconnect_config(
        Some(Arc::clone(&storage)),
        fast_cfg,
        Arc::new(move |snap| {
            let _ = tx.send(snap);
        }),
    );

    manager.connect(profile);

    let mut seen_reconnecting = 0u32;
    let mut reached_final_error = false;
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if let Ok(snap) = rx.recv_timeout(Duration::from_millis(200))
            && snap.profile_id == pid
        {
            if snap.state == TunnelState::Reconnecting {
                seen_reconnecting += 1;
            }
            if snap.state == TunnelState::Error {
                assert!(
                    snap.last_error
                        .as_deref()
                        .unwrap_or("")
                        .contains("límite de 2 reintentos"),
                    "Debe informar el límite de reintentos: {:?}",
                    snap.last_error
                );
                reached_final_error = true;
                break;
            }
        }
    }
    assert_eq!(
        seen_reconnecting, 2,
        "Debe ejecutar exactamente 2 reintentos"
    );
    assert!(
        reached_final_error,
        "Debe terminar en Error al agotar reintentos"
    );

    let attempts = storage
        .lock()
        .expect("lock")
        .query_history_page(
            &HistoryFilter {
                profile_id: Some(pid),
                ..Default::default()
            },
            0,
            10,
        )
        .expect("history");
    assert_eq!(
        attempts.total_count, 3,
        "El intento inicial más 2 reintentos deben generar 3 entradas propias en el historial"
    );

    // 2. Changed host key MUST NOT auto-reconnect even when ReconnectPolicy::Auto is set.
    let stale_key = PrivateKey::random(
        &mut russh::keys::ssh_key::rand_core::OsRng,
        Algorithm::Ed25519,
    )
    .expect("stale");
    let changed_server = start_test_server(
        "phase3-changed-host",
        3000,
        Duration::ZERO,
        Some(&stale_key),
        true,
    );
    let mut changed_profile = build_profile(
        changed_server.ssh_port,
        find_free_loopback_port(),
        3000,
        &changed_server.identity_file,
        &changed_server.known_hosts_file,
    );
    changed_profile.name = "HuellaCambiadaAuto".to_string();
    changed_profile.reconnect_policy = ReconnectPolicy::Auto;
    let cid = storage
        .lock()
        .expect("lock")
        .save_profile(&changed_profile)
        .expect("save changed");
    changed_profile.id = Some(cid);

    manager.connect(changed_profile);
    let deadline2 = Instant::now() + Duration::from_secs(12);
    let mut saw_reconnect_on_fatal = false;
    let mut saw_fatal_error = false;
    while Instant::now() < deadline2 {
        if let Ok(snap) = rx.recv_timeout(Duration::from_millis(200))
            && snap.profile_id == cid
        {
            if snap.state == TunnelState::Reconnecting {
                saw_reconnect_on_fatal = true;
            }
            if snap.state == TunnelState::Error {
                saw_fatal_error = true;
                break;
            }
        }
    }
    assert!(saw_fatal_error, "Debe fallar por huella cambiada");
    assert!(
        !saw_reconnect_on_fatal,
        "Una huella cambiada nunca debe activar reconexión automática"
    );

    // 3. Manual disconnect cancels a pending retry immediately.
    let mut slow_retry_mgr = MultiTunnelManager::with_reconnect_config(
        None,
        ReconnectConfig {
            max_attempts: 5,
            initial_delay: Duration::from_secs(10),
            max_delay: Duration::from_secs(30),
        },
        Arc::new({
            let (tx3, _rx3) = mpsc::channel();
            move |snap| {
                let _ = tx3.send(snap);
            }
        }),
    );
    let (tx_cancel, rx_cancel) = mpsc::channel();
    let mut cancel_mgr = MultiTunnelManager::with_reconnect_config(
        None,
        ReconnectConfig {
            max_attempts: 5,
            initial_delay: Duration::from_secs(10),
            max_delay: Duration::from_secs(30),
        },
        Arc::new(move |snap| {
            let _ = tx_cancel.send(snap);
        }),
    );
    let cancel_profile = TunnelProfile {
        id: Some(999),
        name: "CancelarReintento".to_string(),
        host: "127.0.0.1".to_string(),
        ssh_port: closed_ssh_port,
        forwards: vec![ForwardRule::new(
            find_free_loopback_port(),
            "127.0.0.1",
            3000,
        )],
        reconnect_policy: ReconnectPolicy::Auto,
        connect_timeout_secs: 5,
        ..TunnelProfile::default()
    };
    cancel_mgr.connect(cancel_profile);
    wait_for_state(
        &rx_cancel,
        TunnelState::Reconnecting,
        Duration::from_secs(10),
    );
    cancel_mgr.disconnect_or_cancel(999);
    wait_for_state(
        &rx_cancel,
        TunnelState::Disconnected,
        Duration::from_secs(3),
    );

    slow_retry_mgr.shutdown();
    cancel_mgr.shutdown();
    manager.shutdown();
    let _ = fs::remove_dir_all(&temp_dir);
}

fn restrict_private_key_acl(path: &Path) {
    let user = std::env::var("USERNAME").expect("USERNAME env");
    let grant = format!("{user}:R");
    let output = std::process::Command::new("icacls.exe")
        .arg(path)
        .arg("/inheritance:r")
        .arg("/grant:r")
        .arg(grant)
        .output()
        .expect("run icacls");
    assert!(
        output.status.success(),
        "icacls falló: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
