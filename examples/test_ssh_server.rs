use russh::keys::{Algorithm, PrivateKey, PublicKey};
use russh::server::{Auth, Handler, Msg, Server as _, Session};
use russh::{Channel, ChannelId, CryptoVec};
use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

const KNOWN_RESPONSE: &str = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 22\r\nConnection: close\r\n\r\nTUNNELDESK_OK_RESPONSE";

#[derive(Clone)]
struct DemoServer {
    authorized_key: PublicKey,
    expected_user: String,
    expected_password: Option<String>,
    expected_remote_host: String,
    expected_remote_port: u16,
    auth_delay: Duration,
}

struct DemoHandler {
    authorized_key: PublicKey,
    expected_user: String,
    expected_password: Option<String>,
    expected_remote_host: String,
    expected_remote_port: u16,
    auth_delay: Duration,
    open_channels: HashMap<ChannelId, bool>,
}

impl russh::server::Server for DemoServer {
    type Handler = DemoHandler;

    fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> Self::Handler {
        DemoHandler {
            authorized_key: self.authorized_key.clone(),
            expected_user: self.expected_user.clone(),
            expected_password: self.expected_password.clone(),
            expected_remote_host: self.expected_remote_host.clone(),
            expected_remote_port: self.expected_remote_port,
            auth_delay: self.auth_delay,
            open_channels: HashMap::new(),
        }
    }
}

impl Handler for DemoHandler {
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

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if !self.auth_delay.is_zero() {
            tokio::time::sleep(self.auth_delay).await;
        }
        if user == self.expected_user
            && self
                .expected_password
                .as_deref()
                .is_some_and(|expected| expected == password)
        {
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
            session.data(channel, CryptoVec::from_slice(KNOWN_RESPONSE.as_bytes()))?;
            session.eof(channel)?;
            session.close(channel)?;
        }
        Ok(())
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut ssh_port: u16 = 2222;
    let mut local_port: u16 = 3000;
    let mut remote_port: u16 = 3000;
    let mut auth_delay_ms: u64 = 0;
    let mut out_dir = PathBuf::from("target\\test-ssh-env");

    let args: Vec<String> = std::env::args().collect();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--ssh-port" if i + 1 < args.len() => {
                ssh_port = args[i + 1].parse()?;
                i += 2;
            }
            "--local-port" if i + 1 < args.len() => {
                local_port = args[i + 1].parse()?;
                i += 2;
            }
            "--remote-port" if i + 1 < args.len() => {
                remote_port = args[i + 1].parse()?;
                i += 2;
            }
            "--auth-delay-ms" if i + 1 < args.len() => {
                auth_delay_ms = args[i + 1].parse()?;
                i += 2;
            }
            "--out-dir" if i + 1 < args.len() => {
                out_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            _ => i += 1,
        }
    }

    fs::create_dir_all(&out_dir)?;
    let out_dir = strip_verbatim_prefix(fs::canonicalize(&out_dir)?);

    let host_key = PrivateKey::random(
        &mut russh::keys::ssh_key::rand_core::OsRng,
        Algorithm::Ed25519,
    )?;
    let client_key = PrivateKey::random(
        &mut russh::keys::ssh_key::rand_core::OsRng,
        Algorithm::Ed25519,
    )?;

    let client_key_path = out_dir.join("test_id_ed25519");
    let client_pem = client_key.to_openssh(russh::keys::ssh_key::LineEnding::LF)?;
    fs::write(&client_key_path, client_pem.as_bytes())?;
    restrict_private_key_acl(&client_key_path)?;

    let host_pub_openssh = host_key.public_key().to_openssh()?;
    let known_hosts_path = out_dir.join("known_hosts");
    let known_hosts_entry = format!("[127.0.0.1]:{ssh_port} {host_pub_openssh}\n");
    fs::write(&known_hosts_path, known_hosts_entry)?;

    let ini_path = out_dir.join("tunneldesk.ini");
    let ini_content = format!(
        "host=127.0.0.1\nuser=testuser\nssh_port={ssh_port}\nlocal_host=127.0.0.1\nlocal_port={local_port}\nremote_host=127.0.0.1\nremote_port={remote_port}\nidentity_file={}\nknown_hosts_file={}\nstrict_host_key_checking=yes\n",
        client_key_path.display(),
        known_hosts_path.display()
    );
    fs::write(&ini_path, ini_content)?;

    let config = Arc::new(russh::server::Config {
        inactivity_timeout: Some(Duration::from_secs(3600)),
        auth_rejection_time: Duration::from_millis(50),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        keys: vec![host_key],
        ..Default::default()
    });

    let listener = TcpListener::bind(("127.0.0.1", ssh_port)).await?;
    println!("TEST_SSH_SERVER_READY");
    println!("SSH_ADDR=127.0.0.1:{ssh_port}");
    println!("CONFIG_PATH={}", ini_path.display());
    println!("IDENTITY_PATH={}", client_key_path.display());
    println!("KNOWN_HOSTS_PATH={}", known_hosts_path.display());

    let mut server = DemoServer {
        authorized_key: client_key.public_key().clone(),
        expected_user: "testuser".to_string(),
        expected_password: None,
        expected_remote_host: "127.0.0.1".to_string(),
        expected_remote_port: remote_port,
        auth_delay: Duration::from_millis(auth_delay_ms),
    };

    server.run_on_socket(config, &listener).await?;
    Ok(())
}

fn strip_verbatim_prefix(path: PathBuf) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(stripped) = s.strip_prefix(r"\\?\") {
        PathBuf::from(stripped)
    } else {
        path
    }
}

fn restrict_private_key_acl(path: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    let user = std::env::var("USERNAME")?;
    let grant = format!("{user}:R");
    let status = std::process::Command::new("icacls.exe")
        .arg(path)
        .arg("/inheritance:r")
        .arg("/grant:r")
        .arg(grant)
        .output()?;
    if !status.status.success() {
        return Err(format!("icacls falló: {}", String::from_utf8_lossy(&status.stderr)).into());
    }
    Ok(())
}
