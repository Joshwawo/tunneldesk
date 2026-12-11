use std::collections::HashSet;
use std::env;
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrictHostKeyChecking {
    Yes,
    AcceptNew,
}

impl StrictHostKeyChecking {
    pub fn as_ssh_value(self) -> &'static str {
        match self {
            Self::Yes => "yes",
            Self::AcceptNew => "accept-new",
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "yes" => Ok(Self::Yes),
            "accept-new" => Ok(Self::AcceptNew),
            other => Err(format!(
                "Valor no permitido para strict_host_key_checking: '{other}'. Usa 'yes' o 'accept-new'."
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReconnectPolicy {
    Manual,
    Auto,
}

impl ReconnectPolicy {
    pub fn as_db_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Auto => "auto",
        }
    }

    pub fn label_es(self) -> &'static str {
        match self {
            Self::Manual => "Manual",
            Self::Auto => "Automática",
        }
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "manual" => Ok(Self::Manual),
            "auto" | "automatic" | "automática" | "automatica" => Ok(Self::Auto),
            other => Err(format!(
                "Política de reconexión desconocida: '{other}'. Usa 'manual' o 'auto'."
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardRule {
    pub id: Option<i64>,
    pub local_host: String,
    pub local_port: u16,
    pub remote_host: String,
    pub remote_port: u16,
}

impl Default for ForwardRule {
    fn default() -> Self {
        Self {
            id: None,
            local_host: "127.0.0.1".to_string(),
            local_port: 3000,
            remote_host: "127.0.0.1".to_string(),
            remote_port: 3000,
        }
    }
}

impl ForwardRule {
    pub fn new(local_port: u16, remote_host: impl Into<String>, remote_port: u16) -> Self {
        Self {
            id: None,
            local_host: "127.0.0.1".to_string(),
            local_port,
            remote_host: remote_host.into(),
            remote_port,
        }
    }

    pub fn local_ipv4(&self) -> Result<Ipv4Addr, String> {
        self.local_host.trim().parse::<Ipv4Addr>().map_err(|_| {
            format!(
                "La dirección local '{}' debe ser una dirección IPv4 válida (por ejemplo, 127.0.0.1).",
                self.local_host
            )
        })
    }

    pub fn forward_spec(&self) -> String {
        format!(
            "{}:{}:{}:{}",
            self.local_host.trim(),
            self.local_port,
            self.remote_host.trim(),
            self.remote_port
        )
    }

    pub fn display(&self) -> String {
        format!(
            "{}:{} -> {}:{}",
            self.local_host.trim(),
            self.local_port,
            self.remote_host.trim(),
            self.remote_port
        )
    }

    pub fn parse_spec(spec: &str) -> Result<Self, String> {
        let parts: Vec<&str> = spec.trim().split(':').collect();
        if parts.len() != 4 {
            return Err(format!(
                "Formato de redirección inválido '{spec}'. Usa host_local:puerto_local:host_remoto:puerto_remoto."
            ));
        }
        let rule = Self {
            id: None,
            local_host: parts[0].trim().to_string(),
            local_port: parse_port(parts[1], "local_port")?,
            remote_host: parts[2].trim().to_string(),
            remote_port: parse_port(parts[3], "remote_port")?,
        };
        rule.validate()?;
        Ok(rule)
    }

    pub fn validate(&self) -> Result<(), String> {
        let _ = self.local_ipv4()?;
        if self.local_port == 0 {
            return Err("El puerto local debe estar entre 1 y 65535.".to_string());
        }
        let remote_host = self.remote_host.trim();
        if remote_host.is_empty() || contains_forbidden_chars(remote_host) {
            return Err("El destino remoto de la redirección no es válido.".to_string());
        }
        if self.remote_port == 0 {
            return Err("El puerto remoto debe estar entre 1 y 65535.".to_string());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelProfile {
    pub id: Option<i64>,
    pub name: String,
    pub host: String,
    pub user: Option<String>,
    pub ssh_port: u16,
    pub forwards: Vec<ForwardRule>,
    pub identity_file: Option<PathBuf>,
    pub known_hosts_file: Option<PathBuf>,
    pub strict_host_key_checking: StrictHostKeyChecking,
    pub reconnect_policy: ReconnectPolicy,
    pub connect_timeout_secs: u16,
}

impl Default for TunnelProfile {
    fn default() -> Self {
        Self {
            id: None,
            name: "Perfil de prueba".to_string(),
            host: "127.0.0.1".to_string(),
            user: None,
            ssh_port: 2222,
            forwards: vec![ForwardRule::default()],
            identity_file: None,
            known_hosts_file: None,
            strict_host_key_checking: StrictHostKeyChecking::Yes,
            reconnect_policy: ReconnectPolicy::Manual,
            connect_timeout_secs: 15,
        }
    }
}

#[derive(Debug, Clone)]
pub struct StartupOptions {
    pub db_path: PathBuf,
    pub seed_profile: Option<TunnelProfile>,
    pub config_warning: Option<String>,
    pub auto_connect: bool,
    pub start_minimized: bool,
}

impl TunnelProfile {
    pub fn ssh_target(&self) -> String {
        let host = self.host.trim();
        match self
            .user
            .as_deref()
            .map(str::trim)
            .filter(|u| !u.is_empty())
        {
            Some(user) => format!("{user}@{host}"),
            None => host.to_string(),
        }
    }

    pub fn server_display(&self) -> String {
        let target = self.ssh_target();
        if self.ssh_port == 22 {
            target
        } else {
            format!("{target}:{}", self.ssh_port)
        }
    }

    pub fn forwards_summary(&self) -> String {
        if self.forwards.is_empty() {
            return "Sin redirecciones".to_string();
        }
        if self.forwards.len() == 1 {
            return self.forwards[0].display();
        }
        let ports: Vec<String> = self
            .forwards
            .iter()
            .map(|f| f.local_port.to_string())
            .collect();
        format!("{} puertos ({})", self.forwards.len(), ports.join(", "))
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("Debes indicar un nombre para el perfil.".to_string());
        }
        let host = self.host.trim();
        if host.is_empty() {
            return Err("Debes indicar el servidor SSH.".to_string());
        }
        if contains_forbidden_chars(host) || host.starts_with('-') {
            return Err("El nombre del servidor SSH contiene caracteres no válidos.".to_string());
        }
        if let Some(user) = self
            .user
            .as_deref()
            .map(str::trim)
            .filter(|u| !u.is_empty())
            && (contains_forbidden_chars(user) || user.starts_with('-'))
        {
            return Err("El usuario SSH contiene caracteres no válidos.".to_string());
        }
        if self.ssh_port == 0 {
            return Err("El puerto SSH debe estar entre 1 y 65535.".to_string());
        }
        if self.forwards.is_empty() {
            return Err("El perfil debe tener al menos una redirección local.".to_string());
        }
        let mut seen_local = HashSet::new();
        for fwd in &self.forwards {
            fwd.validate()?;
            let key = (fwd.local_ipv4()?, fwd.local_port);
            if !seen_local.insert(key) {
                return Err(format!(
                    "Redirección duplicada en el perfil: {}:{} aparece más de una vez.",
                    key.0, key.1
                ));
            }
        }
        if self.connect_timeout_secs == 0 {
            return Err("El tiempo de espera de conexión debe ser mayor que 0.".to_string());
        }
        if let Some(identity) = &self.identity_file
            && !identity.as_os_str().is_empty()
            && !identity.is_file()
        {
            return Err(format!(
                "La llave privada configurada no existe: {}",
                identity.display()
            ));
        }
        Ok(())
    }

    pub fn apply_ini_str(&mut self, content: &str) -> Result<(), String> {
        let mut legacy_fwd = ForwardRule::default();
        let mut used_legacy = false;
        let mut explicit_forwards: Vec<ForwardRule> = Vec::new();

        for (idx, raw_line) in content.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty()
                || line.starts_with('#')
                || line.starts_with(';')
                || line.starts_with('[')
            {
                continue;
            }
            let Some((raw_key, raw_value)) = line.split_once('=') else {
                return Err(format!(
                    "Línea {} inválida en configuración: se esperaba clave=valor.",
                    idx + 1
                ));
            };
            let key = raw_key.trim().to_ascii_lowercase();
            let value = raw_value.trim();

            match key.as_str() {
                "password" | "passphrase" | "private_key" | "secret" => {
                    return Err(
                        "No se permiten contraseñas, frases de paso ni llaves privadas en archivos de configuración."
                            .to_string(),
                    );
                }
                "name" => self.name = value.to_string(),
                "host" | "server" => self.host = value.to_string(),
                "user" => {
                    self.user = if value.is_empty() {
                        None
                    } else {
                        Some(value.to_string())
                    };
                }
                "ssh_port" | "port" => {
                    self.ssh_port = parse_port(value, "ssh_port")?;
                }
                "local_host" => {
                    legacy_fwd.local_host = value.to_string();
                    used_legacy = true;
                }
                "local_port" => {
                    legacy_fwd.local_port = parse_port(value, "local_port")?;
                    used_legacy = true;
                }
                "remote_host" => {
                    legacy_fwd.remote_host = value.to_string();
                    used_legacy = true;
                }
                "remote_port" => {
                    legacy_fwd.remote_port = parse_port(value, "remote_port")?;
                    used_legacy = true;
                }
                "forward" => {
                    explicit_forwards.push(ForwardRule::parse_spec(value)?);
                }
                "identity_file" | "key_file" => {
                    self.identity_file = if value.is_empty() {
                        None
                    } else {
                        Some(PathBuf::from(value))
                    };
                }
                "known_hosts_file" | "known_hosts" => {
                    self.known_hosts_file = if value.is_empty() {
                        None
                    } else {
                        Some(PathBuf::from(value))
                    };
                }
                "strict_host_key_checking" => {
                    self.strict_host_key_checking = StrictHostKeyChecking::parse(value)?;
                }
                "reconnect_policy" => {
                    self.reconnect_policy = ReconnectPolicy::parse(value)?;
                }
                "connect_timeout_secs" | "connect_timeout" => {
                    self.connect_timeout_secs = value.parse::<u16>().map_err(|_| {
                        format!("Valor inválido para connect_timeout_secs: '{value}'.")
                    })?;
                }
                other => {
                    return Err(format!(
                        "Clave de configuración desconocida en línea {}: '{other}'.",
                        idx + 1
                    ));
                }
            }
        }

        if !explicit_forwards.is_empty() {
            self.forwards = explicit_forwards;
        } else if used_legacy {
            self.forwards = vec![legacy_fwd];
        }
        Ok(())
    }

    pub fn load_from_file(path: &Path) -> Result<Self, String> {
        let content = fs::read_to_string(path).map_err(|err| {
            format!(
                "No se pudo leer el archivo de configuración {}: {err}",
                path.display()
            )
        })?;
        let mut profile = Self::default();
        profile.apply_ini_str(&content)?;
        Ok(profile)
    }

    pub fn apply_env_overrides(&mut self) -> Result<bool, String> {
        let mut changed = false;
        if let Ok(v) = env::var("TUNNELDESK_HOST") {
            self.host = v;
            changed = true;
        }
        if let Ok(v) = env::var("TUNNELDESK_USER") {
            self.user = if v.trim().is_empty() { None } else { Some(v) };
            changed = true;
        }
        if let Ok(v) = env::var("TUNNELDESK_SSH_PORT") {
            self.ssh_port = parse_port(&v, "TUNNELDESK_SSH_PORT")?;
            changed = true;
        }
        if self.forwards.is_empty() {
            self.forwards.push(ForwardRule::default());
        }
        if let Ok(v) = env::var("TUNNELDESK_LOCAL_HOST") {
            self.forwards[0].local_host = v;
            changed = true;
        }
        if let Ok(v) = env::var("TUNNELDESK_LOCAL_PORT") {
            self.forwards[0].local_port = parse_port(&v, "TUNNELDESK_LOCAL_PORT")?;
            changed = true;
        }
        if let Ok(v) = env::var("TUNNELDESK_REMOTE_HOST") {
            self.forwards[0].remote_host = v;
            changed = true;
        }
        if let Ok(v) = env::var("TUNNELDESK_REMOTE_PORT") {
            self.forwards[0].remote_port = parse_port(&v, "TUNNELDESK_REMOTE_PORT")?;
            changed = true;
        }
        if let Ok(v) = env::var("TUNNELDESK_IDENTITY_FILE") {
            self.identity_file = if v.trim().is_empty() {
                None
            } else {
                Some(PathBuf::from(v))
            };
            changed = true;
        }
        if let Ok(v) = env::var("TUNNELDESK_KNOWN_HOSTS") {
            self.known_hosts_file = if v.trim().is_empty() {
                None
            } else {
                Some(PathBuf::from(v))
            };
            changed = true;
        }
        if let Ok(v) = env::var("TUNNELDESK_STRICT_HOST_KEY_CHECKING") {
            self.strict_host_key_checking = StrictHostKeyChecking::parse(&v)?;
            changed = true;
        }
        if let Ok(v) = env::var("TUNNELDESK_CONNECT_TIMEOUT") {
            self.connect_timeout_secs = v
                .trim()
                .parse::<u16>()
                .map_err(|_| format!("Valor inválido para TUNNELDESK_CONNECT_TIMEOUT: '{v}'."))?;
            changed = true;
        }
        Ok(changed)
    }
}

pub fn default_database_path() -> PathBuf {
    if let Some(local_app_data) = env::var_os("LOCALAPPDATA") {
        PathBuf::from(local_app_data)
            .join("TunnelDesk")
            .join("tunneldesk.db")
    } else {
        PathBuf::from("tunneldesk.db")
    }
}

pub fn load_startup_options(args: &[String]) -> StartupOptions {
    let mut explicit_config: Option<PathBuf> = None;
    let mut explicit_db: Option<PathBuf> = None;
    let mut auto_connect = false;
    let mut start_minimized = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--config" if i + 1 < args.len() => {
                explicit_config = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--db" if i + 1 < args.len() => {
                explicit_db = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--auto-connect" => {
                auto_connect = true;
                i += 1;
            }
            "--minimized" => {
                start_minimized = true;
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }

    let db_path = explicit_db
        .or_else(|| env::var_os("TUNNELDESK_DB").map(PathBuf::from))
        .unwrap_or_else(default_database_path);

    let config_path = explicit_config
        .or_else(|| env::var_os("TUNNELDESK_CONFIG").map(PathBuf::from))
        .or_else(find_default_config_file);

    let mut config_warning = None;
    let mut seed_profile = match config_path {
        Some(path) => match TunnelProfile::load_from_file(&path) {
            Ok(p) => Some(p),
            Err(err) => {
                config_warning = Some(err);
                None
            }
        },
        None => None,
    };

    let mut env_profile = seed_profile.clone().unwrap_or_default();
    match env_profile.apply_env_overrides() {
        Ok(true) => seed_profile = Some(env_profile),
        Ok(false) => {}
        Err(err) => config_warning = Some(err),
    }

    StartupOptions {
        db_path,
        seed_profile,
        config_warning,
        auto_connect,
        start_minimized,
    }
}

fn find_default_config_file() -> Option<PathBuf> {
    if let Ok(exe_path) = env::current_exe()
        && let Some(dir) = exe_path.parent()
    {
        let candidate = dir.join("tunneldesk.ini");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    let cwd_candidate = PathBuf::from("tunneldesk.ini");
    if cwd_candidate.is_file() {
        return Some(cwd_candidate);
    }
    None
}

fn parse_port(raw: &str, name: &str) -> Result<u16, String> {
    let port = raw
        .trim()
        .parse::<u16>()
        .map_err(|_| format!("Puerto inválido para {name}: '{raw}'."))?;
    if port == 0 {
        return Err(format!("El puerto {name} debe estar entre 1 y 65535."));
    }
    Ok(port)
}

fn contains_forbidden_chars(value: &str) -> bool {
    value
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || c == '\0')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_ini_profile_with_multiple_forwards() {
        let ini = r#"
            name=Desarrollo web
            host=127.0.0.1
            user=tester
            ssh_port=2222
            forward=127.0.0.1:3000:127.0.0.1:3000
            forward=127.0.0.1:5432:127.0.0.1:5432
            strict_host_key_checking=yes
        "#;
        let mut profile = TunnelProfile::default();
        profile.apply_ini_str(ini).expect("INI válido");
        assert_eq!(profile.name, "Desarrollo web");
        assert_eq!(profile.forwards.len(), 2);
        assert_eq!(
            profile.forwards[0].forward_spec(),
            "127.0.0.1:3000:127.0.0.1:3000"
        );
        assert_eq!(
            profile.forwards[1].forward_spec(),
            "127.0.0.1:5432:127.0.0.1:5432"
        );
        assert_eq!(profile.server_display(), "tester@127.0.0.1:2222");
    }

    #[test]
    fn rejects_secrets_in_config() {
        let mut profile = TunnelProfile::default();
        let err = profile
            .apply_ini_str("password=supersecret")
            .expect_err("Debe rechazar contraseñas");
        assert!(err.contains("contraseñas"));
    }

    #[test]
    fn rejects_invalid_host_option_injection() {
        let profile = TunnelProfile {
            host: "-oProxyCommand=calc".to_string(),
            ..TunnelProfile::default()
        };
        assert!(profile.validate().is_err());
    }

    #[test]
    fn rejects_duplicate_local_ports_in_profile() {
        let profile = TunnelProfile {
            forwards: vec![
                ForwardRule::new(3000, "127.0.0.1", 3000),
                ForwardRule::new(3000, "127.0.0.1", 8080),
            ],
            ..TunnelProfile::default()
        };
        let err = profile.validate().expect_err("Debe rechazar duplicados");
        assert!(err.contains("3000"));
    }
}
