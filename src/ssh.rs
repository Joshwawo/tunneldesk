use crate::config::TunnelProfile;
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use windows::Win32::System::SystemInformation::GetSystemDirectoryW;

/// Resolves the trusted Windows OpenSSH client at `<System32>\OpenSSH\ssh.exe`
/// using `GetSystemDirectoryW`, avoiding PATH hijacking and shell lookup.
pub fn resolve_ssh_executable() -> Result<PathBuf, String> {
    let mut buf = vec![0u16; 260];
    let len = unsafe { GetSystemDirectoryW(Some(&mut buf)) } as usize;
    if len == 0 {
        return Err("No se pudo determinar el directorio System32 de Windows.".to_string());
    }
    if len >= buf.len() {
        buf.resize(len + 1, 0);
        let len2 = unsafe { GetSystemDirectoryW(Some(&mut buf)) } as usize;
        if len2 == 0 || len2 >= buf.len() {
            return Err("No se pudo leer la ruta del directorio System32 de Windows.".to_string());
        }
        buf.truncate(len2);
    } else {
        buf.truncate(len);
    }

    let system32 = PathBuf::from(OsString::from_wide(&buf));
    let ssh_path = system32.join("OpenSSH").join("ssh.exe");
    if !ssh_path.is_file() {
        return Err(format!(
            "No se encontró el cliente OpenSSH de Windows en {}.",
            ssh_path.display()
        ));
    }
    Ok(ssh_path)
}

/// Builds individual CLI arguments for `ssh.exe` (no shell, no CMD, no PowerShell).
/// Supports one or multiple `-L` forwards in a single SSH process.
pub fn build_ssh_args(profile: &TunnelProfile) -> Result<Vec<String>, String> {
    profile.validate()?;

    let mut args = vec![
        "-N".to_string(),
        "-T".to_string(),
        "-v".to_string(),
        "-o".to_string(),
        "ExitOnForwardFailure=yes".to_string(),
        "-o".to_string(),
        "ServerAliveInterval=30".to_string(),
        "-o".to_string(),
        "ServerAliveCountMax=3".to_string(),
        "-o".to_string(),
        format!("ConnectTimeout={}", profile.connect_timeout_secs),
        "-o".to_string(),
        format!(
            "StrictHostKeyChecking={}",
            profile.strict_host_key_checking.as_ssh_value()
        ),
    ];

    if std::env::var_os("SSH_ASKPASS").is_none() {
        args.push("-o".to_string());
        args.push("BatchMode=yes".to_string());
    }

    if let Some(known_hosts) = &profile.known_hosts_file
        && !known_hosts.as_os_str().is_empty()
    {
        args.push("-o".to_string());
        args.push(format!("UserKnownHostsFile={}", known_hosts.display()));
    }

    if let Some(identity) = &profile.identity_file
        && !identity.as_os_str().is_empty()
    {
        args.push("-i".to_string());
        args.push(identity.to_string_lossy().into_owned());
        args.push("-o".to_string());
        args.push("IdentitiesOnly=yes".to_string());
    }

    for fwd in &profile.forwards {
        args.push("-L".to_string());
        args.push(fwd.forward_spec());
    }

    args.push("-p".to_string());
    args.push(profile.ssh_port.to_string());
    args.push("--".to_string());
    args.push(profile.ssh_target());

    Ok(args)
}

/// Detects when OpenSSH `-v` confirms the SSH session is established and forwarding is active.
pub fn is_session_established_line(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("entering interactive session")
        || lower.contains("pledge: network")
        || lower.contains("local forwarding listening on")
}

/// Detects specifically that authentication succeeded and the session entered its active phase.
pub fn is_authenticated_session_line(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("entering interactive session") || lower.contains("authentication succeeded")
}

/// Sanitizes an SSH stderr line before storing it in memory so secrets are never kept.
pub fn sanitize_log_line(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .filter(|&c| !c.is_control() || c == '\t')
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }
    let upper = trimmed.to_ascii_uppercase();
    if upper.contains("BEGIN OPENSSH PRIVATE KEY")
        || upper.contains("BEGIN RSA PRIVATE KEY")
        || upper.contains("BEGIN EC PRIVATE KEY")
        || upper.contains("PRIVATE KEY-----")
    {
        return None;
    }
    // Truncate overly long lines to keep diagnostic logs bounded.
    let bounded: String = trimmed.chars().take(240).collect();
    Some(bounded)
}

/// Maps OpenSSH stderr output into a clear, actionable Spanish error message.
pub fn classify_ssh_error(lines: &[String], local_ports: &[u16], exit_code: Option<u32>) -> String {
    classify_ssh_error_detail(lines, local_ports, exit_code).0
}

/// Returns `(spanish_message, requires_user_intervention)`.
/// Errors requiring user intervention (bad credentials, changed/unknown host key,
/// bad private key permissions, local port conflict) must never trigger automatic reconnection.
pub fn classify_ssh_error_detail(
    lines: &[String],
    local_ports: &[u16],
    exit_code: Option<u32>,
) -> (String, bool) {
    let joined = lines.join("\n").to_ascii_lowercase();

    if joined.contains("address already in use")
        || joined.contains("could not request local forwarding")
        || joined.contains("cannot listen to port")
        || (joined.contains("bind") && joined.contains("failed"))
    {
        if let Some(port) = extract_conflicting_port(lines, local_ports) {
            return (
                format!(
                    "Conflicto de puerto: el puerto local {port} ya está ocupado por otro proceso."
                ),
                true,
            );
        }
        return (
            "Conflicto de puerto: uno de los puertos locales ya está ocupado por otro proceso."
                .to_string(),
            true,
        );
    }

    if joined.contains("remote host identification has changed")
        || joined.contains("offending")
        || joined.contains("someone could be doing something nasty")
    {
        return (
            "La huella del servidor SSH cambió. Conexión rechazada por seguridad.".to_string(),
            true,
        );
    }

    if joined.contains("host key verification failed")
        || joined.contains("are you sure you want to continue connecting")
        || joined.contains("no ed25519 host key is known")
        || joined.contains("no rsa host key is known")
        || joined.contains("no ecdsa host key is known")
    {
        return (
            "Servidor SSH desconocido: su huella no está autorizada en known_hosts.".to_string(),
            true,
        );
    }

    if joined.contains("permission denied") {
        return (
            "Autenticación rechazada por el servidor SSH (Permission denied).".to_string(),
            true,
        );
    }

    if joined.contains("bad permissions") || joined.contains("unprotected private key file") {
        return (
            "Permisos inseguros en el archivo de llave privada.".to_string(),
            true,
        );
    }

    if joined.contains("connection refused") {
        return ("Conexión rechazada por el servidor SSH.".to_string(), false);
    }

    if joined.contains("connection timed out") || joined.contains("operation timed out") {
        return (
            "Tiempo de espera agotado al conectar con el servidor SSH.".to_string(),
            false,
        );
    }

    if joined.contains("could not resolve hostname")
        || joined.contains("no such host is known")
        || joined.contains("temporary failure in name resolution")
    {
        return (
            "No se pudo resolver el nombre del servidor SSH.".to_string(),
            false,
        );
    }

    if let Some(last_err) = lines
        .iter()
        .rev()
        .find(|line| !line.starts_with("debug1:") && !line.starts_with("OpenSSH_"))
    {
        return (format!("Error de SSH: {last_err}"), false);
    }

    let fallback = match exit_code {
        Some(code) => format!("El proceso SSH finalizó inesperadamente (código {code})."),
        None => "El proceso SSH finalizó inesperadamente.".to_string(),
    };
    (fallback, false)
}

fn extract_conflicting_port(lines: &[String], local_ports: &[u16]) -> Option<u16> {
    for line in lines {
        let lower = line.to_ascii_lowercase();
        if lower.contains("bind") || lower.contains("listen to port") || lower.contains("in use") {
            for &port in local_ports {
                let needle = port.to_string();
                if line.contains(&format!(":{needle}")) || line.contains(&format!(" {needle}")) {
                    return Some(port);
                }
            }
        }
    }
    local_ports.first().copied()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ForwardRule;

    #[test]
    fn resolves_windows_openssh_in_system32() {
        let path = resolve_ssh_executable().expect("ssh.exe debe existir en System32\\OpenSSH");
        let lower = path.to_string_lossy().to_ascii_lowercase();
        assert!(lower.ends_with(r"\system32\openssh\ssh.exe"));
    }

    #[test]
    fn builds_safe_individual_args_for_multiple_forwards() {
        let profile = TunnelProfile {
            name: "Desarrollo".to_string(),
            host: "127.0.0.1".to_string(),
            user: Some("testuser".to_string()),
            ssh_port: 2222,
            forwards: vec![
                ForwardRule::new(3000, "127.0.0.1", 3000),
                ForwardRule::new(5432, "127.0.0.1", 5432),
            ],
            ..TunnelProfile::default()
        };
        let args = build_ssh_args(&profile).expect("args válidos");
        assert!(args.contains(&"-N".to_string()));
        assert!(args.contains(&"ExitOnForwardFailure=yes".to_string()));
        assert!(args.contains(&"StrictHostKeyChecking=yes".to_string()));
        assert!(args.contains(&"127.0.0.1:3000:127.0.0.1:3000".to_string()));
        assert!(args.contains(&"127.0.0.1:5432:127.0.0.1:5432".to_string()));
        assert_eq!(args.last().map(String::as_str), Some("testuser@127.0.0.1"));
    }

    #[test]
    fn classifies_common_ssh_errors_and_identifies_port() {
        let port_err = classify_ssh_error(
            &["bind [127.0.0.1]:5432: Address already in use".to_string()],
            &[3000, 5432, 6379],
            Some(255),
        );
        assert!(port_err.contains("5432"));

        let changed_err = classify_ssh_error(
            &["WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!".to_string()],
            &[3000],
            Some(255),
        );
        assert!(changed_err.contains("huella"));

        let unknown_err = classify_ssh_error(
            &["Host key verification failed.".to_string()],
            &[3000],
            Some(255),
        );
        assert!(unknown_err.contains("desconocido"));
    }
}
