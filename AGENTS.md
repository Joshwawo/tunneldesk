# AGENTS.md · Reglas permanentes de TunnelDesk

## Plataforma y herramientas

- Toda la implementación, compilación, ejecución y validación se realiza de forma nativa en Windows.
- **No utilizar WSL** en ninguna etapa del proyecto, ni siquiera para alojar servidores SSH de prueba.
- Usar herramientas y servicios nativos de Windows (Rust, `windows-rs`, `C:\Windows\System32\OpenSSH\ssh.exe`).
- Si un requisito no puede verificarse en el entorno disponible (por ejemplo, por falta de privilegios de administrador), documentarlo como pendiente en lugar de usar WSL o atajos inseguros.

## Arquitectura e interfaz

- Un único proyecto Cargo que genera `TunnelDesk.exe`.
- Interfaz nativa Win32 mediante `windows-rs`, en español, sin consola (`windows_subsystem = "windows"`) y sin motor web (ni Chromium ni WebView).
- La interfaz debe permanecer responsiva en todo momento: las operaciones de red, procesos SSH y consultas no deben bloquear el hilo de la ventana.

## Seguridad y manejo de procesos SSH

- Resolver `ssh.exe` desde una ruta confiable del sistema (`GetSystemDirectoryW` + `\OpenSSH\ssh.exe`), nunca invocando shells (`cmd.exe`, `powershell.exe`) ni confiando ciegamente en `PATH`.
- Pasar todos los argumentos a `ssh.exe` de forma individual.
- Usar escucha local explícita (`127.0.0.1`) y `-o ExitOnForwardFailure=yes`.
- Respetar la verificación de identidad del servidor de OpenSSH (`StrictHostKeyChecking`).
- Mantener contraseñas, frases de paso y contenido de llaves privadas fuera de argumentos, archivos de configuración y registros.
- Asociar cada proceso `ssh.exe` a un Windows Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) desde su creación (`CREATE_SUSPENDED` -> `AssignProcessToJobObject` -> `ResumeThread`).
- La limpieza debe afectar únicamente a los procesos creados por TunnelDesk; nunca terminar procesos `ssh.exe` ajenos.
- No contactar servidores personales ni usar llaves personales en las pruebas.

## Verificación antes de cerrar cambios

Ejecutar siempre en Windows:

```powershell
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release
```
