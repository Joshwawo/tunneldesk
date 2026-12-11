# TunnelDesk

Aplicación de escritorio nativa para Windows escrita en **Rust** (`windows-rs` / Win32) para abrir, supervisar y cerrar túneles SSH desde una interfaz ligera en español, **sin consola, sin Electron y sin WebView**.

Utiliza directamente el cliente OpenSSH nativo de Windows (`C:\Windows\System32\OpenSSH\ssh.exe`) y almacena perfiles e historial en una base **SQLite** integrada (`rusqlite`).

---

## Características

- **Gestión de perfiles y múltiples puertos:** crea, edita, duplica y elimina perfiles SSH. Cada perfil puede abrir una o varias redirecciones locales en `127.0.0.1` en un mismo proceso `ssh.exe`; si algún puerto está ocupado, el perfil completo falla indicando el puerto en conflicto.
- **Conexión individual o en grupo:** conecta/desconecta perfiles por separado o todos a la vez (**Conectar todos** / **Desconectar todos**), con cancelación inmediata durante el intento.
- **Historial persistente en SQLite:** registra cada intento (*Completada*, *Fallida*, *Cancelada* o *Interrumpida, fin desconocido*), conserva el nombre y servidor históricos aunque edites o elimines el perfil, y permite filtrar por perfil, resultado, texto y duración mínima con paginación fuera del hilo de interfaz.
- **Bandeja de Windows e instancia única:** cerrar con **X** oculta la ventana en la bandeja conservando los túneles activos; abrir el ejecutable de nuevo restaura la instancia existente; incluye menú contextual en bandeja y opciones para **Iniciar con Windows** e **Iniciar minimizado**.
- **Reconexión automática y suspensión:** política configurable por perfil (*Manual* / *Automática*) con espera exponencial, límite de reintentos y verificación de túneles al reanudar Windows tras suspensión. Los errores de credenciales o huella cambiada nunca reintentan automáticamente.
- **Seguridad y limpieza sin huérfanos:**
  - Resuelve `ssh.exe` mediante `GetSystemDirectoryW` (sin `cmd.exe`, sin PowerShell y sin depender de `PATH`).
  - Pasa cada argumento individualmente, con escucha local explícita (`127.0.0.1`), `ExitOnForwardFailure=yes` y `StrictHostKeyChecking`.
  - Nunca guarda contraseñas, frases de paso ni contenido de llaves privadas en configuración, argumentos ni registros; compatible con llaves `-i`, `ssh-agent` de Windows y `SSH_ASKPASS`.
  - Asocia cada proceso `ssh.exe` a un **Windows Job Object** (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) desde su creación (`CREATE_SUSPENDED` -> `AssignProcessToJobObject` -> `ResumeThread`), limpiando únicamente procesos propios incluso ante cierre forzado.

---

## Rendimiento medido (*release*)

Medido en Windows 11 Pro (x64) con `OpenSSH_for_Windows_9.5p2` (`WorkingSetPrivate`, equivalente a la columna *Memoria* del Administrador de tareas):

| Métrica | Resultado |
|---|---|
| Tamaño de `TunnelDesk.exe` (con SQLite integrado) | **1.45 MB** |
| RAM en reposo (0 perfiles activos) | **1.69 MB** |
| CPU en reposo (intervalo de 10 s) | **0.00 %** |
| RAM con 1 perfil activo (app + `ssh.exe`) | **3.97 MB** (1.80 + 2.17 MB) |
| RAM con 5 perfiles activos (app + 5× `ssh.exe`) | **12.99 MB** (2.12 + 10.87 MB) |
| Procesos `ssh.exe` propios huérfanos tras cierre normal o forzado | **0** |

---

## Requisitos

- Windows 10 u 11 (64 bits).
- Cliente OpenSSH de Windows en `C:\Windows\System32\OpenSSH\ssh.exe` (incluido por defecto en Windows).
- Para compilar desde código fuente: [Rust y Cargo](https://rustup.rs/) con toolchain MSVC (`x86_64-pc-windows-msvc`).

---

## Compilación

```powershell
cargo build --release
```

El ejecutable autocontenido se genera en:

```text
target\release\TunnelDesk.exe
```

---

## Uso rápido

1. Ejecuta `target\release\TunnelDesk.exe`.
2. La base de datos SQLite se crea automáticamente en `%LOCALAPPDATA%\TunnelDesk\tunneldesk.db`.
3. En la pestaña **Túneles**, crea un perfil indicando servidor SSH, puerto, usuario, ruta de llave privada (con **Examinar...**, u opcional si usas `ssh-agent`) y las redirecciones locales.
4. Pulsa **Guardar perfil** y **Conectar**.

### Opciones de línea de comandos

```powershell
TunnelDesk.exe [--db <ruta.db>] [--config <perfil.ini>] [--auto-connect] [--minimized]
```

- `--db <ruta>`: usa una base SQLite específica (también mediante `TUNNELDESK_DB`).
- `--config <ruta>`: importa un perfil inicial desde un archivo `.ini` si la base está vacía (también mediante `TUNNELDESK_CONFIG` o `tunneldesk.ini`).
- `--auto-connect`: conecta automáticamente los perfiles guardados al iniciar.
- `--minimized`: arranca oculto en la bandeja del sistema.

Ejemplo de `tunneldesk.ini` (solo para carga inicial; no colocar contraseñas ni frases de paso):

```ini
name=Desarrollo web
host=127.0.0.1
user=usuario
ssh_port=22
forward=127.0.0.1:3000:127.0.0.1:3000
forward=127.0.0.1:5432:127.0.0.1:5432
identity_file=C:\Users\usuario\.ssh\id_ed25519
strict_host_key_checking=yes
reconnect_policy=manual
```

---

## Pruebas y verificación

Todas las pruebas se ejecutan de forma nativa en Windows (sin WSL) utilizando un servidor SSH2 local aislado incluido en `dev-dependencies`:

```powershell
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release
```

### Servidor SSH de prueba local

Para probar `TunnelDesk.exe` de extremo a extremo sin servidores ni llaves personales:

```powershell
cargo run --example test_ssh_server -- --ssh-port 2222 --local-port 3000 --remote-port 3000 --out-dir .\tmp-demo
.\target\release\TunnelDesk.exe --db .\tmp-demo\demo.db --config .\tmp-demo\tunneldesk.ini
```

---

## Estructura del proyecto

```text
tunneldesk/
├── assets/
│   └── tunneldesk.ico          # Icono multi-resolución embebido en TunnelDesk.exe
├── docs/
│   ├── GUIA_USO.md             # Guía rápida de uso
│   └── ROADMAP.md              # Fases del proyecto y criterios de aceptación
├── examples/
│   └── test_ssh_server.rs      # Servidor SSH2 local en Rust para demostraciones en Windows
├── src/
│   ├── main.rs                 # Punto de entrada (windows_subsystem = "windows")
│   ├── lib.rs                  # Exportación de módulos
│   ├── config.rs               # Perfiles, redirecciones, validación y carga INI/CLI
│   ├── ssh.rs                  # Resolución de ssh.exe, argumentos y diagnóstico en español
│   ├── process.rs              # Lanzamiento suspendido + Windows Job Object
│   ├── tcp.rs                  # Verificación de puertos y PID vía GetExtendedTcpTable
│   ├── storage.rs              # SQLite, transacciones, migraciones, respaldos e historial
│   ├── tunnel.rs               # Gestor concurrente multi-perfil, reconexión y suspensión
│   ├── windows_integration.rs  # Bandeja del sistema, instancia única, registro e icono
│   └── ui.rs                   # Interfaz nativa Win32 (Túneles e Historial)
├── tests/
│   └── tunnel_integration.rs   # Pruebas de integración end-to-end en Windows
├── build.rs                    # Empaquetado del icono y metadatos de Windows
└── Cargo.toml
```

---

## Documentación adicional

- [Guía rápida de uso](docs/GUIA_USO.md)
- [Roadmap del proyecto](docs/ROADMAP.md)
