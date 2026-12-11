# Guía rápida de uso · TunnelDesk

## 1. Requisitos

- Windows 10 u 11 (64 bits).
- Cliente OpenSSH de Windows instalado en `C:\Windows\System32\OpenSSH\ssh.exe` (incluido por defecto en Windows 10/11).
- No requiere consola, navegador, WebView2 ni DLLs externas (SQLite está integrado dentro de `TunnelDesk.exe`).

## 2. Primer inicio

1. Ejecuta `TunnelDesk.exe`.
2. La base de datos se crea automáticamente en:
   `%LOCALAPPDATA%\TunnelDesk\tunneldesk.db`
3. Opcionalmente puedes pasar parámetros de línea de comandos:
   - `--db <ruta>`: usa una base SQLite específica.
   - `--config <ruta>`: importa un perfil inicial desde un archivo `.ini` si la base está vacía.
   - `--auto-connect`: conecta automáticamente los perfiles guardados al iniciar.
   - `--minimized`: inicia oculto en la bandeja del sistema.

## 3. Vista Túneles

- **Crear / editar perfil:** pulsa **Nuevo** (o selecciona un perfil existente), completa:
  - **Nombre:** etiqueta descriptiva (por ejemplo, `Desarrollo web`).
  - **Servidor SSH** y **Puerto:** host, IP o alias de `~/.ssh/config` (puerto por defecto `22`).
  - **Usuario SSH:** opcional si se define en `~/.ssh/config`.
  - **Reconexión:** `Manual` o `Automática` (espera exponencial con límite de 5 reintentos tras cortes de red).
  - **Llave privada:** ruta al archivo de llave (puedes pulsar **Examinar...**). Si usas `ssh-agent` de Windows, puedes dejar este campo vacío.
- **Redirecciones locales (`127.0.0.1`):**
  - Escribe el puerto local y el destino remoto (`host:puerto`, por ejemplo `127.0.0.1:3000`) y pulsa **Añadir**.
  - Un mismo perfil puede incluir varios puertos (por ejemplo `3000` y `5432`): todos se abren y cierran juntos. Si alguno está ocupado, el perfil completo falla indicando el puerto en conflicto.
- **Guardar y conectar:**
  - Pulsa **Guardar perfil** para guardar en SQLite.
  - Pulsa **Conectar** para abrir el túnel seleccionado, o **Conectar todos** / **Desconectar todos** para operar en grupo.
  - Mientras conecta o reintenta, el botón secundario cambia a **Cancelar** para detener inmediatamente el intento.

## 4. Vista Historial

- Cambia a la pestaña **Historial** para consultar todos los intentos (completadas, fallidas, canceladas e interrumpidas con fin desconocido).
- Filtra por **Perfil**, **Resultado**, texto en **Buscar** (perfil, servidor o motivo) y **Duración mínima (s)**.
- Navega por páginas con **Anterior** / **Siguiente** y actualiza con **Actualizar**.
- Si editas o eliminas un perfil, el historial conserva el nombre y servidor que tenía en el momento de cada intento.

## 5. Bandeja de Windows y preferencias

- **Cerrar con `X`:** oculta la ventana en la bandeja del sistema conservando los túneles activos.
- **Icono de bandeja:**
  - Clic izquierdo o doble clic: restaura la ventana.
  - Clic derecho: abre el menú (**Mostrar TunnelDesk**, **Conectar todos**, **Desconectar todos**, **Salir**).
- **Instancia única:** abrir `TunnelDesk.exe` por segunda vez restaura la instancia ya abierta.
- **Preferencias superiores:**
  - **Iniciar con Windows:** registra/elimina `TunnelDesk` en `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
  - **Iniciar minimizado:** arranca directamente en la bandeja del sistema.
- **Salir:** cancela cualquier reintento pendiente, cierra todos los túneles propios (sin tocar sesiones SSH ajenas) y finaliza la aplicación.

## 6. Seguridad

- TunnelDesk nunca almacena contraseñas, frases de paso ni contenido de llaves privadas en configuración, argumentos ni registros.
- Respeta `StrictHostKeyChecking` de OpenSSH: rechaza servidores desconocidos y bloquea conexiones si la huella del servidor cambia.
- Cada `ssh.exe` administrado corre dentro de un Windows Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), garantizando limpieza automática incluso ante un cierre forzado.
