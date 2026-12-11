# Roadmap de TunnelDesk

## Fase 1 · Túnel funcional (completada)

**Objetivo:** demostrar el ciclo completo de un túnel SSH desde una ventana nativa Win32 en Windows.

- Ventana Win32 nativa en español, sin consola ni motor web, con servidor SSH, redirección local, estado, último error y botones **Conectar** y **Cancelar/Desconectar**.
- Perfil de prueba configurable sin recompilar.
- Ejecución de `ssh.exe` desde ruta confiable del sistema, argumentos individuales, escucha en `127.0.0.1` y `ExitOnForwardFailure=yes`.
- Estados **Desconectado**, **Conectando**, **Conectado** y **Error**; mostrar **Conectado** únicamente cuando la sesión esté establecida y el puerto local pertenezca al proceso `ssh.exe` administrado.
- Job Object asociado desde la creación del proceso para limpieza segura ante desconexión, cancelación o cierre forzado, sin afectar sesiones SSH ajenas.
- Validación de autenticación (llave seleccionada, `ssh-agent`, servidor desconocido, huella cambiada e investigación de `SSH_ASKPASS`).
- Compilación *release*, pruebas de aceptación en Windows y medición inicial de RAM en reposo.

**Criterio de aceptación:** abrir `TunnelDesk.exe`, conectar a un servidor de prueba, recibir una respuesta conocida a través del puerto local, desconectar y verificar que el puerto quedó libre. Repetir con puerto ocupado, cancelando durante la conexión y forzando el cierre de la app, verificando que una sesión SSH ajena siga funcionando.

---

## Fase 2 · Perfiles e historial en SQLite (completada)

**Objetivo:** uso diario con persistencia local en `%LOCALAPPDATA%\TunnelDesk\tunneldesk.db` mediante `rusqlite`.

- Tablas `profiles`, `forwards`, `connection_attempts` y `settings` con transacciones, versionado de esquema, respaldo previo a migración y paginación indexada.
- Vista **Túneles**: crear, editar, duplicar y eliminar perfiles; múltiples redirecciones por perfil; selector de llave de Windows; conexión individual o en grupo.
- Vista **Historial**: registro de cada intento (exitoso, fallido, cancelado o interrumpido) conservando nombre y servidor históricos, con filtros por perfil, fecha, duración, resultado y motivo.
- Diagnóstico claro y seguro sin secretos en registros.

**Criterio de aceptación:** guardar dos perfiles para el mismo servidor, reiniciar la app, conectar ambos, desconectar uno mientras el otro sigue pasando datos y consultar el historial distinguiendo conexión completada, fallo y cancelación.

---

## Fase 3 · Integración con Windows (completada)

**Objetivo:** operación continua y predecible durante toda la jornada.

- Icono en la bandeja del sistema: cerrar (**X**) oculta la ventana conservando los túneles; **Salir** cancela reintentos, cierra túneles propios y termina la app.
- Instancia única (abrir de nuevo el ejecutable restaura la ventana existente).
- Inicio opcional con Windows e inicio minimizado.
- Reconexión automática configurable por perfil con espera exponencial, límite de intentos y manejo tras suspensión de Windows.

**Criterio de aceptación:** ocultar y restaurar conserva los túneles; un corte de red activa la política configurada; desconectar manualmente impide reconexiones; **Salir** libera todos los puertos propios.

---

## Fase 4 · Distribución (completada)

**Objetivo:** entregar el ejecutable final con métricas verificadas y matriz de compatibilidad.

- Medición de RAM en reposo (< 15 MB objetivo) y con 0, 1 y 5 perfiles activos.
- Medición de CPU en reposo (cercano al 0 %) y tamaño de ejecutable *release* (< 5 MB objetivo incluyendo SQLite).
- Verificación de cero procesos `ssh.exe` propios huérfanos.
- Pruebas de compatibilidad en Windows 10 y 11, escalado DPI, navegación por teclado y versiones de OpenSSH.
- Empaquetado final de `TunnelDesk.exe`, guía de uso y reporte de pruebas.
