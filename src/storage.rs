use crate::config::{ForwardRule, ReconnectPolicy, StrictHostKeyChecking, TunnelProfile};
use rusqlite::{Connection, OptionalExtension, params, params_from_iter, types::Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const CURRENT_SCHEMA_VERSION: i32 = 1;
pub const DEFAULT_RETENTION_DAYS: i64 = 90;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptResult {
    InProgress,
    Connected,
    Completed,
    Failed,
    Cancelled,
    Interrupted,
}

impl AttemptResult {
    pub fn as_db_str(self) -> &'static str {
        match self {
            Self::InProgress => "in_progress",
            Self::Connected => "connected",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Interrupted => "interrupted",
        }
    }

    pub fn label_es(self) -> &'static str {
        match self {
            Self::InProgress => "En curso",
            Self::Connected => "Conectado",
            Self::Completed => "Completada",
            Self::Failed => "Fallida",
            Self::Cancelled => "Cancelada",
            Self::Interrupted => "Interrumpida (fin desconocido)",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw {
            "in_progress" => Self::InProgress,
            "connected" => Self::Connected,
            "completed" => Self::Completed,
            "failed" => Self::Failed,
            "cancelled" => Self::Cancelled,
            "interrupted" => Self::Interrupted,
            _ => Self::Failed,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionAttempt {
    pub id: i64,
    pub profile_id: Option<i64>,
    pub profile_name: String,
    pub server_snapshot: String,
    pub started_at: i64,
    pub connected_at: Option<i64>,
    pub ended_at: Option<i64>,
    pub result: AttemptResult,
    pub reason: Option<String>,
}

impl ConnectionAttempt {
    /// Duration is computed strictly from `connected_at` to `ended_at` (no periodic DB writes).
    pub fn duration_secs(&self) -> Option<i64> {
        match (self.connected_at, self.ended_at) {
            (Some(c), Some(e)) if e >= c => Some(e - c),
            _ => None,
        }
    }

    pub fn duration_display(&self) -> String {
        match (self.result, self.duration_secs()) {
            (AttemptResult::Interrupted, _) => "Fin desconocido".to_string(),
            (_, Some(secs)) => format_duration(secs),
            _ => "-".to_string(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct HistoryFilter {
    pub profile_id: Option<i64>,
    pub result: Option<AttemptResult>,
    pub query: Option<String>,
    pub from_ts: Option<i64>,
    pub to_ts: Option<i64>,
    pub min_duration_secs: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct HistoryPage {
    pub items: Vec<ConnectionAttempt>,
    pub total_count: usize,
    pub page: usize,
    pub page_size: usize,
}

impl HistoryPage {
    pub fn total_pages(&self) -> usize {
        if self.page_size == 0 || self.total_count == 0 {
            1
        } else {
            self.total_count.div_ceil(self.page_size)
        }
    }
}

pub struct Storage {
    conn: Connection,
    db_path: PathBuf,
}

impl Storage {
    pub fn open(db_path: &Path) -> Result<Self, String> {
        if let Some(parent) = db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|err| {
                format!(
                    "No se pudo crear el directorio de base de datos {}: {err}",
                    parent.display()
                )
            })?;
        }

        let existed_non_empty =
            db_path.is_file() && fs::metadata(db_path).map(|m| m.len() > 0).unwrap_or(false);

        let mut conn = Connection::open(db_path).map_err(|err| {
            format!(
                "No se pudo abrir la base SQLite {}: {err}",
                db_path.display()
            )
        })?;

        conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;")
            .map_err(|err| format!("No se pudo configurar SQLite: {err}"))?;

        let version: i32 = conn
            .query_row("PRAGMA user_version;", [], |row| row.get(0))
            .map_err(|err| format!("No se pudo leer la versión del esquema SQLite: {err}"))?;

        if version > CURRENT_SCHEMA_VERSION {
            return Err(format!(
                "La base de datos tiene una versión de esquema más nueva ({version}) que la soportada ({CURRENT_SCHEMA_VERSION})."
            ));
        }

        if version < CURRENT_SCHEMA_VERSION {
            if existed_non_empty {
                let backup_path = migration_backup_path(db_path, version);
                backup_sqlite_connection(&conn, &backup_path)?;
            }
            apply_migrations(&mut conn, version)?;
        }

        Ok(Self {
            conn,
            db_path: db_path.to_path_buf(),
        })
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn schema_version(&self) -> Result<i32, String> {
        self.conn
            .query_row("PRAGMA user_version;", [], |row| row.get(0))
            .map_err(|err| format!("No se pudo consultar user_version: {err}"))
    }

    pub fn backup_to(&self, destination: &Path) -> Result<(), String> {
        backup_sqlite_connection(&self.conn, destination)
    }

    pub fn restore_from_backup(backup_path: &Path, target_db_path: &Path) -> Result<Self, String> {
        if !backup_path.is_file() {
            return Err(format!("El respaldo no existe: {}", backup_path.display()));
        }
        if let Some(parent) = target_db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|err| format!("No se pudo preparar el directorio destino: {err}"))?;
        }
        // Remove stale WAL/SHM files before restoring.
        let _ = fs::remove_file(format!("{}-wal", target_db_path.display()));
        let _ = fs::remove_file(format!("{}-shm", target_db_path.display()));
        fs::copy(backup_path, target_db_path)
            .map_err(|err| format!("No se pudo restaurar el respaldo SQLite: {err}"))?;
        Self::open(target_db_path)
    }

    /// Saves a profile and all its forwards atomically in a single transaction.
    pub fn save_profile(&mut self, profile: &TunnelProfile) -> Result<i64, String> {
        profile.validate()?;
        let now = now_unix_secs();

        let tx = self
            .conn
            .transaction()
            .map_err(|err| format!("No se pudo iniciar transacción al guardar perfil: {err}"))?;

        let identity_str = profile
            .identity_file
            .as_ref()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.to_string_lossy().into_owned());
        let known_hosts_str = profile
            .known_hosts_file
            .as_ref()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.to_string_lossy().into_owned());

        let profile_id = if let Some(id) = profile.id {
            let updated = tx
                .execute(
                    "UPDATE profiles
                     SET name = ?1, host = ?2, user = ?3, ssh_port = ?4,
                         identity_file = ?5, known_hosts_file = ?6,
                         strict_host_key_checking = ?7, reconnect_policy = ?8,
                         connect_timeout_secs = ?9, updated_at = ?10
                     WHERE id = ?11",
                    params![
                        profile.name.trim(),
                        profile.host.trim(),
                        profile
                            .user
                            .as_deref()
                            .map(str::trim)
                            .filter(|u| !u.is_empty()),
                        i64::from(profile.ssh_port),
                        identity_str,
                        known_hosts_str,
                        profile.strict_host_key_checking.as_ssh_value(),
                        profile.reconnect_policy.as_db_str(),
                        i64::from(profile.connect_timeout_secs),
                        now,
                        id,
                    ],
                )
                .map_err(|err| format!("No se pudo actualizar el perfil: {err}"))?;
            if updated == 0 {
                return Err(format!("No existe el perfil con ID {id}."));
            }
            tx.execute("DELETE FROM forwards WHERE profile_id = ?1", params![id])
                .map_err(|err| format!("No se pudieron actualizar las redirecciones: {err}"))?;
            id
        } else {
            tx.execute(
                "INSERT INTO profiles
                 (name, host, user, ssh_port, identity_file, known_hosts_file,
                  strict_host_key_checking, reconnect_policy, connect_timeout_secs,
                  created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    profile.name.trim(),
                    profile.host.trim(),
                    profile
                        .user
                        .as_deref()
                        .map(str::trim)
                        .filter(|u| !u.is_empty()),
                    i64::from(profile.ssh_port),
                    identity_str,
                    known_hosts_str,
                    profile.strict_host_key_checking.as_ssh_value(),
                    profile.reconnect_policy.as_db_str(),
                    i64::from(profile.connect_timeout_secs),
                    now,
                    now,
                ],
            )
            .map_err(|err| format!("No se pudo crear el perfil: {err}"))?;
            tx.last_insert_rowid()
        };

        for fwd in &profile.forwards {
            tx.execute(
                "INSERT INTO forwards (profile_id, local_host, local_port, remote_host, remote_port)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    profile_id,
                    fwd.local_host.trim(),
                    i64::from(fwd.local_port),
                    fwd.remote_host.trim(),
                    i64::from(fwd.remote_port),
                ],
            )
            .map_err(|err| format!("No se pudo guardar la redirección local: {err}"))?;
        }

        tx.commit()
            .map_err(|err| format!("No se pudo confirmar la transacción del perfil: {err}"))?;
        Ok(profile_id)
    }

    pub fn duplicate_profile(&mut self, id: i64) -> Result<i64, String> {
        let mut original = self
            .get_profile(id)?
            .ok_or_else(|| format!("No se encontró el perfil con ID {id}."))?;
        original.id = None;
        original.name = format!("{} (copia)", original.name);
        for fwd in &mut original.forwards {
            fwd.id = None;
        }
        self.save_profile(&original)
    }

    pub fn delete_profile(&mut self, id: i64) -> Result<(), String> {
        let tx = self
            .conn
            .transaction()
            .map_err(|err| format!("No se pudo iniciar transacción para eliminar perfil: {err}"))?;
        // Detach profile_id in history while preserving profile_name and server_snapshot.
        tx.execute(
            "UPDATE connection_attempts SET profile_id = NULL WHERE profile_id = ?1",
            params![id],
        )
        .map_err(|err| format!("No se pudo desvincular el historial del perfil: {err}"))?;
        tx.execute("DELETE FROM profiles WHERE id = ?1", params![id])
            .map_err(|err| format!("No se pudo eliminar el perfil: {err}"))?;
        tx.commit()
            .map_err(|err| format!("No se pudo confirmar la eliminación del perfil: {err}"))?;
        Ok(())
    }

    pub fn get_profile(&self, id: i64) -> Result<Option<TunnelProfile>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, name, host, user, ssh_port, identity_file, known_hosts_file,
                        strict_host_key_checking, reconnect_policy, connect_timeout_secs
                 FROM profiles WHERE id = ?1",
            )
            .map_err(|err| format!("No se pudo consultar el perfil: {err}"))?;

        let row = stmt
            .query_row(params![id], row_to_profile_header)
            .optional()
            .map_err(|err| format!("No se pudo leer el perfil: {err}"))?;

        match row {
            Some(mut profile) => {
                profile.forwards = self.list_forwards_for_profile(id)?;
                Ok(Some(profile))
            }
            None => Ok(None),
        }
    }

    pub fn list_profiles(&self) -> Result<Vec<TunnelProfile>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, name, host, user, ssh_port, identity_file, known_hosts_file,
                        strict_host_key_checking, reconnect_policy, connect_timeout_secs
                 FROM profiles ORDER BY name COLLATE NOCASE ASC, id ASC",
            )
            .map_err(|err| format!("No se pudo listar los perfiles: {err}"))?;

        let headers = stmt
            .query_map([], row_to_profile_header)
            .map_err(|err| format!("Error al leer perfiles: {err}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| format!("Error al mapear perfiles: {err}"))?;

        let mut profiles = Vec::with_capacity(headers.len());
        for mut profile in headers {
            if let Some(id) = profile.id {
                profile.forwards = self.list_forwards_for_profile(id)?;
            }
            profiles.push(profile);
        }
        Ok(profiles)
    }

    fn list_forwards_for_profile(&self, profile_id: i64) -> Result<Vec<ForwardRule>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id, local_host, local_port, remote_host, remote_port
                 FROM forwards WHERE profile_id = ?1 ORDER BY id ASC",
            )
            .map_err(|err| format!("No se pudieron consultar las redirecciones: {err}"))?;

        let rows = stmt
            .query_map(params![profile_id], |row| {
                Ok(ForwardRule {
                    id: Some(row.get(0)?),
                    local_host: row.get(1)?,
                    local_port: row.get::<_, i64>(2)? as u16,
                    remote_host: row.get(3)?,
                    remote_port: row.get::<_, i64>(4)? as u16,
                })
            })
            .map_err(|err| format!("Error al leer redirecciones: {err}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| format!("Error al mapear redirecciones: {err}"))?;

        Ok(rows)
    }

    /// Marks any unfinished attempts from a previous unexpected shutdown as interrupted (unknown end).
    pub fn mark_orphaned_attempts_interrupted(&self) -> Result<usize, String> {
        self.conn
            .execute(
                "UPDATE connection_attempts
                 SET result = ?1, reason = ?2
                 WHERE ended_at IS NULL AND result IN ('in_progress', 'connected')",
                params![
                    AttemptResult::Interrupted.as_db_str(),
                    "Interrumpido, fin desconocido (cierre inesperado o apagado de Windows).",
                ],
            )
            .map_err(|err| format!("No se pudieron reconciliar intentos interrumpidos: {err}"))
    }

    pub fn record_attempt_start(&self, profile: &TunnelProfile) -> Result<i64, String> {
        let now = now_unix_secs();
        self.conn
            .execute(
                "INSERT INTO connection_attempts
                 (profile_id, profile_name, server_snapshot, started_at, result)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    profile.id,
                    profile.name.trim(),
                    profile.server_display(),
                    now,
                    AttemptResult::InProgress.as_db_str(),
                ],
            )
            .map_err(|err| format!("No se pudo registrar el inicio del intento: {err}"))?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn record_attempt_connected(&self, attempt_id: i64) -> Result<(), String> {
        let now = now_unix_secs();
        self.conn
            .execute(
                "UPDATE connection_attempts
                 SET connected_at = ?1, result = ?2
                 WHERE id = ?3",
                params![now, AttemptResult::Connected.as_db_str(), attempt_id],
            )
            .map_err(|err| format!("No se pudo registrar la conexión del intento: {err}"))?;
        Ok(())
    }

    pub fn record_attempt_finished(
        &self,
        attempt_id: i64,
        result: AttemptResult,
        reason: Option<&str>,
    ) -> Result<(), String> {
        let now = now_unix_secs();
        self.conn
            .execute(
                "UPDATE connection_attempts
                 SET ended_at = ?1, result = ?2, reason = ?3
                 WHERE id = ?4",
                params![now, result.as_db_str(), reason, attempt_id],
            )
            .map_err(|err| format!("No se pudo cerrar el intento en historial: {err}"))?;
        Ok(())
    }

    pub fn query_history_page(
        &self,
        filter: &HistoryFilter,
        page: usize,
        page_size: usize,
    ) -> Result<HistoryPage, String> {
        let page_size = page_size.clamp(1, 200);
        let mut clauses: Vec<String> = Vec::new();
        let mut values: Vec<Value> = Vec::new();

        if let Some(pid) = filter.profile_id {
            clauses.push("profile_id = ?".to_string());
            values.push(Value::Integer(pid));
        }
        if let Some(res) = filter.result {
            clauses.push("result = ?".to_string());
            values.push(Value::Text(res.as_db_str().to_string()));
        }
        if let Some(q) = filter
            .query
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let pattern = format!("%{q}%");
            clauses.push(
                "(profile_name LIKE ? OR server_snapshot LIKE ? OR COALESCE(reason, '') LIKE ?)"
                    .to_string(),
            );
            values.push(Value::Text(pattern.clone()));
            values.push(Value::Text(pattern.clone()));
            values.push(Value::Text(pattern));
        }
        if let Some(from_ts) = filter.from_ts {
            clauses.push("started_at >= ?".to_string());
            values.push(Value::Integer(from_ts));
        }
        if let Some(to_ts) = filter.to_ts {
            clauses.push("started_at <= ?".to_string());
            values.push(Value::Integer(to_ts));
        }
        if let Some(min_dur) = filter.min_duration_secs {
            clauses.push(
                "connected_at IS NOT NULL AND ended_at IS NOT NULL AND (ended_at - connected_at) >= ?"
                    .to_string(),
            );
            values.push(Value::Integer(min_dur));
        }

        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", clauses.join(" AND "))
        };

        let count_sql = format!("SELECT COUNT(*) FROM connection_attempts {where_sql}");
        let total_count: i64 = self
            .conn
            .query_row(&count_sql, params_from_iter(values.iter()), |row| {
                row.get(0)
            })
            .map_err(|err| format!("No se pudo contar el historial: {err}"))?;

        let offset = (page.saturating_mul(page_size)) as i64;
        let query_sql = format!(
            "SELECT id, profile_id, profile_name, server_snapshot, started_at,
                    connected_at, ended_at, result, reason
             FROM connection_attempts
             {where_sql}
             ORDER BY started_at DESC, id DESC
             LIMIT ? OFFSET ?"
        );

        let mut query_values = values;
        query_values.push(Value::Integer(page_size as i64));
        query_values.push(Value::Integer(offset));

        let mut stmt = self
            .conn
            .prepare(&query_sql)
            .map_err(|err| format!("No se pudo preparar la consulta de historial: {err}"))?;

        let items = stmt
            .query_map(params_from_iter(query_values.iter()), |row| {
                let result_raw: String = row.get(7)?;
                Ok(ConnectionAttempt {
                    id: row.get(0)?,
                    profile_id: row.get(1)?,
                    profile_name: row.get(2)?,
                    server_snapshot: row.get(3)?,
                    started_at: row.get(4)?,
                    connected_at: row.get(5)?,
                    ended_at: row.get(6)?,
                    result: AttemptResult::parse(&result_raw),
                    reason: row.get(8)?,
                })
            })
            .map_err(|err| format!("No se pudo consultar el historial: {err}"))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| format!("No se pudieron leer las filas del historial: {err}"))?;

        Ok(HistoryPage {
            items,
            total_count: total_count.max(0) as usize,
            page,
            page_size,
        })
    }

    pub fn get_setting(&self, key: &str) -> Result<Option<String>, String> {
        self.conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| format!("No se pudo leer la preferencia '{key}': {err}"))
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT INTO settings (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, value],
            )
            .map_err(|err| format!("No se pudo guardar la preferencia '{key}': {err}"))?;
        Ok(())
    }

    pub fn history_retention_days(&self) -> i64 {
        self.get_setting("history_retention_days")
            .ok()
            .flatten()
            .and_then(|v| v.parse::<i64>().ok())
            .filter(|&d| d > 0)
            .unwrap_or(DEFAULT_RETENTION_DAYS)
    }

    pub fn prune_old_history(&self) -> Result<usize, String> {
        let retention_days = self.history_retention_days();
        let cutoff = now_unix_secs().saturating_sub(retention_days * 86_400);
        self.conn
            .execute(
                "DELETE FROM connection_attempts WHERE started_at < ?1 AND ended_at IS NOT NULL",
                params![cutoff],
            )
            .map_err(|err| format!("No se pudo depurar el historial antiguo: {err}"))
    }
}

fn row_to_profile_header(row: &rusqlite::Row<'_>) -> rusqlite::Result<TunnelProfile> {
    let identity: Option<String> = row.get(5)?;
    let known_hosts: Option<String> = row.get(6)?;
    let strict_raw: String = row.get(7)?;
    let reconnect_raw: String = row.get(8)?;
    Ok(TunnelProfile {
        id: Some(row.get(0)?),
        name: row.get(1)?,
        host: row.get(2)?,
        user: row.get(3)?,
        ssh_port: row.get::<_, i64>(4)? as u16,
        forwards: Vec::new(),
        identity_file: identity.map(PathBuf::from),
        known_hosts_file: known_hosts.map(PathBuf::from),
        strict_host_key_checking: StrictHostKeyChecking::parse(&strict_raw)
            .unwrap_or(StrictHostKeyChecking::Yes),
        reconnect_policy: ReconnectPolicy::parse(&reconnect_raw).unwrap_or(ReconnectPolicy::Manual),
        connect_timeout_secs: row.get::<_, i64>(9)? as u16,
    })
}

fn apply_migrations(conn: &mut Connection, from_version: i32) -> Result<(), String> {
    let tx = conn
        .transaction()
        .map_err(|err| format!("No se pudo iniciar transacción de migración: {err}"))?;

    if from_version < 1 {
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS profiles (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                host TEXT NOT NULL,
                user TEXT,
                ssh_port INTEGER NOT NULL DEFAULT 22,
                identity_file TEXT,
                known_hosts_file TEXT,
                strict_host_key_checking TEXT NOT NULL DEFAULT 'yes',
                reconnect_policy TEXT NOT NULL DEFAULT 'manual',
                connect_timeout_secs INTEGER NOT NULL DEFAULT 15,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS forwards (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                profile_id INTEGER NOT NULL,
                local_host TEXT NOT NULL DEFAULT '127.0.0.1',
                local_port INTEGER NOT NULL,
                remote_host TEXT NOT NULL DEFAULT '127.0.0.1',
                remote_port INTEGER NOT NULL,
                FOREIGN KEY(profile_id) REFERENCES profiles(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_forwards_profile_id
                ON forwards(profile_id);

            CREATE TABLE IF NOT EXISTS connection_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                profile_id INTEGER,
                profile_name TEXT NOT NULL,
                server_snapshot TEXT NOT NULL,
                started_at INTEGER NOT NULL,
                connected_at INTEGER,
                ended_at INTEGER,
                result TEXT NOT NULL,
                reason TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_attempts_profile_started
                ON connection_attempts(profile_id, started_at DESC);

            CREATE INDEX IF NOT EXISTS idx_attempts_started
                ON connection_attempts(started_at DESC);

            CREATE INDEX IF NOT EXISTS idx_attempts_result
                ON connection_attempts(result, started_at DESC);

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            INSERT OR IGNORE INTO settings (key, value)
                VALUES ('history_retention_days', '90');

            PRAGMA user_version = 1;",
        )
        .map_err(|err| format!("Error al aplicar migración v1 de SQLite: {err}"))?;
    }

    tx.commit()
        .map_err(|err| format!("Error al confirmar migración SQLite: {err}"))?;
    Ok(())
}

fn migration_backup_path(db_path: &Path, version: i32) -> PathBuf {
    let mut name = db_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "tunneldesk.db".to_string());
    name.push_str(&format!(".v{version}.bak"));
    db_path.with_file_name(name)
}

fn backup_sqlite_connection(conn: &Connection, destination: &Path) -> Result<(), String> {
    if let Some(parent) = destination.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|err| format!("No se pudo crear directorio de respaldo: {err}"))?;
    }
    let _ = fs::remove_file(destination);
    let mut dest_conn = Connection::open(destination)
        .map_err(|err| format!("No se pudo crear archivo de respaldo SQLite: {err}"))?;
    let backup = rusqlite::backup::Backup::new(conn, &mut dest_conn)
        .map_err(|err| format!("No se pudo iniciar respaldo SQLite: {err}"))?;
    backup
        .run_to_completion(100, std::time::Duration::from_millis(5), None)
        .map_err(|err| format!("No se pudo completar el respaldo SQLite: {err}"))?;
    Ok(())
}

pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn format_duration(total_secs: i64) -> String {
    let secs = total_secs.max(0);
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if h > 0 {
        format!("{h:02}:{m:02}:{s:02}")
    } else {
        format!("{m:02}:{s:02}")
    }
}

/// Formats a Unix timestamp (UTC) as `YYYY-MM-DD HH:MM:SS`.
pub fn format_timestamp_utc(ts: i64) -> String {
    let secs_per_day = 86_400i64;
    let days = ts.div_euclid(secs_per_day);
    let rem = ts.rem_euclid(secs_per_day);
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}")
}

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_db(name: &str) -> (PathBuf, PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("tunneldesk-storage-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        let db = dir.join("tunneldesk.db");
        (dir, db)
    }

    #[test]
    fn saves_duplicates_updates_and_preserves_history_after_delete() {
        let (dir, db_path) = temp_db("crud-history");
        let mut storage = Storage::open(&db_path).expect("open db");
        assert_eq!(storage.schema_version().expect("version"), 1);

        let profile = TunnelProfile {
            name: "Desarrollo web".to_string(),
            host: "198.51.100.10".to_string(),
            user: Some("dev".to_string()),
            ssh_port: 22,
            forwards: vec![
                ForwardRule::new(3000, "127.0.0.1", 3000),
                ForwardRule::new(5432, "127.0.0.1", 5432),
            ],
            ..TunnelProfile::default()
        };

        let id = storage.save_profile(&profile).expect("save profile");
        let loaded = storage.get_profile(id).expect("get").expect("exists");
        assert_eq!(loaded.forwards.len(), 2);

        let dup_id = storage.duplicate_profile(id).expect("duplicate");
        assert_ne!(id, dup_id);
        assert_eq!(storage.list_profiles().expect("list").len(), 2);

        // Record completed, failed, cancelled, and orphaned attempts.
        let a1 = storage.record_attempt_start(&loaded).expect("start a1");
        storage.record_attempt_connected(a1).expect("conn a1");
        storage
            .record_attempt_finished(a1, AttemptResult::Completed, None)
            .expect("end a1");

        let a2 = storage.record_attempt_start(&loaded).expect("start a2");
        storage
            .record_attempt_finished(a2, AttemptResult::Failed, Some("Puerto 3000 ocupado"))
            .expect("end a2");

        let a3 = storage.record_attempt_start(&loaded).expect("start a3");
        storage
            .record_attempt_finished(
                a3,
                AttemptResult::Cancelled,
                Some("Cancelado por el usuario"),
            )
            .expect("end a3");

        let _a4_orphan = storage.record_attempt_start(&loaded).expect("start a4");

        // Delete profile -> historical name & server must remain intact!
        storage.delete_profile(id).expect("delete profile");
        let interrupted = storage
            .mark_orphaned_attempts_interrupted()
            .expect("mark interrupted");
        assert_eq!(interrupted, 1);

        let page1 = storage
            .query_history_page(&HistoryFilter::default(), 0, 2)
            .expect("page 1");
        assert_eq!(page1.total_count, 4);
        assert_eq!(page1.items.len(), 2);
        assert_eq!(page1.items[0].result, AttemptResult::Interrupted);
        assert_eq!(page1.items[0].profile_name, "Desarrollo web");
        assert_eq!(page1.items[0].server_snapshot, "dev@198.51.100.10");
        assert_eq!(page1.items[0].duration_display(), "Fin desconocido");

        let failed_only = storage
            .query_history_page(
                &HistoryFilter {
                    result: Some(AttemptResult::Failed),
                    ..Default::default()
                },
                0,
                10,
            )
            .expect("failed filter");
        assert_eq!(failed_only.total_count, 1);
        assert!(
            failed_only.items[0]
                .reason
                .as_deref()
                .unwrap_or("")
                .contains("3000")
        );

        drop(storage);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn backs_up_before_migration_and_restores_from_backup() {
        let (dir, db_path) = temp_db("backup-restore");

        // Create a pre-existing v0 database so opening triggers backup + migration.
        {
            let raw = Connection::open(&db_path).expect("raw open");
            raw.execute_batch(
                "CREATE TABLE legacy_marker (x INTEGER); INSERT INTO legacy_marker VALUES (42);",
            )
            .expect("legacy table");
        }

        let mut storage = Storage::open(&db_path).expect("migrate v0 -> v1");
        let migration_bak = dir.join("tunneldesk.db.v0.bak");
        assert!(
            migration_bak.is_file(),
            "Debe crear respaldo antes de migrar la base"
        );

        let id = storage
            .save_profile(&TunnelProfile {
                name: "Perfil persistido".to_string(),
                ..TunnelProfile::default()
            })
            .expect("save");
        assert!(id > 0);

        let manual_bak = dir.join("manual.bak");
        storage.backup_to(&manual_bak).expect("backup_to");
        drop(storage);

        // Corrupt/delete DB and restore from manual backup.
        let restored_path = dir.join("restored.db");
        let restored = Storage::restore_from_backup(&manual_bak, &restored_path).expect("restore");
        let profiles = restored.list_profiles().expect("list restored");
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].name, "Perfil persistido");

        drop(restored);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn handles_accumulated_history_pagination_filters_and_retention() {
        let (dir, db_path) = temp_db("accumulated-history");
        let mut storage = Storage::open(&db_path).expect("open db");
        let pid = storage
            .save_profile(&TunnelProfile {
                name: "Producción".to_string(),
                host: "10.0.0.5".to_string(),
                user: Some("ops".to_string()),
                ssh_port: 22,
                ..TunnelProfile::default()
            })
            .expect("save profile");

        let now = now_unix_secs();
        let old_ts = now - (120 * 86_400); // 120 days old (beyond 90-day retention)

        // Insert 500 accumulated history rows (100 old + 400 recent) directly in a single transaction.
        let tx = storage.conn.transaction().expect("tx");
        for i in 0..500i64 {
            let ts = if i < 100 { old_ts + i } else { now - (500 - i) };
            let (result, conn_at, end_at, reason) = match i % 4 {
                0 => (
                    "completed",
                    Some(ts + 1),
                    Some(ts + 61),
                    Some("Desconectado"),
                ),
                1 => ("failed", None, Some(ts + 2), Some("Conexión rechazada")),
                2 => ("cancelled", None, Some(ts + 1), Some("Cancelado")),
                _ => (
                    "completed",
                    Some(ts + 1),
                    Some(ts + 15),
                    Some("Desconectado"),
                ),
            };
            tx.execute(
                "INSERT INTO connection_attempts
                 (profile_id, profile_name, server_snapshot, started_at, connected_at, ended_at, result, reason)
                 VALUES (?1, 'Producción', 'ops@10.0.0.5', ?2, ?3, ?4, ?5, ?6)",
                params![pid, ts, conn_at, end_at, result, reason],
            )
            .expect("insert");
        }
        tx.commit().expect("commit");

        let page0 = storage
            .query_history_page(&HistoryFilter::default(), 0, 25)
            .expect("page 0");
        assert_eq!(page0.total_count, 500);
        assert_eq!(page0.items.len(), 25);
        assert_eq!(page0.total_pages(), 20);

        let long_completed = storage
            .query_history_page(
                &HistoryFilter {
                    profile_id: Some(pid),
                    result: Some(AttemptResult::Completed),
                    min_duration_secs: Some(30),
                    ..Default::default()
                },
                0,
                25,
            )
            .expect("filtered");
        assert_eq!(long_completed.total_count, 125);

        // Prune records older than 90 days (should remove the 100 old rows).
        let pruned = storage.prune_old_history().expect("prune");
        assert_eq!(pruned, 100);
        let after_prune = storage
            .query_history_page(&HistoryFilter::default(), 0, 25)
            .expect("after prune");
        assert_eq!(after_prune.total_count, 400);

        drop(storage);
        let _ = fs::remove_dir_all(&dir);
    }
}
