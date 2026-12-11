//! Mainstream LXMF 1.3.2 SQLite router state store (`<storagepath>/state.db`),
//! bit-for-bit schema-compatible with upstream `markqvist/LXMF` v1.3.2
//! (`LXMF/Storage.py::LXMFStore`) and `ratspeak/rsLXMF`.
//!
//! Connection pragmas, corrupt-file quarantine, and clean-close semantics
//! follow the same iOS-safe SQLite discipline as `name_ledger` and
//! `Reticulum-rust`'s `known_destinations` store.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use reticulum_rust::{log, LOG_ERROR};
use rusqlite::{params, Connection, OptionalExtension};

use crate::lxm_router::{AvailableTickets, TicketEntry};

pub const DB_FILE: &str = "state.db";
const CURRENT_VERSION: i64 = 1;
const CULL_CHUNK: usize = 4096;
const VACUUM_PAGES: usize = 64;
const BUSY_TIMEOUT: Duration = Duration::from_secs(2);

enum OpenError {
    /// Database schema version is newer than this binary understands.
    /// Never quarantine or wipe — refuse cleanly so a downgrade never destroys data.
    UnsupportedVersion(String),
    /// Database could not be opened, configured, or probed (corrupt/truncated file).
    Unreadable(String),
}

pub struct StateStore {
    db_path: PathBuf,
    conn: Connection,
}

impl StateStore {
    pub fn open(db_path: PathBuf) -> Result<Self, String> {
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create lxmf storage dir: {e}"))?;
        }
        match open_and_verify(&db_path) {
            Ok(conn) => Ok(Self { db_path, conn }),
            Err(OpenError::UnsupportedVersion(msg)) => Err(msg),
            Err(OpenError::Unreadable(first_err)) => {
                if !db_path.exists() {
                    return Err(first_err);
                }
                set_aside_unreadable(&db_path, &first_err);
                match open_and_verify(&db_path) {
                    Ok(conn) => Ok(Self { db_path, conn }),
                    Err(OpenError::UnsupportedVersion(msg)) | Err(OpenError::Unreadable(msg)) => {
                        Err(msg)
                    }
                }
            }
        }
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Best-effort clean shutdown checkpoint for iOS/embedded lifecycles so WAL
    /// frames are flushed into the main database file and planner stats updated.
    pub fn close_clean(&self) {
        if let Err(e) = self.conn.execute_batch(
            "PRAGMA optimize;
             PRAGMA wal_checkpoint(TRUNCATE);",
        ) {
            log(
                format!("state.db clean close checkpoint failed: {e}"),
                LOG_ERROR,
                false,
                false,
            );
        }
    }

    pub fn update_stamp_cost(&self, destination_hash: &[u8], updated: f64, cost: Option<f64>) -> bool {
        match self.conn.execute(
            "INSERT INTO stamp_costs (destination_hash, updated, used, cost) \
             VALUES (?1, ?2, NULL, ?3) \
             ON CONFLICT(destination_hash) DO UPDATE SET \
               updated = excluded.updated, \
               cost = excluded.cost",
            params![destination_hash, updated, cost],
        ) {
            Ok(_) => true,
            Err(e) => {
                log(format!("state.db update_stamp_cost failed: {e}"), LOG_ERROR, false, false);
                false
            }
        }
    }

    pub fn remove_stamp_cost(&self, destination_hash: &[u8]) -> bool {
        match self.conn.execute(
            "DELETE FROM stamp_costs WHERE destination_hash = ?1",
            params![destination_hash],
        ) {
            Ok(_) => true,
            Err(e) => {
                log(format!("state.db remove_stamp_cost failed: {e}"), LOG_ERROR, false, false);
                false
            }
        }
    }

    pub fn get_outbound_stamp_cost(&self, destination_hash: &[u8]) -> Option<f64> {
        self.conn
            .query_row(
                "SELECT cost FROM stamp_costs WHERE destination_hash = ?1",
                params![destination_hash],
                |row| row.get::<_, Option<f64>>(0),
            )
            .optional()
            .ok()
            .flatten()
            .flatten()
    }

    pub fn load_stamp_costs(&self) -> HashMap<Vec<u8>, (f64, f64)> {
        let mut out = HashMap::new();
        let Ok(mut stmt) = self
            .conn
            .prepare("SELECT destination_hash, updated, cost FROM stamp_costs WHERE cost IS NOT NULL")
        else {
            return out;
        };
        let Ok(rows) = stmt.query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, f64>(1)?,
                row.get::<_, f64>(2)?,
            ))
        }) else {
            return out;
        };
        for row in rows.flatten() {
            out.insert(row.0, (row.1, row.2));
        }
        out
    }

    /// Non-destructive upsert of in-memory stamp costs.
    /// Never issues a wholesale `DELETE FROM`, so an empty or partially-loaded
    /// router cannot wipe previously persisted rows.
    pub fn sync_stamp_costs(&mut self, map: &HashMap<Vec<u8>, (f64, f64)>) -> Result<(), String> {
        if map.is_empty() {
            return Ok(());
        }
        let tx = self.conn.transaction().map_err(|e| format!("begin stamp_costs tx: {e}"))?;
        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO stamp_costs (destination_hash, updated, used, cost) \
                     VALUES (?1, ?2, NULL, ?3) \
                     ON CONFLICT(destination_hash) DO UPDATE SET \
                       updated = excluded.updated, \
                       cost = excluded.cost",
                )
                .map_err(|e| format!("prepare stamp_costs: {e}"))?;
            for (dest, &(updated, cost)) in map {
                stmt.execute(params![dest.as_slice(), updated, cost])
                    .map_err(|e| format!("upsert stamp_cost: {e}"))?;
            }
        }
        tx.commit().map_err(|e| format!("commit stamp_costs: {e}"))
    }

    pub fn cull_stamp_costs(&self, cutoff: f64) -> usize {
        self.cull_table("stamp_costs", "updated", cutoff, CULL_CHUNK)
    }

    pub fn mark_locally_delivered(&self, transient_id: &[u8], received: f64) -> bool {
        self.upsert_timestamp("delivered_transient_ids", "transient_id", transient_id, "received", received)
    }

    pub fn mark_locally_processed(&self, transient_id: &[u8], received: f64) -> bool {
        self.upsert_timestamp("processed_transient_ids", "transient_id", transient_id, "received", received)
    }

    pub fn remove_locally_processed(&self, transient_id: &[u8]) -> bool {
        match self.conn.execute(
            "DELETE FROM processed_transient_ids WHERE transient_id = ?1",
            params![transient_id],
        ) {
            Ok(_) => true,
            Err(e) => {
                log(
                    format!("state.db remove_locally_processed failed: {e}"),
                    LOG_ERROR,
                    false,
                    false,
                );
                false
            }
        }
    }

    pub fn load_delivered_transient_ids(&self) -> HashMap<Vec<u8>, f64> {
        self.load_transient_table("delivered_transient_ids")
    }

    pub fn load_processed_transient_ids(&self) -> HashMap<Vec<u8>, f64> {
        self.load_transient_table("processed_transient_ids")
    }

    pub fn sync_delivered_transient_ids(&mut self, map: &HashMap<Vec<u8>, f64>) -> Result<(), String> {
        self.sync_transient_table("delivered_transient_ids", map)
    }

    pub fn sync_processed_transient_ids(&mut self, map: &HashMap<Vec<u8>, f64>) -> Result<(), String> {
        self.sync_transient_table("processed_transient_ids", map)
    }

    pub fn cull_delivered(&self, cutoff: f64) -> usize {
        self.cull_table("delivered_transient_ids", "received", cutoff, CULL_CHUNK)
    }

    pub fn cull_processed(&self, cutoff: f64) -> usize {
        self.cull_table("processed_transient_ids", "received", cutoff, CULL_CHUNK)
    }

    pub fn remember_outbound_ticket(&self, destination_hash: &[u8], expires: f64, ticket: &[u8]) -> bool {
        match self.conn.execute(
            "INSERT INTO tickets_outbound (destination_hash, expires, ticket) \
             VALUES (?1, ?2, ?3) \
             ON CONFLICT(destination_hash) DO UPDATE SET \
               expires = excluded.expires, \
               ticket = excluded.ticket",
            params![destination_hash, expires, ticket],
        ) {
            Ok(_) => true,
            Err(e) => {
                log(
                    format!("state.db remember_outbound_ticket failed: {e}"),
                    LOG_ERROR,
                    false,
                    false,
                );
                false
            }
        }
    }

    pub fn store_inbound_ticket(&self, destination_hash: &[u8], ticket: &[u8], expires: f64) -> bool {
        match self.conn.execute(
            "INSERT INTO tickets_inbound (ticket, destination_hash, expires) \
             VALUES (?1, ?2, ?3) \
             ON CONFLICT(ticket) DO UPDATE SET \
               destination_hash = excluded.destination_hash, \
               expires = excluded.expires",
            params![ticket, destination_hash, expires],
        ) {
            Ok(_) => true,
            Err(e) => {
                log(
                    format!("state.db store_inbound_ticket failed: {e}"),
                    LOG_ERROR,
                    false,
                    false,
                );
                false
            }
        }
    }

    pub fn mark_last_ticket_delivery(&self, destination_hash: &[u8], timestamp: f64) -> bool {
        match self.conn.execute(
            "INSERT INTO ticket_deliveries (destination_hash, timestamp) \
             VALUES (?1, ?2) \
             ON CONFLICT(destination_hash) DO UPDATE SET \
               timestamp = excluded.timestamp",
            params![destination_hash, timestamp],
        ) {
            Ok(_) => true,
            Err(e) => {
                log(
                    format!("state.db mark_last_ticket_delivery failed: {e}"),
                    LOG_ERROR,
                    false,
                    false,
                );
                false
            }
        }
    }

    pub fn load_available_tickets(&self) -> AvailableTickets {
        let mut tickets = AvailableTickets::default();
        if let Ok(mut stmt) = self
            .conn
            .prepare("SELECT destination_hash, expires, ticket FROM tickets_outbound")
        {
            if let Ok(rows) = stmt.query_map([], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, f64>(1)?, row.get::<_, Vec<u8>>(2)?))
            }) {
                for (dest, expires, ticket) in rows.flatten() {
                    tickets.outbound.insert(dest, TicketEntry { expires, ticket });
                }
            }
        }
        if let Ok(mut stmt) = self
            .conn
            .prepare("SELECT ticket, destination_hash, expires FROM tickets_inbound")
        {
            if let Ok(rows) = stmt.query_map([], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?, row.get::<_, f64>(2)?))
            }) {
                for (ticket, dest, expires) in rows.flatten() {
                    tickets.inbound.entry(dest).or_default().insert(
                        ticket.clone(),
                        TicketEntry { expires, ticket },
                    );
                }
            }
        }
        if let Ok(mut stmt) = self
            .conn
            .prepare("SELECT destination_hash, timestamp FROM ticket_deliveries")
        {
            if let Ok(rows) = stmt.query_map([], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, f64>(1)?))
            }) {
                for (dest, ts) in rows.flatten() {
                    tickets.last_deliveries.insert(dest, ts);
                }
            }
        }
        tickets
    }

    /// Non-destructive upsert of in-memory available tickets.
    /// Expired tickets are removed via `cull_tickets_outbound` / `cull_tickets_inbound`.
    pub fn sync_available_tickets(&mut self, tickets: &AvailableTickets) -> Result<(), String> {
        if tickets.outbound.is_empty()
            && tickets.inbound.is_empty()
            && tickets.last_deliveries.is_empty()
        {
            return Ok(());
        }
        let tx = self.conn.transaction().map_err(|e| format!("begin tickets tx: {e}"))?;
        {
            let mut out_stmt = tx
                .prepare_cached(
                    "INSERT INTO tickets_outbound (destination_hash, expires, ticket) \
                     VALUES (?1, ?2, ?3) \
                     ON CONFLICT(destination_hash) DO UPDATE SET \
                       expires = excluded.expires, \
                       ticket = excluded.ticket",
                )
                .map_err(|e| format!("prepare tickets_outbound: {e}"))?;
            for (dest, entry) in &tickets.outbound {
                out_stmt
                    .execute(params![dest.as_slice(), entry.expires, entry.ticket.as_slice()])
                    .map_err(|e| format!("upsert outbound ticket: {e}"))?;
            }

            let mut in_stmt = tx
                .prepare_cached(
                    "INSERT INTO tickets_inbound (ticket, destination_hash, expires) \
                     VALUES (?1, ?2, ?3) \
                     ON CONFLICT(ticket) DO UPDATE SET \
                       destination_hash = excluded.destination_hash, \
                       expires = excluded.expires",
                )
                .map_err(|e| format!("prepare tickets_inbound: {e}"))?;
            for (dest, map) in &tickets.inbound {
                for (ticket_key, entry) in map {
                    in_stmt
                        .execute(params![ticket_key.as_slice(), dest.as_slice(), entry.expires])
                        .map_err(|e| format!("upsert inbound ticket: {e}"))?;
                }
            }

            let mut del_stmt = tx
                .prepare_cached(
                    "INSERT INTO ticket_deliveries (destination_hash, timestamp) \
                     VALUES (?1, ?2) \
                     ON CONFLICT(destination_hash) DO UPDATE SET \
                       timestamp = excluded.timestamp",
                )
                .map_err(|e| format!("prepare ticket_deliveries: {e}"))?;
            for (dest, &ts) in &tickets.last_deliveries {
                del_stmt
                    .execute(params![dest.as_slice(), ts])
                    .map_err(|e| format!("upsert ticket delivery: {e}"))?;
            }
        }
        tx.commit().map_err(|e| format!("commit tickets: {e}"))
    }

    pub fn cull_tickets_outbound(&self, cutoff: f64) -> usize {
        self.cull_table("tickets_outbound", "expires", cutoff, CULL_CHUNK)
    }

    pub fn cull_tickets_inbound(&self, cutoff: f64) -> usize {
        self.cull_table("tickets_inbound", "expires", cutoff, CULL_CHUNK)
    }

    pub fn incremental_vacuum(&self) {
        if let Err(e) = self
            .conn
            .execute_batch(&format!("PRAGMA incremental_vacuum({VACUUM_PAGES});"))
        {
            log(format!("state.db incremental_vacuum failed: {e}"), LOG_ERROR, false, false);
        }
    }

    pub fn import_legacy_files(&mut self, storage_dir: &Path) -> usize {
        let mut total = 0usize;

        let deliveries_path = storage_dir.join("local_deliveries");
        if deliveries_path.is_file() {
            if let Ok(bytes) = fs::read(&deliveries_path) {
                if let Some(map) = decode_legacy_transient_map(&bytes) {
                    if let Ok(n) = self.import_transient_map("delivered_transient_ids", &map) {
                        total += n;
                        mark_imported(&deliveries_path);
                    }
                }
            }
        }

        let processed_path = storage_dir.join("locally_processed");
        if processed_path.is_file() {
            if let Ok(bytes) = fs::read(&processed_path) {
                if let Some(map) = decode_legacy_transient_map(&bytes) {
                    if let Ok(n) = self.import_transient_map("processed_transient_ids", &map) {
                        total += n;
                        mark_imported(&processed_path);
                    }
                }
            }
        }

        let costs_path = storage_dir.join("outbound_stamp_costs");
        if costs_path.is_file() {
            if let Ok(bytes) = fs::read(&costs_path) {
                if let Some(map) = decode_legacy_stamp_cost_map(&bytes) {
                    if let Ok(n) = self.import_stamp_cost_map(&map) {
                        total += n;
                        mark_imported(&costs_path);
                    }
                }
            }
        }

        let tickets_path = storage_dir.join("available_tickets");
        if tickets_path.is_file() {
            if let Ok(bytes) = fs::read(&tickets_path) {
                if let Some(tickets) = decode_legacy_tickets(&bytes) {
                    if let Ok(n) = self.import_tickets_struct(&tickets) {
                        total += n;
                        mark_imported(&tickets_path);
                    }
                }
            }
        }

        total
    }

    fn upsert_timestamp(&self, table: &str, key_col: &str, key: &[u8], ts_col: &str, ts: f64) -> bool {
        let sql = format!(
            "INSERT INTO {table} ({key_col}, {ts_col}) VALUES (?1, ?2) \
             ON CONFLICT({key_col}) DO UPDATE SET {ts_col} = excluded.{ts_col}"
        );
        match self.conn.execute(&sql, params![key, ts]) {
            Ok(_) => true,
            Err(e) => {
                log(format!("state.db upsert into {table} failed: {e}"), LOG_ERROR, false, false);
                false
            }
        }
    }

    fn load_transient_table(&self, table: &str) -> HashMap<Vec<u8>, f64> {
        let mut out = HashMap::new();
        let sql = format!("SELECT transient_id, received FROM {table}");
        let Ok(mut stmt) = self.conn.prepare(&sql) else { return out };
        let Ok(rows) = stmt.query_map([], |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, f64>(1)?))) else {
            return out;
        };
        for (id, ts) in rows.flatten() {
            out.insert(id, ts);
        }
        out
    }

    /// Non-destructive upsert of transient IDs. Expired rows are reclaimed by
    /// `cull_delivered` / `cull_processed`, never via a table-wiping `DELETE FROM`.
    fn sync_transient_table(&mut self, table: &str, map: &HashMap<Vec<u8>, f64>) -> Result<(), String> {
        if map.is_empty() {
            return Ok(());
        }
        let tx = self.conn.transaction().map_err(|e| format!("begin {table} tx: {e}"))?;
        {
            let sql = format!(
                "INSERT INTO {table} (transient_id, received) VALUES (?1, ?2) \
                 ON CONFLICT(transient_id) DO UPDATE SET received = excluded.received"
            );
            let mut stmt = tx.prepare_cached(&sql).map_err(|e| format!("prepare {table}: {e}"))?;
            for (id, &ts) in map {
                stmt.execute(params![id.as_slice(), ts]).map_err(|e| format!("upsert {table}: {e}"))?;
            }
        }
        tx.commit().map_err(|e| format!("commit {table}: {e}"))
    }

    fn import_transient_map(&mut self, table: &str, map: &HashMap<Vec<u8>, f64>) -> Result<usize, rusqlite::Error> {
        let tx = self.conn.transaction()?;
        let mut count = 0usize;
        {
            let sql = format!("INSERT OR IGNORE INTO {table} (transient_id, received) VALUES (?1, ?2)");
            let mut stmt = tx.prepare_cached(&sql)?;
            for (id, &ts) in map {
                if ts > 0.0 {
                    stmt.execute(params![id.as_slice(), ts])?;
                    count += 1;
                }
            }
        }
        tx.commit()?;
        Ok(count)
    }

    fn import_stamp_cost_map(&mut self, map: &HashMap<Vec<u8>, (f64, f64)>) -> Result<usize, rusqlite::Error> {
        let tx = self.conn.transaction()?;
        let mut count = 0usize;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT OR IGNORE INTO stamp_costs (destination_hash, updated, used, cost) VALUES (?1, ?2, NULL, ?3)",
            )?;
            for (dest, &(updated, cost)) in map {
                stmt.execute(params![dest.as_slice(), updated, cost])?;
                count += 1;
            }
        }
        tx.commit()?;
        Ok(count)
    }

    fn import_tickets_struct(&mut self, tickets: &AvailableTickets) -> Result<usize, rusqlite::Error> {
        let tx = self.conn.transaction()?;
        let mut count = 0usize;
        {
            let mut out_stmt = tx.prepare_cached(
                "INSERT OR IGNORE INTO tickets_outbound (destination_hash, expires, ticket) VALUES (?1, ?2, ?3)",
            )?;
            for (dest, entry) in &tickets.outbound {
                out_stmt.execute(params![dest.as_slice(), entry.expires, entry.ticket.as_slice()])?;
                count += 1;
            }
            let mut in_stmt = tx.prepare_cached(
                "INSERT OR IGNORE INTO tickets_inbound (ticket, destination_hash, expires) VALUES (?1, ?2, ?3)",
            )?;
            for (dest, map) in &tickets.inbound {
                for (ticket_key, entry) in map {
                    in_stmt.execute(params![ticket_key.as_slice(), dest.as_slice(), entry.expires])?;
                    count += 1;
                }
            }
            let mut del_stmt = tx.prepare_cached(
                "INSERT OR IGNORE INTO ticket_deliveries (destination_hash, timestamp) VALUES (?1, ?2)",
            )?;
            for (dest, &ts) in &tickets.last_deliveries {
                del_stmt.execute(params![dest.as_slice(), ts])?;
                count += 1;
            }
        }
        tx.commit()?;
        Ok(count)
    }

    fn cull_table(&self, table: &str, ts_col: &str, cutoff: f64, limit: usize) -> usize {
        let sql = format!(
            "DELETE FROM {table} WHERE rowid IN \
             (SELECT rowid FROM {table} WHERE {ts_col} < ?1 LIMIT {limit})"
        );
        match self.conn.execute(&sql, params![cutoff]) {
            Ok(n) => n,
            Err(e) => {
                log(format!("state.db cull {table} failed: {e}"), LOG_ERROR, false, false);
                0
            }
        }
    }
}

fn open_and_verify(db_path: &Path) -> Result<Connection, OpenError> {
    let conn = Connection::open(db_path)
        .map_err(|e| OpenError::Unreadable(format!("open state.db: {e}")))?;
    configure_connection(&conn).map_err(OpenError::Unreadable)?;
    ensure_schema(&conn)?;
    probe_tables(&conn).map_err(OpenError::Unreadable)?;
    Ok(conn)
}

fn configure_connection(conn: &Connection) -> Result<(), String> {
    conn.busy_timeout(BUSY_TIMEOUT)
        .map_err(|e| format!("set state.db busy_timeout: {e}"))?;
    // Auto-vacuum must be configured before creating tables on a fresh database.
    conn.execute_batch("PRAGMA auto_vacuum = INCREMENTAL;")
        .map_err(|e| format!("set state.db auto_vacuum: {e}"))?;
    conn.query_row("PRAGMA journal_mode = WAL", [], |_| Ok(()))
        .map_err(|e| format!("set state.db journal_mode=WAL: {e}"))?;
    conn.execute_batch(
        "PRAGMA synchronous = NORMAL;
         PRAGMA cache_size = -1024;
         PRAGMA wal_autocheckpoint = 256;
         PRAGMA journal_size_limit = 8388608;",
    )
    .map_err(|e| format!("configure state.db pragmas: {e}"))
}

fn ensure_schema(conn: &Connection) -> Result<(), OpenError> {
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(|e| OpenError::Unreadable(format!("read state.db user_version: {e}")))?;
    if version > CURRENT_VERSION {
        return Err(OpenError::UnsupportedVersion(format!(
            "state.db user_version {version} is newer than supported {CURRENT_VERSION}"
        )));
    }
    conn.execute_batch(&format!(
        "CREATE TABLE IF NOT EXISTS stamp_costs (
             destination_hash BLOB PRIMARY KEY,
             updated          REAL NOT NULL,
             used             REAL,
             cost             REAL
         );
         CREATE TABLE IF NOT EXISTS delivered_transient_ids (
             transient_id BLOB PRIMARY KEY,
             received     REAL NOT NULL
         );
         CREATE TABLE IF NOT EXISTS processed_transient_ids (
             transient_id BLOB PRIMARY KEY,
             received     REAL NOT NULL
         );
         CREATE TABLE IF NOT EXISTS tickets_outbound (
             destination_hash BLOB PRIMARY KEY,
             expires          REAL NOT NULL,
             ticket           BLOB NOT NULL
         );
         CREATE TABLE IF NOT EXISTS tickets_inbound (
             ticket           BLOB PRIMARY KEY,
             destination_hash BLOB NOT NULL,
             expires          REAL NOT NULL
         );
         CREATE TABLE IF NOT EXISTS ticket_deliveries (
             destination_hash BLOB PRIMARY KEY,
             timestamp        REAL NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_delivered_received ON delivered_transient_ids (received);
         CREATE INDEX IF NOT EXISTS idx_processed_received ON processed_transient_ids (received);
         CREATE INDEX IF NOT EXISTS idx_stampcost_updated ON stamp_costs (updated);
         CREATE INDEX IF NOT EXISTS idx_tickets_in_dest ON tickets_inbound (destination_hash);
         PRAGMA user_version = {CURRENT_VERSION};"
    ))
    .map_err(|e| OpenError::Unreadable(format!("init state.db schema: {e}")))
}

/// Probe every table at open time so a corrupt database fails loudly during
/// `open()` (and is quarantined), rather than silently failing on first query.
fn probe_tables(conn: &Connection) -> Result<(), String> {
    for table in [
        "stamp_costs",
        "delivered_transient_ids",
        "processed_transient_ids",
        "tickets_outbound",
        "tickets_inbound",
        "ticket_deliveries",
    ] {
        let sql = format!("SELECT count(*) FROM {table}");
        conn.query_row(&sql, [], |_| Ok(()))
            .map_err(|e| format!("probe state.db table {table}: {e}"))?;
    }
    Ok(())
}

/// Quarantine an unreadable database and its WAL/SHM sidecars beside the
/// original path (`*.unreadable-<unix_secs>`) so a fresh DB can be created
/// without losing forensic evidence.
pub(crate) fn set_aside_unreadable(db_path: &Path, reason: &str) {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let suffix = format!(".unreadable-{ts}");
    for ext in ["", "-wal", "-shm"] {
        let mut src = db_path.as_os_str().to_os_string();
        src.push(ext);
        let src_path = PathBuf::from(&src);
        if src_path.exists() {
            let mut dst = src;
            dst.push(&suffix);
            let _ = fs::rename(&src_path, PathBuf::from(dst));
        }
    }
    log(
        format!(
            "Quarantined unreadable database {} (*{suffix}) and recreating cleanly: {reason}",
            db_path.display()
        ),
        LOG_ERROR,
        false,
        false,
    );
}

fn mark_imported(path: &Path) {
    let mut imported = path.as_os_str().to_os_string();
    imported.push(".imported");
    let _ = fs::rename(path, PathBuf::from(imported));
}

fn rmpv_to_bytes(val: &rmpv::Value) -> Option<Vec<u8>> {
    match val {
        rmpv::Value::Binary(b) => Some(b.clone()),
        rmpv::Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let b = item.as_u64()?;
                if b > 255 {
                    return None;
                }
                out.push(b as u8);
            }
            Some(out)
        }
        _ => None,
    }
}

fn rmpv_to_f64(val: &rmpv::Value) -> Option<f64> {
    val.as_f64()
        .or_else(|| val.as_i64().map(|v| v as f64))
        .or_else(|| val.as_u64().map(|v| v as f64))
}

fn decode_legacy_transient_map(bytes: &[u8]) -> Option<HashMap<Vec<u8>, f64>> {
    let mut cursor = std::io::Cursor::new(bytes);
    let val = rmpv::decode::read_value(&mut cursor).ok()?;
    let entries = val.as_map()?;
    let mut out = HashMap::with_capacity(entries.len());
    for (k, v) in entries {
        if let (Some(id), Some(ts)) = (rmpv_to_bytes(k), rmpv_to_f64(v)) {
            out.insert(id, ts);
        }
    }
    Some(out)
}

fn decode_legacy_stamp_cost_map(bytes: &[u8]) -> Option<HashMap<Vec<u8>, (f64, f64)>> {
    let mut cursor = std::io::Cursor::new(bytes);
    let val = rmpv::decode::read_value(&mut cursor).ok()?;
    let entries = val.as_map()?;
    let mut out = HashMap::with_capacity(entries.len());
    for (k, v) in entries {
        if let (Some(dest), Some(arr)) = (rmpv_to_bytes(k), v.as_array()) {
            if arr.len() >= 2 {
                if let (Some(updated), Some(cost)) = (rmpv_to_f64(&arr[0]), rmpv_to_f64(&arr[1])) {
                    out.insert(dest, (updated, cost));
                }
            }
        }
    }
    Some(out)
}

fn decode_legacy_tickets(bytes: &[u8]) -> Option<AvailableTickets> {
    if let Ok(t) = rmp_serde::from_slice::<AvailableTickets>(bytes) {
        return Some(t);
    }
    let mut cursor = std::io::Cursor::new(bytes);
    let val = rmpv::decode::read_value(&mut cursor).ok()?;
    let top = val.as_map()?;
    let mut out = AvailableTickets::default();
    for (k, v) in top {
        let Some(key_str) = k.as_str() else { continue };
        match key_str {
            "outbound" => {
                if let Some(m) = v.as_map() {
                    for (dk, dv) in m {
                        if let (Some(dest), Some(arr)) = (rmpv_to_bytes(dk), dv.as_array()) {
                            if arr.len() >= 2 {
                                if let (Some(expires), Some(ticket)) =
                                    (rmpv_to_f64(&arr[0]), rmpv_to_bytes(&arr[1]))
                                {
                                    out.outbound.insert(dest, TicketEntry { expires, ticket });
                                }
                            }
                        }
                    }
                }
            }
            "inbound" => {
                if let Some(m) = v.as_map() {
                    for (dk, dv) in m {
                        if let (Some(dest), Some(inner)) = (rmpv_to_bytes(dk), dv.as_map()) {
                            let dest_map = out.inbound.entry(dest).or_default();
                            for (tk, tv) in inner {
                                if let (Some(ticket), Some(arr)) = (rmpv_to_bytes(tk), tv.as_array())
                                {
                                    if !arr.is_empty() {
                                        if let Some(expires) = rmpv_to_f64(&arr[0]) {
                                            dest_map.insert(
                                                ticket.clone(),
                                                TicketEntry { expires, ticket },
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            "last_deliveries" => {
                if let Some(m) = v.as_map() {
                    for (dk, dv) in m {
                        if let (Some(dest), Some(ts)) = (rmpv_to_bytes(dk), rmpv_to_f64(dv)) {
                            out.last_deliveries.insert(dest, ts);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Some(out)
}
