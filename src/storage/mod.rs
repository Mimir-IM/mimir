//! Persistent storage for Mimir (SQLite via rusqlite).
//!
//! `MimirStorage` is a UniFFI object that owns the database connection and
//! provides all CRUD operations for accounts, contacts, messages, groups, etc.

pub mod schema;
pub mod types;
pub mod account;
pub mod contacts;
pub mod messages;
pub mod groups;
pub mod group_msg;
pub mod members;
pub mod invites;
pub mod mediators;
pub mod drafts;
pub mod reactions;
pub mod files;
pub mod migrate;
#[cfg(test)]
mod tests;

use std::path::PathBuf;
use std::sync::Mutex;
use rusqlite::Connection;
use crate::MimirError;

pub use types::*;

/// Persistent storage backed by SQLite.
///
/// Thread-safe: all access goes through a Mutex<Connection>.
/// The `data_dir` is used for the database file and avatar storage.
pub struct MimirStorage {
    conn: Mutex<Connection>,
    data_dir: PathBuf,
}

impl MimirStorage {
    /// Open or create the database at `<data_dir>/mimir.db`.
    pub fn new(data_dir: String) -> Result<Self, MimirError> {
        let dir = PathBuf::from(&data_dir);
        std::fs::create_dir_all(&dir)
            .map_err(|e| MimirError::Io(format!("failed to create data dir: {e}")))?;

        let db_path = dir.join("mimir.db");
        let conn = Connection::open(&db_path)
            .map_err(|e| MimirError::Io(format!("failed to open database: {e}")))?;

        // Enable WAL mode for better concurrent read performance.
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|e| MimirError::Io(format!("WAL mode failed: {e}")))?;

        // Safe to run unconditionally: every statement is CREATE ... IF NOT EXISTS,
        // so existing databases pick up newly-introduced tables (e.g. blocked_contacts).
        schema::create_schema(&conn)?;

        let storage = Self {
            conn: Mutex::new(conn),
            data_dir: dir,
        };

        // Filesystem-side fix-ups that need both a DB connection AND
        // data_dir. Each one is idempotent (probes its own input) so
        // re-running is safe.
        storage.fix_group_avatars_layout()?;

        Ok(storage)
    }

    /// Checkpoint the WAL so every committed write lives in `mimir.db` on disk.
    /// Uses `TRUNCATE` mode — blocks until readers finish, moves all WAL pages
    /// into the main database, then shrinks the `-wal` file back to zero bytes.
    /// Call this before copying the DB file (backup) so the copy is complete.
    pub fn checkpoint(&self) -> Result<(), MimirError> {
        let conn = self.db();
        // wal_checkpoint returns a (busy, log_pages, checkpointed_pages) row,
        // so use query_row and discard the result.
        conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .map_err(|e| MimirError::Io(format!("wal_checkpoint: {e}")))?;
        Ok(())
    }

    /// Create an atomic snapshot of the database at `dest_path`. Uses SQLite's
    /// `VACUUM INTO`, which walks every page under a read lock and writes a
    /// brand-new, consistent `.db` file — safe to call while the app is still
    /// running and accepting writes. The destination **must not exist** (SQLite
    /// refuses to overwrite); callers should delete it first.
    ///
    /// The resulting file has no WAL sidecar (fresh file, no WAL pages yet)
    /// and is the ideal input for a backup archive.
    pub fn backup_to(&self, dest_path: String) -> Result<(), MimirError> {
        let conn = self.db();
        conn.execute("VACUUM INTO ?1", [&dest_path])
            .map_err(|e| MimirError::Io(format!("vacuum into: {e}")))?;
        Ok(())
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    fn db(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap()
    }

    /// Ensure a subdirectory exists under data_dir and return its path.
    fn ensure_subdir(&self, sub: &str) -> Result<PathBuf, MimirError> {
        let p = self.data_dir.join(sub);
        std::fs::create_dir_all(&p)
            .map_err(|e| MimirError::Io(format!("failed to create {sub}: {e}")))?;
        Ok(p)
    }

    /// Save avatar bytes to disk. Returns the path **relative to `data_dir`**
    /// (e.g. `"avatars/account_1.avatar"`), using forward slashes regardless
    /// of the host OS. Storing only the subpath keeps DB rows portable across
    /// data-dir moves (backup/restore, device swap, bot relocation).
    fn save_avatar(&self, sub_dir: &str, filename: &str, data: &[u8]) -> Result<String, MimirError> {
        let dir = self.ensure_subdir(sub_dir)?;
        let path = dir.join(filename);
        std::fs::write(&path, data)
            .map_err(|e| MimirError::Io(format!("failed to write avatar: {e}")))?;
        Ok(format!("{sub_dir}/{filename}"))
    }

    /// Resolve an avatar value from a DB row to an absolute filesystem path.
    /// Handles both the new-style relative subpath returned by `save_avatar`
    /// and legacy absolute paths stored before the relative-path migration.
    pub(crate) fn resolve_avatar_path(&self, stored: &str) -> PathBuf {
        if stored.is_empty() {
            return PathBuf::new();
        }
        let p = PathBuf::from(stored);
        if p.is_absolute() {
            return p;
        }
        self.data_dir.join(stored)
    }
}
