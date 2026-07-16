//! Account CRUD operations.

use crate::MimirError;
use super::{MimirStorage, StoredAccount};

impl MimirStorage {
    pub fn get_account(&self, id: i32) -> Option<StoredAccount> {
        let conn = self.db();
        conn.query_row(
            "SELECT name, info, avatar, pubkey, client_id, updated_at FROM accounts WHERE id = ?1",
            [id],
            |row| Ok(StoredAccount {
                name: row.get(0)?,
                info: row.get(1)?,
                avatar: row.get(2)?,
                pubkey: row.get(3)?,
                client_id: row.get(4)?,
                updated_at: row.get(5)?,
            }),
        ).ok()
    }

    pub fn create_account(&self, id: i32, privkey: Vec<u8>, pubkey: Vec<u8>, client_id: i32) -> Result<StoredAccount, MimirError> {
        let conn = self.db();
        conn.execute(
            "INSERT OR REPLACE INTO accounts (id, privkey, pubkey, client_id) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![id, privkey, pubkey, client_id],
        ).map_err(|e| MimirError::Io(format!("create_account: {e}")))?;

        Ok(StoredAccount {
            name: String::new(),
            info: String::new(),
            avatar: String::new(),
            pubkey,
            client_id,
            updated_at: 0,
        })
    }

    pub fn update_account_name(&self, id: i32, name: String) -> Result<(), MimirError> {
        let now = now_ms();
        let conn = self.db();
        conn.execute(
            "UPDATE accounts SET name = ?1, updated_at = ?2 WHERE id = ?3",
            rusqlite::params![name, now, id],
        ).map_err(|e| MimirError::Io(format!("update_account_name: {e}")))?;
        Ok(())
    }

    pub fn update_account_info(&self, id: i32, info: String) -> Result<(), MimirError> {
        let now = now_ms();
        let conn = self.db();
        conn.execute(
            "UPDATE accounts SET info = ?1, updated_at = ?2 WHERE id = ?3",
            rusqlite::params![info, now, id],
        ).map_err(|e| MimirError::Io(format!("update_account_info: {e}")))?;
        Ok(())
    }

    pub fn update_account_avatar(&self, id: i32, avatar_bytes: Vec<u8>) -> Result<String, MimirError> {
        let path = self.save_avatar("avatars", &format!("account_{id}.avatar"), &avatar_bytes)?;
        let now = now_ms();
        let conn = self.db();
        conn.execute(
            "UPDATE accounts SET avatar = ?1, updated_at = ?2 WHERE id = ?3",
            rusqlite::params![path, now, id],
        ).map_err(|e| MimirError::Io(format!("update_account_avatar: {e}")))?;
        Ok(path)
    }

    pub fn get_account_updated_at(&self, id: i32) -> i64 {
        let conn = self.db();
        conn.query_row("SELECT updated_at FROM accounts WHERE id = ?1", [id], |row| row.get(0))
            .unwrap_or(0)
    }

    pub fn get_account_privkey(&self, id: i32) -> Option<Vec<u8>> {
        let conn = self.db();
        conn.query_row("SELECT privkey FROM accounts WHERE id = ?1", [id], |row| row.get(0)).ok()
    }

    /// Set the device's `client_id` (used to distinguish our own clients
    /// /siblings on the trackers and during sync).
    pub fn set_client_id(&self, id: i32, client_id: i32) -> Result<(), MimirError> {
        let conn = self.db();
        conn.execute(
            "UPDATE accounts SET client_id = ?1 WHERE id = ?2",
            rusqlite::params![client_id, id],
        ).map_err(|e| MimirError::Io(format!("set_client_id: {e}")))?;
        Ok(())
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}