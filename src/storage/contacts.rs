//! Contact and peer address CRUD operations.

use crate::MimirError;
use super::{MimirStorage, StoredContact, PeerAddress};

/// Cleanup payload returned by `remove_contact`. The DB rows are already
/// gone by the time the caller sees this; the on-disk attachment file
/// references are surfaced so the FFI wrapper can unlink them from the
/// attachments dir (which lives outside data_dir and the storage layer
/// doesn't know its location).
pub struct RemovedContact {
    pub avatar: Option<String>,
    pub attachments: Vec<String>,
}

/// Try to extract `name` (storage filename) from a JSON attachment blob.
/// Same shape as the helpers in messages.rs / group_msg.rs / groups.rs;
/// duplicated to keep this module standalone.
fn extract_attachment_name(data: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(data).ok()?;
    let json: serde_json::Value = serde_json::from_str(s).ok()?;
    json["name"].as_str().map(|s| s.to_string())
}

impl MimirStorage {
    pub fn add_contact(&self, pubkey: Vec<u8>, name: String) -> Result<i64, MimirError> {
        let conn = self.db();
        // Try to find existing contact first.
        if let Ok(id) = conn.query_row(
            "SELECT id FROM contacts WHERE pubkey = ?1", [&pubkey], |row| row.get::<_, i64>(0)
        ) {
            return Ok(id);
        }
        conn.execute(
            "INSERT INTO contacts (pubkey, name) VALUES (?1, ?2)",
            rusqlite::params![pubkey, name],
        ).map_err(|e| MimirError::Io(format!("add_contact: {e}")))?;
        Ok(conn.last_insert_rowid())
    }

    pub fn get_contact(&self, id: i64) -> Option<StoredContact> {
        let conn = self.db();
        conn.query_row(
            "SELECT id, pubkey, name, info, avatar, updated_at, renamed, last_seen, muted
             FROM contacts WHERE id = ?1",
            [id],
            |row| read_contact(row),
        ).ok()
    }

    pub fn get_contact_by_pubkey(&self, pubkey: Vec<u8>) -> Option<StoredContact> {
        let conn = self.db();
        conn.query_row(
            "SELECT id, pubkey, name, info, avatar, updated_at, renamed, last_seen, muted
             FROM contacts WHERE pubkey = ?1",
            [&pubkey],
            |row| read_contact(row),
        ).ok()
    }

    pub fn get_contact_id(&self, pubkey: Vec<u8>) -> i64 {
        let conn = self.db();
        conn.query_row(
            "SELECT id FROM contacts WHERE pubkey = ?1", [&pubkey], |row| row.get(0)
        ).unwrap_or(0)
    }

    pub fn get_contacts(&self) -> Vec<StoredContact> {
        let conn = self.db();
        let mut stmt = match conn.prepare(
            "SELECT id, pubkey, name, info, avatar, updated_at, renamed, last_seen, muted
             FROM contacts ORDER BY name"
        ) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        stmt.query_map([], |row| read_contact(row))
            .map(|rows| rows.filter_map(|r| r.ok()).collect())
            .unwrap_or_default()
    }

    pub fn rename_contact(&self, id: i64, name: String, is_local_rename: bool) -> Result<(), MimirError> {
        let conn = self.db();
        conn.execute(
            "UPDATE contacts SET name = ?1, renamed = ?2 WHERE id = ?3",
            rusqlite::params![name, is_local_rename as i32, id],
        ).map_err(|e| MimirError::Io(format!("rename_contact: {e}")))?;
        Ok(())
    }

    pub fn update_contact_info(&self, id: i64, info: String) -> Result<(), MimirError> {
        let conn = self.db();
        conn.execute(
            "UPDATE contacts SET info = ?1 WHERE id = ?2",
            rusqlite::params![info, id],
        ).map_err(|e| MimirError::Io(format!("update_contact_info: {e}")))?;
        Ok(())
    }

    pub fn update_contact_avatar(&self, id: i64, avatar_bytes: Vec<u8>) -> Result<Option<String>, MimirError> {
        if avatar_bytes.is_empty() {
            let conn = self.db();
            conn.execute("UPDATE contacts SET avatar = '' WHERE id = ?1", [id])
                .map_err(|e| MimirError::Io(format!("clear avatar: {e}")))?;
            return Ok(None);
        }
        // Need pubkey for filename.
        let pubkey: Vec<u8> = {
            let conn = self.db();
            conn.query_row("SELECT pubkey FROM contacts WHERE id = ?1", [id], |row| row.get(0))
                .map_err(|e| MimirError::Io(format!("contact not found: {e}")))?
        };
        let filename = format!("{}.avatar", hex::encode(&pubkey));
        let path = self.save_avatar("avatars", &filename, &avatar_bytes)?;
        let conn = self.db();
        conn.execute(
            "UPDATE contacts SET avatar = ?1 WHERE id = ?2",
            rusqlite::params![path, id],
        ).map_err(|e| MimirError::Io(format!("update avatar path: {e}")))?;
        Ok(Some(path))
    }

    pub fn get_contact_update_time(&self, pubkey: Vec<u8>) -> i64 {
        let conn = self.db();
        conn.query_row(
            "SELECT updated_at FROM contacts WHERE pubkey = ?1", [&pubkey], |row| row.get(0)
        ).unwrap_or(0)
    }

    /// Delete a contact and every row that references them.
    ///
    /// Returns:
    ///   - the relative avatar path that used to back this contact (if any),
    ///     so the caller can `rm` it from disk;
    ///   - the attachment storage names referenced by this contact's
    ///     image / file message rows (msg_type 1 or 3), so the caller can
    ///     unlink those from `attachments_dir`.
    ///
    /// Wraps every SQL delete in a single transaction so a partial failure
    /// can't leave orphan messages / IPs pointing at a missing contact id.
    pub fn remove_contact(&self, id: i64) -> Result<RemovedContact, MimirError> {
        let conn = self.db();

        // Harvest the avatar path and pubkey BEFORE any DELETEs so the row is
        // still there to read.
        let avatar: Option<String> = conn.query_row(
            "SELECT avatar FROM contacts WHERE id = ?1",
            [id],
            |row| row.get::<_, String>(0),
        ).ok().filter(|s| !s.is_empty());
        let pubkey: Option<Vec<u8>> = conn.query_row(
            "SELECT pubkey FROM contacts WHERE id = ?1",
            [id],
            |row| row.get::<_, Vec<u8>>(0),
        ).ok();

        // Collect attachment storage names from message data blobs.
        let mut attachments: Vec<String> = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT data FROM messages
             WHERE contact_id = ?1 AND (msg_type = 1 OR msg_type = 3)"
        ) {
            let iter = stmt.query_map([id], |row| row.get::<_, Option<Vec<u8>>>(0));
            if let Ok(rows) = iter {
                for row in rows.flatten() {
                    if let Some(name) = row.as_deref().and_then(extract_attachment_name) {
                        attachments.push(name);
                    }
                }
            }
        }

        conn.execute_batch("BEGIN TRANSACTION")
            .map_err(|e| MimirError::Io(format!("begin remove_contact txn: {e}")))?;
        let txn_result: Result<(), MimirError> = (|| {
            conn.execute("DELETE FROM peer_addresses WHERE contact_id = ?1", [id])
                .map_err(|e| MimirError::Io(format!("delete peer_addresses: {e}")))?;
            conn.execute("DELETE FROM messages WHERE contact_id = ?1", [id])
                .map_err(|e| MimirError::Io(format!("delete messages: {e}")))?;
            conn.execute("DELETE FROM contacts WHERE id = ?1", [id])
                .map_err(|e| MimirError::Io(format!("delete contact: {e}")))?;
            // Drop any request we still had queued for them, so re-adding the
            // contact later doesn't inherit a stale pending/declined state.
            if let Some(ref pk) = pubkey {
                conn.execute("DELETE FROM outgoing_contact_requests WHERE pubkey = ?1", [pk])
                    .map_err(|e| MimirError::Io(format!("delete outgoing request: {e}")))?;
            }
            Ok(())
        })();
        match txn_result {
            Ok(()) => conn.execute_batch("COMMIT")
                .map_err(|e| MimirError::Io(format!("commit remove_contact txn: {e}")))?,
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                return Err(e);
            }
        }
        drop(conn);

        // Best-effort: unlink the avatar file. Caller still gets the path
        // back in case they want to log/audit.
        if let Some(ref path) = avatar {
            let resolved = self.resolve_avatar_path(path);
            if resolved.exists() {
                let _ = std::fs::remove_file(&resolved);
            }
        }

        Ok(RemovedContact { avatar, attachments })
    }

    pub fn set_contact_muted(&self, id: i64, muted: bool) -> Result<(), MimirError> {
        let conn = self.db();
        conn.execute(
            "UPDATE contacts SET muted = ?1 WHERE id = ?2",
            rusqlite::params![muted as i32, id],
        ).map_err(|e| MimirError::Io(format!("set_contact_muted: {e}")))?;
        Ok(())
    }

    pub fn is_contact_muted(&self, id: i64) -> bool {
        let conn = self.db();
        conn.query_row("SELECT muted FROM contacts WHERE id = ?1", [id], |row| row.get::<_, i32>(0))
            .map(|v| v != 0)
            .unwrap_or(false)
    }

    /// Permission flag for a peer. Negative = blocked (no traffic at all),
    /// 0 = stranger (only contact requests), positive = accepted contact.
    pub fn get_contact_flags(&self, pubkey: Vec<u8>) -> i32 {
        let conn = self.db();
        // Blocked takes precedence over everything else.
        let blocked: bool = conn.query_row(
            "SELECT 1 FROM blocked_contacts WHERE pubkey = ?1",
            [&pubkey], |_| Ok(()),
        ).is_ok();
        if blocked {
            return -1;
        }
        match conn.query_row("SELECT id FROM contacts WHERE pubkey = ?1", [&pubkey], |row| row.get::<_, i64>(0)) {
            Ok(_) => 1,
            Err(_) => 0,
        }
    }

    pub fn block_contact(&self, pubkey: Vec<u8>) -> Result<(), MimirError> {
        let conn = self.db();
        conn.execute(
            "INSERT OR IGNORE INTO blocked_contacts (pubkey) VALUES (?1)",
            [&pubkey],
        ).map_err(|e| MimirError::Io(format!("block_contact: {e}")))?;
        Ok(())
    }

    pub fn unblock_contact(&self, pubkey: Vec<u8>) -> Result<(), MimirError> {
        let conn = self.db();
        conn.execute(
            "DELETE FROM blocked_contacts WHERE pubkey = ?1",
            [&pubkey],
        ).map_err(|e| MimirError::Io(format!("unblock_contact: {e}")))?;
        Ok(())
    }

    pub fn is_contact_blocked(&self, pubkey: Vec<u8>) -> bool {
        let conn = self.db();
        conn.query_row(
            "SELECT 1 FROM blocked_contacts WHERE pubkey = ?1",
            [&pubkey], |_| Ok(()),
        ).is_ok()
    }

    pub fn get_blocked_contacts(&self) -> Vec<Vec<u8>> {
        let conn = self.db();
        let mut stmt = match conn.prepare("SELECT pubkey FROM blocked_contacts ORDER BY rowid") {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        stmt.query_map([], |row| row.get::<_, Vec<u8>>(0))
            .map(|rows| rows.filter_map(|r| r.ok()).collect())
            .unwrap_or_default()
    }

    // ── Peer addresses ───────────────────────────────────────────────────────

    pub fn save_peer_address(
        &self, pubkey: Vec<u8>, address: String, port: i32,
        client_id: i32, priority: i32, expiration: i64,
    ) -> Result<(), MimirError> {
        let contact_id = self.get_contact_id(pubkey);
        if contact_id == 0 { return Ok(()); }
        let conn = self.db();
        conn.execute(
            "INSERT OR REPLACE INTO peer_addresses (contact_id, client_id, address, port, priority, expiration)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![contact_id, client_id, address, port, priority, expiration],
        ).map_err(|e| MimirError::Io(format!("save_peer_address: {e}")))?;
        Ok(())
    }

    pub fn get_peer_addresses(&self, pubkey: Vec<u8>) -> Vec<PeerAddress> {
        let contact_id = self.get_contact_id(pubkey);
        if contact_id == 0 { return vec![]; }
        let conn = self.db();
        let mut stmt = match conn.prepare(
            "SELECT address, client_id, priority, expiration FROM peer_addresses WHERE contact_id = ?1"
        ) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        stmt.query_map([contact_id], |row| Ok(PeerAddress {
            address: row.get(0)?,
            client_id: row.get(1)?,
            priority: row.get(2)?,
            expiration: row.get(3)?,
        })).map(|rows| rows.filter_map(|r| r.ok()).collect()).unwrap_or_default()
    }

    pub fn remove_expired_addresses(&self) -> i32 {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let conn = self.db();
        conn.execute("DELETE FROM peer_addresses WHERE expiration > 0 AND expiration < ?1", [now])
            .unwrap_or(0) as i32
    }
}

fn read_contact(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredContact> {
    Ok(StoredContact {
        id: row.get(0)?,
        pubkey: row.get(1)?,
        name: row.get(2)?,
        info: row.get(3)?,
        avatar: row.get(4)?,
        updated_at: row.get(5)?,
        renamed: row.get::<_, i32>(6)? != 0,
        last_seen: row.get(7)?,
        muted: row.get::<_, i32>(8)? != 0,
    })
}
