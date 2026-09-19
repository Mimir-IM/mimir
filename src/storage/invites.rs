//! Group invite and contact request CRUD.

use crate::MimirError;
use super::{MimirStorage, StoredInvite, StoredContactRequest};

impl MimirStorage {
    // ── Group invites ────────────────────────────────────────────────────────

    pub fn save_group_invite(
        &self, chat_id: i64, invite_id: i64, from_pubkey: Vec<u8>,
        timestamp: i64, name: String, description: String,
        avatar_bytes: Option<Vec<u8>>, encrypted_data: Vec<u8>,
        mediator_pubkey: Vec<u8>, flags: i32,
    ) -> Result<i64, MimirError> {
        let avatar_path = match avatar_bytes {
            Some(data) if !data.is_empty() => {
                self.save_avatar("invite_avatars", &format!("{chat_id}.avatar"), &data)?
            }
            _ => String::new(),
        };
        let conn = self.db();
        conn.execute(
            "INSERT INTO group_invites (id, chat_id, from_pubkey, timestamp, chat_name, chat_description, chat_avatar, encrypted_data, mediator_pubkey, flags)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            rusqlite::params![invite_id, chat_id, from_pubkey, timestamp, name, description, avatar_path, encrypted_data, mediator_pubkey, flags],
        ).map_err(|e| MimirError::Io(format!("save_group_invite: {e}")))?;
        Ok(conn.last_insert_rowid())
    }

    pub fn get_pending_invites(&self) -> Vec<StoredInvite> {
        let conn = self.db();
        let mut stmt = match conn.prepare(
            "SELECT id, chat_id, from_pubkey, timestamp, chat_name, chat_description, chat_avatar, encrypted_data, status, mediator_pubkey, flags
             FROM group_invites WHERE status = 0 ORDER BY timestamp DESC"
        ) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        stmt.query_map([], |row| Ok(StoredInvite {
            id: row.get(0)?,
            chat_id: row.get(1)?,
            from_pubkey: row.get(2)?,
            timestamp: row.get(3)?,
            chat_name: row.get(4)?,
            chat_description: row.get(5)?,
            chat_avatar: row.get(6)?,
            encrypted_data: row.get(7)?,
            status: row.get(8)?,
            mediator_pubkey: row.get(9)?,
            flags: row.get(10)?,
        })).map(|rows| rows.filter_map(|r| r.ok()).collect()).unwrap_or_default()
    }

    pub fn update_invite_status(&self, invite_id: i64, status: i32) -> Result<(), MimirError> {
        let conn = self.db();
        conn.execute(
            "UPDATE group_invites SET status = ?1 WHERE id = ?2",
            rusqlite::params![status, invite_id],
        ).map_err(|e| MimirError::Io(format!("update_invite_status: {e}")))?;
        Ok(())
    }

    pub fn delete_invite(&self, invite_id: i64) -> Result<(), MimirError> {
        let conn = self.db();
        // Get avatar path to clean up file.
        if let Ok(path) = conn.query_row(
            "SELECT chat_avatar FROM group_invites WHERE id = ?1", [invite_id],
            |row| row.get::<_, String>(0),
        ) {
            if !path.is_empty() {
                let _ = std::fs::remove_file(&path);
            }
        }
        conn.execute("DELETE FROM group_invites WHERE id = ?1", [invite_id])
            .map_err(|e| MimirError::Io(format!("delete_invite: {e}")))?;
        Ok(())
    }

    // ── Contact requests ─────────────────────────────────────────────────────

    /// Insert or update a pending contact request from `pubkey`.
    ///
    /// Dedupes by pubkey: if a request from the same peer is already
    /// pending, this OVERWRITES the existing row with the new payload
    /// rather than piling up duplicates. The auto-retry behaviour on the
    /// network side means the same request can arrive several times — the
    /// UI should show one entry, with the most recent message/profile.
    ///
    /// Returns the row id (existing or new).
    pub fn add_contact_request(
        &self, pubkey: Vec<u8>, message: String, nickname: String,
        info: String, avatar_bytes: Option<Vec<u8>>,
    ) -> Result<i64, MimirError> {
        let new_avatar_path = match avatar_bytes {
            Some(data) if !data.is_empty() => {
                let filename = format!("{}.avatar", hex::encode(&pubkey));
                Some(self.save_avatar("request_avatars", &filename, &data)?)
            }
            _ => None,
        };
        let now = now_ms();
        let conn = self.db();

        // Look up existing row by pubkey.
        let existing: Option<(i64, String)> = conn.query_row(
            "SELECT id, avatar FROM contact_requests WHERE pubkey = ?1",
            [&pubkey],
            |row| Ok((row.get(0)?, row.get(1)?)),
        ).ok();

        if let Some((id, old_avatar_path)) = existing {
            // Decide which avatar path the row should end up with:
            //   - new bytes provided → save_avatar already wrote them,
            //     keep the new path. Old file (if different) gets unlinked.
            //   - no new bytes → keep whatever the old row had.
            let final_avatar = new_avatar_path.unwrap_or(old_avatar_path.clone());
            if final_avatar != old_avatar_path && !old_avatar_path.is_empty() {
                let resolved = self.resolve_avatar_path(&old_avatar_path);
                if resolved.exists() {
                    let _ = std::fs::remove_file(&resolved);
                }
            }
            conn.execute(
                "UPDATE contact_requests
                 SET message = ?1, nickname = ?2, info = ?3, avatar = ?4, time = ?5
                 WHERE id = ?6",
                rusqlite::params![message, nickname, info, final_avatar, now, id],
            ).map_err(|e| MimirError::Io(format!("update_contact_request: {e}")))?;
            Ok(id)
        } else {
            conn.execute(
                "INSERT INTO contact_requests (pubkey, message, nickname, info, avatar, time)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                rusqlite::params![pubkey, message, nickname, info, new_avatar_path.unwrap_or_default(), now],
            ).map_err(|e| MimirError::Io(format!("add_contact_request: {e}")))?;
            Ok(conn.last_insert_rowid())
        }
    }

    pub fn get_contact_requests(&self) -> Vec<StoredContactRequest> {
        let conn = self.db();
        let mut stmt = match conn.prepare(
            "SELECT id, pubkey, message, nickname, info, avatar, time
             FROM contact_requests ORDER BY time DESC"
        ) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        stmt.query_map([], |row| Ok(StoredContactRequest {
            id: row.get(0)?,
            pubkey: row.get(1)?,
            message: row.get(2)?,
            nickname: row.get(3)?,
            info: row.get(4)?,
            avatar: row.get(5)?,
            time: row.get(6)?,
        })).map(|rows| rows.filter_map(|r| r.ok()).collect()).unwrap_or_default()
    }

    pub fn accept_contact_request(&self, request_id: i64) -> Result<i64, MimirError> {
        let conn = self.db();
        let (pubkey, nickname, avatar_path): (Vec<u8>, String, String) = conn.query_row(
            "SELECT pubkey, nickname, avatar FROM contact_requests WHERE id = ?1",
            [request_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        ).map_err(|e| MimirError::Io(format!("request not found: {e}")))?;

        // Create contact.
        let name = if nickname.is_empty() { hex::encode(&pubkey[..4]) } else { nickname };
        drop(conn); // Release lock before calling add_contact.
        let contact_id = self.add_contact(pubkey.clone(), name)?;

        // Move avatar from request_avatars to avatars.
        if !avatar_path.is_empty() {
            let filename = format!("{}.avatar", hex::encode(&pubkey));
            let dest_dir = self.ensure_subdir("avatars")?;
            let dest = dest_dir.join(&filename);
            let _ = std::fs::rename(&avatar_path, &dest);
            let conn = self.db();
            conn.execute(
                "UPDATE contacts SET avatar = ?1 WHERE id = ?2",
                rusqlite::params![dest.to_string_lossy().to_string(), contact_id],
            ).ok();
        }

        // Delete the request.
        let conn = self.db();
        conn.execute("DELETE FROM contact_requests WHERE id = ?1", [request_id]).ok();
        Ok(contact_id)
    }

    pub fn delete_contact_request(&self, request_id: i64) -> Result<(), MimirError> {
        let conn = self.db();
        // Clean up avatar file.
        if let Ok(path) = conn.query_row(
            "SELECT avatar FROM contact_requests WHERE id = ?1", [request_id],
            |row| row.get::<_, String>(0),
        ) {
            if !path.is_empty() {
                let _ = std::fs::remove_file(&path);
            }
        }
        conn.execute("DELETE FROM contact_requests WHERE id = ?1", [request_id])
            .map_err(|e| MimirError::Io(format!("delete_contact_request: {e}")))?;
        Ok(())
    }

    // ── Outgoing contact requests ────────────────────────────────────────────
    //
    // A request we sent that hasn't been accepted yet. Queued on send so it
    // survives the peer being offline (the connection flushes it on connect),
    // and so the UI can show the contact as "waiting" / "declined" instead of
    // pretending it is an established contact.

    /// Queue (or re-queue) an outgoing request to `pubkey`, resetting it to
    /// pending. Re-sending after a decline clears the declined state.
    pub fn add_outgoing_request(&self, pubkey: Vec<u8>, message: String) -> Result<(), MimirError> {
        let conn = self.db();
        conn.execute(
            "INSERT INTO outgoing_contact_requests (pubkey, message, time, status)
             VALUES (?1, ?2, ?3, 0)
             ON CONFLICT(pubkey) DO UPDATE SET message = ?2, time = ?3, status = 0",
            rusqlite::params![pubkey, message, now_ms()],
        ).map_err(|e| MimirError::Io(format!("add_outgoing_request: {e}")))?;
        Ok(())
    }

    /// 0 = none (normal contact), 1 = pending, 2 = declined.
    pub fn get_outgoing_request_status(&self, pubkey: Vec<u8>) -> i32 {
        let conn = self.db();
        match conn.query_row(
            "SELECT status FROM outgoing_contact_requests WHERE pubkey = ?1",
            [&pubkey], |row| row.get::<_, i32>(0),
        ) {
            Ok(0) => 1,
            Ok(_) => 2,
            Err(_) => 0,
        }
    }

    /// The queued message, but only while still pending — a declined request
    /// must not be re-sent automatically on every reconnect.
    pub fn get_pending_outgoing_request(&self, pubkey: Vec<u8>) -> Option<String> {
        let conn = self.db();
        conn.query_row(
            "SELECT message FROM outgoing_contact_requests WHERE pubkey = ?1 AND status = 0",
            [&pubkey], |row| row.get::<_, String>(0),
        ).ok()
    }

    pub fn set_outgoing_request_declined(&self, pubkey: Vec<u8>) -> Result<(), MimirError> {
        let conn = self.db();
        conn.execute(
            "UPDATE outgoing_contact_requests SET status = 1 WHERE pubkey = ?1",
            [&pubkey],
        ).map_err(|e| MimirError::Io(format!("set_outgoing_request_declined: {e}")))?;
        Ok(())
    }

    pub fn clear_outgoing_request(&self, pubkey: Vec<u8>) -> Result<(), MimirError> {
        let conn = self.db();
        conn.execute("DELETE FROM outgoing_contact_requests WHERE pubkey = ?1", [&pubkey])
            .map_err(|e| MimirError::Io(format!("clear_outgoing_request: {e}")))?;
        Ok(())
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}
