//! 1-to-1 message CRUD and GUID generation.

use crate::MimirError;
use super::{MimirStorage, StoredMessage};

/// Mimir message-type constants. Mirrors the Kotlin / Android values.
const MSG_TYPE_CALL: i32 = 2;

/// Sentinel contact_id for "Saved Messages" notes. Mirror of the constant in
/// `app/send.rs` (and the Kotlin `ChatListItem.SAVED_MESSAGES_CONTACT_ID`).
const SAVED_MESSAGES_CONTACT_ID: i64 = -100;

/// Compute the initial `read` flag for a freshly-stored message:
///   - outgoing rows are immediately `read` (no badge against ourselves);
///   - incoming **call** rows are auto-`read` so missed-call entries don't
///     pile up in the unread count even for users who never open the chat;
///   - everything else stays unread until the user opens the chat or
///     `mark_all_read` runs.
fn initial_read_flag(incoming: bool, msg_type: i32) -> i32 {
    if !incoming { return 1; }
    if msg_type == MSG_TYPE_CALL { return 1; }
    0
}

impl MimirStorage {
    /// Generate a message GUID using a simple hash of time + data.
    /// Matches Kotlin's XXHash64 approach conceptually — uses FNV-like mixing.
    pub fn generate_guid(&self, time: i64, data: Vec<u8>) -> i64 {
        // Combine time and data into a deterministic hash.
        let mut h: u64 = 0xcbf29ce484222325; // FNV offset basis
        for &b in &time.to_be_bytes() {
            h ^= b as u64;
            h = h.wrapping_mul(0x100000001b3); // FNV prime
        }
        for &b in &data {
            h ^= b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        h as i64
    }

    pub fn add_message(
        &self, contact_pubkey: Vec<u8>, guid: i64, reply_to: i64,
        incoming: bool, delivered: bool, send_time: i64, edit_time: i64,
        msg_type: i32, data: Vec<u8>,
    ) -> Result<i64, MimirError> {
        let contact_id = self.add_contact(contact_pubkey, String::new())?;
        let read = initial_read_flag(incoming, msg_type);
        let conn = self.db();
        conn.execute(
            "INSERT INTO messages (contact_id, guid, reply_to, incoming, delivered, read, send_time, edit_time, msg_type, data)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            rusqlite::params![contact_id, guid, reply_to, incoming as i32, delivered as i32, read, send_time, edit_time, msg_type, data],
        ).map_err(|e| MimirError::Io(format!("add_message: {e}")))?;
        Ok(conn.last_insert_rowid())
    }

    /// Store a message directly under the given `contact_id` without creating
    /// (or touching) a `contacts` row. Intended for the Saved Messages
    /// sentinel contact_id (-100): self-sends must not materialize a real
    /// contact row, otherwise the UI shows a spurious "Unknown" chat instead
    /// of routing the message into Saved Messages.
    pub fn add_local_message(
        &self, contact_id: i64, guid: i64, reply_to: i64,
        incoming: bool, delivered: bool, send_time: i64, edit_time: i64,
        msg_type: i32, data: Vec<u8>,
    ) -> Result<i64, MimirError> {
        let read = initial_read_flag(incoming, msg_type);
        let conn = self.db();
        conn.execute(
            "INSERT INTO messages (contact_id, guid, reply_to, incoming, delivered, read, send_time, edit_time, msg_type, data)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            rusqlite::params![contact_id, guid, reply_to, incoming as i32, delivered as i32, read, send_time, edit_time, msg_type, data],
        ).map_err(|e| MimirError::Io(format!("add_local_message: {e}")))?;
        Ok(conn.last_insert_rowid())
    }

    pub fn get_message(&self, id: i64) -> Option<StoredMessage> {
        let conn = self.db();
        conn.query_row(
            "SELECT id, contact_id, guid, reply_to, incoming, delivered, read, send_time, edit_time, msg_type, data
             FROM messages WHERE id = ?1",
            [id], |row| read_message(row),
        ).ok()
    }

    pub fn get_message_by_guid(&self, guid: i64) -> Option<StoredMessage> {
        let conn = self.db();
        conn.query_row(
            "SELECT id, contact_id, guid, reply_to, incoming, delivered, read, send_time, edit_time, msg_type, data
             FROM messages WHERE guid = ?1",
            [guid], |row| read_message(row),
        ).ok()
    }

    /// True if a message with `guid` already exists for `contact_id`.
    /// Used by sibling sync to dedup before inserting a replicated message.
    pub fn message_exists(&self, contact_id: i64, guid: i64) -> bool {
        let conn = self.db();
        conn.query_row(
            "SELECT 1 FROM messages WHERE contact_id = ?1 AND guid = ?2 LIMIT 1",
            rusqlite::params![contact_id, guid],
            |_| Ok(()),
        ).is_ok()
    }

    /// Insert a message replicated from one of our own clients (sibling sync).
    /// Unlike `add_message`, the `read` flag is taken verbatim from the source
    /// rather than derived. Dedups by `(contact_id, guid)`: returns the new row
    /// id, or `None` if the message already existed.
    pub fn add_synced_message(
        &self, contact_pubkey: Vec<u8>, guid: i64, reply_to: i64,
        incoming: bool, delivered: bool, read: bool,
        send_time: i64, edit_time: i64, msg_type: i32, data: Vec<u8>,
    ) -> Result<Option<i64>, MimirError> {
        let contact_id = self.add_contact(contact_pubkey, String::new())?;
        if self.message_exists(contact_id, guid) {
            return Ok(None);
        }
        let conn = self.db();
        conn.execute(
            "INSERT INTO messages (contact_id, guid, reply_to, incoming, delivered, read, send_time, edit_time, msg_type, data)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            rusqlite::params![contact_id, guid, reply_to, incoming as i32, delivered as i32, read as i32, send_time, edit_time, msg_type, data],
        ).map_err(|e| MimirError::Io(format!("add_synced_message: {e}")))?;
        Ok(Some(conn.last_insert_rowid()))
    }

    // ── Saved-Messages note sync helpers ────────────────────────────────────

    /// Insert (or, for a strictly-newer edit, update in place) a Saved-Messages
    /// note replicated from one of our own clients. Dedups by `(contact_id,
    /// guid)`. Returns the row id when a row was inserted or updated, or `None`
    /// when we already hold an equal-or-newer copy. Flags are taken verbatim
    /// from the source (notes are always outgoing + delivered).
    pub fn add_synced_local_message(
        &self, contact_id: i64, guid: i64, reply_to: i64,
        incoming: bool, delivered: bool, read: bool,
        send_time: i64, edit_time: i64, msg_type: i32, data: Vec<u8>,
    ) -> Result<Option<i64>, MimirError> {
        let conn = self.db();
        let existing: Option<(i64, i64)> = conn.query_row(
            "SELECT id, edit_time FROM messages WHERE contact_id = ?1 AND guid = ?2",
            rusqlite::params![contact_id, guid],
            |row| Ok((row.get(0)?, row.get(1)?)),
        ).ok();
        if let Some((id, local_edit)) = existing {
            // Already have it — only overwrite on a strictly-newer edit (LWW).
            if edit_time > local_edit {
                conn.execute(
                    "UPDATE messages SET reply_to = ?1, edit_time = ?2, msg_type = ?3, data = ?4 WHERE id = ?5",
                    rusqlite::params![reply_to, edit_time, msg_type, data, id],
                ).map_err(|e| MimirError::Io(format!("add_synced_local_message update: {e}")))?;
                return Ok(Some(id));
            }
            return Ok(None);
        }
        conn.execute(
            "INSERT INTO messages (contact_id, guid, reply_to, incoming, delivered, read, send_time, edit_time, msg_type, data)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            rusqlite::params![contact_id, guid, reply_to, incoming as i32, delivered as i32, read as i32, send_time, edit_time, msg_type, data],
        ).map_err(|e| MimirError::Io(format!("add_synced_local_message insert: {e}")))?;
        Ok(Some(conn.last_insert_rowid()))
    }

    /// Delete a Saved-Messages note by guid. Returns the attachment storage
    /// filename if the note carried one, so the caller can remove the file.
    pub fn delete_note_by_guid(&self, guid: i64) -> Option<String> {
        let conn = self.db();
        let filename: Option<String> = conn.query_row(
            "SELECT data FROM messages WHERE contact_id = ?1 AND guid = ?2 AND (msg_type = 1 OR msg_type = 3)",
            rusqlite::params![SAVED_MESSAGES_CONTACT_ID, guid],
            |row| {
                let data: Option<Vec<u8>> = row.get(0)?;
                Ok(data.and_then(|d| extract_attachment_name(&d)))
            },
        ).unwrap_or(None);
        conn.execute(
            "DELETE FROM messages WHERE contact_id = ?1 AND guid = ?2",
            rusqlite::params![SAVED_MESSAGES_CONTACT_ID, guid],
        ).ok();
        filename
    }

    /// Compact reconciliation index for Saved-Messages notes: the most recent
    /// `limit` notes as `(guid, edit_time)`, newest first.
    pub fn get_note_index(&self, limit: i32) -> Vec<(i64, i64)> {
        let conn = self.db();
        let mut stmt = match conn.prepare(
            "SELECT guid, edit_time FROM messages WHERE contact_id = ?1 ORDER BY id DESC LIMIT ?2"
        ) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        stmt.query_map(rusqlite::params![SAVED_MESSAGES_CONTACT_ID, limit], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
        })
        .map(|rows| rows.filter_map(|r| r.ok()).collect())
        .unwrap_or_default()
    }

    /// Record (or bump) a note-deletion tombstone. Keeps the latest `deleted_at`
    /// so a stale replay can't move the tombstone backwards.
    pub fn add_note_tombstone(&self, guid: i64, deleted_at: i64) {
        let conn = self.db();
        let _ = conn.execute(
            "INSERT INTO note_tombstones (guid, deleted_at) VALUES (?1, ?2)
             ON CONFLICT(guid) DO UPDATE SET deleted_at = max(deleted_at, excluded.deleted_at)",
            rusqlite::params![guid, deleted_at],
        );
    }

    /// All note-deletion tombstones as `(guid, deleted_at)`.
    pub fn get_note_tombstones(&self) -> Vec<(i64, i64)> {
        let conn = self.db();
        let mut stmt = match conn.prepare("SELECT guid, deleted_at FROM note_tombstones") {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        stmt.query_map([], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)))
            .map(|rows| rows.filter_map(|r| r.ok()).collect())
            .unwrap_or_default()
    }

    /// The deletion timestamp for `guid`, if a tombstone exists.
    pub fn note_tombstone_at(&self, guid: i64) -> Option<i64> {
        let conn = self.db();
        conn.query_row(
            "SELECT deleted_at FROM note_tombstones WHERE guid = ?1",
            [guid], |row| row.get(0),
        ).ok()
    }

    /// Set a message's `read` flag by `(contact_pubkey, guid)`. Used to apply a
    /// read-mark replicated from a sibling. No-op if the message isn't present.
    pub fn set_read_by_guid(&self, contact_pubkey: Vec<u8>, guid: i64, read: bool) -> Result<(), MimirError> {
        let contact_id = self.get_contact_id(contact_pubkey);
        if contact_id == 0 { return Ok(()); }
        let conn = self.db();
        conn.execute(
            "UPDATE messages SET read = ?1 WHERE contact_id = ?2 AND guid = ?3",
            rusqlite::params![read as i32, contact_id, guid],
        ).map_err(|e| MimirError::Io(format!("set_read_by_guid: {e}")))?;
        Ok(())
    }

    /// Compact reconciliation index for a contact: the most recent `limit`
    /// messages as `(guid, read, delivered)`, newest first. Used by sibling
    /// sync to diff message sets without transferring message bodies.
    pub fn get_message_index(&self, contact_id: i64, limit: i32) -> Vec<(i64, bool, bool)> {
        let conn = self.db();
        let mut stmt = match conn.prepare(
            "SELECT guid, read, delivered FROM messages WHERE contact_id = ?1 ORDER BY id DESC LIMIT ?2"
        ) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        stmt.query_map(rusqlite::params![contact_id, limit], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, i32>(1)? != 0, row.get::<_, i32>(2)? != 0))
        })
        .map(|rows| rows.filter_map(|r| r.ok()).collect())
        .unwrap_or_default()
    }

    /// Get messages for a contact, paginated. Pass `before_id = 0` for latest.
    pub fn get_messages(&self, contact_id: i64, before_id: i64, limit: i32) -> Vec<StoredMessage> {
        let conn = self.db();
        let effective_before = if before_id <= 0 { i64::MAX } else { before_id };
        let mut stmt = match conn.prepare(
            "SELECT id, contact_id, guid, reply_to, incoming, delivered, read, send_time, edit_time, msg_type, data
             FROM messages WHERE contact_id = ?1 AND id < ?2 ORDER BY id DESC LIMIT ?3"
        ) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        stmt.query_map(rusqlite::params![contact_id, effective_before, limit], |row| read_message(row))
            .map(|rows| rows.filter_map(|r| r.ok()).collect())
            .unwrap_or_default()
    }

    pub fn get_unsent_messages(&self, contact_pubkey: Vec<u8>) -> Vec<i64> {
        let contact_id = self.get_contact_id(contact_pubkey);
        if contact_id == 0 { return vec![]; }
        let conn = self.db();
        let mut stmt = match conn.prepare(
            "SELECT guid FROM messages WHERE contact_id = ?1 AND incoming = 0 AND delivered = 0"
        ) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        stmt.query_map([contact_id], |row| row.get::<_, i64>(0))
            .map(|rows| rows.filter_map(|r| r.ok()).collect())
            .unwrap_or_default()
    }

    pub fn get_contacts_with_unsent(&self) -> Vec<Vec<u8>> {
        let conn = self.db();
        let mut stmt = match conn.prepare(
            "SELECT DISTINCT c.pubkey FROM contacts c
             INNER JOIN messages m ON m.contact_id = c.id
             WHERE m.incoming = 0 AND m.delivered = 0"
        ) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        stmt.query_map([], |row| row.get::<_, Vec<u8>>(0))
            .map(|rows| rows.filter_map(|r| r.ok()).collect())
            .unwrap_or_default()
    }

    pub fn set_message_delivered(&self, contact_pubkey: Vec<u8>, guid: i64, delivered: bool) -> Result<(), MimirError> {
        let contact_id = self.get_contact_id(contact_pubkey);
        if contact_id == 0 { return Ok(()); }
        let conn = self.db();
        conn.execute(
            "UPDATE messages SET delivered = ?1 WHERE contact_id = ?2 AND guid = ?3 AND incoming = 0",
            rusqlite::params![delivered as i32, contact_id, guid],
        ).map_err(|e| MimirError::Io(format!("set_delivered: {e}")))?;
        Ok(())
    }

    pub fn set_message_read(&self, contact_id: i64, message_id: i64, read: bool) -> Result<(), MimirError> {
        let conn = self.db();
        conn.execute(
            "UPDATE messages SET read = ?1 WHERE id = ?2 AND contact_id = ?3",
            rusqlite::params![read as i32, message_id, contact_id],
        ).map_err(|e| MimirError::Io(format!("set_read: {e}")))?;
        Ok(())
    }

    pub fn mark_all_read(&self, contact_id: i64) -> Result<(), MimirError> {
        let conn = self.db();
        conn.execute(
            "UPDATE messages SET read = 1 WHERE contact_id = ?1 AND incoming = 1 AND read = 0",
            [contact_id],
        ).map_err(|e| MimirError::Io(format!("mark_all_read: {e}")))?;
        Ok(())
    }

    pub fn get_unread_count(&self, contact_id: i64) -> i32 {
        let conn = self.db();
        conn.query_row(
            "SELECT COUNT(*) FROM messages WHERE contact_id = ?1 AND incoming = 1 AND read = 0 AND msg_type != 10",
            [contact_id], |row| row.get::<_, i32>(0),
        ).unwrap_or(0)
    }

    pub fn get_first_unread_id(&self, contact_id: i64) -> Option<i64> {
        let conn = self.db();
        conn.query_row(
            "SELECT id FROM messages WHERE contact_id = ?1 AND incoming = 1 AND read = 0 AND msg_type != 10
             ORDER BY id ASC LIMIT 1",
            [contact_id], |row| row.get(0),
        ).ok()
    }

    pub fn delete_message(&self, id: i64) -> Option<String> {
        let conn = self.db();
        // Check for attachment filename before deleting.
        let filename: Option<String> = conn.query_row(
            "SELECT data FROM messages WHERE id = ?1 AND (msg_type = 1 OR msg_type = 3)", [id],
            |row| {
                let data: Option<Vec<u8>> = row.get(0)?;
                Ok(data.and_then(|d| extract_attachment_name(&d)))
            },
        ).unwrap_or(None);
        conn.execute("DELETE FROM messages WHERE id = ?1", [id]).ok();
        filename
    }

    pub fn update_message_data(&self, guid: i64, data: Vec<u8>) -> Result<(), MimirError> {
        let conn = self.db();
        conn.execute(
            "UPDATE messages SET data = ?1 WHERE guid = ?2",
            rusqlite::params![data, guid],
        ).map_err(|e| MimirError::Io(format!("update_message_data: {e}")))?;
        Ok(())
    }

    pub fn get_last_message(&self, contact_id: i64) -> Option<StoredMessage> {
        let conn = self.db();
        // Exclude reactions (msg_type = 10) — they are UI chips on other
        // messages, not standalone entries in the chat list preview.
        // Order by `id` (local insertion order) rather than `send_time`:
        // send_time is sender-set and can be spoofed, zeroed, or out of
        // order after migration / sync, which causes old rows to win the
        // DESC sort.
        conn.query_row(
            "SELECT id, contact_id, guid, reply_to, incoming, delivered, read, send_time, edit_time, msg_type, data
             FROM messages WHERE contact_id = ?1 AND msg_type != 10
             ORDER BY id DESC LIMIT 1",
            [contact_id], |row| read_message(row),
        ).ok()
    }

    /// Deletes all messages for a contact. Keeps the contact record itself.
    /// Returns attachment filenames referenced by any deleted image/file message
    /// so the caller can remove them from disk.
    pub fn clear_contact_history(&self, contact_id: i64) -> Vec<String> {
        let conn = self.db();
        let mut files: Vec<String> = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT data FROM messages WHERE contact_id = ?1 AND (msg_type = 1 OR msg_type = 3)"
        ) {
            let iter = stmt.query_map([contact_id], |row| row.get::<_, Option<Vec<u8>>>(0));
            if let Ok(rows) = iter {
                for row in rows.flatten() {
                    if let Some(name) = row.as_deref().and_then(extract_attachment_name) {
                        files.push(name);
                    }
                }
            }
        }
        conn.execute("DELETE FROM messages WHERE contact_id = ?1", [contact_id]).ok();
        files
    }
}

fn read_message(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredMessage> {
    Ok(StoredMessage {
        id: row.get(0)?,
        contact_id: row.get(1)?,
        guid: row.get(2)?,
        reply_to: row.get(3)?,
        incoming: row.get::<_, i32>(4)? != 0,
        delivered: row.get::<_, i32>(5)? != 0,
        read: row.get::<_, i32>(6)? != 0,
        send_time: row.get(7)?,
        edit_time: row.get(8)?,
        msg_type: row.get(9)?,
        data: row.get(10)?,
    })
}

/// Try to extract the "name" field from JSON attachment metadata.
fn extract_attachment_name(data: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(data).ok()?;
    let json: serde_json::Value = serde_json::from_str(s).ok()?;
    json["name"].as_str().map(|s| s.to_string())
}
