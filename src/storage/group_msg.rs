//! Group message CRUD operations.

use crate::MimirError;
use super::{MimirStorage, StoredGroupMessage, StoredMessage};

impl MimirStorage {
    /// Insert a group message.
    ///
    /// `my_pubkey` is the local account's public key — used to decide
    /// `incoming`. Determining direction from `server_msg_id` (the previous
    /// approach) is wrong for multi-device sync, where my OWN messages can
    /// arrive over the wire with a server-assigned id and would otherwise
    /// be misclassified as coming from a stranger.
    pub fn add_group_message(
        &self, chat_id: i64, server_msg_id: i64, guid: i64,
        author_pubkey: Vec<u8>, my_pubkey: &[u8],
        send_time: i64, msg_type: i32,
        system: bool, data: Vec<u8>, reply_to: i64, from_sync: bool,
    ) -> Result<i64, MimirError> {
        let conn = self.db();

        // Resolve sender_id from group_members. -1 for system/mediator messages.
        let sender_id: i64 = if system {
            -1
        } else {
            conn.query_row(
                "SELECT id FROM group_members WHERE chat_id = ?1 AND pubkey = ?2",
                rusqlite::params![chat_id, &author_pubkey],
                |row| row.get(0),
            ).unwrap_or(-1)
        };

        // Direction from real identity, not heuristics. System messages are
        // never "ours" even if the mediator's pubkey were to coincide with
        // some local key (it can't, but defensive).
        let incoming = system || author_pubkey.as_slice() != my_pubkey;
        // delivered = true iff:
        //   - we authored it AND the server already accepted it (server_msg_id>0),
        //   - or it arrived from the network (incoming = mediator/peer already has it),
        //   - or it came from a backlog sync (from_sync).
        let delivered = if !incoming { server_msg_id > 0 } else { true } || from_sync;
        // Outgoing rows + system messages are auto-read.
        let read = if !incoming || system { 1 } else { 0 };

        conn.execute(
            "INSERT INTO group_messages (chat_id, msg_id, guid, sender_id, incoming, send_time, msg_type, system, data, delivered, read, reply_to)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            rusqlite::params![chat_id, server_msg_id, guid, sender_id, incoming as i32, send_time, msg_type, system as i32, data, delivered as i32, read, reply_to],
        ).map_err(|e| MimirError::Io(format!("add_group_message: {e}")))?;
        let local_id = conn.last_insert_rowid();

        // Update last_message_time and last_msg_id in group_chats.
        if server_msg_id > 0 {
            conn.execute(
                "UPDATE group_chats SET last_message_time = MAX(last_message_time, ?1),
                        last_msg_id = MAX(last_msg_id, ?2) WHERE chat_id = ?3",
                rusqlite::params![send_time, server_msg_id, chat_id],
            ).ok();
        } else {
            conn.execute(
                "UPDATE group_chats SET last_message_time = MAX(last_message_time, ?1) WHERE chat_id = ?2",
                rusqlite::params![send_time, chat_id],
            ).ok();
        }

        // Increment unread_count for non-system, non-reaction incoming messages.
        if incoming && !system && msg_type != 10 && !from_sync {
            conn.execute(
                "UPDATE group_chats SET unread_count = unread_count + 1 WHERE chat_id = ?1",
                [chat_id],
            ).ok();
        }

        Ok(local_id)
    }

    pub fn check_group_message_exists(&self, chat_id: i64, guid: i64) -> bool {
        let conn = self.db();
        conn.query_row(
            "SELECT 1 FROM group_messages WHERE chat_id = ?1 AND guid = ?2",
            rusqlite::params![chat_id, guid],
            |_| Ok(()),
        ).is_ok()
    }

    /// Get group messages, paginated. Pass `before_id = 0` for latest.
    pub fn get_group_messages(&self, chat_id: i64, before_id: i64, limit: i32) -> Vec<StoredGroupMessage> {
        let conn = self.db();
        let effective_before = if before_id <= 0 { i64::MAX } else { before_id };
        let mut stmt = match conn.prepare(
            "SELECT id, chat_id, msg_id, guid, sender_id, incoming, send_time, msg_type, system, data, delivered, read, reply_to
             FROM group_messages WHERE chat_id = ?1 AND id < ?2 ORDER BY id DESC LIMIT ?3"
        ) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        stmt.query_map(rusqlite::params![chat_id, effective_before, limit], |row| read_group_message(row))
            .map(|rows| rows.filter_map(|r| r.ok()).collect())
            .unwrap_or_default()
    }

    pub fn get_group_message(&self, chat_id: i64, id: i64) -> Option<StoredMessage> {
        let conn = self.db();
        conn.query_row(
            "SELECT id, sender_id, guid, reply_to, incoming, delivered, read, send_time, 0, msg_type, data
             FROM group_messages WHERE chat_id = ?1 AND id = ?2",
            rusqlite::params![chat_id, id],
            |row| read_stored_message(row),
        ).ok()
    }

    pub fn get_group_message_by_guid(&self, chat_id: i64, guid: i64) -> Option<StoredMessage> {
        let conn = self.db();
        conn.query_row(
            "SELECT id, sender_id, guid, reply_to, incoming, delivered, read, send_time, 0, msg_type, data
             FROM group_messages WHERE chat_id = ?1 AND guid = ?2",
            rusqlite::params![chat_id, guid],
            |row| read_stored_message(row),
        ).ok()
    }

    pub fn update_group_message_server_id(&self, chat_id: i64, guid: i64, server_msg_id: i64) -> Result<(), MimirError> {
        let conn = self.db();
        conn.execute(
            "UPDATE group_messages SET msg_id = ?1 WHERE chat_id = ?2 AND guid = ?3",
            rusqlite::params![server_msg_id, chat_id, guid],
        ).map_err(|e| MimirError::Io(format!("update_server_id: {e}")))?;
        // Also update group_chats.last_msg_id.
        conn.execute(
            "UPDATE group_chats SET last_msg_id = MAX(last_msg_id, ?1) WHERE chat_id = ?2",
            rusqlite::params![server_msg_id, chat_id],
        ).ok();
        Ok(())
    }

    pub fn set_group_message_delivered(&self, chat_id: i64, guid: i64, delivered: bool) -> Result<(), MimirError> {
        let conn = self.db();
        conn.execute(
            "UPDATE group_messages SET delivered = ?1 WHERE chat_id = ?2 AND guid = ?3",
            rusqlite::params![delivered as i32, chat_id, guid],
        ).map_err(|e| MimirError::Io(format!("set_group_delivered: {e}")))?;
        Ok(())
    }

    pub fn set_group_message_read(&self, chat_id: i64, id: i64, read: bool) -> Result<(), MimirError> {
        let conn = self.db();
        // Only count this row toward `unread_count` if the row would have
        // incremented the counter on insert: incoming, non-system,
        // non-reaction. Otherwise marking it read drifts the cached count
        // down for rows that never contributed to it (system messages and
        // reactions are tracked separately by the reactions APIs).
        let was_countable_unread: bool = conn.query_row(
            "SELECT 1 FROM group_messages
             WHERE chat_id = ?1 AND id = ?2
               AND read = 0 AND incoming = 1 AND system = 0 AND msg_type != 10",
            rusqlite::params![chat_id, id], |_| Ok(()),
        ).is_ok();

        conn.execute(
            "UPDATE group_messages SET read = ?1 WHERE chat_id = ?2 AND id = ?3",
            rusqlite::params![read as i32, chat_id, id],
        ).map_err(|e| MimirError::Io(format!("set_group_read: {e}")))?;

        if read && was_countable_unread {
            conn.execute(
                "UPDATE group_chats SET unread_count = MAX(unread_count - 1, 0) WHERE chat_id = ?1",
                [chat_id],
            ).ok();
        }
        Ok(())
    }

    /// Find the first unread incoming non-reaction/non-system message for a chat.
    /// Returns the local row id, suitable for scroll-to-position on chat open.
    pub fn get_first_unread_group_message_id(&self, chat_id: i64) -> Option<i64> {
        let conn = self.db();
        conn.query_row(
            "SELECT id FROM group_messages
             WHERE chat_id = ?1 AND incoming = 1 AND read = 0 AND system = 0 AND msg_type != 10
             ORDER BY id ASC LIMIT 1",
            [chat_id], |row| row.get(0),
        ).ok()
    }

    pub fn mark_all_group_read(&self, chat_id: i64) -> Result<(), MimirError> {
        let conn = self.db();
        conn.execute(
            "UPDATE group_messages SET read = 1 WHERE chat_id = ?1 AND incoming = 1 AND read = 0",
            [chat_id],
        ).map_err(|e| MimirError::Io(format!("mark_all_group_read: {e}")))?;
        conn.execute(
            "UPDATE group_chats SET unread_count = 0 WHERE chat_id = ?1", [chat_id],
        ).ok();
        Ok(())
    }

    pub fn delete_group_message(&self, chat_id: i64, id: i64) -> Result<(), MimirError> {
        let conn = self.db();
        conn.execute(
            "DELETE FROM group_messages WHERE chat_id = ?1 AND id = ?2",
            rusqlite::params![chat_id, id],
        ).map_err(|e| MimirError::Io(format!("delete_group_message: {e}")))?;
        Ok(())
    }

    pub fn delete_group_message_by_guid(&self, chat_id: i64, guid: i64) -> Option<String> {
        let conn = self.db();
        // Extract attachment name before deleting.
        let filename: Option<String> = conn.query_row(
            "SELECT data FROM group_messages WHERE chat_id = ?1 AND guid = ?2 AND (msg_type = 1 OR msg_type = 3)",
            rusqlite::params![chat_id, guid],
            |row| {
                let data: Option<Vec<u8>> = row.get(0)?;
                Ok(data.and_then(|d| extract_attachment_name(&d)))
            },
        ).unwrap_or(None);
        conn.execute(
            "DELETE FROM group_messages WHERE chat_id = ?1 AND guid = ?2",
            rusqlite::params![chat_id, guid],
        ).ok();
        filename
    }

    pub fn get_undelivered_group_messages(&self, chat_id: i64) -> Vec<StoredGroupMessage> {
        let conn = self.db();
        let mut stmt = match conn.prepare(
            "SELECT id, chat_id, msg_id, guid, sender_id, incoming, send_time, msg_type, system, data, delivered, read, reply_to
             FROM group_messages WHERE chat_id = ?1 AND delivered = 0 AND incoming = 0"
        ) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        stmt.query_map([chat_id], |row| read_group_message(row))
            .map(|rows| rows.filter_map(|r| r.ok()).collect())
            .unwrap_or_default()
    }

    pub fn get_last_group_message(&self, chat_id: i64) -> Option<StoredMessage> {
        let conn = self.db();
        // Order by local `id` (insertion order) rather than `send_time`:
        // send_time is sender-controlled and can be wrong for sync'd backlogs
        // or spoofed by the sender, which causes old rows to win the DESC
        // sort. Reactions (msg_type = 10) and system messages are excluded.
        conn.query_row(
            "SELECT id, sender_id, guid, reply_to, incoming, delivered, read, send_time, 0, msg_type, data
             FROM group_messages WHERE chat_id = ?1 AND system = 0 AND msg_type != 10
             ORDER BY id DESC LIMIT 1",
            [chat_id], |row| read_stored_message(row),
        ).ok()
    }

    pub fn update_group_message_data(&self, chat_id: i64, guid: i64, data: Vec<u8>) -> Result<(), MimirError> {
        let conn = self.db();
        conn.execute(
            "UPDATE group_messages SET data = ?1 WHERE chat_id = ?2 AND guid = ?3",
            rusqlite::params![data, chat_id, guid],
        ).map_err(|e| MimirError::Io(format!("update_group_msg_data: {e}")))?;
        Ok(())
    }

    pub fn change_group_message_guid(&self, chat_id: i64, old_guid: i64, new_guid: i64) -> Result<(), MimirError> {
        let conn = self.db();
        conn.execute(
            "UPDATE group_messages SET guid = ?1 WHERE chat_id = ?2 AND guid = ?3",
            rusqlite::params![new_guid, chat_id, old_guid],
        ).map_err(|e| MimirError::Io(format!("change_guid: {e}")))?;
        Ok(())
    }

    /// Repair group-chat image/file messages (msg_type 1 or 3) whose `data`
    /// blob is in the legacy wire format `[jsonSize(u32 BE)][JSON][fileBytes]`
    /// rather than plain JSON. Affected rows get rewritten to just the inner
    /// JSON — file bytes that used to live inline in the blob are discarded
    /// (post-migration file attachments live on disk indexed by the JSON's
    /// `name` field anyway).
    ///
    /// Rows whose blob is already valid JSON are left alone.
    pub fn fix_corrupted_group_messages(&self) -> super::FixStats {
        let conn = self.db();
        let mut scanned: u32 = 0;
        let mut fixed: u32 = 0;

        let rows: Vec<(i64, Vec<u8>)> = {
            let mut stmt = match conn.prepare(
                "SELECT id, data FROM group_messages
                 WHERE (msg_type = 1 OR msg_type = 3) AND data IS NOT NULL"
            ) {
                Ok(s) => s,
                Err(_) => return super::FixStats { scanned: 0, fixed: 0 },
            };
            stmt.query_map([], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
            })
                .map(|it| it.filter_map(|r| r.ok()).collect())
                .unwrap_or_default()
        };

        for (id, data) in rows {
            scanned += 1;
            if is_valid_json_object(&data) {
                continue;
            }
            let repaired = repair_blob(&data).unwrap_or_else(|| wrap_as_corrupt(&data));
            if conn.execute(
                "UPDATE group_messages SET data = ?1 WHERE id = ?2",
                rusqlite::params![repaired, id],
            ).is_ok() {
                fixed += 1;
            }
        }

        super::FixStats { scanned, fixed }
    }

    /// Deletes all group messages for `chat_id`. Keeps the chat record itself,
    /// preserves `last_msg_id` (so we don't re-sync the full history from the
    /// mediator), and resets `unread_count` and `last_message_time` to 0.
    /// Returns attachment filenames referenced by any deleted image/file message.
    pub fn clear_group_chat_history(&self, chat_id: i64) -> Vec<String> {
        let conn = self.db();
        let mut files: Vec<String> = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT data FROM group_messages WHERE chat_id = ?1 AND (msg_type = 1 OR msg_type = 3)"
        ) {
            let iter = stmt.query_map([chat_id], |row| row.get::<_, Option<Vec<u8>>>(0));
            if let Ok(rows) = iter {
                for row in rows.flatten() {
                    if let Some(name) = row.as_deref().and_then(extract_attachment_name) {
                        files.push(name);
                    }
                }
            }
        }
        conn.execute("DELETE FROM group_messages WHERE chat_id = ?1", [chat_id]).ok();
        conn.execute(
            "UPDATE group_chats SET unread_count = 0, last_message_time = 0 WHERE chat_id = ?1",
            [chat_id],
        ).ok();
        files
    }
}

fn read_group_message(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredGroupMessage> {
    Ok(StoredGroupMessage {
        id: row.get(0)?,
        chat_id: row.get(1)?,
        msg_id: row.get(2)?,
        guid: row.get(3)?,
        sender_id: row.get(4)?,
        incoming: row.get::<_, i32>(5)? != 0,
        send_time: row.get(6)?,
        msg_type: row.get(7)?,
        system: row.get::<_, i32>(8)? != 0,
        data: row.get(9)?,
        delivered: row.get::<_, i32>(10)? != 0,
        read: row.get::<_, i32>(11)? != 0,
        reply_to: row.get(12)?,
    })
}

/// Reads group message columns into StoredMessage (for compatibility with shared Message type).
fn read_stored_message(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredMessage> {
    Ok(StoredMessage {
        id: row.get(0)?,
        contact_id: row.get(1)?, // sender_id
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

fn extract_attachment_name(data: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(data).ok()?;
    let json: serde_json::Value = serde_json::from_str(s).ok()?;
    json["name"].as_str().map(|s| s.to_string())
}

/// Returns `true` if `data` parses as a JSON object (starts with `{` and is
/// valid UTF-8 JSON).
fn is_valid_json_object(data: &[u8]) -> bool {
    let Some(&first) = data.first() else { return false };
    if first != b'{' {
        return false;
    }
    let Ok(s) = std::str::from_utf8(data) else { return false };
    serde_json::from_str::<serde_json::Value>(s).is_ok()
}

/// Attempt to strip the `[jsonSize(u32 BE)][JSON][fileBytes]` framing and
/// return just the inner JSON bytes. Returns `None` if the framing doesn't
/// parse — caller falls back to wrapping the data as a corrupt-text marker.
fn repair_blob(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 5 {
        return None;
    }
    let json_size = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
    if json_size == 0 || 4 + json_size > data.len() {
        return None;
    }
    let json_bytes = &data[4..4 + json_size];
    let s = std::str::from_utf8(json_bytes).ok()?;
    let mut json: serde_json::Value = serde_json::from_str(s).ok()?;
    // Ensure the object has a `name` field so UI code that unconditionally
    // reads it doesn't need to handle null.
    if json.get("name").is_none() {
        if let serde_json::Value::Object(ref mut map) = json {
            map.insert("name".into(), serde_json::Value::String(String::new()));
        }
    }
    Some(json.to_string().into_bytes())
}

/// Last-resort wrapper: stick the (invalid) bytes into a JSON object that
/// displays as a corrupted placeholder rather than crashing the UI.
fn wrap_as_corrupt(_data: &[u8]) -> Vec<u8> {
    br#"{"text":"<Message data corrupted>","name":""}"#.to_vec()
}
