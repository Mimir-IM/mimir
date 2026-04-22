//! Group chat CRUD operations.

use crate::MimirError;
use super::{MimirStorage, StoredGroupChat};

impl MimirStorage {
    pub fn save_group_chat(
        &self, chat_id: i64, name: String, description: String,
        avatar_bytes: Option<Vec<u8>>, mediator_pubkey: Vec<u8>,
        owner_pubkey: Vec<u8>, shared_key: Vec<u8>,
    ) -> Result<(), MimirError> {
        let avatar_path = match avatar_bytes {
            Some(data) if !data.is_empty() => {
                self.save_avatar("group_avatars", &format!("{chat_id}.avatar"), &data)?
            }
            _ => String::new(),
        };
        let now = now_ms();
        let conn = self.db();
        conn.execute(
            "INSERT OR REPLACE INTO group_chats
             (chat_id, name, description, avatar, mediator_pubkey, owner_pubkey, shared_key, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)",
            rusqlite::params![chat_id, name, description, avatar_path, mediator_pubkey, owner_pubkey, shared_key, now],
        ).map_err(|e| MimirError::Io(format!("save_group_chat: {e}")))?;
        Ok(())
    }

    pub fn get_group_chat(&self, chat_id: i64) -> Option<StoredGroupChat> {
        let conn = self.db();
        conn.query_row(
            "SELECT chat_id, name, description, avatar, mediator_pubkey, owner_pubkey, shared_key,
                    created_at, updated_at, last_message_time, last_msg_id, unread_count, muted, read_only
             FROM group_chats WHERE chat_id = ?1",
            [chat_id], |row| read_group_chat(row),
        ).ok()
    }

    pub fn get_group_chats(&self) -> Vec<StoredGroupChat> {
        let conn = self.db();
        let mut stmt = match conn.prepare(
            "SELECT chat_id, name, description, avatar, mediator_pubkey, owner_pubkey, shared_key,
                    created_at, updated_at, last_message_time, last_msg_id, unread_count, muted, read_only
             FROM group_chats ORDER BY last_message_time DESC"
        ) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        stmt.query_map([], |row| read_group_chat(row))
            .map(|rows| rows.filter_map(|r| r.ok()).collect())
            .unwrap_or_default()
    }

    pub fn delete_group_chat(&self, chat_id: i64) -> Result<(), MimirError> {
        let conn = self.db();
        conn.execute("DELETE FROM group_messages WHERE chat_id = ?1", [chat_id])
            .map_err(|e| MimirError::Io(format!("delete group messages: {e}")))?;
        conn.execute("DELETE FROM group_members WHERE chat_id = ?1", [chat_id])
            .map_err(|e| MimirError::Io(format!("delete group members: {e}")))?;
        conn.execute("DELETE FROM group_chats WHERE chat_id = ?1", [chat_id])
            .map_err(|e| MimirError::Io(format!("delete group chat: {e}")))?;
        Ok(())
    }

    pub fn update_group_chat_name(&self, chat_id: i64, name: String) -> Result<(), MimirError> {
        let conn = self.db();
        conn.execute(
            "UPDATE group_chats SET name = ?1, updated_at = ?2 WHERE chat_id = ?3",
            rusqlite::params![name, now_ms(), chat_id],
        ).map_err(|e| MimirError::Io(format!("update_group_chat_name: {e}")))?;
        Ok(())
    }

    pub fn update_group_chat_description(&self, chat_id: i64, description: String) -> Result<(), MimirError> {
        let conn = self.db();
        conn.execute(
            "UPDATE group_chats SET description = ?1, updated_at = ?2 WHERE chat_id = ?3",
            rusqlite::params![description, now_ms(), chat_id],
        ).map_err(|e| MimirError::Io(format!("update_group_chat_description: {e}")))?;
        Ok(())
    }

    pub fn update_group_chat_avatar(&self, chat_id: i64, avatar_bytes: Vec<u8>) -> Result<Option<String>, MimirError> {
        if avatar_bytes.is_empty() {
            let conn = self.db();
            conn.execute("UPDATE group_chats SET avatar = '' WHERE chat_id = ?1", [chat_id])
                .map_err(|e| MimirError::Io(format!("clear group avatar: {e}")))?;
            return Ok(None);
        }
        let path = self.save_avatar("group_avatars", &format!("{chat_id}.avatar"), &avatar_bytes)?;
        let conn = self.db();
        conn.execute(
            "UPDATE group_chats SET avatar = ?1, updated_at = ?2 WHERE chat_id = ?3",
            rusqlite::params![path, now_ms(), chat_id],
        ).map_err(|e| MimirError::Io(format!("update group avatar: {e}")))?;
        Ok(Some(path))
    }

    pub fn set_group_chat_muted(&self, chat_id: i64, muted: bool) -> Result<(), MimirError> {
        let conn = self.db();
        conn.execute(
            "UPDATE group_chats SET muted = ?1 WHERE chat_id = ?2",
            rusqlite::params![muted as i32, chat_id],
        ).map_err(|e| MimirError::Io(format!("set_group_chat_muted: {e}")))?;
        Ok(())
    }

    pub fn set_group_chat_read_only(&self, chat_id: i64, read_only: bool) -> Result<(), MimirError> {
        let conn = self.db();
        conn.execute(
            "UPDATE group_chats SET read_only = ?1 WHERE chat_id = ?2",
            rusqlite::params![read_only as i32, chat_id],
        ).map_err(|e| MimirError::Io(format!("set_group_chat_read_only: {e}")))?;
        Ok(())
    }

    pub fn get_known_mediators(&self) -> Vec<Vec<u8>> {
        let conn = self.db();
        let mut stmt = match conn.prepare(
            "SELECT DISTINCT mediator_pubkey FROM group_chats"
        ) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        stmt.query_map([], |row| row.get::<_, Vec<u8>>(0))
            .map(|rows| rows.filter_map(|r| r.ok()).collect())
            .unwrap_or_default()
    }

    pub fn get_max_server_msg_id(&self, chat_id: i64) -> i64 {
        let conn = self.db();
        // First check group_chats.last_msg_id, then fall back to MAX(msg_id) from messages.
        let stored: i64 = conn.query_row(
            "SELECT last_msg_id FROM group_chats WHERE chat_id = ?1", [chat_id], |row| row.get(0)
        ).unwrap_or(0);
        if stored > 0 { return stored; }
        conn.query_row(
            "SELECT COALESCE(MAX(msg_id), 0) FROM group_messages WHERE chat_id = ?1", [chat_id], |row| row.get(0)
        ).unwrap_or(0)
    }

    pub fn reset_group_unread(&self, chat_id: i64) -> Result<(), MimirError> {
        let conn = self.db();
        conn.execute(
            "UPDATE group_chats SET unread_count = 0 WHERE chat_id = ?1", [chat_id],
        ).map_err(|e| MimirError::Io(format!("reset_group_unread: {e}")))?;
        Ok(())
    }
}

fn read_group_chat(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredGroupChat> {
    Ok(StoredGroupChat {
        chat_id: row.get(0)?,
        name: row.get(1)?,
        description: row.get(2)?,
        avatar: row.get(3)?,
        mediator_pubkey: row.get(4)?,
        owner_pubkey: row.get(5)?,
        shared_key: row.get(6)?,
        created_at: row.get(7)?,
        updated_at: row.get(8)?,
        last_message_time: row.get(9)?,
        last_msg_id: row.get(10)?,
        unread_count: row.get(11)?,
        muted: row.get::<_, i32>(12)? != 0,
        read_only: row.get::<_, i32>(13)? != 0,
    })
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}
