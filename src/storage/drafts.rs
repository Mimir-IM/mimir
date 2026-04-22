//! Draft message CRUD.

use crate::MimirError;
use super::{MimirStorage, StoredDraft};

impl MimirStorage {
    pub fn save_draft(
        &self, chat_type: i32, chat_id: i64, text: Option<String>,
        media_uri: Option<String>, media_type: i32,
    ) -> Result<(), MimirError> {
        let now = now_ms();
        let conn = self.db();
        conn.execute(
            "INSERT OR REPLACE INTO drafts (chat_type, chat_id, text, media_uri, media_type, timestamp)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![chat_type, chat_id, text, media_uri, media_type, now],
        ).map_err(|e| MimirError::Io(format!("save_draft: {e}")))?;
        Ok(())
    }

    pub fn get_draft(&self, chat_type: i32, chat_id: i64) -> Option<StoredDraft> {
        let conn = self.db();
        conn.query_row(
            "SELECT chat_type, chat_id, text, media_uri, media_type, timestamp
             FROM drafts WHERE chat_type = ?1 AND chat_id = ?2",
            rusqlite::params![chat_type, chat_id],
            |row| Ok(StoredDraft {
                chat_type: row.get(0)?,
                chat_id: row.get(1)?,
                text: row.get(2)?,
                media_uri: row.get(3)?,
                media_type: row.get(4)?,
                timestamp: row.get(5)?,
            }),
        ).ok()
    }

    pub fn delete_draft(&self, chat_type: i32, chat_id: i64) -> Result<(), MimirError> {
        let conn = self.db();
        conn.execute(
            "DELETE FROM drafts WHERE chat_type = ?1 AND chat_id = ?2",
            rusqlite::params![chat_type, chat_id],
        ).map_err(|e| MimirError::Io(format!("delete_draft: {e}")))?;
        Ok(())
    }

    pub fn cleanup_old_drafts(&self, max_age_days: i32) -> i32 {
        let cutoff = now_ms() - (max_age_days as i64 * 24 * 60 * 60 * 1000);
        let conn = self.db();
        conn.execute("DELETE FROM drafts WHERE timestamp < ?1", [cutoff])
            .unwrap_or(0) as i32
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}
