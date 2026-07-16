//! Draft message CRUD.

use crate::MimirError;
use super::{MimirStorage, StoredDraft};

impl MimirStorage {
    /// Upsert a draft, stamping it with the current time. Returns the timestamp
    /// written so the caller can replicate the change to sibling devices.
    pub fn save_draft(
        &self, chat_type: i32, chat_id: i64, text: Option<String>,
        media_uri: Option<String>, media_type: i32,
    ) -> Result<i64, MimirError> {
        let now = now_ms();
        self.save_draft_at(chat_type, chat_id, text, media_uri, media_type, now)?;
        Ok(now)
    }

    /// Upsert a draft with an explicit timestamp. Used to apply a draft
    /// replicated from a sibling so the origin's LWW clock is preserved.
    pub fn save_draft_at(
        &self, chat_type: i32, chat_id: i64, text: Option<String>,
        media_uri: Option<String>, media_type: i32, timestamp: i64,
    ) -> Result<(), MimirError> {
        let conn = self.db();
        conn.execute(
            "INSERT OR REPLACE INTO drafts (chat_type, chat_id, text, media_uri, media_type, timestamp)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![chat_type, chat_id, text, media_uri, media_type, timestamp],
        ).map_err(|e| MimirError::Io(format!("save_draft: {e}")))?;
        Ok(())
    }

    pub fn get_draft(&self, chat_type: i32, chat_id: i64) -> Option<StoredDraft> {
        let conn = self.db();
        let draft = conn.query_row(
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
        ).ok()?;
        // A row with neither text nor media is a deletion tombstone (retained
        // for sibling-sync LWW) — report it as "no draft".
        if draft_is_tombstone(&draft) { None } else { Some(draft) }
    }

    /// All draft rows, including deletion tombstones. Used by sibling-sync to
    /// push the full draft state to a sibling on connect.
    pub fn get_all_drafts(&self) -> Vec<StoredDraft> {
        let conn = self.db();
        let mut stmt = match conn.prepare(
            "SELECT chat_type, chat_id, text, media_uri, media_type, timestamp FROM drafts"
        ) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        stmt.query_map([], |row| Ok(StoredDraft {
            chat_type: row.get(0)?,
            chat_id: row.get(1)?,
            text: row.get(2)?,
            media_uri: row.get(3)?,
            media_type: row.get(4)?,
            timestamp: row.get(5)?,
        }))
        .map(|rows| rows.filter_map(|r| r.ok()).collect())
        .unwrap_or_default()
    }

    /// The stored timestamp for a draft slot (live draft OR tombstone), used for
    /// LWW conflict resolution when applying a replicated draft.
    pub fn draft_timestamp(&self, chat_type: i32, chat_id: i64) -> Option<i64> {
        let conn = self.db();
        conn.query_row(
            "SELECT timestamp FROM drafts WHERE chat_type = ?1 AND chat_id = ?2",
            rusqlite::params![chat_type, chat_id],
            |row| row.get(0),
        ).ok()
    }

    /// Delete a draft. Rather than removing the row we write a tombstone (empty
    /// text/media with a fresh timestamp) so the deletion carries an LWW clock
    /// and replicates to sibling devices on reconnect. `get_draft` treats
    /// tombstone rows as absent; `cleanup_old_drafts` eventually prunes them.
    /// Returns the tombstone timestamp.
    pub fn delete_draft(&self, chat_type: i32, chat_id: i64) -> Result<i64, MimirError> {
        let now = now_ms();
        self.delete_draft_at(chat_type, chat_id, now)?;
        Ok(now)
    }

    /// Write a draft tombstone with an explicit timestamp (apply path).
    pub fn delete_draft_at(&self, chat_type: i32, chat_id: i64, timestamp: i64) -> Result<(), MimirError> {
        let conn = self.db();
        conn.execute(
            "INSERT OR REPLACE INTO drafts (chat_type, chat_id, text, media_uri, media_type, timestamp)
             VALUES (?1, ?2, NULL, NULL, 0, ?3)",
            rusqlite::params![chat_type, chat_id, timestamp],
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

/// A row with neither text nor a staged attachment is a deletion tombstone.
fn draft_is_tombstone(d: &StoredDraft) -> bool {
    d.text.as_deref().map_or(true, |t| t.is_empty()) && d.media_uri.is_none()
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}
