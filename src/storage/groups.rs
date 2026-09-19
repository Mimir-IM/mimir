//! Group chat CRUD operations.

use crate::MimirError;
use super::{MimirStorage, StoredGroupChat};

impl MimirStorage {
    pub fn save_group_chat(
        &self, chat_id: i64, name: String, description: String,
        avatar_bytes: Option<Vec<u8>>, mediator_pubkey: Vec<u8>,
        owner_pubkey: Vec<u8>, shared_key: Vec<u8>, flags: i32,
    ) -> Result<(), MimirError> {
        // Both the chat avatar and every member avatar live under
        // group_avatars/<chat_id>/, so deleting the chat is one rm -rf away.
        // The reserved name `chat.avatar` can't collide with a member —
        // member filenames are 64 hex chars + ".avatar".
        let avatar_path = match avatar_bytes {
            Some(data) if !data.is_empty() => {
                let sub = format!("group_avatars/{chat_id}");
                self.save_avatar(&sub, "chat.avatar", &data)?
            }
            _ => String::new(),
        };
        let now = now_ms();
        let conn = self.db();
        conn.execute(
            "INSERT OR REPLACE INTO group_chats
             (chat_id, name, description, avatar, mediator_pubkey, owner_pubkey, shared_key, created_at, updated_at, flags)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8, ?9)",
            rusqlite::params![chat_id, name, description, avatar_path, mediator_pubkey, owner_pubkey, shared_key, now, flags],
        ).map_err(|e| MimirError::Io(format!("save_group_chat: {e}")))?;

        // A chat existing on a mediator is what makes it "ours", so register it
        // here rather than in each caller. Inlined instead of calling
        // `add_mediator` because that would re-lock the connection we hold.
        // OR IGNORE keeps any name the user already gave it.
        if mediator_pubkey.len() == 32 {
            conn.execute(
                "INSERT OR IGNORE INTO mediators (pubkey, name, added_at, is_default) VALUES (?1, '', ?2, 0)",
                rusqlite::params![mediator_pubkey, now],
            ).map_err(|e| MimirError::Io(format!("register mediator: {e}")))?;
            conn.execute(
                "UPDATE mediators SET is_default = 1
                 WHERE pubkey = ?1
                   AND NOT EXISTS (SELECT 1 FROM mediators WHERE is_default = 1)",
                rusqlite::params![mediator_pubkey],
            ).map_err(|e| MimirError::Io(format!("register mediator default: {e}")))?;
        }
        Ok(())
    }

    pub fn get_group_chat(&self, chat_id: i64) -> Option<StoredGroupChat> {
        let conn = self.db();
        conn.query_row(
            "SELECT chat_id, name, description, avatar, mediator_pubkey, owner_pubkey, shared_key,
                    created_at, updated_at, last_message_time, last_msg_id, unread_count, muted, read_only,
                    flags, subscriber_count, online_count
             FROM group_chats WHERE chat_id = ?1",
            [chat_id], |row| read_group_chat(row),
        ).ok()
    }

    pub fn get_group_chats(&self) -> Vec<StoredGroupChat> {
        let conn = self.db();
        let mut stmt = match conn.prepare(
            "SELECT chat_id, name, description, avatar, mediator_pubkey, owner_pubkey, shared_key,
                    created_at, updated_at, last_message_time, last_msg_id, unread_count, muted, read_only,
                    flags, subscriber_count, online_count
             FROM group_chats ORDER BY last_message_time DESC"
        ) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        stmt.query_map([], |row| read_group_chat(row))
            .map(|rows| rows.filter_map(|r| r.ok()).collect())
            .unwrap_or_default()
    }

    /// Delete a group chat completely: drop every related row in a single
    /// transaction, remove the entire `group_avatars/<chat_id>/` directory
    /// (chat avatar + every member avatar in one shot), and return the
    /// attachment filenames the caller should unlink from the attachments
    /// directory.
    ///
    /// Returns the attachment storage names harvested from message rows of
    /// type 1 (image) or 3 (file). Caller is responsible for removing those
    /// files because the attachments directory lives outside `data_dir` and
    /// the storage layer doesn't know its location.
    pub fn delete_group_chat(&self, chat_id: i64) -> Result<Vec<String>, MimirError> {
        // Harvest attachment filenames before we drop the rows.
        let mut attachments: Vec<String> = Vec::new();
        {
            let conn = self.db();
            if let Ok(mut stmt) = conn.prepare(
                "SELECT data FROM group_messages
                 WHERE chat_id = ?1 AND (msg_type = 1 OR msg_type = 3)"
            ) {
                let iter = stmt.query_map([chat_id], |row| row.get::<_, Option<Vec<u8>>>(0));
                if let Ok(rows) = iter {
                    for row in rows.flatten() {
                        if let Some(name) = row.as_deref().and_then(extract_attachment_name) {
                            attachments.push(name);
                        }
                    }
                }
            }
        }

        // Single transaction so a partial delete can't strand orphan rows.
        let conn = self.db();
        conn.execute_batch("BEGIN TRANSACTION")
            .map_err(|e| MimirError::Io(format!("begin delete txn: {e}")))?;
        let txn_result: Result<(), MimirError> = (|| {
            conn.execute("DELETE FROM group_messages WHERE chat_id = ?1", [chat_id])
                .map_err(|e| MimirError::Io(format!("delete group messages: {e}")))?;
            conn.execute("DELETE FROM group_members WHERE chat_id = ?1", [chat_id])
                .map_err(|e| MimirError::Io(format!("delete group members: {e}")))?;
            conn.execute("DELETE FROM group_invites WHERE chat_id = ?1", [chat_id])
                .map_err(|e| MimirError::Io(format!("delete group invites: {e}")))?;
            conn.execute("DELETE FROM group_chats WHERE chat_id = ?1", [chat_id])
                .map_err(|e| MimirError::Io(format!("delete group chat: {e}")))?;
            Ok(())
        })();
        match txn_result {
            Ok(()) => conn.execute_batch("COMMIT")
                .map_err(|e| MimirError::Io(format!("commit delete txn: {e}")))?,
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                return Err(e);
            }
        }
        drop(conn);

        // Wipe the per-chat avatar directory in one call. New layout puts
        // chat.avatar AND every member's <pubkey>.avatar under here, so a
        // single rm -rf cleans both.
        let avatar_dir = self.resolve_avatar_path(&format!("group_avatars/{chat_id}"));
        if avatar_dir.exists() {
            if let Err(e) = std::fs::remove_dir_all(&avatar_dir) {
                eprintln!("delete_group_chat: failed to remove {avatar_dir:?}: {e}");
            }
        }
        // Also remove the (now-stale) pending invite avatar for this chat,
        // if any. invite_avatars/<chat_id>.avatar is keyed only by chat id.
        let invite_avatar = self.resolve_avatar_path(&format!("invite_avatars/{chat_id}.avatar"));
        if invite_avatar.exists() {
            let _ = std::fs::remove_file(&invite_avatar);
        }

        Ok(attachments)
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
        let sub = format!("group_avatars/{chat_id}");
        let path = self.save_avatar(&sub, "chat.avatar", &avatar_bytes)?;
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

    /// Record the mediator's subscriber/online counts for a chat.
    pub fn set_group_chat_counts(&self, chat_id: i64, subscribers: i32, online: i32) -> Result<(), MimirError> {
        self.db().execute(
            "UPDATE group_chats SET subscriber_count = ?2, online_count = ?3 WHERE chat_id = ?1",
            rusqlite::params![chat_id, subscribers, online],
        ).map_err(|e| MimirError::Io(format!("set_group_chat_counts: {e}")))?;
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

    /// Every registered mediator, whether or not it currently hosts a chat.
    ///
    /// Reads `mediators` rather than `group_chats`: a mediator the user added
    /// by hand, or learned about from an invite, must still be dialed at
    /// startup before any chat on it exists.
    pub fn get_known_mediators(&self) -> Vec<Vec<u8>> {
        let conn = self.db();
        let mut stmt = match conn.prepare(
            "SELECT pubkey FROM mediators ORDER BY is_default DESC, added_at, pubkey"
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
    let flags: i32 = row.get(14)?;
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
        is_channel: (flags & 0x01) != 0,
        is_public:  (flags & 0x02) != 0,
        subscriber_count: row.get(15)?,
        online_count: row.get(16)?,
    })
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

/// Extract `name` (the on-disk storage filename) from a JSON attachment
/// metadata blob. Mirrors the same helper in messages.rs / group_msg.rs;
/// duplicated here so this module stays standalone.
fn extract_attachment_name(data: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(data).ok()?;
    let json: serde_json::Value = serde_json::from_str(s).ok()?;
    json["name"].as_str().map(|s| s.to_string())
}

impl MimirStorage {
    /// Migrate from the broken intermediate avatar layout to the new
    /// per-chat-directory layout. Runs at every open (idempotent: short-
    /// circuits when the source files don't exist).
    ///
    /// Old layout (intermediate broken release):
    ///   group_avatars/<chat_id>.avatar          ← chat picture (file)
    ///   group_avatars/<chat_id>/<pubkey>.avatar ← member pictures (subdir)
    ///
    /// New layout:
    ///   group_avatars/<chat_id>/chat.avatar         ← chat picture
    ///   group_avatars/<chat_id>/<pubkey>.avatar    ← member pictures
    ///
    /// Why: `delete_group_chat` becomes `rm -rf group_avatars/<chat_id>/`,
    /// and a backup archive can copy a single subtree per chat.
    pub(crate) fn fix_group_avatars_layout(&self) -> Result<(), MimirError> {
        let root = self.resolve_avatar_path("group_avatars");
        if !root.exists() {
            return Ok(());
        }
        let entries = match std::fs::read_dir(&root) {
            Ok(e) => e,
            Err(_) => return Ok(()),
        };

        // Collect (chat_id, src_path) for any top-level <chat_id>.avatar
        // file we find. Skip everything else — directories belong, hidden
        // files / unrelated junk doesn't.
        let mut moves: Vec<(i64, std::path::PathBuf)> = Vec::new();
        for ent in entries.flatten() {
            let path = ent.path();
            if !path.is_file() { continue; }
            let stem = match path.file_stem().and_then(|s| s.to_str()) {
                Some(s) => s,
                None => continue,
            };
            let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
            if ext != "avatar" { continue; }
            let chat_id: i64 = match stem.parse() {
                Ok(n) => n,
                Err(_) => continue,
            };
            moves.push((chat_id, path));
        }

        if moves.is_empty() {
            return Ok(());
        }

        for (chat_id, src) in moves {
            let dest_dir = root.join(chat_id.to_string());
            if let Err(e) = std::fs::create_dir_all(&dest_dir) {
                eprintln!("fix_group_avatars_layout: mkdir {dest_dir:?}: {e}");
                continue;
            }
            let dest = dest_dir.join("chat.avatar");
            // If a destination already exists (e.g. user re-set the avatar
            // after the broken release), prefer the newer one and discard
            // the legacy file.
            if dest.exists() {
                let _ = std::fs::remove_file(&src);
            } else if let Err(e) = std::fs::rename(&src, &dest) {
                // Cross-device or permission failure — fall back to copy.
                if let Err(e2) = std::fs::copy(&src, &dest).and_then(|_| std::fs::remove_file(&src)) {
                    eprintln!("fix_group_avatars_layout: move {src:?} → {dest:?}: rename={e}, copy={e2}");
                    continue;
                }
            }

            // Update the DB row to the new relative path. Only rewrite if
            // it currently points at the legacy location, so we don't
            // clobber an empty (cleared) avatar value.
            let new_rel = format!("group_avatars/{chat_id}/chat.avatar");
            let legacy_rel = format!("group_avatars/{chat_id}.avatar");
            let conn = self.db();
            conn.execute(
                "UPDATE group_chats SET avatar = ?1
                 WHERE chat_id = ?2 AND avatar = ?3",
                rusqlite::params![new_rel, chat_id, legacy_rel],
            ).ok();
        }

        Ok(())
    }
}
