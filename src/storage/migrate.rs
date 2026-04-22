//! One-time migration from old Android SqlStorage database.

use crate::MimirError;
use super::MimirStorage;

impl MimirStorage {
    /// Migrate data from an old Android `data.db` into this storage.
    ///
    /// Opens `old_db_path` read-only and copies all tables into the new schema.
    /// Runs in a transaction — all or nothing.
    pub fn migrate_from_android(&self, old_db_path: String) -> Result<bool, MimirError> {
        let old = rusqlite::Connection::open_with_flags(
            &old_db_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        ).map_err(|e| MimirError::Io(format!("open old db: {e}")))?;

        let version: i32 = old.pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap_or(0);
        if version < 8 {
            return Err(MimirError::Io(format!(
                "old database version {version} too old (need >= 8 for group chats)"
            )));
        }

        let conn = self.db();
        conn.execute_batch("BEGIN TRANSACTION")
            .map_err(|e| MimirError::Io(format!("begin txn: {e}")))?;

        let result = self.do_migrate(&old, &conn, version);

        match result {
            Ok(_) => {
                conn.execute_batch("COMMIT")
                    .map_err(|e| MimirError::Io(format!("commit: {e}")))?;
                Ok(true)
            }
            Err(e) => {
                conn.execute_batch("ROLLBACK").ok();
                Err(e)
            }
        }
    }

    fn do_migrate(
        &self,
        old: &rusqlite::Connection,
        conn: &rusqlite::Connection,
        version: i32,
    ) -> Result<(), MimirError> {
        // ── Accounts ─────────────────────────────────────────────────────────
        {
            let mut stmt = old.prepare(
                "SELECT id, name, privkey, pubkey, client, info, avatar, updated FROM accounts"
            ).map_err(|e| MimirError::Io(format!("read accounts: {e}")))?;
            let mut rows = stmt.query([]).map_err(|e| MimirError::Io(e.to_string()))?;
            while let Some(row) = rows.next().map_err(|e| MimirError::Io(e.to_string()))? {
                let privkey: Vec<u8> = row.get(2).unwrap_or_default();
                let pubkey: Vec<u8> = row.get(3).unwrap_or_default();
                let client_id: i32 = row.get(4).unwrap_or(0);
                let name: String = row.get(1).unwrap_or_default();
                let info: String = row.get(5).unwrap_or_default();
                let avatar: String = row.get(6).unwrap_or_default();
                let updated: i64 = row.get(7).unwrap_or(0);
                conn.execute(
                    "INSERT OR REPLACE INTO accounts (id, name, info, avatar, privkey, pubkey, client_id, updated_at)
                     VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    rusqlite::params![name, info, avatar, privkey, pubkey, client_id, updated],
                ).map_err(|e| MimirError::Io(format!("insert account: {e}")))?;
            }
        }

        // ── Contacts ─────────────────────────────────────────────────────────
        {
            let mut stmt = old.prepare(
                "SELECT id, pubkey, name, info, avatar, updated, renamed, last_seen, muted FROM contacts"
            ).map_err(|e| MimirError::Io(format!("read contacts: {e}")))?;
            let mut rows = stmt.query([]).map_err(|e| MimirError::Io(e.to_string()))?;
            while let Some(row) = rows.next().map_err(|e| MimirError::Io(e.to_string()))? {
                conn.execute(
                    "INSERT OR REPLACE INTO contacts (id, pubkey, name, info, avatar, updated_at, renamed, last_seen, muted)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    rusqlite::params![
                        row.get::<_, i64>(0).unwrap_or(0),
                        row.get::<_, Vec<u8>>(1).unwrap_or_default(),
                        row.get::<_, String>(2).unwrap_or_default(),
                        row.get::<_, String>(3).unwrap_or_default(),
                        row.get::<_, String>(4).unwrap_or_default(),
                        row.get::<_, i64>(5).unwrap_or(0),
                        row.get::<_, i32>(6).unwrap_or(0),
                        row.get::<_, i64>(7).unwrap_or(0),
                        row.get::<_, i32>(8).unwrap_or(0),
                    ],
                ).map_err(|e| MimirError::Io(format!("insert contact: {e}")))?;
            }
        }

        // ── Peer addresses (ips table) ───────────────────────────────────────
        {
            let mut stmt = old.prepare(
                "SELECT id, client, address, port, priority, expiration FROM ips"
            ).map_err(|e| MimirError::Io(format!("read ips: {e}")))?;
            let mut rows = stmt.query([]).map_err(|e| MimirError::Io(e.to_string()))?;
            while let Some(row) = rows.next().map_err(|e| MimirError::Io(e.to_string()))? {
                conn.execute(
                    "INSERT OR REPLACE INTO peer_addresses (contact_id, client_id, address, port, priority, expiration)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    rusqlite::params![
                        row.get::<_, i64>(0).unwrap_or(0),
                        row.get::<_, i32>(1).unwrap_or(0),
                        row.get::<_, String>(2).unwrap_or_default(),
                        row.get::<_, i32>(3).unwrap_or(5050),
                        row.get::<_, i32>(4).unwrap_or(3),
                        row.get::<_, i64>(5).unwrap_or(3600),
                    ],
                ).ok(); // Ignore duplicates.
            }
        }

        // ── 1-to-1 Messages ─────────────────────────────────────────────────
        {
            let mut stmt = old.prepare(
                "SELECT id, contact, guid, replyTo, incoming, delivered, read, time, edit, type, message FROM messages"
            ).map_err(|e| MimirError::Io(format!("read messages: {e}")))?;
            let mut rows = stmt.query([]).map_err(|e| MimirError::Io(e.to_string()))?;
            while let Some(row) = rows.next().map_err(|e| MimirError::Io(e.to_string()))? {
                conn.execute(
                    "INSERT OR REPLACE INTO messages (id, contact_id, guid, reply_to, incoming, delivered, read, send_time, edit_time, msg_type, data)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                    rusqlite::params![
                        row.get::<_, i64>(0).unwrap_or(0),
                        row.get::<_, i64>(1).unwrap_or(0),
                        row.get::<_, i64>(2).unwrap_or(0),
                        row.get::<_, i64>(3).unwrap_or(0),
                        row.get::<_, i32>(4).unwrap_or(0),
                        row.get::<_, i32>(5).unwrap_or(0),
                        row.get::<_, i32>(6).unwrap_or(0),
                        row.get::<_, i64>(7).unwrap_or(0),
                        row.get::<_, i64>(8).unwrap_or(0),
                        row.get::<_, i32>(9).unwrap_or(0),
                        row.get::<_, Option<Vec<u8>>>(10).unwrap_or(None),
                    ],
                ).ok();
            }
        }

        // ── Group chats ──────────────────────────────────────────────────────
        let chat_ids: Vec<i64> = {
            let mut stmt = old.prepare(
                "SELECT chat_id, name, description, avatar, mediator_pubkey, owner_pubkey, shared_key,
                        created_at, updated_at, last_message_time, last_msg_id, unread_count, muted, read_only
                 FROM group_chats"
            ).map_err(|e| MimirError::Io(format!("read group_chats: {e}")))?;
            let mut rows = stmt.query([]).map_err(|e| MimirError::Io(e.to_string()))?;
            let mut ids = vec![];
            while let Some(row) = rows.next().map_err(|e| MimirError::Io(e.to_string()))? {
                let chat_id: i64 = row.get(0).unwrap_or(0);
                ids.push(chat_id);
                conn.execute(
                    "INSERT OR REPLACE INTO group_chats
                     (chat_id, name, description, avatar, mediator_pubkey, owner_pubkey, shared_key,
                      created_at, updated_at, last_message_time, last_msg_id, unread_count, muted, read_only)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                    rusqlite::params![
                        chat_id,
                        row.get::<_, String>(1).unwrap_or_default(),
                        row.get::<_, String>(2).unwrap_or_default(),
                        row.get::<_, String>(3).unwrap_or_default(),
                        row.get::<_, Vec<u8>>(4).unwrap_or_default(),
                        row.get::<_, Vec<u8>>(5).unwrap_or_default(),
                        row.get::<_, Vec<u8>>(6).unwrap_or_default(),
                        row.get::<_, i64>(7).unwrap_or(0),
                        row.get::<_, i64>(8).unwrap_or(0),
                        row.get::<_, i64>(9).unwrap_or(0),
                        row.get::<_, i64>(10).unwrap_or(0),
                        row.get::<_, i32>(11).unwrap_or(0),
                        row.get::<_, i32>(12).unwrap_or(0),
                        row.get::<_, i32>(13).unwrap_or(0),
                    ],
                ).map_err(|e| MimirError::Io(format!("insert group_chat: {e}")))?;
            }
            ids
        };

        // ── Dynamic tables per group chat ────────────────────────────────────
        for chat_id in &chat_ids {
            // Members
            let members_table = format!("members_{chat_id}");
            let query = format!(
                "SELECT id, pubkey, nickname, info, avatar, permissions, joined_at, updated, banned, online, gone, last_seen FROM \"{members_table}\""
            );
            if let Ok(mut stmt) = old.prepare(&query) {
                let mut rows = stmt.query([]).map_err(|e| MimirError::Io(e.to_string()))?;
                while let Some(row) = rows.next().map_err(|e| MimirError::Io(e.to_string()))? {
                    conn.execute(
                        "INSERT OR REPLACE INTO group_members
                         (id, chat_id, pubkey, nickname, info, avatar, permissions, joined_at, updated_at, banned, online, gone, last_seen)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                        rusqlite::params![
                            row.get::<_, i64>(0).unwrap_or(0),
                            chat_id,
                            row.get::<_, String>(1).unwrap_or_default(),
                            row.get::<_, String>(2).unwrap_or_default(),
                            row.get::<_, String>(3).unwrap_or_default(),
                            row.get::<_, String>(4).unwrap_or_default(),
                            row.get::<_, i32>(5).unwrap_or(16),
                            row.get::<_, i64>(6).unwrap_or(0),
                            row.get::<_, i64>(7).unwrap_or(0),
                            row.get::<_, i32>(8).unwrap_or(0),
                            row.get::<_, i32>(9).unwrap_or(0),
                            row.get::<_, i32>(10).unwrap_or(0),
                            row.get::<_, i64>(11).unwrap_or(0),
                        ],
                    ).ok();
                }
            }

            // Messages
            let messages_table = format!("messages_{chat_id}");
            let query = format!(
                "SELECT id, msg_id, guid, senderId, incoming, timestamp, type, system, data, delivered, read, replyTo FROM \"{messages_table}\""
            );
            if let Ok(mut stmt) = old.prepare(&query) {
                let mut rows = stmt.query([]).map_err(|e| MimirError::Io(e.to_string()))?;
                while let Some(row) = rows.next().map_err(|e| MimirError::Io(e.to_string()))? {
                    conn.execute(
                        "INSERT OR REPLACE INTO group_messages
                         (id, chat_id, msg_id, guid, sender_id, incoming, send_time, msg_type, system, data, delivered, read, reply_to)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                        rusqlite::params![
                            row.get::<_, i64>(0).unwrap_or(0),
                            chat_id,
                            row.get::<_, i64>(1).unwrap_or(0),
                            row.get::<_, i64>(2).unwrap_or(0),
                            row.get::<_, i64>(3).unwrap_or(-1),
                            row.get::<_, i32>(4).unwrap_or(1),
                            row.get::<_, i64>(5).unwrap_or(0),
                            row.get::<_, i32>(6).unwrap_or(1),
                            row.get::<_, i32>(7).unwrap_or(0),
                            row.get::<_, Option<Vec<u8>>>(8).unwrap_or(None),
                            row.get::<_, i32>(9).unwrap_or(0),
                            row.get::<_, i32>(10).unwrap_or(0),
                            row.get::<_, i64>(11).unwrap_or(0),
                        ],
                    ).ok();
                }
            }
        }

        // ── Group invites ────────────────────────────────────────────────────
        {
            let mut stmt = old.prepare(
                "SELECT id, chat_id, from_pubkey, timestamp, chat_name, chat_description, chat_avatar, encrypted_data, status
                 FROM group_invites"
            ).map_err(|e| MimirError::Io(format!("read invites: {e}")))?;
            let mut rows = stmt.query([]).map_err(|e| MimirError::Io(e.to_string()))?;
            while let Some(row) = rows.next().map_err(|e| MimirError::Io(e.to_string()))? {
                conn.execute(
                    "INSERT OR REPLACE INTO group_invites (id, chat_id, from_pubkey, timestamp, chat_name, chat_description, chat_avatar, encrypted_data, status)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                    rusqlite::params![
                        row.get::<_, i64>(0).unwrap_or(0),
                        row.get::<_, i64>(1).unwrap_or(0),
                        row.get::<_, Vec<u8>>(2).unwrap_or_default(),
                        row.get::<_, i64>(3).unwrap_or(0),
                        row.get::<_, String>(4).unwrap_or_default(),
                        row.get::<_, String>(5).unwrap_or_default(),
                        row.get::<_, String>(6).unwrap_or_default(),
                        row.get::<_, Vec<u8>>(7).unwrap_or_default(),
                        row.get::<_, i32>(8).unwrap_or(0),
                    ],
                ).ok();
            }
        }

        // ── Contact requests (version >= 19) ─────────────────────────────────
        if version >= 19 {
            let mut stmt = old.prepare(
                "SELECT id, pubkey, message, nickname, info, avatar, time FROM contact_requests"
            ).map_err(|e| MimirError::Io(format!("read contact_requests: {e}")))?;
            let mut rows = stmt.query([]).map_err(|e| MimirError::Io(e.to_string()))?;
            while let Some(row) = rows.next().map_err(|e| MimirError::Io(e.to_string()))? {
                conn.execute(
                    "INSERT OR REPLACE INTO contact_requests (id, pubkey, message, nickname, info, avatar, time)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    rusqlite::params![
                        row.get::<_, i64>(0).unwrap_or(0),
                        row.get::<_, Vec<u8>>(1).unwrap_or_default(),
                        row.get::<_, String>(2).unwrap_or_default(),
                        row.get::<_, String>(3).unwrap_or_default(),
                        row.get::<_, String>(4).unwrap_or_default(),
                        row.get::<_, String>(5).unwrap_or_default(),
                        row.get::<_, i64>(6).unwrap_or(0),
                    ],
                ).ok();
            }
        }

        // ── Drafts (version >= 13) ───────────────────────────────────────────
        if version >= 13 {
            let mut stmt = old.prepare(
                "SELECT chat_type, chat_id, text, media_uri, media_type, timestamp FROM drafts"
            ).map_err(|e| MimirError::Io(format!("read drafts: {e}")))?;
            let mut rows = stmt.query([]).map_err(|e| MimirError::Io(e.to_string()))?;
            while let Some(row) = rows.next().map_err(|e| MimirError::Io(e.to_string()))? {
                conn.execute(
                    "INSERT OR REPLACE INTO drafts (chat_type, chat_id, text, media_uri, media_type, timestamp)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    rusqlite::params![
                        row.get::<_, i32>(0).unwrap_or(0),
                        row.get::<_, i64>(1).unwrap_or(0),
                        row.get::<_, Option<String>>(2).unwrap_or(None),
                        row.get::<_, Option<String>>(3).unwrap_or(None),
                        row.get::<_, i32>(4).unwrap_or(0),
                        row.get::<_, i64>(5).unwrap_or(0),
                    ],
                ).ok();
            }
        }

        Ok(())
    }
}
