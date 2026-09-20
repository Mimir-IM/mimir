//! Group member CRUD operations.
//!
//! `pubkey` is stored as a raw 32-byte BLOB. Avatar filenames are still
//! hex-encoded so the on-disk filesystem stays printable and `ls`-friendly.

use crate::MimirError;
use super::{MimirStorage, StoredMember, MemberUpdate};

impl MimirStorage {
    pub fn update_member_info(
        &self, chat_id: i64, pubkey: Vec<u8>, nickname: Option<String>,
        info: Option<String>, avatar_bytes: Option<Vec<u8>>,
    ) -> Result<Option<String>, MimirError> {
        let now = now_ms();

        // Save avatar if provided. The filename keeps a hex stem so users
        // can identify members on disk; only the DB column is binary.
        let avatar_path = match avatar_bytes {
            Some(data) if !data.is_empty() => {
                let sub = format!("group_avatars/{chat_id}");
                let filename = format!("{}.avatar", hex::encode(&pubkey));
                Some(self.save_avatar(&sub, &filename, &data)?)
            }
            _ => None,
        };

        let conn = self.db();
        // Check if member exists.
        let exists: bool = conn.query_row(
            "SELECT 1 FROM group_members WHERE chat_id = ?1 AND pubkey = ?2",
            rusqlite::params![chat_id, &pubkey],
            |_| Ok(()),
        ).is_ok();

        if exists {
            // Update only provided fields.
            if let Some(ref nick) = nickname {
                conn.execute(
                    "UPDATE group_members SET nickname = ?1, updated_at = ?2 WHERE chat_id = ?3 AND pubkey = ?4",
                    rusqlite::params![nick, now, chat_id, &pubkey],
                ).ok();
            }
            if let Some(ref i) = info {
                conn.execute(
                    "UPDATE group_members SET info = ?1, updated_at = ?2 WHERE chat_id = ?3 AND pubkey = ?4",
                    rusqlite::params![i, now, chat_id, &pubkey],
                ).ok();
            }
            if let Some(ref path) = avatar_path {
                conn.execute(
                    "UPDATE group_members SET avatar = ?1, updated_at = ?2 WHERE chat_id = ?3 AND pubkey = ?4",
                    rusqlite::params![path, now, chat_id, &pubkey],
                ).ok();
            }
        } else {
            conn.execute(
                "INSERT INTO group_members (chat_id, pubkey, nickname, info, avatar, joined_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
                rusqlite::params![
                    chat_id, &pubkey,
                    nickname.as_deref().unwrap_or(""),
                    info.as_deref().unwrap_or(""),
                    avatar_path.as_deref().unwrap_or(""),
                    now
                ],
            ).map_err(|e| MimirError::Io(format!("insert member: {e}")))?;
        }

        Ok(avatar_path)
    }

    pub fn get_member_info(&self, chat_id: i64, pubkey: Vec<u8>) -> Option<StoredMember> {
        let conn = self.db();
        conn.query_row(
            "SELECT id, chat_id, pubkey, nickname, info, avatar, permissions, joined_at, updated_at,
                    banned, online, gone, last_seen
             FROM group_members WHERE chat_id = ?1 AND pubkey = ?2",
            rusqlite::params![chat_id, &pubkey],
            |row| read_member(row),
        ).ok()
    }

    pub fn get_members(&self, chat_id: i64) -> Vec<StoredMember> {
        let conn = self.db();
        let mut stmt = match conn.prepare(
            "SELECT id, chat_id, pubkey, nickname, info, avatar, permissions, joined_at, updated_at,
                    banned, online, gone, last_seen
             FROM group_members WHERE chat_id = ?1 AND banned = 0 AND gone = 0
             ORDER BY nickname"
        ) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        stmt.query_map([chat_id], |row| read_member(row))
            .map(|rows| rows.filter_map(|r| r.ok()).collect())
            .unwrap_or_default()
    }

    pub fn get_member_count(&self, chat_id: i64) -> i32 {
        let conn = self.db();
        conn.query_row(
            "SELECT COUNT(*) FROM group_members WHERE chat_id = ?1 AND banned = 0 AND gone = 0",
            [chat_id], |row| row.get(0),
        ).unwrap_or(0)
    }

    /// Number of active members currently marked online.
    pub fn get_online_member_count(&self, chat_id: i64) -> i32 {
        let conn = self.db();
        conn.query_row(
            "SELECT COUNT(*) FROM group_members
             WHERE chat_id = ?1 AND banned = 0 AND gone = 0 AND online = 1",
            [chat_id], |row| row.get(0),
        ).unwrap_or(0)
    }

    /// Whether a specific member is currently marked online. Returns `false`
    /// for banned/gone members or unknown pubkeys.
    pub fn is_member_online(&self, chat_id: i64, pubkey: Vec<u8>) -> bool {
        let conn = self.db();
        conn.query_row(
            "SELECT online FROM group_members
             WHERE chat_id = ?1 AND pubkey = ?2 AND banned = 0 AND gone = 0",
            rusqlite::params![chat_id, &pubkey],
            |row| row.get::<_, i32>(0),
        ).map(|v| v != 0).unwrap_or(false)
    }

    pub fn update_members_bulk(&self, chat_id: i64, members: Vec<MemberUpdate>) -> Result<(), MimirError> {
        let conn = self.db();
        for m in members {
            // Upsert: update if exists, insert if not.
            let exists: bool = conn.query_row(
                "SELECT 1 FROM group_members WHERE chat_id = ?1 AND pubkey = ?2",
                rusqlite::params![chat_id, &m.pubkey], |_| Ok(()),
            ).is_ok();

            if exists {
                // A pubkey appearing in the mediator's authoritative get_members
                // response is, by definition, not gone or banned on the server.
                // Reset both flags — otherwise a stale UserLeft/UserBanned system
                // message (e.g. a replayed sync) can leave the row hidden from
                // get_members forever even after the server reinstates the member.
                conn.execute(
                    "UPDATE group_members SET permissions = ?1, online = ?2, last_seen = ?3,
                            gone = 0, banned = 0
                     WHERE chat_id = ?4 AND pubkey = ?5",
                    rusqlite::params![m.permissions as i32, m.online as i32, m.last_seen, chat_id, &m.pubkey],
                ).ok();
            } else {
                let now = now_ms();
                conn.execute(
                    "INSERT INTO group_members (chat_id, pubkey, permissions, online, last_seen, joined_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
                    rusqlite::params![chat_id, &m.pubkey, m.permissions as i32, m.online as i32, m.last_seen, now],
                ).ok();
            }
        }
        Ok(())
    }

    /// Record a member's presence, creating the row if we have not met them yet.
    ///
    /// An upsert rather than a bare UPDATE because of the order a join arrives
    /// in: the mediator announces the new member and reports them online before
    /// anything creates their local row — that only happens tens of
    /// milliseconds later, when their member-info push lands. An UPDATE matched
    /// nothing and the flag was lost until the next subscribe resynced the
    /// member list. `permissions` is left at the column default here; the next
    /// `get_members` sync is what carries the authoritative value.
    ///
    /// `updated_at` is deliberately not touched on conflict: it tracks when a
    /// member's *profile* last changed (that is what `get_latest_member_update`
    /// reports), and a presence blip is not a profile change.
    pub fn update_member_online(&self, chat_id: i64, pubkey: Vec<u8>, online: bool, last_seen: i64) -> Result<(), MimirError> {
        let conn = self.db();
        let now = now_ms();
        conn.execute(
            "INSERT INTO group_members (chat_id, pubkey, online, last_seen, joined_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5)
             ON CONFLICT(chat_id, pubkey) DO UPDATE SET
                 online = excluded.online, last_seen = excluded.last_seen",
            rusqlite::params![chat_id, &pubkey, online as i32, last_seen, now],
        ).map_err(|e| MimirError::Io(format!("update_member_online: {e}")))?;
        Ok(())
    }

    /// Record a member the mediator has announced as added, creating the row
    /// if we have not met them yet and clearing a stale soft-delete.
    ///
    /// The counterpart to [`Self::delete_member`]: without it a member who
    /// leaves and rejoins stays hidden, because `gone` is only ever cleared by
    /// the next full `get_members` sync. `permissions` is left at the column
    /// default — the announcement does not carry one, and both join paths
    /// (invite accept and public link) grant exactly that on the mediator.
    pub fn reinstate_member(&self, chat_id: i64, pubkey: Vec<u8>) -> Result<(), MimirError> {
        let conn = self.db();
        conn.execute(
            "INSERT INTO group_members (chat_id, pubkey, joined_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(chat_id, pubkey) DO UPDATE SET gone = 0, banned = 0",
            rusqlite::params![chat_id, &pubkey, now_ms()],
        ).map_err(|e| MimirError::Io(format!("reinstate_member: {e}")))?;
        Ok(())
    }

    pub fn delete_member(&self, chat_id: i64, pubkey: Vec<u8>) -> Result<(), MimirError> {
        let conn = self.db();
        conn.execute(
            "UPDATE group_members SET gone = 1 WHERE chat_id = ?1 AND pubkey = ?2",
            rusqlite::params![chat_id, &pubkey],
        ).map_err(|e| MimirError::Io(format!("delete_member: {e}")))?;
        Ok(())
    }

    pub fn get_latest_member_update(&self, chat_id: i64) -> i64 {
        let conn = self.db();
        conn.query_row(
            "SELECT COALESCE(MAX(updated_at), 0) FROM group_members WHERE chat_id = ?1",
            [chat_id], |row| row.get(0),
        ).unwrap_or(0)
    }

    pub fn get_member_pubkey(&self, chat_id: i64, member_id: i64) -> Option<Vec<u8>> {
        let conn = self.db();
        conn.query_row(
            "SELECT pubkey FROM group_members WHERE chat_id = ?1 AND id = ?2",
            rusqlite::params![chat_id, member_id], |row| row.get::<_, Vec<u8>>(0),
        ).ok()
    }

    pub fn get_member_nickname(&self, chat_id: i64, member_id: i64) -> Option<String> {
        let conn = self.db();
        conn.query_row(
            "SELECT nickname FROM group_members WHERE chat_id = ?1 AND id = ?2",
            rusqlite::params![chat_id, member_id], |row| row.get(0),
        ).ok()
    }
}

fn read_member(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredMember> {
    Ok(StoredMember {
        id: row.get(0)?,
        chat_id: row.get(1)?,
        pubkey: row.get(2)?,
        nickname: row.get(3)?,
        info: row.get(4)?,
        avatar: row.get(5)?,
        permissions: row.get(6)?,
        joined_at: row.get(7)?,
        updated_at: row.get(8)?,
        banned: row.get::<_, i32>(9)? != 0,
        online: row.get::<_, i32>(10)? != 0,
        gone: row.get::<_, i32>(11)? != 0,
        last_seen: row.get(12)?,
    })
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}
