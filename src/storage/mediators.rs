//! Registered mediators: the servers this user is willing to talk to.
//!
//! A mediator is identified solely by its 32-byte Ed25519 pubkey. The protocol
//! carries no server name, so `name` here is a local label the user assigns —
//! "Family", "Work" — and is empty until they set one. Exactly one row carries
//! `is_default`, which is the mediator new group chats are created on.
//!
//! The table is seeded from `group_chats` on every open (see
//! `schema::backfill_mediators`) and from `AppConfig::default_mediators` at
//! startup, so it is always a superset of the mediators actually in use.

use crate::MimirError;
use super::{MimirStorage, StoredMediator, StoredMediatorInvitation};

impl MimirStorage {
    /// Register `pubkey`, or update the label of an existing registration.
    ///
    /// An empty `name` never clears an existing label: startup seeding passes
    /// `""` for config-supplied mediators, and that must not wipe a name the
    /// user typed.
    pub fn add_mediator(&self, pubkey: Vec<u8>, name: String) -> Result<(), MimirError> {
        if pubkey.len() != 32 {
            return Err(MimirError::Protocol("mediator pubkey must be 32 bytes".into()));
        }
        let conn = self.db();
        // An explicit add overrides an earlier removal, so the mediator is
        // eligible for automatic seeding again.
        conn.execute("DELETE FROM dismissed_mediators WHERE pubkey = ?1", [&pubkey])
            .map_err(|e| MimirError::Io(format!("undismiss mediator: {e}")))?;
        conn.execute(
            "INSERT INTO mediators (pubkey, name, added_at, is_default)
             VALUES (?1, ?2, ?3, 0)
             ON CONFLICT(pubkey) DO UPDATE SET
                 name = CASE WHEN ?2 = '' THEN mediators.name ELSE ?2 END",
            rusqlite::params![pubkey, name, now_ms()],
        ).map_err(|e| MimirError::Io(format!("add_mediator: {e}")))?;

        // First mediator ever registered becomes the default, so `create_group`
        // has something to aim at without the user visiting settings.
        conn.execute(
            "UPDATE mediators SET is_default = 1
             WHERE pubkey = ?1
               AND NOT EXISTS (SELECT 1 FROM mediators WHERE is_default = 1)",
            rusqlite::params![pubkey],
        ).map_err(|e| MimirError::Io(format!("add_mediator default: {e}")))?;
        Ok(())
    }

    /// Register a mediator supplied by config at startup, unless the user has
    /// removed it before.
    ///
    /// Distinct from [`add_mediator`] on purpose: that one is an explicit user
    /// action and clears any earlier removal, while this one is an automatic
    /// bootstrap that must respect it. Without the distinction, deleting a
    /// built-in default would silently come back on the next launch.
    pub fn seed_mediator(&self, pubkey: Vec<u8>) -> Result<(), MimirError> {
        {
            let conn = self.db();
            let dismissed: i64 = conn.query_row(
                "SELECT COUNT(*) FROM dismissed_mediators WHERE pubkey = ?1",
                [&pubkey], |row| row.get(0),
            ).unwrap_or(0);
            if dismissed > 0 {
                return Ok(());
            }
        }
        self.add_mediator(pubkey, String::new())
    }

    /// All registered mediators, default first, then oldest-registered first.
    pub fn get_mediators(&self) -> Vec<StoredMediator> {
        let conn = self.db();
        let mut stmt = match conn.prepare(
            "SELECT m.pubkey, m.name, m.added_at, m.is_default,
                    (SELECT COUNT(*) FROM group_chats g WHERE g.mediator_pubkey = m.pubkey)
             FROM mediators m
             ORDER BY m.is_default DESC, m.added_at, m.pubkey"
        ) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        stmt.query_map([], |row| Ok(StoredMediator {
            pubkey: row.get(0)?,
            name: row.get(1)?,
            added_at: row.get(2)?,
            is_default: row.get::<_, i32>(3)? != 0,
            chat_count: row.get(4)?,
        })).map(|rows| rows.filter_map(|r| r.ok()).collect()).unwrap_or_default()
    }

    pub fn rename_mediator(&self, pubkey: Vec<u8>, name: String) -> Result<(), MimirError> {
        let conn = self.db();
        let n = conn.execute(
            "UPDATE mediators SET name = ?1 WHERE pubkey = ?2",
            rusqlite::params![name, pubkey],
        ).map_err(|e| MimirError::Io(format!("rename_mediator: {e}")))?;
        if n == 0 {
            return Err(MimirError::Io("mediator not found".into()));
        }
        Ok(())
    }

    /// Make `pubkey` the mediator new group chats are created on.
    pub fn set_default_mediator(&self, pubkey: Vec<u8>) -> Result<(), MimirError> {
        let conn = self.db();
        let known: i64 = conn.query_row(
            "SELECT COUNT(*) FROM mediators WHERE pubkey = ?1", [&pubkey], |row| row.get(0),
        ).unwrap_or(0);
        if known == 0 {
            return Err(MimirError::Io("mediator not found".into()));
        }
        conn.execute("UPDATE mediators SET is_default = 0 WHERE is_default = 1", [])
            .map_err(|e| MimirError::Io(format!("clear default mediator: {e}")))?;
        conn.execute(
            "UPDATE mediators SET is_default = 1 WHERE pubkey = ?1",
            rusqlite::params![pubkey],
        ).map_err(|e| MimirError::Io(format!("set_default_mediator: {e}")))?;
        Ok(())
    }

    /// The mediator new group chats are created on, if any is registered.
    pub fn get_default_mediator(&self) -> Option<Vec<u8>> {
        let conn = self.db();
        conn.query_row(
            "SELECT pubkey FROM mediators WHERE is_default = 1 LIMIT 1",
            [], |row| row.get::<_, Vec<u8>>(0),
        ).ok()
    }

    /// Unregister a mediator.
    ///
    /// Refused while group chats still live on it — dropping the registration
    /// would leave those chats unreachable with no way to re-dial the server.
    /// Leave the chats first. If the removed row was the default, the
    /// oldest remaining mediator inherits the flag.
    pub fn delete_mediator(&self, pubkey: Vec<u8>) -> Result<(), MimirError> {
        let conn = self.db();
        let chats: i64 = conn.query_row(
            "SELECT COUNT(*) FROM group_chats WHERE mediator_pubkey = ?1",
            [&pubkey], |row| row.get(0),
        ).unwrap_or(0);
        if chats > 0 {
            return Err(MimirError::Io(format!("mediator still hosts {chats} chat(s)")));
        }
        conn.execute("DELETE FROM mediators WHERE pubkey = ?1", [&pubkey])
            .map_err(|e| MimirError::Io(format!("delete_mediator: {e}")))?;
        // Remember the removal so startup seeding does not undo it.
        conn.execute(
            "INSERT OR IGNORE INTO dismissed_mediators (pubkey) VALUES (?1)", [&pubkey],
        ).map_err(|e| MimirError::Io(format!("dismiss mediator: {e}")))?;
        conn.execute(
            "UPDATE mediators SET is_default = 1
             WHERE pubkey = (SELECT pubkey FROM mediators ORDER BY added_at, pubkey LIMIT 1)
               AND NOT EXISTS (SELECT 1 FROM mediators WHERE is_default = 1)",
            [],
        ).map_err(|e| MimirError::Io(format!("promote default mediator: {e}")))?;
        Ok(())
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

// ── Group-invite notices ─────────────────────────────────────────────────────
//
// A notice points at a mediator the user may not know about; the invite itself
// stays on that mediator and is pushed once the client authenticates. So the
// only state kept here is "someone wants me to talk to this server", plus the
// outgoing queue for notices we could not deliver yet.

impl MimirStorage {
    /// Record an incoming notice. Re-notifying about the same mediator
    /// refreshes who asked and when rather than stacking up rows.
    pub fn add_mediator_invitation(
        &self, mediator_pubkey: Vec<u8>, from_pubkey: Vec<u8>,
    ) -> Result<(), MimirError> {
        if mediator_pubkey.len() != 32 {
            return Err(MimirError::Protocol("mediator pubkey must be 32 bytes".into()));
        }
        let conn = self.db();
        conn.execute(
            "INSERT INTO mediator_invitations (mediator_pubkey, from_pubkey, time)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(mediator_pubkey) DO UPDATE SET from_pubkey = ?2, time = ?3",
            rusqlite::params![mediator_pubkey, from_pubkey, now_ms()],
        ).map_err(|e| MimirError::Io(format!("add_mediator_invitation: {e}")))?;
        Ok(())
    }

    pub fn get_mediator_invitations(&self) -> Vec<StoredMediatorInvitation> {
        let conn = self.db();
        let mut stmt = match conn.prepare(
            "SELECT mediator_pubkey, from_pubkey, time FROM mediator_invitations ORDER BY time DESC"
        ) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        stmt.query_map([], |row| Ok(StoredMediatorInvitation {
            mediator_pubkey: row.get(0)?,
            from_pubkey: row.get(1)?,
            time: row.get(2)?,
        })).map(|rows| rows.filter_map(|r| r.ok()).collect()).unwrap_or_default()
    }

    pub fn delete_mediator_invitation(&self, mediator_pubkey: Vec<u8>) -> Result<(), MimirError> {
        let conn = self.db();
        conn.execute(
            "DELETE FROM mediator_invitations WHERE mediator_pubkey = ?1",
            rusqlite::params![mediator_pubkey],
        ).map_err(|e| MimirError::Io(format!("delete_mediator_invitation: {e}")))?;
        Ok(())
    }

    /// Queue a notice to `pubkey` about `mediator_pubkey`.
    pub fn queue_invite_notice(
        &self, pubkey: Vec<u8>, mediator_pubkey: Vec<u8>,
    ) -> Result<(), MimirError> {
        let conn = self.db();
        conn.execute(
            "INSERT INTO outgoing_invite_notices (pubkey, mediator_pubkey, time)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(pubkey, mediator_pubkey) DO UPDATE SET time = ?3",
            rusqlite::params![pubkey, mediator_pubkey, now_ms()],
        ).map_err(|e| MimirError::Io(format!("queue_invite_notice: {e}")))?;
        Ok(())
    }

    /// Mediator pubkeys still queued for `pubkey`.
    pub fn get_pending_invite_notices(&self, pubkey: Vec<u8>) -> Vec<Vec<u8>> {
        let conn = self.db();
        let mut stmt = match conn.prepare(
            "SELECT mediator_pubkey FROM outgoing_invite_notices WHERE pubkey = ?1 ORDER BY time"
        ) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        stmt.query_map([&pubkey], |row| row.get::<_, Vec<u8>>(0))
            .map(|rows| rows.filter_map(|r| r.ok()).collect())
            .unwrap_or_default()
    }

    /// Contacts with at least one undelivered notice, so the periodic retry
    /// loop knows to dial them.
    pub fn get_contacts_with_pending_notices(&self) -> Vec<Vec<u8>> {
        let conn = self.db();
        let mut stmt = match conn.prepare(
            "SELECT DISTINCT pubkey FROM outgoing_invite_notices"
        ) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        stmt.query_map([], |row| row.get::<_, Vec<u8>>(0))
            .map(|rows| rows.filter_map(|r| r.ok()).collect())
            .unwrap_or_default()
    }

    pub fn clear_invite_notice(&self, pubkey: Vec<u8>, mediator_pubkey: Vec<u8>) {
        let conn = self.db();
        let _ = conn.execute(
            "DELETE FROM outgoing_invite_notices WHERE pubkey = ?1 AND mediator_pubkey = ?2",
            rusqlite::params![pubkey, mediator_pubkey],
        );
    }
}
