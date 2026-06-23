//! Reaction aggregation for 1-to-1 and group chat messages.
//!
//! Reactions are not a separate table — they live in the regular `messages`
//! (P2P) and `group_messages` tables with `msg_type = 10`, `reply_to` pointing
//! at the target message's GUID, and a JSON payload `{"emoji": "…", "replyTo": …}`.
//! An empty `emoji` means "reaction removed" (toggle-off); only the newest
//! reaction per sender counts.

use std::collections::HashMap;

use crate::MimirError;
use super::{MimirStorage, Reaction, ReactionTarget};

const MSG_TYPE_REACTION: i32 = 10;

/// Key used to de-duplicate reactions so that a single sender only
/// contributes one emoji at a time. For P2P the `contact_id` alone would
/// work (there are only two parties), but including `incoming` keeps a
/// uniform key for both schemas.
type SenderKey = (i64, bool);

struct RawReaction {
    sender_key: SenderKey,
    /// Sender identity reported in the result: -1 for "me" in P2P,
    /// contact_id for the peer; group_members.id for group chats.
    sender_id: i64,
    emoji: String,
    send_time: i64,
}

impl MimirStorage {
    // ── P2P ──────────────────────────────────────────────────────────────────

    pub fn get_reactions_for_message(&self, contact_id: i64, target_guid: i64) -> Vec<Reaction> {
        let conn = self.db();
        let mut stmt = match conn.prepare(
            "SELECT data, incoming, send_time FROM messages
             WHERE contact_id = ?1 AND reply_to = ?2 AND msg_type = ?3
             ORDER BY send_time ASC"
        ) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        let rows = stmt.query_map(
            rusqlite::params![contact_id, target_guid, MSG_TYPE_REACTION],
            |row| {
                let data: Option<Vec<u8>> = row.get(0)?;
                let incoming: bool = row.get::<_, i32>(1)? != 0;
                let send_time: i64 = row.get(2)?;
                Ok((data, incoming, send_time))
            },
        );
        let raw: Vec<RawReaction> = match rows {
            Ok(it) => it.filter_map(|r| r.ok())
                .filter_map(|(data, incoming, send_time)| {
                    let emoji = parse_emoji(data.as_deref())?;
                    let sender_id = if incoming { contact_id } else { -1 };
                    Some(RawReaction {
                        sender_key: (contact_id, incoming),
                        sender_id,
                        emoji,
                        send_time,
                    })
                })
                .collect(),
            Err(_) => return vec![],
        };
        aggregate(raw)
    }

    pub fn get_user_reaction(&self, contact_id: i64, target_guid: i64) -> Option<String> {
        let conn = self.db();
        conn.query_row(
            "SELECT data FROM messages
             WHERE contact_id = ?1 AND reply_to = ?2 AND msg_type = ?3 AND incoming = 0
             ORDER BY send_time DESC LIMIT 1",
            rusqlite::params![contact_id, target_guid, MSG_TYPE_REACTION],
            |row| row.get::<_, Option<Vec<u8>>>(0),
        ).ok().flatten()
            .and_then(|d| parse_emoji(Some(&d)))
            .filter(|e| !e.is_empty())
    }

    pub fn get_unseen_reactions_count(&self, contact_id: i64) -> u32 {
        let conn = self.db();
        conn.query_row(
            "SELECT COUNT(*) FROM messages
             WHERE contact_id = ?1 AND incoming = 1 AND read = 0 AND msg_type = ?2
             AND reply_to IN (SELECT guid FROM messages WHERE contact_id = ?1 AND incoming = 0)",
            rusqlite::params![contact_id, MSG_TYPE_REACTION],
            |row| row.get::<_, i64>(0),
        ).unwrap_or(0).max(0) as u32
    }

    pub fn get_first_unseen_reaction(&self, contact_id: i64) -> Option<ReactionTarget> {
        let conn = self.db();
        conn.query_row(
            "SELECT guid, reply_to FROM messages
             WHERE contact_id = ?1 AND incoming = 1 AND read = 0 AND msg_type = ?2
             AND reply_to IN (SELECT guid FROM messages WHERE contact_id = ?1 AND incoming = 0)
             ORDER BY send_time ASC LIMIT 1",
            rusqlite::params![contact_id, MSG_TYPE_REACTION],
            |row| Ok(ReactionTarget { reaction_guid: row.get(0)?, target_guid: row.get(1)? }),
        ).ok()
    }

    pub fn mark_reaction_as_seen(&self, contact_id: i64, reaction_guid: i64) -> Result<(), MimirError> {
        let conn = self.db();
        conn.execute(
            "UPDATE messages SET read = 1
             WHERE contact_id = ?1 AND guid = ?2 AND msg_type = ?3",
            rusqlite::params![contact_id, reaction_guid, MSG_TYPE_REACTION],
        ).map_err(|e| MimirError::Io(format!("mark_reaction_as_seen: {e}")))?;
        Ok(())
    }

    pub fn mark_reactions_as_seen_for_message(&self, contact_id: i64, target_guid: i64) -> u32 {
        let conn = self.db();
        conn.execute(
            "UPDATE messages SET read = 1
             WHERE contact_id = ?1 AND reply_to = ?2 AND msg_type = ?3 AND read = 0",
            rusqlite::params![contact_id, target_guid, MSG_TYPE_REACTION],
        ).unwrap_or(0) as u32
    }

    // ── Group ────────────────────────────────────────────────────────────────

    pub fn get_reactions_for_group_message(&self, chat_id: i64, target_guid: i64) -> Vec<Reaction> {
        let conn = self.db();
        let mut stmt = match conn.prepare(
            "SELECT data, sender_id, incoming, send_time FROM group_messages
             WHERE chat_id = ?1 AND reply_to = ?2 AND msg_type = ?3
             ORDER BY send_time ASC"
        ) {
            Ok(s) => s,
            Err(_) => return vec![],
        };
        let rows = stmt.query_map(
            rusqlite::params![chat_id, target_guid, MSG_TYPE_REACTION],
            |row| {
                let data: Option<Vec<u8>> = row.get(0)?;
                let sender_id: i64 = row.get(1)?;
                let incoming: bool = row.get::<_, i32>(2)? != 0;
                let send_time: i64 = row.get(3)?;
                Ok((data, sender_id, incoming, send_time))
            },
        );
        let raw: Vec<RawReaction> = match rows {
            Ok(it) => it.filter_map(|r| r.ok())
                .filter_map(|(data, sender_id, incoming, send_time)| {
                    let emoji = parse_emoji(data.as_deref())?;
                    Some(RawReaction {
                        sender_key: (sender_id, incoming),
                        sender_id,
                        emoji,
                        send_time,
                    })
                })
                .collect(),
            Err(_) => return vec![],
        };
        aggregate(raw)
    }

    pub fn get_user_group_reaction(&self, chat_id: i64, target_guid: i64) -> Option<String> {
        let conn = self.db();
        conn.query_row(
            "SELECT data FROM group_messages
             WHERE chat_id = ?1 AND reply_to = ?2 AND msg_type = ?3 AND incoming = 0
             ORDER BY send_time DESC LIMIT 1",
            rusqlite::params![chat_id, target_guid, MSG_TYPE_REACTION],
            |row| row.get::<_, Option<Vec<u8>>>(0),
        ).ok().flatten()
            .and_then(|d| parse_emoji(Some(&d)))
            .filter(|e| !e.is_empty())
    }

    pub fn get_group_unseen_reactions_count(&self, chat_id: i64) -> u32 {
        let conn = self.db();
        conn.query_row(
            "SELECT COUNT(*) FROM group_messages
             WHERE chat_id = ?1 AND incoming = 1 AND read = 0 AND msg_type = ?2
             AND reply_to IN (SELECT guid FROM group_messages WHERE chat_id = ?1 AND incoming = 0)",
            rusqlite::params![chat_id, MSG_TYPE_REACTION],
            |row| row.get::<_, i64>(0),
        ).unwrap_or(0).max(0) as u32
    }

    pub fn get_first_unseen_group_reaction(&self, chat_id: i64) -> Option<ReactionTarget> {
        let conn = self.db();
        conn.query_row(
            "SELECT guid, reply_to FROM group_messages
             WHERE chat_id = ?1 AND incoming = 1 AND read = 0 AND msg_type = ?2
             AND reply_to IN (SELECT guid FROM group_messages WHERE chat_id = ?1 AND incoming = 0)
             ORDER BY send_time ASC LIMIT 1",
            rusqlite::params![chat_id, MSG_TYPE_REACTION],
            |row| Ok(ReactionTarget { reaction_guid: row.get(0)?, target_guid: row.get(1)? }),
        ).ok()
    }

    pub fn mark_group_reaction_as_seen(&self, chat_id: i64, reaction_guid: i64) -> Result<(), MimirError> {
        let conn = self.db();
        conn.execute(
            "UPDATE group_messages SET read = 1
             WHERE chat_id = ?1 AND guid = ?2 AND msg_type = ?3",
            rusqlite::params![chat_id, reaction_guid, MSG_TYPE_REACTION],
        ).map_err(|e| MimirError::Io(format!("mark_group_reaction_as_seen: {e}")))?;
        Ok(())
    }

    pub fn mark_group_reactions_as_seen_for_message(&self, chat_id: i64, target_guid: i64) -> u32 {
        let conn = self.db();
        conn.execute(
            "UPDATE group_messages SET read = 1
             WHERE chat_id = ?1 AND reply_to = ?2 AND msg_type = ?3 AND read = 0",
            rusqlite::params![chat_id, target_guid, MSG_TYPE_REACTION],
        ).unwrap_or(0) as u32
    }
}

/// Parse `emoji` field out of the reaction JSON payload.
/// Returns `Some("")` for toggle-off reactions, `None` if the payload is malformed.
fn parse_emoji(data: Option<&[u8]>) -> Option<String> {
    let bytes = data?;
    let s = std::str::from_utf8(bytes).ok()?;
    let json: serde_json::Value = serde_json::from_str(s).ok()?;
    Some(json.get("emoji").and_then(|v| v.as_str()).unwrap_or("").to_string())
}

/// Collapse raw reactions (multiple per sender) into the per-emoji aggregate.
/// Keeps only the newest row per `sender_key`; drops empty emojis; orders
/// emojis by the time they were first reacted with (stable output).
fn aggregate(raw: Vec<RawReaction>) -> Vec<Reaction> {
    // Dedupe by sender, keeping the newest.
    let mut latest: HashMap<SenderKey, RawReaction> = HashMap::new();
    for r in raw {
        match latest.get(&r.sender_key) {
            Some(existing) if existing.send_time >= r.send_time => {}
            _ => { latest.insert(r.sender_key, r); }
        }
    }

    // Stable iteration order: by send_time ASC, then sender_id for ties.
    let mut entries: Vec<RawReaction> = latest.into_values().collect();
    entries.sort_by(|a, b| a.send_time.cmp(&b.send_time).then(a.sender_id.cmp(&b.sender_id)));

    // Capture "my" emoji (incoming = false) for the user_reacted flag.
    let my_emoji = entries.iter()
        .rev()
        .find(|r| !r.sender_key.1 && !r.emoji.is_empty())
        .map(|r| r.emoji.clone());

    // Group by emoji, preserving first-seen order.
    let mut order: Vec<String> = Vec::new();
    let mut buckets: HashMap<String, Vec<i64>> = HashMap::new();
    for r in entries {
        if r.emoji.is_empty() { continue; }
        let entry = buckets.entry(r.emoji.clone()).or_insert_with(|| {
            order.push(r.emoji.clone());
            Vec::new()
        });
        entry.push(r.sender_id);
    }

    order.into_iter()
        .map(|emoji| {
            let senders = buckets.remove(&emoji).unwrap_or_default();
            Reaction {
                user_reacted: my_emoji.as_deref() == Some(emoji.as_str()),
                count: senders.len() as u32,
                senders,
                emoji,
            }
        })
        .collect()
}
