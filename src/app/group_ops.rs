//! High-level group operations — subscribe, sync, resend.

use tracing::{info, warn, error};
use crate::crypto;
use crate::messages;
use super::inner::AppInner;
use super::member_info;

/// Called when mediator connection established — subscribe to all chats on this mediator.
pub(crate) fn on_mediator_connected(inner: &AppInner, mediator_pubkey: &[u8]) {
    if inner.mediator().is_none() { return; }
    let chats = inner.storage.get_group_chats();
    let matching: Vec<_> = chats.iter()
        .filter(|c| c.mediator_pubkey == mediator_pubkey)
        .collect();
    info!(
        "mediator {} connected — subscribing to {} chat(s)",
        hex::encode(&mediator_pubkey[..4]), matching.len(),
    );
    for chat in matching {
        subscribe_and_sync(inner, chat.chat_id, mediator_pubkey);
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}

/// Subscribe to a chat, sync members + messages, resend undelivered.
pub(crate) fn subscribe_and_sync(inner: &AppInner, chat_id: i64, mediator_pubkey: &[u8]) {
    let mediator = match inner.mediator() {
        Some(m) => m,
        None => {
            warn!("subscribe_and_sync({chat_id}): no mediator node");
            return;
        }
    };

    // Mark as subscribed early to prevent duplicate sync from on_subscribed callback.
    {
        let mut subs = inner.subscribed_chats.lock().unwrap();
        if !subs.insert(chat_id) {
            info!("subscribe_and_sync({chat_id}): already subscribed, skipping");
            return;
        }
    }

    let is_channel = inner.storage.get_group_chat(chat_id).map(|c| c.is_channel).unwrap_or(false);

    info!("subscribing to group {chat_id}…");
    match mediator.subscribe(mediator_pubkey.to_vec(), chat_id) {
        Ok(info) => {
            info!("group {chat_id}: SUBSCRIBED (server_last_id={})", info.last_id);
            inner.listener().on_group_chat_status(chat_id, "SUBSCRIBED".into());
            let _ = inner.storage.set_group_chat_counts(
                chat_id, info.subscribers as i32, info.online as i32,
            );
            inner.listener().on_chat_stats(chat_id, info.subscribers, info.online);
            // A channel has no member list to sync and no presence to track —
            // that is the whole point of the kind, at 2000+ subscribers.
            if !is_channel {
                sync_initial_members(inner, chat_id, mediator_pubkey);
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
            sync_missed_messages(inner, chat_id, mediator_pubkey);
            resend_undelivered(inner, chat_id, mediator_pubkey);
        }
        Err(e) => {
            let msg = e.to_string();
            let mut subs = inner.subscribed_chats.lock().unwrap();
            subs.remove(&chat_id);
            if msg.contains("not a member") || msg.contains("banned") {
                info!("group {chat_id}: subscribe refused ({msg}) → READ_ONLY");
                let _ = inner.storage.set_group_chat_read_only(chat_id, true);
                inner.listener().on_group_chat_status(chat_id, "READ_ONLY".into());
            } else {
                inner.listener().on_group_chat_status(chat_id, "DISCONNECTED".into());
            }
            warn!("Subscribe to chat {chat_id} failed: {e}");
        }
    }
}

fn sync_initial_members(inner: &AppInner, chat_id: i64, mediator_pubkey: &[u8]) {
    let mediator = match inner.mediator() {
        Some(m) => m,
        None => return,
    };
    let chat = match inner.storage.get_group_chat(chat_id) {
        Some(c) => c,
        None => return,
    };

    // Sync member info (encrypted profiles).
    match mediator.get_members_info(mediator_pubkey.to_vec(), chat_id, 0) {
        Ok(members_info) => {
            for mi in members_info {
                if let Some(ref encrypted) = mi.encrypted_info {
                    if let Ok(decrypted) = crypto::decrypt_message_internal(encrypted, &chat.shared_key) {
                        if let Ok(profile) = member_info::deserialize_member_info(&decrypted) {
                            let _ = inner.storage.update_member_info(
                                chat_id, mi.pubkey.clone(), Some(profile.nickname),
                                Some(profile.info), profile.avatar,
                            );
                        }
                    }
                } else {
                    // Member exists but no profile — ensure they're in the DB.
                    let _ = inner.storage.update_member_info(
                        chat_id, mi.pubkey.clone(), None, None, None,
                    );
                }
            }
        }
        Err(e) => warn!("get_members_info failed for chat {chat_id}: {e}"),
    }

    // Sync permissions and online status.
    match mediator.get_members(mediator_pubkey.to_vec(), chat_id) {
        Ok(members) => {
            let online_count = members.iter().filter(|m| m.online).count();
            info!(
                "group {chat_id}: sync_initial_members — {} total, {} online (per mediator)",
                members.len(), online_count,
            );
            for m in &members {
                let is_self = m.pubkey == inner.my_pubkey;
                info!(
                    "group {chat_id}:   {}{} online={} perms={:#x}",
                    hex::encode(&m.pubkey[..4]),
                    if is_self { " (self)" } else { "" },
                    m.online, m.permissions,
                );
            }
            let updates: Vec<crate::storage::MemberUpdate> = members.iter().map(|m| {
                crate::storage::MemberUpdate {
                    pubkey: m.pubkey.clone(),
                    permissions: m.permissions,
                    online: m.online,
                    last_seen: m.last_seen,
                }
            }).collect();
            let _ = inner.storage.update_members_bulk(chat_id, updates);

            // Check if our permissions changed.
            for m in &members {
                if m.pubkey == inner.my_pubkey {
                    let p = m.permissions as i32;
                    let read_only = (p & 0x08) != 0 || (p & 0x01) != 0;
                    if read_only {
                        let _ = inner.storage.set_group_chat_read_only(chat_id, true);
                        inner.listener().on_group_chat_status(chat_id, "READ_ONLY".into());
                    }
                }
            }
        }
        Err(e) => warn!("get_members failed for chat {chat_id}: {e}"),
    }

    // Self-online is locally-known truth. The mediator's `get_members` response
    // is a snapshot that can lag our own subscribe (we've seen the race: it
    // reports us offline milliseconds after we just subscribed). Override with
    // a definitive online=true for our own row so the UI doesn't render us as
    // offline while we're clearly running and connected.
    let now = now_ms();
    let _ = inner.storage.update_member_online(chat_id, inner.my_pubkey.clone(), true, now);
    info!(
        "group {chat_id}: forcing self ({}) online=true post-sync (locally-known truth)",
        hex::encode(&inner.my_pubkey[..4]),
    );
    inner.listener().on_group_member_online(chat_id, inner.my_pubkey.clone(), true);

    inner.listener().on_group_members_changed(chat_id);
}

/// How many recent posts a brand-new channel subscriber pulls on first sync.
const INITIAL_CHANNEL_HISTORY: i64 = 50;

fn now_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

fn sync_missed_messages(inner: &AppInner, chat_id: i64, mediator_pubkey: &[u8]) {
    let mediator = match inner.mediator() {
        Some(m) => m,
        None => return,
    };
    let chat = match inner.storage.get_group_chat(chat_id) {
        Some(c) => c,
        None => return,
    };

    let server_last = match mediator.get_last_message_id(mediator_pubkey.to_vec(), chat_id) {
        Ok(id) => id,
        Err(e) => { warn!("get_last_message_id failed: {e}"); return; }
    };
    let mut local_last = inner.storage.get_max_server_msg_id(chat_id);
    if local_last >= server_last {
        return;
    }

    // A fresh channel subscriber must not page through the entire archive:
    // a channel is append-only and never pruned, so start near the end and
    // let the UI fetch older posts on scroll.
    if chat.is_channel && local_last == 0 {
        local_last = (server_last - INITIAL_CHANNEL_HISTORY).max(0);
    }

    info!("Syncing chat {chat_id}: local={local_last}, server={server_last}");
    let mut from_id = local_last;
    let mut stored = 0usize;
    loop {
        let batch = match mediator.get_messages_since(mediator_pubkey.to_vec(), chat_id, from_id, 100) {
            Ok(b) => b,
            Err(e) => { error!("get_messages_since failed: {e}"); break; }
        };
        let batch_len = batch.len();
        for msg in batch {
            let mid = msg.message_id;
            if process_synced_message(inner, &chat, msg) {
                stored += 1;
            }
            from_id = from_id.max(mid);
        }
        if batch_len < 100 {
            break;
        }
    }

    // Backlog messages are written straight to storage without the
    // per-message callback a live push carries, so a chat that is already on
    // screen — the one the join screen just opened — would otherwise render
    // from an empty table and never hear that history arrived.
    if stored > 0 {
        info!("group {chat_id}: history sync stored {stored} message(s)");
        inner.listener().on_group_history_synced(chat_id);
    }
}

/// Returns true when the message was stored — a dropped, duplicate or
/// unverifiable message must not make the sync claim it fetched history.
fn process_synced_message(
    inner: &AppInner, chat: &crate::storage::StoredGroupChat,
    msg: crate::types::GroupMessage,
) -> bool {
    let chat_id = chat.chat_id;
    let shared_key = &chat.shared_key;
    let mediator_pubkey = &chat.mediator_pubkey;
    // System message check.
    if &msg.author == mediator_pubkey {
        return handle_synced_system_msg(inner, chat_id, &msg);
    }

    // Decrypt.
    let decrypted = match crypto::decrypt_message_internal(&msg.data, shared_key) {
        Ok(d) => d,
        Err(_) => return false,
    };
    let payload = match messages::deserialize_group_payload(decrypted) {
        Ok(p) => p,
        Err(_) => return false,
    };

    if inner.storage.check_group_message_exists(chat_id, payload.guid) {
        return false;
    }

    if !super::verify_group_author(chat, &msg.author, &payload) {
        return false;
    }

    let validated = messages::validate_message_data(payload.data, payload.msg_type);
    inner.storage.add_group_message(
        chat_id, msg.message_id, payload.guid, msg.author, &inner.my_pubkey,
        payload.send_time, payload.msg_type, false,
        validated, payload.reply_to, true,
    ).is_ok()
}

/// Returns true when the system message was stored. A deletion event removes
/// a row rather than adding one, so it reports false.
fn handle_synced_system_msg(inner: &AppInner, chat_id: i64, msg: &crate::types::GroupMessage) -> bool {
    if let Ok(sys) = messages::parse_system_message(msg.data.clone()) {
        use crate::messages::SystemMessage;
        match &sys {
            SystemMessage::ChatDeleted { .. } => {
                let _ = inner.storage.set_group_chat_read_only(chat_id, true);
            }
            SystemMessage::MessageDeleted { guid, .. } => {
                inner.storage.delete_group_message_by_guid(chat_id, *guid);
                return false;
            }
            SystemMessage::UserAdded { target, .. } => {
                let _ = inner.storage.reinstate_member(chat_id, target.clone());
            }
            SystemMessage::UserLeft { user } => {
                let _ = inner.storage.delete_member(chat_id, user.clone());
            }
            SystemMessage::UserBanned { target, .. } => {
                let _ = inner.storage.delete_member(chat_id, target.clone());
            }
            SystemMessage::PermsChanged { target, new_permissions, .. } => {
                if target == &inner.my_pubkey {
                    let p = *new_permissions as i32;
                    let read_only = (p & 0x08) != 0 || (p & 0x01) != 0;
                    let _ = inner.storage.set_group_chat_read_only(chat_id, read_only);
                }
            }
            _ => {}
        }
    }
    inner.storage.add_group_message(
        chat_id, msg.message_id, msg.guid, msg.author.clone(), &inner.my_pubkey,
        msg.timestamp, 1000, true, msg.data.clone(), 0, true,
    ).is_ok()
}

pub(crate) fn resend_undelivered(inner: &AppInner, chat_id: i64, mediator_pubkey: &[u8]) {
    let mediator = match inner.mediator() {
        Some(m) => m,
        None => return,
    };
    let chat = match inner.storage.get_group_chat(chat_id) {
        Some(c) => c,
        None => return,
    };
    let undelivered = inner.storage.get_undelivered_group_messages(chat_id);
    for msg in undelivered {
        let data = msg.data.unwrap_or_default();
        let signature = inner.sign_group_message(chat_id, msg.guid, msg.send_time, msg.msg_type, &data);
        let serialized = messages::serialize_group_payload_signed(
            msg.guid, msg.reply_to, msg.send_time, 0, msg.msg_type, data, Some(&signature),
        );
        let encrypted = match crypto::encrypt_message_internal(&serialized, &chat.shared_key) {
            Ok(e) => e,
            Err(e) => { error!("Encrypt failed: {e}"); continue; }
        };
        match mediator.send_group_message(
            mediator_pubkey.to_vec(), chat_id, msg.guid, msg.send_time, encrypted,
        ) {
            Ok(server_id) => {
                let _ = inner.storage.update_group_message_server_id(chat_id, msg.guid, server_id);
                let _ = inner.storage.set_group_message_delivered(chat_id, msg.guid, true);
            }
            Err(e) => { error!("Resend group msg failed: {e}"); break; }
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}
