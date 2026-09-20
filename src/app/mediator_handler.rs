//! Internal MediatorEventListener — decrypt, store, sync, subscribe.

use std::sync::Arc;
use tracing::{info, warn, error};
use crate::callbacks::MediatorEventListener;
use crate::crypto;
use crate::messages;
use crate::types::MemberInfoData;
use super::inner::AppInner;
use super::member_info;
use super::group_ops;

pub(crate) struct InternalMediatorHandler {
    pub inner: Arc<AppInner>,
}

impl MediatorEventListener for InternalMediatorHandler {
    fn on_connecting(&self, mediator_pubkey: Vec<u8>) {
        info!("Connecting to mediator {}", hex::encode(&mediator_pubkey[..4]));
    }

    fn on_connected(&self, mediator_pubkey: Vec<u8>) {
        info!("Connected to mediator {}", hex::encode(&mediator_pubkey[..4]));
        // Surface auth success to the UI immediately. For users with zero
        // group chats this is the only signal that the mediator pipeline is
        // healthy — the per-chat `on_group_chat_status(SUBSCRIBED)` events
        // never fire for them.
        self.inner.listener().on_mediator_authenticated(mediator_pubkey.clone());
        let inner = self.inner.clone();
        let mpk = mediator_pubkey.clone();
        std::thread::spawn(move || {
            group_ops::on_mediator_connected(&inner, &mpk);
        });
    }

    fn on_subscribed(&self, mediator_pubkey: Vec<u8>, chat_id: i64, _last_message_id: i64) {
        // Check if already handled by on_connected flow.
        {
            let subs = self.inner.subscribed_chats.lock().unwrap();
            if subs.contains(&chat_id) {
                return;
            }
        }
        let inner = self.inner.clone();
        let mpk = mediator_pubkey.clone();
        std::thread::spawn(move || {
            group_ops::subscribe_and_sync(&inner, chat_id, &mpk);
        });
    }

    fn on_push_message(
        &self, chat_id: i64, message_id: i64, guid: i64,
        timestamp: i64, author: Vec<u8>, data: Vec<u8>,
    ) {
        let inner = self.inner.clone();
        std::thread::spawn(move || {
            handle_push_message(&inner, chat_id, message_id, guid, timestamp, author, data);
        });
    }

    fn on_system_message(
        &self, chat_id: i64, message_id: i64, guid: i64,
        timestamp: i64, body: Vec<u8>,
    ) {
        let inner = self.inner.clone();
        std::thread::spawn(move || {
            handle_system_message(&inner, chat_id, message_id, guid, timestamp, body);
        });
    }

    fn on_push_invite(
        &self, invite_id: i64, chat_id: i64, from_pubkey: Vec<u8>,
        timestamp: i64, chat_name: String, chat_desc: String,
        chat_avatar: Option<Vec<u8>>, chat_flags: u8, encrypted_data: Vec<u8>,
        mediator_pubkey: Vec<u8>,
    ) {
        // A UNIQUE-constraint failure means we already saved this invite on an
        // earlier push, but the server is still re-pushing because our ack
        // didn't land — so re-ack instead of treating it as a real error.
        let should_ack = match self.inner.storage.save_group_invite(
            chat_id, invite_id, from_pubkey.clone(), timestamp,
            chat_name, chat_desc, chat_avatar, encrypted_data,
            mediator_pubkey.clone(), chat_flags as i32,
        ) {
            Ok(id) => {
                self.inner.listener().on_group_invite_received(id, chat_id, from_pubkey);
                true
            }
            Err(e) => {
                if e.to_string().contains("UNIQUE") {
                    true
                } else {
                    error!("Failed to save invite: {e}");
                    false
                }
            }
        };

        if should_ack {
            let inner = self.inner.clone();
            std::thread::spawn(move || {
                if let Some(mediator) = inner.mediator() {
                    if let Err(e) = mediator.ack_invite(mediator_pubkey, invite_id) {
                        warn!("ack_invite({invite_id}) failed: {e}");
                    }
                }
            });
        }
    }

    fn on_member_info_request(&self, chat_id: i64, last_update: i64) -> Option<MemberInfoData> {
        let chat = self.inner.storage.get_group_chat(chat_id)?;
        let account = self.inner.storage.get_account(1)?;
        if account.updated_at <= last_update {
            return None;
        }
        let avatar = if account.avatar.is_empty() {
            None
        } else {
            std::fs::read(self.inner.storage.resolve_avatar_path(&account.avatar)).ok()
        };
        let blob = member_info::serialize_member_info(
            &account.name, &account.info, avatar.as_deref(),
        );
        let encrypted = crypto::encrypt_message_internal(&blob, &chat.shared_key).ok()?;
        Some(MemberInfoData {
            encrypted_blob: encrypted,
            timestamp: account.updated_at,
        })
    }

    fn on_member_info_update(
        &self, chat_id: i64, member_pubkey: Vec<u8>,
        encrypted_info: Option<Vec<u8>>, _timestamp: i64,
    ) {
        let encrypted = match encrypted_info {
            Some(d) if !d.is_empty() => d,
            _ => return,
        };
        let chat = match self.inner.storage.get_group_chat(chat_id) {
            Some(c) => c,
            None => return,
        };
        match crypto::decrypt_message_internal(&encrypted, &chat.shared_key) {
            Ok(decrypted) => {
                if let Ok(profile) = member_info::deserialize_member_info(&decrypted) {
                    let _ = self.inner.storage.update_member_info(
                        chat_id, member_pubkey, Some(profile.nickname),
                        Some(profile.info), profile.avatar,
                    );
                    self.inner.listener().on_group_members_changed(chat_id);
                }
            }
            Err(e) => warn!("Failed to decrypt member info: {e}"),
        }
    }

    fn on_member_online_status_changed(
        &self, chat_id: i64, member_pubkey: Vec<u8>,
        is_online: bool, timestamp: i64,
    ) {
        let is_self = member_pubkey == self.inner.my_pubkey;
        info!(
            "group {chat_id}: mediator reports {}{} is {}",
            hex::encode(&member_pubkey[..4]),
            if is_self { " (self)" } else { "" },
            if is_online { "ONLINE" } else { "OFFLINE" },
        );
        let _ = self.inner.storage.update_member_online(chat_id, member_pubkey.clone(), is_online, timestamp);
        self.inner.listener().on_group_member_online(chat_id, member_pubkey, is_online);
    }

    fn on_disconnected(&self, mediator_pubkey: Vec<u8>) {
        info!("Mediator disconnected: {}", hex::encode(&mediator_pubkey[..4]));
        // Counterpart to on_mediator_authenticated — the UI flips the status
        // dot back to disconnected immediately, even if no chats exist.
        self.inner.listener().on_mediator_disconnected(mediator_pubkey.clone());
        let chats = self.inner.storage.get_group_chats();
        let mut subs = self.inner.subscribed_chats.lock().unwrap();
        let mut affected = 0;
        for chat in &chats {
            if chat.mediator_pubkey == mediator_pubkey {
                subs.remove(&chat.chat_id);
                self.inner.listener().on_group_chat_status(chat.chat_id, "DISCONNECTED".into());
                affected += 1;
            }
        }
        info!(
            "Mediator {} disconnect → {} chat(s) marked DISCONNECTED",
            hex::encode(&mediator_pubkey[..4]), affected,
        );
    }
}

fn handle_push_message(
    inner: &AppInner, chat_id: i64, message_id: i64, guid: i64,
    timestamp: i64, author: Vec<u8>, data: Vec<u8>,
) {
    let chat = match inner.storage.get_group_chat(chat_id) {
        Some(c) => c,
        None => { error!("Chat {chat_id} not found"); return; }
    };

    // System message check: author == mediator pubkey.
    if author == chat.mediator_pubkey {
        handle_system_message(inner, chat_id, message_id, guid, timestamp, data);
        return;
    }

    // Decrypt with shared key.
    let decrypted = match crypto::decrypt_message_internal(&data, &chat.shared_key) {
        Ok(d) => d,
        Err(e) => {
            error!("Decrypt failed for msg {guid}: {e}");
            // Store error placeholder.
            let _ = inner.storage.add_group_message(
                chat_id, message_id, guid, author, &inner.my_pubkey, timestamp,
                0, false, b"<Can't decrypt the message>".to_vec(), 0, false,
            );
            return;
        }
    };

    // Deserialize the inner payload (Phase 1 function).
    let payload = match messages::deserialize_group_payload(decrypted) {
        Ok(p) => p,
        Err(e) => { error!("Deserialize failed: {e}"); return; }
    };

    // Dedup check.
    if inner.storage.check_group_message_exists(chat_id, payload.guid) {
        return;
    }

    if !super::verify_group_author(&chat, &author, &payload) {
        return;
    }

    // Validate attachment data if applicable.
    let validated = messages::validate_message_data(payload.data, payload.msg_type);

    // Store.
    match inner.storage.add_group_message(
        chat_id, message_id, payload.guid, author, &inner.my_pubkey,
        payload.send_time, payload.msg_type, false,
        validated.clone(), payload.reply_to, false,
    ) {
        Ok(local_id) => {
            inner.listener().on_group_message_received(chat_id, local_id, payload.msg_type, payload.reply_to);
            // An attachment message carries only metadata; fetch the bytes now
            // if the user's size cap allows, so images, voice and video
            // messages are ready to play without a tap. Blocks this thread —
            // the listener above has already run, so the UI is up to date.
            super::auto_download::maybe_download_group(
                inner, chat_id, payload.guid, payload.msg_type, &validated,
            );
        }
        Err(e) => error!("Store group message failed: {e}"),
    }
}

fn handle_system_message(
    inner: &AppInner, chat_id: i64, message_id: i64, guid: i64,
    timestamp: i64, body: Vec<u8>,
) {
    // Parse using Phase 1 function.
    if let Ok(sys) = messages::parse_system_message(body.clone()) {
        use crate::messages::SystemMessage;
        match &sys {
            SystemMessage::ChatDeleted { .. } => {
                let _ = inner.storage.set_group_chat_read_only(chat_id, true);
                inner.listener().on_group_chat_status(chat_id, "READ_ONLY".into());
            }
            SystemMessage::MessageDeleted { guid: del_guid, .. } => {
                inner.storage.delete_group_message_by_guid(chat_id, *del_guid);
                inner.listener().on_group_message_deleted(chat_id, *del_guid);
                return; // Don't save deletion events.
            }
            SystemMessage::UserLeft { user } => {
                let _ = inner.storage.delete_member(chat_id, user.clone());
                inner.listener().on_group_members_changed(chat_id);
            }
            SystemMessage::UserBanned { target, .. } => {
                let _ = inner.storage.delete_member(chat_id, target.clone());
                inner.listener().on_group_members_changed(chat_id);
            }
            SystemMessage::PermsChanged { target, new_permissions, .. } => {
                if target == &inner.my_pubkey {
                    let p = *new_permissions as i32;
                    let read_only = (p & 0x08) != 0 || (p & 0x01) != 0;
                    let _ = inner.storage.set_group_chat_read_only(chat_id, read_only);
                    if read_only {
                        inner.listener().on_group_chat_status(chat_id, "READ_ONLY".into());
                    }
                }
                inner.listener().on_group_members_changed(chat_id);
            }
            // Reinstate before notifying: the announcement is the only signal
            // that a rejoining member is back, and their row still carries the
            // `gone` flag from the leave that preceded it.
            SystemMessage::UserAdded { target, .. } => {
                let _ = inner.storage.reinstate_member(chat_id, target.clone());
                inner.listener().on_group_members_changed(chat_id);
            }
            SystemMessage::ChatInfoChanged { .. } => {
                inner.listener().on_group_members_changed(chat_id);
            }
            SystemMessage::Unknown { .. } => {}
        }
    }

    // Store system message.
    let mediator_pk = inner.storage.get_group_chat(chat_id)
        .map(|c| c.mediator_pubkey).unwrap_or_default();
    let _ = inner.storage.add_group_message(
        chat_id, message_id, guid, mediator_pk, &inner.my_pubkey,
        timestamp, 1000, true, body, 0, false,
    );
}
