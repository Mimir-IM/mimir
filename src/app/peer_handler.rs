//! Internal PeerEventListener — stores messages, forwards calls, tracks delivery.

use std::sync::Arc;
use tracing::{info, debug, error};
use crate::callbacks::PeerEventListener;
use crate::types::CallStatus;
use super::inner::AppInner;

pub(crate) struct InternalPeerHandler {
    pub inner: Arc<AppInner>,
}

impl PeerEventListener for InternalPeerHandler {
    fn on_connectivity_changed(&self, is_online: bool) {
        info!("Connectivity changed: online={is_online}");
        if is_online {
            // Reconnect to mediators and announce to trackers.
            if let Some(mediator) = self.inner.mediator() {
                mediator.check_connections();
            }
            if let Some(peer) = self.inner.peer() {
                peer.announce_to_trackers();
            }
            // Subscribe to all known chats.
            let inner = self.inner.clone();
            std::thread::spawn(move || {
                connect_and_subscribe_all(&inner);
            });
        }
        self.inner.listener().on_connectivity_changed(is_online);
    }

    fn on_contact_connected(&self, pubkey: Vec<u8>, address: String) {
        info!("Contact connected: {}", hex::encode(&pubkey[..4]));
        // Save peer address.
        let _ = self.inner.storage.save_peer_address(
            pubkey.clone(), address, 5050, 0, 0, 3600,
        );
        // Resend pending messages in background.
        let inner = self.inner.clone();
        let pk = pubkey.clone();
        std::thread::spawn(move || {
            send_pending_p2p(&inner, &pk);
        });
        self.inner.listener().on_contact_connected(pubkey);
    }

    fn on_contact_disconnected(&self, pubkey: Vec<u8>, _address: String, dead_contact: bool) {
        self.inner.listener().on_contact_disconnected(pubkey, dead_contact);
    }

    fn on_message_received(
        &self, pubkey: Vec<u8>, guid: i64, reply_to: i64,
        send_time: i64, edit_time: i64, msg_type: i32, data: Vec<u8>,
    ) {
        match self.inner.storage.add_message(
            pubkey.clone(), guid, reply_to, true, true, send_time, edit_time, msg_type, data,
        ) {
            Ok(message_id) => {
                let stored = self.inner.storage.get_message(message_id);
                let contact_id = stored.as_ref().map(|m| m.contact_id).unwrap_or(0);
                self.inner.listener().on_message_received(contact_id, message_id, msg_type, reply_to);
                // Mirror this inbound message to our other clients (siblings).
                if let Some(m) = stored {
                    // An attachment message carries only metadata; fetch the
                    // bytes now if the user's size cap allows, so images, voice
                    // and video messages are ready to play without a tap.
                    if let Some(data) = &m.data {
                        super::auto_download::maybe_download_p2p(
                            &self.inner, &pubkey, guid, msg_type, data,
                        );
                    }
                    super::sibling_sync::forward_message(&self.inner, &pubkey, &m);
                }
            }
            Err(e) => error!("Failed to store P2P message: {e}"),
        }
    }

    fn on_message_delivered(&self, pubkey: Vec<u8>, guid: i64) {
        let _ = self.inner.storage.set_message_delivered(pubkey.clone(), guid, true);
        self.inner.listener().on_message_delivered(pubkey.clone(), guid);
        // Mirror the delivery confirmation to our other clients (siblings).
        super::sibling_sync::forward_delivered(&self.inner, &pubkey, guid);
    }

    fn on_incoming_call(&self, pubkey: Vec<u8>) {
        self.inner.listener().on_incoming_call(pubkey);
    }

    fn on_call_status_changed(&self, status: CallStatus, pubkey: Option<Vec<u8>>) {
        self.inner.listener().on_call_status_changed(status, pubkey);
    }

    fn on_call_packet(&self, pubkey: Vec<u8>, data: Vec<u8>) {
        self.inner.listener().on_call_packet(pubkey, data);
    }

    fn on_file_receive_progress(&self, _pubkey: Vec<u8>, guid: i64, bytes_received: i64, total_bytes: i64) {
        self.inner.listener().on_file_progress(guid, bytes_received, total_bytes, false);
    }

    fn on_file_send_progress(&self, _pubkey: Vec<u8>, guid: i64, bytes_sent: i64, total_bytes: i64) {
        self.inner.listener().on_file_progress(guid, bytes_sent, total_bytes, true);
    }

    fn on_file_received(
        &self, pubkey: Vec<u8>, guid: i64, reply_to: i64,
        send_time: i64, edit_time: i64, msg_type: i32,
        meta_json: String, file_path: String,
    ) {
        // Move file into the attachments dir — the SAME place the UI reads from
        // and outgoing attachments are staged (`<filesDir>/files`). Using
        // `data_dir/files` instead would orphan the download in a directory the
        // app never looks in. `attachments_dir()` matches `get_files_dir()` (where
        // the temp was written), so this is normally a same-directory rename.
        let files_dir = std::path::PathBuf::from(self.inner.attachments_dir());
        let _ = std::fs::create_dir_all(&files_dir);

        if let Ok(json) = serde_json::from_str::<serde_json::Value>(&meta_json) {
            if let Some(name) = json["name"].as_str() {
                let dest = files_dir.join(name);
                if std::fs::rename(&file_path, &dest).is_err() {
                    // rename fails across filesystems — try copy+delete
                    if std::fs::copy(&file_path, &dest).is_ok() {
                        let _ = std::fs::remove_file(&file_path);
                    }
                }
            }
        }

        // For P2P file responses (4001) the original message already exists with
        // the authoritative metadata (correct type, originalName, mimeType). Adding
        // a row here would create a duplicate carrying the wrong type and only a
        // subset of the metadata — that both clutters the chat with raw-JSON rows
        // and breaks the guid→row lookup used to refresh the original message.
        // Persist only for any other (non file-response) type.
        if msg_type != crate::peer::protocol::MSG_TYPE_FILE_RESPONSE {
            let _ = self.inner.storage.add_message(
                pubkey.clone(), guid, reply_to, true, true,
                send_time, edit_time, msg_type, meta_json.as_bytes().to_vec(),
            );
        }
        self.inner.listener().on_file_received(pubkey, guid, meta_json, file_path);
    }

    fn on_contact_request(&self, pubkey: Vec<u8>, message: String, nickname: String, info: String, avatar: Option<Vec<u8>>) {
        // Auto-accept if already a contact.
        let contact_id = self.inner.storage.get_contact_id(pubkey.clone());
        if contact_id > 0 {
            if let Some(peer) = self.inner.peer() {
                let _ = peer.send_contact_response(pubkey.clone(), true);
            }
            // Their request settles ours: we already consider them a contact
            // and just told them so, so stop showing "waiting for response".
            let _ = self.inner.storage.clear_outgoing_request(pubkey);
            return;
        }
        match self.inner.storage.add_contact_request(pubkey, message, nickname, info, avatar) {
            Ok(request_id) => self.inner.listener().on_contact_request_received(request_id),
            Err(e) => error!("Failed to store contact request: {e}"),
        }
    }

    fn on_group_invite_notice(&self, pubkey: Vec<u8>, mediator_pubkey: Vec<u8>) {
        // Already ours? Then the mediator can reach us and will push the real
        // invite by itself (or already has) — the notice has done its job and
        // there is nothing to ask the user about.
        let known = self.inner.storage.get_known_mediators()
            .iter().any(|m| *m == mediator_pubkey);
        if known {
            debug!("Invite notice for already-known mediator {}", hex::encode(&mediator_pubkey[..4]));
            return;
        }
        if let Err(e) = self.inner.storage.add_mediator_invitation(mediator_pubkey.clone(), pubkey.clone()) {
            error!("Failed to store mediator invitation: {e}");
            return;
        }
        self.inner.listener().on_mediator_invitation(pubkey, mediator_pubkey);
    }

    fn on_contact_response(&self, pubkey: Vec<u8>, accepted: bool) {
        if accepted {
            let contact_id = self.inner.storage.get_contact_id(pubkey.clone());
            if contact_id == 0 {
                let _ = self.inner.storage.add_contact(pubkey.clone(), String::new());
            }
            // Settled — the contact is now a normal one.
            let _ = self.inner.storage.clear_outgoing_request(pubkey.clone());
        } else {
            // Keep the row so the UI can show "declined" instead of silently
            // looking like an ordinary contact. Also stops the on-connect
            // flush from re-sending the request on every reconnect.
            let _ = self.inner.storage.set_outgoing_request_declined(pubkey.clone());
        }
        self.inner.listener().on_contact_response(pubkey, accepted);
    }

    fn on_tracker_announce(&self, ok: bool, ttl: i32) {
        self.inner.listener().on_tracker_announce(ok, ttl);
    }
}

fn send_pending_p2p(inner: &AppInner, pubkey: &[u8]) {
    let peer = match inner.peer() {
        Some(p) => p,
        None => return,
    };
    let unsent = inner.storage.get_unsent_messages(pubkey.to_vec());
    for guid in unsent {
        if let Some(msg) = inner.storage.get_message_by_guid(guid) {
            if let Err(e) = peer.send_message(
                pubkey.to_vec(), msg.guid, msg.reply_to,
                msg.send_time, msg.edit_time, msg.msg_type,
                msg.data.unwrap_or_default(),
            ) {
                error!("Resend P2P message failed: {e}");
                break; // Connection probably lost.
            }
        }
    }
}

fn connect_and_subscribe_all(inner: &AppInner) {
    let mediator = match inner.mediator() {
        Some(m) => m,
        None => return,
    };
    let chats = inner.storage.get_group_chats();
    let mut seen_mediators = std::collections::HashSet::new();
    for chat in &chats {
        if seen_mediators.insert(chat.mediator_pubkey.clone()) {
            let _ = mediator.connect_to_mediator(chat.mediator_pubkey.clone());
        }
    }
}
