//! Shared state for MimirApp's internal handlers.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, OnceLock};
use crate::config::AppConfig;
use crate::files::FilesNode;
use crate::mediator::MediatorNode;
use crate::peer::PeerNode;
use crate::storage::MimirStorage;

/// Callback interface for MimirApp callers.
///
/// All methods are called from Rust async tasks — must return quickly.
/// Messages are already stored in the database when these fire.
pub trait AppEventListener: Send + Sync {
    // Connectivity
    fn on_connectivity_changed(&self, is_online: bool);

    // P2P messages (already stored)
    fn on_message_received(&self, contact_id: i64, message_id: i64, msg_type: i32, reply_to: i64);
    fn on_message_delivered(&self, contact_pubkey: Vec<u8>, guid: i64);
    fn on_contact_connected(&self, pubkey: Vec<u8>);
    fn on_contact_disconnected(&self, pubkey: Vec<u8>, dead: bool);

    // Group messages (already decrypted + stored)
    fn on_group_message_received(&self, chat_id: i64, message_id: i64, msg_type: i32, reply_to: i64);
    fn on_group_message_deleted(&self, chat_id: i64, guid: i64);
    fn on_group_message_delivered(&self, chat_id: i64, guid: i64);

    // Outgoing message has been persisted locally (before upload/dispatch).
    // `is_group` selects the meaning of `target_id`: contact_id for P2P,
    // chat_id for groups. `message_id` is the local DB row id.
    fn on_outgoing_message_stored(&self, is_group: bool, target_id: i64, message_id: i64);
    fn on_group_chat_status(&self, chat_id: i64, status: String);
    fn on_group_invite_received(&self, invite_id: i64, chat_id: i64, from_pubkey: Vec<u8>);
    fn on_group_members_changed(&self, chat_id: i64);
    fn on_group_member_online(&self, chat_id: i64, pubkey: Vec<u8>, online: bool);

    // Calls (forwarded through — audio stays in platform code)
    fn on_incoming_call(&self, pubkey: Vec<u8>);
    fn on_call_status_changed(&self, status: crate::types::CallStatus, pubkey: Option<Vec<u8>>);
    fn on_call_packet(&self, pubkey: Vec<u8>, data: Vec<u8>);

    // Files
    fn on_file_progress(&self, guid: i64, bytes_done: i64, total_bytes: i64, is_upload: bool);
    fn on_file_received(&self, pubkey: Vec<u8>, guid: i64, meta_json: String, file_path: String);
    fn on_file_downloaded(&self, chat_id: i64, guid: i64, file_path: String);

    // Contact requests
    fn on_contact_request_received(&self, request_id: i64);
    fn on_contact_response(&self, pubkey: Vec<u8>, accepted: bool);

    // Tracker
    fn on_tracker_announce(&self, ok: bool, ttl: i32);
}

/// Shared state accessible by all internal handlers.
///
/// `listener`, `config`, and the three nodes are only populated once
/// `MimirApp::start` runs — between `open` and `start` the app is in
/// "storage-only" mode and only DB-backed methods are callable.
pub(crate) struct AppInner {
    pub storage: MimirStorage,
    pub listener: OnceLock<Arc<dyn AppEventListener>>,
    pub config: OnceLock<AppConfig>,
    pub data_dir: String,
    pub peer_node: OnceLock<Arc<PeerNode>>,
    pub mediator_node: OnceLock<Arc<MediatorNode>>,
    pub files_node: OnceLock<Arc<FilesNode>>,
    /// Tracks which chats we've already subscribed to (prevents duplicate sync).
    pub subscribed_chats: Mutex<HashSet<i64>>,
    /// Our public key (set once at construction).
    pub my_pubkey: Vec<u8>,
}

impl AppInner {
    pub fn peer(&self) -> Option<&Arc<PeerNode>> {
        self.peer_node.get()
    }

    pub fn mediator(&self) -> Option<&Arc<MediatorNode>> {
        self.mediator_node.get()
    }

    pub fn files(&self) -> Option<&Arc<FilesNode>> {
        self.files_node.get()
    }

    /// Access the event listener. Safe to unwrap inside handlers because
    /// handlers are only instantiated by `MimirApp::start`, after the listener
    /// is set — and `networking_started()` gates any caller-initiated path.
    pub fn listener(&self) -> &Arc<dyn AppEventListener> {
        self.listener.get().expect("listener used before MimirApp::start")
    }

    pub fn config(&self) -> &AppConfig {
        self.config.get().expect("config used before MimirApp::start")
    }

    /// True once `MimirApp::start` has finished wiring the network layer.
    pub fn networking_started(&self) -> bool {
        self.peer_node.get().is_some()
    }

    /// Canonical on-disk directory for message attachments. Uses
    /// `AppConfig.attachments_dir` when the caller set one, otherwise falls
    /// back to `<data_dir>/files/`. Creates the directory if missing.
    pub fn attachments_dir(&self) -> String {
        let path = match self.config.get() {
            Some(cfg) if !cfg.attachments_dir.is_empty() => {
                std::path::PathBuf::from(&cfg.attachments_dir)
            }
            _ => std::path::PathBuf::from(&self.data_dir).join("files"),
        };
        let _ = std::fs::create_dir_all(&path);
        path.to_string_lossy().into_owned()
    }
}
