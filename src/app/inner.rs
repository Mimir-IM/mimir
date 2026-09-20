//! Shared state for MimirApp's internal handlers.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, OnceLock};
use std::sync::atomic::{AtomicBool, AtomicI64};
use crate::call::CallClient;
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
    /// A backlog sync stored messages for a chat: on joining, and whenever we
    /// catch up after a reconnect. The rows are already in storage, and unlike
    /// live pushes they arrive without a per-message callback, so an open chat
    /// has no other way to learn about them. Fires once per sync, only when
    /// something was actually stored.
    fn on_group_history_synced(&self, chat_id: i64);

    // Outgoing message has been persisted locally (before upload/dispatch).
    // `is_group` selects the meaning of `target_id`: contact_id for P2P,
    // chat_id for groups. `message_id` is the local DB row id.
    fn on_outgoing_message_stored(&self, is_group: bool, target_id: i64, message_id: i64);

    /// A sibling (another of our own clients) synced read/delivered state for a
    /// 1:1 conversation. The relevant rows are already updated in storage; the
    /// UI should re-query this conversation (unread count, message ticks).
    /// Newly-synced *messages* still arrive via `on_message_received` /
    /// `on_outgoing_message_stored`; this fires for flag-only changes.
    fn on_messages_synced(&self, contact_id: i64);
    /// A sibling synced a draft for a chat. The `drafts` row is already updated
    /// in storage; the UI should refresh that chat's draft preview (and, if the
    /// chat is open with an empty composer, may restore the text). `chat_type`
    /// is 0 for a contact chat (`chat_id` = local contact id, or -100 for Saved
    /// Messages) and 1 for a group chat (`chat_id` = group chat id).
    fn on_draft_synced(&self, chat_type: i32, chat_id: i64);
    fn on_group_chat_status(&self, chat_id: i64, status: String);
    fn on_group_invite_received(&self, invite_id: i64, chat_id: i64, from_pubkey: Vec<u8>);
    /// A contact says a group invite is waiting for us on a mediator we do not
    /// use yet. Connecting to an unknown server exposes our pubkey and address
    /// to its operator, so this asks the user rather than acting: accept with
    /// `accept_mediator_invitation`, dismiss with `decline_mediator_invitation`.
    fn on_mediator_invitation(&self, from_pubkey: Vec<u8>, mediator_pubkey: Vec<u8>);
    fn on_group_members_changed(&self, chat_id: i64);
    fn on_group_member_online(&self, chat_id: i64, pubkey: Vec<u8>, online: bool);
    /// Fresh subscriber/online counts for a chat, after a subscribe or an
    /// explicit `refresh_chat_stats`. The mediator never pushes these.
    fn on_chat_stats(&self, chat_id: i64, subscribers: u32, online: u32);

    /// Mutual authentication with a mediator succeeded. Fires *regardless*
    /// of whether we have any chats to subscribe to on that mediator, so the
    /// UI can surface "we're talking to the default mediator" even for
    /// zero-group-chat users.
    fn on_mediator_authenticated(&self, mediator_pubkey: Vec<u8>);
    /// Connection to a mediator dropped (any reason — explicit stop, network
    /// loss, auth failure after initial success). Paired counterpart to
    /// [`on_mediator_authenticated`]; lets the UI flip the status indicator
    /// back without waiting on a per-chat `on_group_chat_status`.
    fn on_mediator_disconnected(&self, mediator_pubkey: Vec<u8>);

    // Calls (forwarded through — audio stays in platform code)
    fn on_incoming_call(&self, pubkey: Vec<u8>);
    fn on_call_status_changed(&self, status: crate::types::CallStatus, pubkey: Option<Vec<u8>>);
    fn on_call_packet(&self, pubkey: Vec<u8>, data: Vec<u8>);

    // Group calls (via call-mediator). `session_id` is the raw 16-byte value.
    fn on_group_call_joined(&self, session_id: Vec<u8>);
    fn on_group_call_participants(&self, session_id: Vec<u8>, participants: Vec<crate::types::GroupCallParticipant>);
    fn on_group_call_participant_event(&self, session_id: Vec<u8>, event: u8, pubkey: Vec<u8>, display_name: String);
    fn on_group_call_audio(&self, session_id: Vec<u8>, from_pubkey: Vec<u8>, seq: u32, aac_frame: Vec<u8>);
    fn on_group_call_error(&self, code: u8, message: String);
    fn on_group_call_disconnected(&self);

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
    pub call_client: OnceLock<CallClient>,
    /// Tracks which chats we've already subscribed to (prevents duplicate sync).
    pub subscribed_chats: Mutex<HashSet<i64>>,
    /// Our public key (set once at construction).
    pub my_pubkey: Vec<u8>,
    /// Our Ed25519 identity key. Used to sign group/channel posts so the
    /// mediator cannot forge authorship — see [`crate::messages::group_signing_bytes`].
    pub signing_key: ed25519_dalek::SigningKey,
    /// User policy from the Android "Who can send you contact requests"
    /// preference: when `true`, requests from strangers are dropped and only
    /// existing contacts can reach us. Defaults to `false` (= "everyone").
    /// Consulted by `InfoProvider::allow_contact_request`. Wrapped in an
    /// atomic so the FFI setter is lock-free.
    ///
    /// This deliberately does NOT touch `get_contact_flags`: messages, calls,
    /// files and info requests from strangers are already refused there
    /// (every gate tests `<= 0`), so folding the policy into the flags only
    /// ever affected contact requests — the confusion this split resolves.
    pub block_stranger_contact_requests: AtomicBool,
    /// Max attachment size (bytes) to fetch without asking the user, per
    /// source: a contact, a stranger, or a group chat. `0` = never,
    /// negative = always, positive = that many bytes — see
    /// [`super::auto_download::within_cap`]. Seeded from [`AppConfig`] in
    /// `start` and updated live by `MimirApp::set_auto_download`, so they are
    /// atomics rather than reads off the `OnceLock` config.
    pub auto_download_contacts: AtomicI64,
    pub auto_download_others: AtomicI64,
    pub auto_download_groups: AtomicI64,
}

impl AppInner {
    /// Sign a group/channel post so recipients can verify we wrote it.
    pub fn sign_group_message(&self, chat_id: i64, guid: i64, send_time: i64, msg_type: i32, data: &[u8]) -> Vec<u8> {
        let bytes = crate::messages::group_signing_bytes(chat_id, guid, send_time, msg_type, data);
        crate::crypto::sign(&self.signing_key, &bytes)
    }

    pub fn peer(&self) -> Option<&Arc<PeerNode>> {
        self.peer_node.get()
    }

    pub fn mediator(&self) -> Option<&Arc<MediatorNode>> {
        self.mediator_node.get()
    }

    pub fn files(&self) -> Option<&Arc<FilesNode>> {
        self.files_node.get()
    }

    pub fn call(&self) -> Option<&CallClient> {
        self.call_client.get()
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
