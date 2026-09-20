//! MimirApp — high-level integrated API wrapping PeerNode + MediatorNode + FilesNode + Storage.

pub mod inner;
pub mod member_info;
pub(crate) mod auto_download;
pub(crate) mod call_handler;
pub(crate) mod info_provider;
pub(crate) mod peer_handler;
pub(crate) mod mediator_handler;
pub(crate) mod files_handler;
pub(crate) mod group_ops;
pub(crate) mod sibling_sync;
pub mod send;

use std::collections::HashSet;
use std::sync::{Arc, Mutex, OnceLock};
use tracing::info;

use crate::config::AppConfig;
use crate::crypto;
use crate::files::FilesNode;
use crate::identity;
use crate::mediator::MediatorNode;
use crate::messages;
use crate::peer::PeerNode;
use crate::storage::*;
use crate::mediator::protocol::{CHAT_FLAG_CHANNEL, CHAT_FLAG_PUBLIC};
use crate::types::{AndroidNetworkInterface, ChannelInfo, ChatStats, YggPeerInfo};
use crate::MimirError;

pub use inner::AppEventListener;
use inner::AppInner;

/// High-level Mimir application object.
///
/// Owns PeerNode, MediatorNode, FilesNode, and Storage internally.
/// Callers interact through a simplified API and receive events via AppEventListener.
pub struct MimirApp {
    inner: Arc<AppInner>,
}

/// Turn a stored 32-byte account seed into a usable Ed25519 signing key.
fn seed_to_signing_key(seed: &[u8]) -> Result<ed25519_dalek::SigningKey, MimirError> {
    let bytes: [u8; 32] = seed.try_into()
        .map_err(|_| MimirError::Crypto(format!("account seed must be 32 bytes, got {}", seed.len())))?;
    Ok(ed25519_dalek::SigningKey::from_bytes(&bytes))
}

/// Check that a group/channel post really came from the author the mediator
/// named.
///
/// The mediator stamps authorship from the authenticated connection, so the
/// signature is what stops a server that holds the shared key from posting as
/// somebody else. A public channel hands that key to everyone including the
/// server, which is exactly why channel posts must be signed: an unsigned or
/// badly-signed one is dropped. Groups keep accepting unsigned posts, because
/// clients older than this still send them.
pub(crate) fn verify_group_author(
    chat: &StoredGroupChat, author: &[u8], payload: &messages::GroupPayload,
) -> bool {
    let chat_id = chat.chat_id;
    let author32: [u8; 32] = match author.try_into() {
        Ok(a) => a,
        Err(_) => return !chat.is_channel,
    };

    // In a channel only the owner speaks. Without this, a mediator could mint
    // a key, sign a post with it and have every subscriber accept it as a
    // genuine (if unfamiliar) author. `owner_pubkey` is empty only for chats
    // joined before it was recorded; there, the signature alone has to do.
    if chat.is_channel && chat.owner_pubkey.len() == 32 && chat.owner_pubkey != author {
        tracing::warn!(
            "chat {chat_id}: dropping channel post guid={} from non-owner {}",
            payload.guid, hex::encode(&author32[..4]),
        );
        return false;
    }

    let sig = match payload.signature.as_deref() {
        Some(s) => s,
        None => {
            if chat.is_channel {
                tracing::warn!("chat {chat_id}: dropping unsigned channel post guid={}", payload.guid);
            }
            return !chat.is_channel;
        }
    };
    let bytes = messages::group_signing_bytes(
        chat_id, payload.guid, payload.send_time, payload.msg_type, &payload.data,
    );
    match crypto::verify(&author32, &bytes, sig) {
        Ok(()) => true,
        Err(e) => {
            tracing::warn!(
                "chat {chat_id}: bad signature on post guid={} from {}: {e}",
                payload.guid, hex::encode(&author32[..4]),
            );
            false
        }
    }
}

impl MimirApp {
    /// Open the app in "storage-only" mode.
    ///
    /// - Opens/creates storage at `<data_dir>/mimir.db`
    /// - Loads or generates an Ed25519 account
    /// - Does **not** start any network layer (call `start` for that)
    ///
    /// This is cheap and synchronous — safe to run from `Application.onCreate`
    /// so the UI can read the DB before the foreground service comes up.
    pub fn open(data_dir: String) -> Result<Self, MimirError> {
        let storage = MimirStorage::new(data_dir.clone())?;

        // Load or create account.
        let (signing_key_seed, pubkey) = match storage.get_account_privkey(1) {
            Some(sk) => {
                let kp = identity::keypair_from_seed(sk)?;
                (kp.private_key, kp.public_key)
            }
            None => {
                let kp = identity::generate_keypair();
                storage.create_account(1, kp.private_key.clone(), kp.public_key.clone(), 0)?;
                (kp.private_key, kp.public_key)
            }
        };

        // Ensure this device has a stable, unique, non-zero client_id. It
        // distinguishes our own clients (siblings) on the trackers and during
        // sync. Older accounts (and freshly created ones) start at 0; assign
        // one once and persist it.
        if storage.get_account(1).map(|a| a.client_id).unwrap_or(0) == 0 {
            storage.set_client_id(1, gen_client_id())?;
        }

        let defaults = crate::config::default_config();
        let inner = Arc::new(AppInner {
            storage,
            listener: OnceLock::new(),
            config: OnceLock::new(),
            data_dir,
            peer_node: OnceLock::new(),
            mediator_node: OnceLock::new(),
            files_node: OnceLock::new(),
            call_client: OnceLock::new(),
            subscribed_chats: Mutex::new(HashSet::new()),
            signing_key: seed_to_signing_key(&signing_key_seed)?,
            my_pubkey: pubkey.clone(),
            block_stranger_contact_requests: std::sync::atomic::AtomicBool::new(false),
            // Real caps are seeded from AppConfig in `start`; until then use the
            // same defaults, so a `set_auto_download` call before `start` reads
            // back consistently.
            auto_download_contacts: std::sync::atomic::AtomicI64::new(defaults.auto_download_contacts),
            auto_download_others: std::sync::atomic::AtomicI64::new(defaults.auto_download_others),
            auto_download_groups: std::sync::atomic::AtomicI64::new(defaults.auto_download_groups),
        });

        info!("MimirApp opened (storage only), pubkey={}", hex::encode(&pubkey[..4]));
        Ok(Self { inner })
    }

    /// Start the network layer: PeerNode, MediatorNode, FilesNode, tracker
    /// announce, and the background sync / retry threads. Idempotent — a
    /// second call returns Ok without re-initializing.
    pub fn start(
        &self,
        config: AppConfig,
        event_listener: Box<dyn AppEventListener>,
    ) -> Result<(), MimirError> {
        if self.inner.networking_started() {
            return Ok(());
        }

        // Signing key was loaded in `open`; re-derive it from storage so `start`
        // doesn't have to take it as a parameter.
        let signing_key = self.inner.storage.get_account_privkey(1)
            .ok_or_else(|| MimirError::Io("account not initialized".into()))?;

        let listener: Arc<dyn AppEventListener> = Arc::from(event_listener);
        self.inner.listener.set(listener).ok();
        self.inner.config.set(config).ok();

        let cfg = self.inner.config();

        // Publish the auto-download caps where the receive paths read them.
        // `set_auto_download` overwrites these live when the user changes the
        // setting; this is only the starting point.
        self.set_auto_download(
            cfg.auto_download_contacts,
            cfg.auto_download_others,
            cfg.auto_download_groups,
        );

        // Create internal handlers.
        let info_prov = Box::new(info_provider::InternalInfoProvider { inner: self.inner.clone() });
        let peer_handler = Box::new(peer_handler::InternalPeerHandler { inner: self.inner.clone() });

        // This device's stable client_id (ensured non-zero in `open`).
        let client_id = self.inner.storage.get_account(1).map(|a| a.client_id).unwrap_or(1);

        // Create PeerNode.
        let peer_node = PeerNode::new(
            signing_key,
            None, // ephemeral key — PeerNode generates one
            cfg.ygg_peers.clone(),
            cfg.peer_port,
            cfg.trackers.clone(),
            cfg.multicast_enabled,
            client_id,
            cfg.priority,
            peer_handler,
            info_prov,
        )?;
        let peer_arc = Arc::new(peer_node);
        self.inner.peer_node.set(peer_arc.clone()).ok();

        // Enable sibling sync: replicate 1:1 messages + read/delivered state
        // between our own clients. The listener must be set before the
        // discovery loop starts.
        peer_arc.set_sibling_sync_listener(Box::new(sibling_sync::InternalSiblingHandler {
            inner: self.inner.clone(),
        }));
        peer_arc.start_sibling_sync();

        // Create MediatorNode.
        let med_handler = Box::new(mediator_handler::InternalMediatorHandler { inner: self.inner.clone() });
        let mediator_node = MediatorNode::new(
            peer_arc.clone(),
            cfg.mediator_port,
            med_handler,
        )?;
        let med_arc = Arc::new(mediator_node);
        self.inner.mediator_node.set(med_arc.clone()).ok();

        // Create FilesNode.
        let files_handler = Box::new(files_handler::InternalFilesHandler { inner: self.inner.clone() });
        let files_node = FilesNode::new(
            peer_arc.clone(),
            cfg.files_port,
            files_handler,
        )?;
        let files_arc = Arc::new(files_node);
        self.inner.files_node.set(files_arc).ok();

        // Announce to trackers.
        peer_arc.announce_to_trackers();

        // Connect to every registered mediator in background.  Config-supplied
        // defaults are registered first so the app stays reachable even when the
        // user has no group chats yet (first launch, or after leaving all groups),
        // and so they show up in the mediators settings screen.
        let inner2 = self.inner.clone();
        std::thread::spawn(move || {
            // `seed_mediator` leaves an existing user-set label alone and skips
            // mediators the user has removed, so re-seeding on every start
            // neither clobbers a name nor resurrects a deletion.
            for mpk in inner2.config().default_mediators.clone() {
                let _ = inner2.storage.seed_mediator(mpk);
            }
            for mpk in inner2.storage.get_known_mediators() {
                if let Some(m) = inner2.mediator() {
                    let _ = m.connect_to_mediator(mpk);
                }
            }
        });

        // Periodic retry loop: connect to contacts with unsent P2P messages.
        let inner3 = self.inner.clone();
        std::thread::spawn(move || {
            // Wait for PeerNode to finish initializing.
            std::thread::sleep(std::time::Duration::from_secs(5));
            loop {
                retry_unsent_connections(&inner3);
                std::thread::sleep(std::time::Duration::from_secs(60));
            }
        });

        info!("MimirApp networking started");
        Ok(())
    }

    // ── Lifecycle ────────────────────────────────────────────────────────────

    pub fn set_network_online(&self, online: bool) {
        if let Some(peer) = self.inner.peer() {
            peer.set_network_online(online);
        }
    }

    pub fn update_network_interfaces(&self, interfaces: Vec<AndroidNetworkInterface>) {
        if let Some(peer) = self.inner.peer() {
            peer.update_network_interfaces(interfaces);
        }
    }

    pub fn stop(&self) {
        if let Some(files) = self.inner.files() {
            files.stop();
        }
        if let Some(med) = self.inner.mediator() {
            med.stop();
        }
        if let Some(peer) = self.inner.peer() {
            peer.stop();
        }
    }

    /// Synchronously tear down every network connection: file-server clients,
    /// mediator sessions, contact sessions, and the underlying Yggdrasil node.
    /// After this returns, no new packets can arrive — so no network-driven
    /// writes to storage can happen. Intended as a pre-backup / pre-restore
    /// barrier; the `MimirApp` itself stays valid so storage calls still work.
    ///
    /// A small post-shutdown sleep gives any handler that already popped a
    /// packet off the wire time to finish its storage write (typically
    /// microseconds). Must be called from a non-Tokio thread.
    pub fn close_all_connections(&self) {
        if let Some(files) = self.inner.files() { files.stop(); }
        if let Some(med)   = self.inner.mediator() { med.stop(); }
        if let Some(peer)  = self.inner.peer() { peer.stop_and_wait(); }

        // Drain window for in-flight handlers that already read a frame.
        std::thread::sleep(std::time::Duration::from_millis(100));
    }

    // ── Identity ─────────────────────────────────────────────────────────────

    pub fn public_key(&self) -> Vec<u8> {
        self.inner.my_pubkey.clone()
    }

    pub fn ephemeral_key(&self) -> Vec<u8> {
        self.inner.peer().map(|p| p.ephemeral_key()).unwrap_or_default()
    }

    // ── P2P messaging ────────────────────────────────────────────────────────

    pub fn send_message(
        &self, pubkey: Vec<u8>, guid: i64, reply_to: i64,
        send_time: i64, msg_type: i32, data: Vec<u8>,
    ) -> Result<(), MimirError> {
        // Store outgoing message.
        let local_id = self.inner.storage.add_message(
            pubkey.clone(), guid, reply_to, false, false,
            send_time, 0, msg_type, data.clone(),
        )?;
        // Notify listener so the UI can render the row immediately, mirroring
        // send_contact_message. Without this, callers using send_message see
        // their own outgoing messages disappear from the UI until refresh.
        let contact_id = self.inner.storage.get_contact_id(pubkey.clone());
        self.inner.listener().on_outgoing_message_stored(false, contact_id, local_id);
        // Mirror this outgoing message to our other clients (siblings).
        if let Some(m) = self.inner.storage.get_message(local_id) {
            sibling_sync::forward_message(&self.inner, &pubkey, &m);
        }
        // Send via PeerNode.
        if let Some(peer) = self.inner.peer() {
            peer.send_message(pubkey, guid, reply_to, send_time, 0, msg_type, data)?;
        }
        Ok(())
    }

    pub fn connect_to_contact(&self, pubkey: Vec<u8>) -> Result<(), MimirError> {
        if let Some(peer) = self.inner.peer() {
            peer.connect_to_contact(pubkey)?;
        }
        Ok(())
    }

    pub fn disconnect_contact(&self, pubkey: Vec<u8>) {
        if let Some(peer) = self.inner.peer() {
            peer.disconnect_contact(pubkey);
        }
    }

    /// Send a contact request to `pubkey`, queueing it first so it is not lost
    /// when the peer is offline or the connection is still being established.
    /// The connection flushes the queue on connect, so the only thing that has
    /// to happen here is: persist, then either send now (already connected) or
    /// start dialling.
    pub fn send_contact_request(&self, pubkey: Vec<u8>, message: String) -> Result<(), MimirError> {
        self.inner.storage.add_outgoing_request(pubkey.clone(), message.clone())?;
        if let Some(peer) = self.inner.peer() {
            if peer.send_contact_request(pubkey.clone(), message).is_err() {
                // Not connected yet — normal for a peer we've never talked to.
                peer.connect_to_contact(pubkey)?;
            }
        }
        Ok(())
    }

    /// State of a contact request we sent: 0 = none (established contact),
    /// 1 = pending (awaiting an answer), 2 = declined.
    pub fn get_outgoing_request_status(&self, pubkey: Vec<u8>) -> i32 {
        self.inner.storage.get_outgoing_request_status(pubkey)
    }

    pub fn send_contact_response(&self, pubkey: Vec<u8>, accepted: bool) -> Result<(), MimirError> {
        if let Some(peer) = self.inner.peer() {
            peer.send_contact_response(pubkey.clone(), accepted)?;
        }
        if accepted {
            let _ = self.inner.storage.add_contact(pubkey, String::new());
        }
        Ok(())
    }

    pub fn request_file(&self, pubkey: Vec<u8>, guid: i64, name: String, hash: String, size: i64) -> Result<(), MimirError> {
        if let Some(peer) = self.inner.peer() {
            peer.request_file(pubkey, guid, name, hash, size)?;
        }
        Ok(())
    }

    /// Download a file attached to a group message via the file server. The
    /// message's data blob must be a JSON object with `server`, `hash`, and
    /// `key` fields — all hex-encoded — produced by the group-chat file upload
    /// flow. Delegates the actual transfer to `FilesNode`.
    pub fn download_group_file(&self, chat_id: i64, guid: i64, dest_path: String) -> Result<(), MimirError> {
        download_group_file_inner(&self.inner, chat_id, guid, dest_path)
    }

    /// Request a 1:1 message's file attachment from our other devices
    /// (siblings). Use when the user taps an attachment whose bytes aren't on
    /// this device yet — e.g. a file above the eager sibling-sync size cap.
    /// Broadcasts the request to all connected siblings; whoever holds the file
    /// streams it back. The bytes arrive asynchronously and land in the
    /// attachments dir; `on_messages_synced(contact_id)` fires when they do, so
    /// the UI can re-check the file and open it.
    pub fn download_sibling_file(&self, contact_id: i64, guid: i64) -> Result<(), MimirError> {
        let msg = self.inner.storage.get_message_by_guid(guid)
            .ok_or_else(|| MimirError::Io(format!("message {guid} not found")))?;
        let data = msg.data
            .ok_or_else(|| MimirError::Protocol("message has no metadata".into()))?;
        let name = serde_json::from_slice::<serde_json::Value>(&data).ok()
            .and_then(|v| v.get("name").and_then(|n| n.as_str()).map(|s| s.to_string()))
            .ok_or_else(|| MimirError::Protocol("message has no attachment name".into()))?;
        let contact = self.inner.storage.get_contact(contact_id)
            .ok_or_else(|| MimirError::Io(format!("contact {contact_id} not found")))?;
        sibling_sync::request_blob(&self.inner, &contact.pubkey, &name);
        Ok(())
    }

    /// Current state of a group chat subscription. Mirrors the strings emitted
    /// by `on_group_chat_status`: `READ_ONLY`, `SUBSCRIBED`, or `CONNECTING`.
    /// (`DISCONNECTED` is only a transient event; after the initial subscribe
    /// attempt the chat is either subscribed or still trying.)
    pub fn get_group_chat_status(&self, chat_id: i64) -> String {
        if let Some(chat) = self.inner.storage.get_group_chat(chat_id) {
            if chat.read_only {
                return "READ_ONLY".into();
            }
        }
        let subscribed = self.inner.subscribed_chats.lock().unwrap().contains(&chat_id);
        if subscribed { "SUBSCRIBED".into() } else { "CONNECTING".into() }
    }

    // ── Calls ────────────────────────────────────────────────────────────────

    pub fn start_call(&self, pubkey: Vec<u8>) -> Result<(), MimirError> {
        if let Some(peer) = self.inner.peer() {
            peer.start_call(pubkey)?;
        }
        Ok(())
    }

    pub fn answer_call(&self, pubkey: Vec<u8>, accept: bool) -> Result<(), MimirError> {
        if let Some(peer) = self.inner.peer() {
            peer.answer_call(pubkey, accept)?;
        }
        Ok(())
    }

    pub fn hangup_call(&self) -> Result<(), MimirError> {
        // PeerNode needs the pubkey — get it from current state.
        // For now, caller must track the active call pubkey.
        // This is a simplification; the full impl would track it internally.
        Ok(())
    }

    pub fn hangup_call_with(&self, pubkey: Vec<u8>) -> Result<(), MimirError> {
        if let Some(peer) = self.inner.peer() {
            peer.hangup_call(pubkey)?;
        }
        Ok(())
    }

    pub fn send_call_packet(&self, pubkey: Vec<u8>, data: Vec<u8>) -> Result<(), MimirError> {
        if let Some(peer) = self.inner.peer() {
            peer.send_call_packet(pubkey, data)?;
        }
        Ok(())
    }

    // ── Group calls ──────────────────────────────────────────────────────────

    /// Create a new call session on `call_mediator_pubkey` and join it as the
    /// initiator. Returns the server-assigned session_id and the freshly-
    /// generated session key (caller embeds both in a `mimir://gc/...` link).
    ///
    /// `mode`: 0 = SFU (end-to-end encrypted, server only forwards),
    ///         1 = MCU (server decodes + mixes; not supported by v1 servers).
    pub fn create_group_call(
        &self,
        call_mediator_pubkey: Vec<u8>,
        mode: u8,
        display_name: String,
        audio_config: Vec<u8>,
    ) -> Result<crate::types::GroupCallSession, MimirError> {
        let client = self.ensure_call_client()?;
        let mpk: [u8; 32] = call_mediator_pubkey.as_slice().try_into()
            .map_err(|_| MimirError::Protocol("call mediator pubkey must be 32 bytes".into()))?;
        let (sid, skey) = client.create_and_join(mpk, mode, display_name, audio_config)?;
        Ok(crate::types::GroupCallSession {
            session_id: sid.to_vec(),
            session_key: skey.to_vec(),
        })
    }

    /// Join an existing call session using the values parsed out of a
    /// `mimir://gc/...` invite link.
    pub fn join_group_call(
        &self,
        call_mediator_pubkey: Vec<u8>,
        session_id: Vec<u8>,
        session_key: Vec<u8>,
        display_name: String,
        audio_config: Vec<u8>,
    ) -> Result<(), MimirError> {
        let client = self.ensure_call_client()?;
        let mpk: [u8; 32] = call_mediator_pubkey.as_slice().try_into()
            .map_err(|_| MimirError::Protocol("call mediator pubkey must be 32 bytes".into()))?;
        let sid: [u8; 16] = session_id.as_slice().try_into()
            .map_err(|_| MimirError::Protocol("session_id must be 16 bytes".into()))?;
        let skey: [u8; 32] = session_key.as_slice().try_into()
            .map_err(|_| MimirError::Protocol("session_key must be 32 bytes".into()))?;
        client.join(mpk, sid, skey, display_name, audio_config)
    }

    /// Encrypt and send one AAC frame to the current call session. No-op if
    /// no call is active.
    pub fn send_group_call_audio(&self, aac_frame: Vec<u8>) -> Result<(), MimirError> {
        if let Some(client) = self.inner.call() {
            client.send_audio(aac_frame)?;
        }
        Ok(())
    }

    /// Leave the current call session. No-op if none is active.
    pub fn leave_group_call(&self) {
        if let Some(client) = self.inner.call() {
            client.leave();
        }
    }

    /// Lazily builds the `CallClient` on first use — no network resources
    /// are held while the user isn't in a call.
    fn ensure_call_client(&self) -> Result<&crate::call::CallClient, MimirError> {
        if let Some(c) = self.inner.call_client.get() {
            return Ok(c);
        }
        let peer = self.inner.peer()
            .cloned()
            .ok_or_else(|| MimirError::Connection("networking not started".into()))?;
        let listener: Arc<dyn crate::call::CallEventListener> = Arc::new(
            call_handler::InternalCallHandler { inner: self.inner.clone() }
        );
        let client = crate::call::CallClient::new(peer, listener);
        let _ = self.inner.call_client.set(client);
        Ok(self.inner.call_client.get().expect("just set"))
    }

    // ── Groups ───────────────────────────────────────────────────────────────

    /// Create a group chat on `mediator_pubkey`.
    ///
    /// The caller chooses the mediator explicitly — typically
    /// `get_default_mediator()`, but a UI may offer a per-chat picker. The
    /// mediator is registered as a side effect, so a chat can be created on a
    /// freshly-typed pubkey without a separate `add_mediator` call.
    ///
    /// A `public` group can be joined by anyone holding its invite link,
    /// which carries the shared key in its fragment — so the mediator can
    /// read a public group's messages, and so can anyone the link reaches.
    /// A private group is grown by invite and keeps its key pairwise. The
    /// choice is made here and never changes: the mediator stores a chat's
    /// kind at creation and has no command to alter it.
    pub fn create_group(&self, mediator_pubkey: Vec<u8>, name: String, description: String, avatar: Option<Vec<u8>>, public: bool) -> Result<i64, MimirError> {
        let flags = if public { CHAT_FLAG_PUBLIC } else { 0 };
        self.create_chat_of_kind(mediator_pubkey, name, description, avatar, flags)
    }

    /// Create a channel: a broadcast chat where only we can post.
    ///
    /// A `public` channel can be joined by anyone holding its invite link;
    /// a private one is joined through an invite, exactly like a group. In
    /// both cases the shared key stays out of the mediator's hands — for a
    /// public channel it rides in the link fragment, and the mediator can
    /// therefore read the posts. Signatures, not secrecy, are what make a
    /// channel's posts trustworthy.
    pub fn create_channel(&self, mediator_pubkey: Vec<u8>, name: String, description: String, avatar: Option<Vec<u8>>, public: bool) -> Result<i64, MimirError> {
        let mut flags = CHAT_FLAG_CHANNEL;
        if public {
            flags |= CHAT_FLAG_PUBLIC;
        }
        self.create_chat_of_kind(mediator_pubkey, name, description, avatar, flags)
    }

    fn create_chat_of_kind(&self, mediator_pubkey: Vec<u8>, name: String, description: String, avatar: Option<Vec<u8>>, flags: u8) -> Result<i64, MimirError> {
        let mediator = self.inner.mediator().ok_or(MimirError::Connection("no mediator".into()))?;
        if mediator_pubkey.len() != 32 {
            return Err(MimirError::Protocol("mediator pubkey must be 32 bytes".into()));
        }
        let mediator_pk = mediator_pubkey;
        let _ = self.inner.storage.add_mediator(mediator_pk.clone(), String::new());

        let shared_key = crypto::generate_shared_key();
        let chat_id = mediator.create_chat(mediator_pk.clone(), name.clone(), description.clone(), avatar.clone(), flags)?;

        self.inner.storage.save_group_chat(
            chat_id, name, description, avatar,
            mediator_pk.clone(), self.inner.my_pubkey.clone(), shared_key, flags as i32,
        )?;

        // Subscribe.
        let inner = self.inner.clone();
        let mpk = mediator_pk.clone();
        std::thread::spawn(move || {
            group_ops::subscribe_and_sync(&inner, chat_id, &mpk);
        });

        Ok(chat_id)
    }

    /// Look up a public channel by link without joining it, so the user can
    /// see what they are being offered before committing. Reaching the
    /// mediator already exposes our key to its operator, but nothing is
    /// stored and no membership row is created. Works for a public group
    /// too; `preview_public_group` is the kind-checked wrapper for those.
    pub fn preview_public_channel(&self, mediator_pubkey: Vec<u8>, chat_id: i64) -> Result<ChannelInfo, MimirError> {
        let mediator = self.inner.mediator().ok_or(MimirError::Connection("no mediator".into()))?;
        if mediator_pubkey.len() != 32 {
            return Err(MimirError::Protocol("mediator pubkey must be 32 bytes".into()));
        }
        mediator.get_chat_info(mediator_pubkey, chat_id)
    }

    /// Join a public channel from an invite link.
    ///
    /// `shared_key` comes from the link fragment; the mediator never sees it
    /// from us. Returns the chat id, which equals the one in the link.
    /// Joining a channel we already have is a no-op that re-subscribes.
    pub fn join_public_channel(&self, mediator_pubkey: Vec<u8>, chat_id: i64, shared_key: Vec<u8>) -> Result<i64, MimirError> {
        let mediator = self.inner.mediator().ok_or(MimirError::Connection("no mediator".into()))?;
        if mediator_pubkey.len() != 32 {
            return Err(MimirError::Protocol("mediator pubkey must be 32 bytes".into()));
        }
        if shared_key.len() != 32 {
            return Err(MimirError::Protocol("shared key must be 32 bytes".into()));
        }
        let mediator_pk = mediator_pubkey;
        let _ = self.inner.storage.add_mediator(mediator_pk.clone(), String::new());

        let info = mediator.join_chat(mediator_pk.clone(), chat_id)?;
        // A group's link joined through the channel path would land as a
        // read-only chat with no member list — refuse rather than store a
        // broken row.
        if info.flags & CHAT_FLAG_CHANNEL == 0 {
            return Err(MimirError::Protocol("this link points to a group, not a channel".into()));
        }

        self.inner.storage.save_group_chat(
            info.chat_id, info.name, info.description, info.avatar,
            mediator_pk.clone(), info.owner_pubkey, shared_key,
            (info.flags | CHAT_FLAG_CHANNEL | CHAT_FLAG_PUBLIC) as i32,
        )?;
        // We are a subscriber, never a poster.
        let _ = self.inner.storage.set_group_chat_read_only(info.chat_id, true);
        let _ = self.inner.storage.set_group_chat_counts(info.chat_id, info.subscribers as i32, 0);

        let inner = self.inner.clone();
        let mpk = mediator_pk.clone();
        std::thread::spawn(move || {
            group_ops::subscribe_and_sync(&inner, chat_id, &mpk);
        });

        Ok(info.chat_id)
    }

    /// Look up a public group by link without joining it — the group twin of
    /// `preview_public_channel`, and the same caveat applies: reaching the
    /// mediator shows it our key, but nothing is stored and no membership row
    /// is created.
    pub fn preview_public_group(&self, mediator_pubkey: Vec<u8>, chat_id: i64) -> Result<ChannelInfo, MimirError> {
        let info = self.preview_public_channel(mediator_pubkey, chat_id)?;
        if info.flags & CHAT_FLAG_CHANNEL != 0 {
            return Err(MimirError::Protocol("this link points to a channel, not a group".into()));
        }
        Ok(info)
    }

    /// Join a public group from an invite link.
    ///
    /// Unlike a channel subscriber, the joiner becomes an ordinary member who
    /// may post — the mediator grants the same permissions an invite would.
    /// `shared_key` comes from the link fragment, so everyone the link reaches
    /// can read the group, the mediator included. Returns the chat id.
    pub fn join_public_group(&self, mediator_pubkey: Vec<u8>, chat_id: i64, shared_key: Vec<u8>) -> Result<i64, MimirError> {
        let mediator = self.inner.mediator().ok_or(MimirError::Connection("no mediator".into()))?;
        if mediator_pubkey.len() != 32 {
            return Err(MimirError::Protocol("mediator pubkey must be 32 bytes".into()));
        }
        if shared_key.len() != 32 {
            return Err(MimirError::Protocol("shared key must be 32 bytes".into()));
        }
        let mediator_pk = mediator_pubkey;
        let _ = self.inner.storage.add_mediator(mediator_pk.clone(), String::new());

        let info = mediator.join_chat(mediator_pk.clone(), chat_id)?;
        if info.flags & CHAT_FLAG_CHANNEL != 0 {
            return Err(MimirError::Protocol("this link points to a channel, not a group".into()));
        }

        self.inner.storage.save_group_chat(
            info.chat_id, info.name, info.description, info.avatar,
            mediator_pk.clone(), info.owner_pubkey, shared_key,
            (info.flags | CHAT_FLAG_PUBLIC) as i32,
        )?;
        let _ = self.inner.storage.set_group_chat_counts(info.chat_id, info.subscribers as i32, 0);

        // Subscribing syncs the member list, which a group has and a channel
        // does not — so the new member sees who else is here right away.
        let inner = self.inner.clone();
        let mpk = mediator_pk.clone();
        std::thread::spawn(move || {
            group_ops::subscribe_and_sync(&inner, chat_id, &mpk);
        });

        Ok(info.chat_id)
    }

    /// Ask the mediator for a chat's current subscriber/online counts and
    /// cache them. The counts are pulled, never pushed: at channel scale,
    /// broadcasting every join would be the fanout channels exist to avoid.
    pub fn refresh_chat_stats(&self, chat_id: i64) -> Result<ChatStats, MimirError> {
        let mediator = self.inner.mediator().ok_or(MimirError::Connection("no mediator".into()))?;
        let chat = self.inner.storage.get_group_chat(chat_id)
            .ok_or(MimirError::Io(format!("chat {chat_id} not found")))?;
        let stats = mediator.get_chat_stats(chat.mediator_pubkey, chat_id)?;
        let _ = self.inner.storage.set_group_chat_counts(
            chat_id, stats.subscribers as i32, stats.online as i32,
        );
        self.inner.listener().on_chat_stats(chat_id, stats.subscribers, stats.online);
        Ok(stats)
    }

    pub fn send_group_message(
        &self, chat_id: i64, guid: i64, reply_to: i64,
        send_time: i64, msg_type: i32, data: Vec<u8>,
    ) -> Result<i64, MimirError> {
        let mediator = self.inner.mediator().ok_or(MimirError::Connection("no mediator".into()))?;
        let chat = self.inner.storage.get_group_chat(chat_id)
            .ok_or(MimirError::Io(format!("chat {chat_id} not found")))?;

        // Serialize (signed, so the mediator cannot forge authorship) and encrypt.
        let signature = self.inner.sign_group_message(chat_id, guid, send_time, msg_type, &data);
        let serialized = messages::serialize_group_payload_signed(
            guid, reply_to, send_time, 0, msg_type, data.clone(), Some(&signature),
        );
        let encrypted = crypto::encrypt_message_internal(&serialized, &chat.shared_key)?;

        // Store locally first.
        let local_id = self.inner.storage.add_group_message(
            chat_id, 0, guid, self.inner.my_pubkey.clone(), &self.inner.my_pubkey,
            send_time, msg_type, false, data, reply_to, false,
        )?;

        // Send to mediator.
        let server_id = mediator.send_group_message(
            chat.mediator_pubkey, chat_id, guid, send_time, encrypted,
        )?;
        let _ = self.inner.storage.update_group_message_server_id(chat_id, guid, server_id);
        let _ = self.inner.storage.set_group_message_delivered(chat_id, guid, true);

        Ok(local_id)
    }

    pub fn delete_group_message(&self, chat_id: i64, guid: i64) -> Result<(), MimirError> {
        let mediator = self.inner.mediator().ok_or(MimirError::Connection("no mediator".into()))?;
        let chat = self.inner.storage.get_group_chat(chat_id)
            .ok_or(MimirError::Io(format!("chat {chat_id} not found")))?;
        mediator.delete_message(chat.mediator_pubkey, chat_id, guid)?;
        Ok(())
    }

    pub fn subscribe_to_chat(&self, chat_id: i64) -> Result<(), MimirError> {
        let chat = self.inner.storage.get_group_chat(chat_id)
            .ok_or(MimirError::Io(format!("chat {chat_id} not found")))?;
        if let Some(mediator) = self.inner.mediator() {
            let _ = mediator.connect_to_mediator(chat.mediator_pubkey.clone());
        }
        let inner = self.inner.clone();
        let mpk = chat.mediator_pubkey;
        std::thread::spawn(move || {
            group_ops::subscribe_and_sync(&inner, chat_id, &mpk);
        });
        Ok(())
    }

    pub fn invite_to_group(&self, chat_id: i64, pubkey: Vec<u8>) -> Result<(), MimirError> {
        let mediator = self.inner.mediator().ok_or(MimirError::Connection("no mediator".into()))?;
        let chat = self.inner.storage.get_group_chat(chat_id)
            .ok_or(MimirError::Io(format!("chat {chat_id} not found")))?;

        // Encrypt shared key for recipient.
        let encrypted_key = crypto::encrypt_shared_key(chat.shared_key, pubkey.clone())?;

        mediator.send_invite(chat.mediator_pubkey.clone(), chat_id, pubkey.clone(), encrypted_key)?;

        // Point the invitee at the mediator over P2P as well. The invite above
        // is the authorization and stays server-side; this only tells them
        // which server to talk to, which they cannot discover otherwise if
        // they have never used it. Queued first so an invitee who is offline
        // right now still gets it from the on-connect flush.
        let mpk = chat.mediator_pubkey;
        let _ = self.inner.storage.queue_invite_notice(pubkey.clone(), mpk.clone());
        if let Some(peer) = self.inner.peer() {
            if peer.send_group_invite_notice(pubkey.clone(), mpk.clone()).is_ok() {
                self.inner.storage.clear_invite_notice(pubkey, mpk);
            }
        }
        Ok(())
    }

    /// Pending "an invite is waiting for you on this mediator" notices.
    pub fn get_mediator_invitations(&self) -> Vec<crate::storage::StoredMediatorInvitation> {
        self.inner.storage.get_mediator_invitations()
    }

    /// Register the mediator and start dialing it. Once authenticated it pushes
    /// the invite itself, which lands in the normal `on_group_invite_received`
    /// flow — this call does not join any chat by itself.
    pub fn accept_mediator_invitation(&self, mediator_pubkey: Vec<u8>) -> Result<(), MimirError> {
        self.add_mediator(mediator_pubkey.clone(), String::new())?;
        self.inner.storage.delete_mediator_invitation(mediator_pubkey)
    }

    pub fn decline_mediator_invitation(&self, mediator_pubkey: Vec<u8>) -> Result<(), MimirError> {
        self.inner.storage.delete_mediator_invitation(mediator_pubkey)
    }

    pub fn accept_group_invite(&self, invite_id: i64) -> Result<(), MimirError> {
        let invites = self.inner.storage.get_pending_invites();
        let invite = invites.iter().find(|i| i.id == invite_id)
            .ok_or(MimirError::Io("invite not found".into()))?;

        let mediator = self.inner.mediator().ok_or(MimirError::Connection("no mediator".into()))?;

        // Decrypt shared key from invite.
        let privkey = self.inner.storage.get_account_privkey(1)
            .ok_or(MimirError::Crypto("no account".into()))?;
        let shared_key = crypto::decrypt_shared_key(invite.encrypted_data.clone(), privkey)?;

        // The mediator is whichever one delivered the invite, saved on receipt.
        // Invites predating that column carry an empty value; there is no
        // honest way to recover it — the old first-known-mediator guess was a
        // coin flip as soon as more than one mediator is registered, and
        // guessing wrong sends the accept to a server that never issued it.
        let chat_id = invite.chat_id;
        if invite.mediator_pubkey.is_empty() {
            return Err(MimirError::Io(
                "this invite predates multi-mediator support — ask the sender to invite you again".into()
            ));
        }
        let mediator_pk = invite.mediator_pubkey.clone();

        mediator.respond_to_invite(mediator_pk.clone(), chat_id, invite_id, true)?;

        // Joining a chat makes its mediator one of ours: register it so it is
        // dialed on the next start and shows up in the mediators settings.
        let _ = self.inner.storage.add_mediator(mediator_pk.clone(), String::new());

        // Load the invite's avatar (if any) so the new group_chats row keeps it
        // — otherwise the chat would reset to a blank avatar after accept.
        let avatar_bytes = if invite.chat_avatar.is_empty() {
            None
        } else {
            std::fs::read(self.inner.storage.resolve_avatar_path(&invite.chat_avatar)).ok()
        };

        // Only an owner/admin/mod can send an invite, and a channel has no
        // admins in v1 — so for a channel the inviter is the owner, and
        // recording them is what lets us reject forged posts later.
        let is_channel_invite = invite.flags & CHAT_FLAG_CHANNEL as i32 != 0;
        let owner_pubkey = if is_channel_invite { invite.from_pubkey.clone() } else { vec![] };

        // Save chat and subscribe.
        self.inner.storage.save_group_chat(
            chat_id, invite.chat_name.clone(), invite.chat_description.clone(),
            avatar_bytes, mediator_pk.clone(), owner_pubkey, shared_key, invite.flags,
        )?;
        // Joining a channel by invite makes us a subscriber, not a poster.
        if is_channel_invite {
            let _ = self.inner.storage.set_group_chat_read_only(chat_id, true);
        }
        self.inner.storage.update_invite_status(invite_id, 1)?;

        let inner = self.inner.clone();
        std::thread::spawn(move || {
            group_ops::subscribe_and_sync(&inner, chat_id, &mediator_pk);
        });

        Ok(())
    }

    pub fn leave_group(&self, chat_id: i64) -> Result<(), MimirError> {
        let mediator = self.inner.mediator().ok_or(MimirError::Connection("no mediator".into()))?;
        let chat = self.inner.storage.get_group_chat(chat_id)
            .ok_or(MimirError::Io(format!("chat {chat_id} not found")))?;

        let result = mediator.leave_chat(chat.mediator_pubkey, chat_id);
        // Clean up locally regardless of server response.
        {
            let mut subs = self.inner.subscribed_chats.lock().unwrap();
            subs.remove(&chat_id);
        }
        let attachments = self.inner.storage.delete_group_chat(chat_id)?;
        remove_attachment_files(&self.inner.attachments_dir(), &attachments);
        self.inner.listener().on_group_chat_status(chat_id, "LEFT".into());
        result?;
        Ok(())
    }

    pub fn delete_group(&self, chat_id: i64) -> Result<(), MimirError> {
        let mediator = self.inner.mediator().ok_or(MimirError::Connection("no mediator".into()))?;
        let chat = self.inner.storage.get_group_chat(chat_id)
            .ok_or(MimirError::Io(format!("chat {chat_id} not found")))?;

        mediator.delete_chat(chat.mediator_pubkey, chat_id)?;
        {
            let mut subs = self.inner.subscribed_chats.lock().unwrap();
            subs.remove(&chat_id);
        }
        let attachments = self.inner.storage.delete_group_chat(chat_id)?;
        remove_attachment_files(&self.inner.attachments_dir(), &attachments);
        Ok(())
    }

    pub fn ban_member(&self, chat_id: i64, pubkey: Vec<u8>) -> Result<(), MimirError> {
        let mediator = self.inner.mediator().ok_or(MimirError::Connection("no mediator".into()))?;
        let chat = self.inner.storage.get_group_chat(chat_id)
            .ok_or(MimirError::Io(format!("chat {chat_id} not found")))?;
        mediator.change_member_status(chat.mediator_pubkey, chat_id, pubkey.clone(), 0)?;
        let _ = self.inner.storage.delete_member(chat_id, pubkey);
        self.inner.listener().on_group_members_changed(chat_id);
        Ok(())
    }

    pub fn change_member_role(&self, chat_id: i64, pubkey: Vec<u8>, permissions: u8) -> Result<(), MimirError> {
        let mediator = self.inner.mediator().ok_or(MimirError::Connection("no mediator".into()))?;
        let chat = self.inner.storage.get_group_chat(chat_id)
            .ok_or(MimirError::Io(format!("chat {chat_id} not found")))?;
        mediator.change_member_status(chat.mediator_pubkey, chat_id, pubkey, permissions)?;
        self.inner.listener().on_group_members_changed(chat_id);
        Ok(())
    }

    pub fn update_group_info(
        &self, chat_id: i64, name: Option<String>,
        description: Option<String>, avatar: Option<Vec<u8>>,
    ) -> Result<(), MimirError> {
        let mediator = self.inner.mediator().ok_or(MimirError::Connection("no mediator".into()))?;
        let chat = self.inner.storage.get_group_chat(chat_id)
            .ok_or(MimirError::Io(format!("chat {chat_id} not found")))?;
        mediator.update_chat_info(chat.mediator_pubkey, chat_id, name.clone(), description.clone(), avatar.clone())?;
        if let Some(n) = name { let _ = self.inner.storage.update_group_chat_name(chat_id, n); }
        if let Some(d) = description { let _ = self.inner.storage.update_group_chat_description(chat_id, d); }
        if let Some(a) = avatar { let _ = self.inner.storage.update_group_chat_avatar(chat_id, a); }
        Ok(())
    }

    // ── Queries ──────────────────────────────────────────────────────────────

    pub fn get_contacts(&self) -> Vec<StoredContact> {
        self.inner.storage.get_contacts()
    }

    pub fn get_messages(&self, contact_id: i64, before_id: i64, limit: i32) -> Vec<StoredMessage> {
        self.inner.storage.get_messages(contact_id, before_id, limit)
    }

    pub fn get_group_chats(&self) -> Vec<StoredGroupChat> {
        self.inner.storage.get_group_chats()
    }

    pub fn get_group_messages(&self, chat_id: i64, before_id: i64, limit: i32) -> Vec<StoredGroupMessage> {
        self.inner.storage.get_group_messages(chat_id, before_id, limit)
    }

    pub fn get_group_members(&self, chat_id: i64) -> Vec<StoredMember> {
        self.inner.storage.get_members(chat_id)
    }

    pub fn get_pending_invites(&self) -> Vec<StoredInvite> {
        self.inner.storage.get_pending_invites()
    }

    pub fn get_contact_requests(&self) -> Vec<StoredContactRequest> {
        self.inner.storage.get_contact_requests()
    }

    pub fn get_unread_count(&self, contact_id: i64) -> i32 {
        self.inner.storage.get_unread_count(contact_id)
    }

    // ── Account ───────────────────────────────────────────────────────────────

    pub fn get_account(&self, id: i32) -> Option<StoredAccount> {
        self.inner.storage.get_account(id)
    }

    /// Assign this device a fresh, unique `client_id`. Use after restoring a
    /// backup onto a SECOND device meant to run alongside the original (a
    /// sibling): a whole-DB restore clones the source `client_id`, so without
    /// this the two devices share an id and filter each other out instead of
    /// syncing. Storage-only — safe to call between `open` and `start`; the new
    /// value takes effect on the next `start`. (The ephemeral Yggdrasil key is
    /// already regenerated every launch, so it needs no equivalent reset.)
    pub fn regenerate_client_id(&self) -> Result<(), MimirError> {
        let current = self.inner.storage.get_account(1).map(|a| a.client_id).unwrap_or(0);
        let mut new_id = gen_client_id();
        while new_id == current {
            new_id = gen_client_id();
        }
        self.inner.storage.set_client_id(1, new_id)
    }

    pub fn update_account_name(&self, id: i32, name: String) -> Result<(), MimirError> {
        self.inner.storage.update_account_name(id, name)
    }

    pub fn update_account_info(&self, id: i32, info: String) -> Result<(), MimirError> {
        self.inner.storage.update_account_info(id, info)
    }

    pub fn update_account_avatar(&self, id: i32, avatar_bytes: Vec<u8>) -> Result<String, MimirError> {
        self.inner.storage.update_account_avatar(id, avatar_bytes)
    }

    // ── Contact queries ──────────────────────────────────────────────────────

    pub fn get_contact(&self, id: i64) -> Option<StoredContact> {
        self.inner.storage.get_contact(id)
    }

    pub fn get_contact_by_pubkey(&self, pubkey: Vec<u8>) -> Option<StoredContact> {
        self.inner.storage.get_contact_by_pubkey(pubkey)
    }

    pub fn get_contact_id(&self, pubkey: Vec<u8>) -> i64 {
        self.inner.storage.get_contact_id(pubkey)
    }

    pub fn add_contact(&self, pubkey: Vec<u8>, name: String) -> Result<i64, MimirError> {
        self.inner.storage.add_contact(pubkey, name)
    }

    pub fn remove_contact(&self, id: i64) -> Result<(), MimirError> {
        let removed = self.inner.storage.remove_contact(id)?;
        // Storage already deleted the avatar file (it has the resolver);
        // the attachments live outside data_dir, so we unlink them here
        // using the configured attachments_dir.
        remove_attachment_files(&self.inner.attachments_dir(), &removed.attachments);
        Ok(())
    }

    /// Set the "who can send you contact requests" policy. When `true`, only
    /// existing contacts may reach us and requests from strangers are dropped;
    /// `false` (the default) lets anyone ask. Safe to call before or after
    /// `start()`; takes effect on the next incoming request.
    ///
    /// Independent of `block_contact`, which shuts out one specific peer.
    pub fn set_block_stranger_contact_requests(&self, block: bool) {
        self.inner.block_stranger_contact_requests
            .store(block, std::sync::atomic::Ordering::Relaxed);
    }

    /// Set the max attachment size (bytes) fetched without asking the user, per
    /// source. `0` = never auto-download, negative = always, positive = only
    /// files up to that many bytes. Applies to images, files, voice and video
    /// messages alike, and takes effect on the next inbound message — no
    /// restart needed. Safe to call before or after `start()`, but `start()`
    /// re-seeds these from [`AppConfig`], so the caller must pass the same
    /// values in the config it starts with.
    pub fn set_auto_download(&self, contacts: i64, others: i64, groups: i64) {
        use std::sync::atomic::Ordering;
        self.inner.auto_download_contacts.store(contacts, Ordering::Relaxed);
        self.inner.auto_download_others.store(others, Ordering::Relaxed);
        self.inner.auto_download_groups.store(groups, Ordering::Relaxed);
    }

    pub fn is_contact_muted(&self, id: i64) -> bool {
        self.inner.storage.is_contact_muted(id)
    }

    pub fn set_contact_muted(&self, id: i64, muted: bool) -> Result<(), MimirError> {
        self.inner.storage.set_contact_muted(id, muted)
    }

    // ── Group chat queries ───────────────────────────────────────────────────

    pub fn get_group_chat(&self, chat_id: i64) -> Option<StoredGroupChat> {
        self.inner.storage.get_group_chat(chat_id)
    }

    pub fn get_member_count(&self, chat_id: i64) -> i32 {
        self.inner.storage.get_member_count(chat_id)
    }

    pub fn get_member_info(&self, chat_id: i64, pubkey: Vec<u8>) -> Option<StoredMember> {
        self.inner.storage.get_member_info(chat_id, pubkey)
    }

    pub fn get_member_nickname(&self, chat_id: i64, member_id: i64) -> Option<String> {
        self.inner.storage.get_member_nickname(chat_id, member_id)
    }

    pub fn get_member_pubkey(&self, chat_id: i64, member_id: i64) -> Option<Vec<u8>> {
        self.inner.storage.get_member_pubkey(chat_id, member_id)
    }

    pub fn set_group_chat_muted(&self, chat_id: i64, muted: bool) -> Result<(), MimirError> {
        self.inner.storage.set_group_chat_muted(chat_id, muted)
    }

    // ── Message queries ──────────────────────────────────────────────────────

    pub fn get_message(&self, id: i64) -> Option<StoredMessage> {
        self.inner.storage.get_message(id)
    }

    pub fn get_message_by_guid(&self, guid: i64) -> Option<StoredMessage> {
        self.inner.storage.get_message_by_guid(guid)
    }

    pub fn get_group_message(&self, chat_id: i64, id: i64) -> Option<StoredMessage> {
        self.inner.storage.get_group_message(chat_id, id)
    }

    pub fn get_group_message_by_guid(&self, chat_id: i64, guid: i64) -> Option<StoredMessage> {
        self.inner.storage.get_group_message_by_guid(chat_id, guid)
    }

    pub fn delete_message(&self, id: i64) -> Option<String> {
        // Capture the row before deleting so we can replicate Saved-Messages
        // note deletions to our other clients (-100 = Saved Messages sentinel).
        let note_guid = self.inner.storage.get_message(id)
            .filter(|m| m.contact_id == -100)
            .map(|m| m.guid);
        let filename = self.inner.storage.delete_message(id);
        if let Some(guid) = note_guid {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as i64;
            self.inner.storage.add_note_tombstone(guid, now);
            sibling_sync::forward_note_delete(&self.inner, guid, now);
        }
        filename
    }

    pub fn generate_guid(&self, time: i64, data: Vec<u8>) -> i64 {
        self.inner.storage.generate_guid(time, data)
    }

    pub fn set_message_read(&self, contact_id: i64, message_id: i64, read: bool) -> Result<(), MimirError> {
        self.inner.storage.set_message_read(contact_id, message_id, read)?;
        // Mirror the read-mark to our other clients (siblings).
        if let (Some(m), Some(c)) = (
            self.inner.storage.get_message(message_id),
            self.inner.storage.get_contact(contact_id),
        ) {
            sibling_sync::forward_read(&self.inner, &c.pubkey, m.guid, read);
        }
        Ok(())
    }

    pub fn mark_all_read(&self, contact_id: i64) -> Result<(), MimirError> {
        self.inner.storage.mark_all_read(contact_id)?;
        // Mirror "mark all read" to our other clients (siblings).
        if let Some(c) = self.inner.storage.get_contact(contact_id) {
            sibling_sync::forward_mark_all_read(&self.inner, &c.pubkey);
        }
        Ok(())
    }

    pub fn set_group_message_read(&self, chat_id: i64, id: i64, read: bool) -> Result<(), MimirError> {
        self.inner.storage.set_group_message_read(chat_id, id, read)
    }

    pub fn mark_all_group_read(&self, chat_id: i64) -> Result<(), MimirError> {
        self.inner.storage.mark_all_group_read(chat_id)
    }

    pub fn get_first_unread_id(&self, contact_id: i64) -> Option<i64> {
        self.inner.storage.get_first_unread_id(contact_id)
    }

    pub fn delete_group_chat(&self, chat_id: i64) -> Result<(), MimirError> {
        let attachments = self.inner.storage.delete_group_chat(chat_id)?;
        remove_attachment_files(&self.inner.attachments_dir(), &attachments);
        Ok(())
    }

    // ── Drafts ───────────────────────────────────────────────────────────────

    pub fn save_draft(&self, chat_type: i32, chat_id: i64, text: Option<String>, media_uri: Option<String>, media_type: i32) -> Result<(), MimirError> {
        let timestamp = self.inner.storage.save_draft(chat_type, chat_id, text.clone(), media_uri, media_type)?;
        // Replicate to siblings — text only (a media-only draft has no text to
        // sync and must not look like a deletion tombstone).
        if text.as_deref().map_or(false, |t| !t.is_empty()) {
            sibling_sync::forward_draft(&self.inner, chat_type, chat_id, text, timestamp, false);
        }
        Ok(())
    }

    pub fn get_draft(&self, chat_type: i32, chat_id: i64) -> Option<StoredDraft> {
        self.inner.storage.get_draft(chat_type, chat_id)
    }

    pub fn delete_draft(&self, chat_type: i32, chat_id: i64) -> Result<(), MimirError> {
        let timestamp = self.inner.storage.delete_draft(chat_type, chat_id)?;
        // Replicate the deletion (tombstone) to siblings.
        sibling_sync::forward_draft(&self.inner, chat_type, chat_id, None, timestamp, true);
        Ok(())
    }

    // ── Diagnostics ──────────────────────────────────────────────────────────

    pub fn retry_peers_now(&self) {
        if let Some(peer) = self.inner.peer() {
            peer.retry_peers_now();
        }
    }

    pub fn get_peers_json(&self) -> String {
        self.inner.peer().map(|p| p.get_peers_json()).unwrap_or_default()
    }

    pub fn announce_to_trackers(&self) {
        if let Some(peer) = self.inner.peer() {
            peer.announce_to_trackers();
        }
    }

    /// Set this device's announce priority among our own clients (siblings).
    /// Persists to config-independent storage is the caller's concern; this
    /// updates the live announce value and re-announces immediately.
    pub fn set_priority(&self, priority: u8) {
        if let Some(peer) = self.inner.peer() {
            peer.set_priority(priority);
        }
    }

    pub fn set_ygg_peers(&self, peers: Vec<String>) {
        if let Some(peer) = self.inner.peer() {
            peer.set_ygg_peers(peers);
        }
    }

    pub fn wait_for_peer_info(&self, timeout_ms: u64) -> YggPeerInfo {
        self.inner.peer().map(|p| p.wait_for_peer_info(timeout_ms))
            .unwrap_or(YggPeerInfo { uri: None, cost: 0, failures: 0 })
    }

    // ── Storage pass-throughs ────────────────────────────────────────────────
    // One-line delegations to self.inner.storage. MimirApp is the single FFI
    // entry point; MimirStorage is no longer exported across the boundary.

    // Account
    pub fn get_account_updated_at(&self, id: i32) -> i64 {
        self.inner.storage.get_account_updated_at(id)
    }

    // Contacts
    pub fn rename_contact(&self, id: i64, name: String, is_local_rename: bool) -> Result<(), MimirError> {
        self.inner.storage.rename_contact(id, name, is_local_rename)
    }
    pub fn update_contact_info(&self, id: i64, info: String) -> Result<(), MimirError> {
        self.inner.storage.update_contact_info(id, info)
    }
    pub fn update_contact_avatar(&self, id: i64, avatar_bytes: Vec<u8>) -> Result<Option<String>, MimirError> {
        self.inner.storage.update_contact_avatar(id, avatar_bytes)
    }
    pub fn get_contact_update_time(&self, pubkey: Vec<u8>) -> i64 {
        self.inner.storage.get_contact_update_time(pubkey)
    }
    pub fn get_contact_flags(&self, pubkey: Vec<u8>) -> i32 {
        self.inner.storage.get_contact_flags(pubkey)
    }
    pub fn block_contact(&self, pubkey: Vec<u8>) -> Result<(), MimirError> {
        self.inner.storage.block_contact(pubkey)
    }
    pub fn unblock_contact(&self, pubkey: Vec<u8>) -> Result<(), MimirError> {
        self.inner.storage.unblock_contact(pubkey)
    }
    pub fn is_contact_blocked(&self, pubkey: Vec<u8>) -> bool {
        self.inner.storage.is_contact_blocked(pubkey)
    }
    pub fn get_blocked_contacts(&self) -> Vec<Vec<u8>> {
        self.inner.storage.get_blocked_contacts()
    }

    // Peer addresses
    pub fn save_peer_address(&self, pubkey: Vec<u8>, address: String, port: i32, client_id: i32, priority: i32, expiration: i64) -> Result<(), MimirError> {
        self.inner.storage.save_peer_address(pubkey, address, port, client_id, priority, expiration)
    }
    pub fn get_peer_addresses(&self, pubkey: Vec<u8>) -> Vec<PeerAddress> {
        self.inner.storage.get_peer_addresses(pubkey)
    }
    pub fn remove_expired_addresses(&self) -> i32 {
        self.inner.storage.remove_expired_addresses()
    }

    // Messages (1-to-1)
    pub fn add_message(&self, contact_pubkey: Vec<u8>, guid: i64, reply_to: i64, incoming: bool, delivered: bool, send_time: i64, edit_time: i64, msg_type: i32, data: Vec<u8>) -> Result<i64, MimirError> {
        self.inner.storage.add_message(contact_pubkey, guid, reply_to, incoming, delivered, send_time, edit_time, msg_type, data)
    }
    pub fn get_unsent_messages(&self, contact_pubkey: Vec<u8>) -> Vec<i64> {
        self.inner.storage.get_unsent_messages(contact_pubkey)
    }
    pub fn get_contacts_with_unsent(&self) -> Vec<Vec<u8>> {
        self.inner.storage.get_contacts_with_unsent()
    }
    pub fn set_message_delivered(&self, contact_pubkey: Vec<u8>, guid: i64, delivered: bool) -> Result<(), MimirError> {
        self.inner.storage.set_message_delivered(contact_pubkey, guid, delivered)
    }
    pub fn update_message_data(&self, guid: i64, data: Vec<u8>) -> Result<(), MimirError> {
        self.inner.storage.update_message_data(guid, data)
    }
    pub fn get_last_message(&self, contact_id: i64) -> Option<StoredMessage> {
        self.inner.storage.get_last_message(contact_id)
    }
    pub fn clear_contact_history(&self, contact_id: i64) -> Vec<String> {
        self.inner.storage.clear_contact_history(contact_id)
    }
    pub fn get_all_file_items(&self) -> Vec<FileItem> {
        self.inner.storage.get_all_file_items()
    }
    pub fn fix_corrupted_group_messages(&self) -> FixStats {
        self.inner.storage.fix_corrupted_group_messages()
    }

    // Group chats
    pub fn save_group_chat(&self, chat_id: i64, name: String, description: String, avatar_bytes: Option<Vec<u8>>, mediator_pubkey: Vec<u8>, owner_pubkey: Vec<u8>, shared_key: Vec<u8>, flags: i32) -> Result<(), MimirError> {
        self.inner.storage.save_group_chat(chat_id, name, description, avatar_bytes, mediator_pubkey, owner_pubkey, shared_key, flags)
    }
    pub fn update_group_chat_name(&self, chat_id: i64, name: String) -> Result<(), MimirError> {
        self.inner.storage.update_group_chat_name(chat_id, name)
    }
    pub fn update_group_chat_description(&self, chat_id: i64, description: String) -> Result<(), MimirError> {
        self.inner.storage.update_group_chat_description(chat_id, description)
    }
    pub fn update_group_chat_avatar(&self, chat_id: i64, avatar_bytes: Vec<u8>) -> Result<Option<String>, MimirError> {
        self.inner.storage.update_group_chat_avatar(chat_id, avatar_bytes)
    }
    pub fn set_group_chat_read_only(&self, chat_id: i64, read_only: bool) -> Result<(), MimirError> {
        self.inner.storage.set_group_chat_read_only(chat_id, read_only)
    }
    pub fn get_known_mediators(&self) -> Vec<Vec<u8>> {
        self.inner.storage.get_known_mediators()
    }

    // ── Mediator registry ────────────────────────────────────────────────────

    pub fn get_mediators(&self) -> Vec<crate::storage::StoredMediator> {
        self.inner.storage.get_mediators()
    }
    /// Register a mediator and start dialing it right away, so the settings
    /// screen can show it come online without an app restart.
    pub fn add_mediator(&self, pubkey: Vec<u8>, name: String) -> Result<(), MimirError> {
        self.inner.storage.add_mediator(pubkey.clone(), name)?;
        if let Some(m) = self.inner.mediator() {
            let _ = m.connect_to_mediator(pubkey);
        }
        Ok(())
    }
    pub fn rename_mediator(&self, pubkey: Vec<u8>, name: String) -> Result<(), MimirError> {
        self.inner.storage.rename_mediator(pubkey, name)
    }
    pub fn set_default_mediator(&self, pubkey: Vec<u8>) -> Result<(), MimirError> {
        self.inner.storage.set_default_mediator(pubkey)
    }
    pub fn get_default_mediator(&self) -> Option<Vec<u8>> {
        self.inner.storage.get_default_mediator()
    }
    pub fn delete_mediator(&self, pubkey: Vec<u8>) -> Result<(), MimirError> {
        self.inner.storage.delete_mediator(pubkey)
    }
    pub fn get_max_server_msg_id(&self, chat_id: i64) -> i64 {
        self.inner.storage.get_max_server_msg_id(chat_id)
    }
    pub fn reset_group_unread(&self, chat_id: i64) -> Result<(), MimirError> {
        self.inner.storage.reset_group_unread(chat_id)
    }

    // Group messages
    /// Self-send variant: store a message under a literal `contact_id`
    /// (e.g. the `-100` Saved Messages sentinel) without materializing a
    /// `contacts` row. Use this for self-sends so the user's own pubkey
    /// doesn't appear as a separate "Unknown" contact in the contacts list.
    /// All other parameters mirror `add_message`.
    pub fn add_local_message(
        &self, contact_id: i64, guid: i64, reply_to: i64,
        incoming: bool, delivered: bool, send_time: i64, edit_time: i64,
        msg_type: i32, data: Vec<u8>,
    ) -> Result<i64, MimirError> {
        self.inner.storage.add_local_message(
            contact_id, guid, reply_to, incoming, delivered,
            send_time, edit_time, msg_type, data,
        )
    }

    pub fn add_group_message(&self, chat_id: i64, server_msg_id: i64, guid: i64, author_pubkey: Vec<u8>, send_time: i64, msg_type: i32, system: bool, data: Vec<u8>, reply_to: i64, from_sync: bool) -> Result<i64, MimirError> {
        // FFI wrapper: caller doesn't pass `my_pubkey` (we own it). Fill
        // from the inner so the storage helper can derive `incoming`
        // correctly without trusting heuristics.
        self.inner.storage.add_group_message(
            chat_id, server_msg_id, guid, author_pubkey, &self.inner.my_pubkey,
            send_time, msg_type, system, data, reply_to, from_sync,
        )
    }
    pub fn check_group_message_exists(&self, chat_id: i64, guid: i64) -> bool {
        self.inner.storage.check_group_message_exists(chat_id, guid)
    }
    pub fn update_group_message_server_id(&self, chat_id: i64, guid: i64, server_msg_id: i64) -> Result<(), MimirError> {
        self.inner.storage.update_group_message_server_id(chat_id, guid, server_msg_id)
    }
    pub fn set_group_message_delivered(&self, chat_id: i64, guid: i64, delivered: bool) -> Result<(), MimirError> {
        self.inner.storage.set_group_message_delivered(chat_id, guid, delivered)
    }
    pub fn get_first_unread_group_message_id(&self, chat_id: i64) -> Option<i64> {
        self.inner.storage.get_first_unread_group_message_id(chat_id)
    }
    pub fn delete_group_message_by_guid(&self, chat_id: i64, guid: i64) -> Option<String> {
        self.inner.storage.delete_group_message_by_guid(chat_id, guid)
    }
    pub fn get_undelivered_group_messages(&self, chat_id: i64) -> Vec<StoredGroupMessage> {
        self.inner.storage.get_undelivered_group_messages(chat_id)
    }
    pub fn get_last_group_message(&self, chat_id: i64) -> Option<StoredMessage> {
        self.inner.storage.get_last_group_message(chat_id)
    }
    pub fn update_group_message_data(&self, chat_id: i64, guid: i64, data: Vec<u8>) -> Result<(), MimirError> {
        self.inner.storage.update_group_message_data(chat_id, guid, data)
    }
    pub fn change_group_message_guid(&self, chat_id: i64, old_guid: i64, new_guid: i64) -> Result<(), MimirError> {
        self.inner.storage.change_group_message_guid(chat_id, old_guid, new_guid)
    }
    pub fn clear_group_chat_history(&self, chat_id: i64) -> Vec<String> {
        self.inner.storage.clear_group_chat_history(chat_id)
    }

    // Group members
    pub fn update_member_info(&self, chat_id: i64, pubkey: Vec<u8>, nickname: Option<String>, info: Option<String>, avatar_bytes: Option<Vec<u8>>) -> Result<Option<String>, MimirError> {
        self.inner.storage.update_member_info(chat_id, pubkey, nickname, info, avatar_bytes)
    }
    pub fn get_members(&self, chat_id: i64) -> Vec<StoredMember> {
        self.inner.storage.get_members(chat_id)
    }
    pub fn get_online_member_count(&self, chat_id: i64) -> i32 {
        self.inner.storage.get_online_member_count(chat_id)
    }
    pub fn is_member_online(&self, chat_id: i64, pubkey: Vec<u8>) -> bool {
        self.inner.storage.is_member_online(chat_id, pubkey)
    }
    pub fn update_members_bulk(&self, chat_id: i64, members: Vec<MemberUpdate>) -> Result<(), MimirError> {
        self.inner.storage.update_members_bulk(chat_id, members)
    }
    pub fn update_member_online(&self, chat_id: i64, pubkey: Vec<u8>, online: bool, last_seen: i64) -> Result<(), MimirError> {
        self.inner.storage.update_member_online(chat_id, pubkey, online, last_seen)
    }
    pub fn delete_member(&self, chat_id: i64, pubkey: Vec<u8>) -> Result<(), MimirError> {
        self.inner.storage.delete_member(chat_id, pubkey)
    }
    pub fn get_latest_member_update(&self, chat_id: i64) -> i64 {
        self.inner.storage.get_latest_member_update(chat_id)
    }

    // Invites
    pub fn save_group_invite(&self, chat_id: i64, invite_id: i64, from_pubkey: Vec<u8>, timestamp: i64, name: String, description: String, avatar_bytes: Option<Vec<u8>>, encrypted_data: Vec<u8>, mediator_pubkey: Vec<u8>, flags: i32) -> Result<i64, MimirError> {
        self.inner.storage.save_group_invite(chat_id, invite_id, from_pubkey, timestamp, name, description, avatar_bytes, encrypted_data, mediator_pubkey, flags)
    }
    pub fn update_invite_status(&self, invite_id: i64, status: i32) -> Result<(), MimirError> {
        self.inner.storage.update_invite_status(invite_id, status)
    }
    pub fn delete_invite(&self, invite_id: i64) -> Result<(), MimirError> {
        self.inner.storage.delete_invite(invite_id)
    }

    // Contact requests
    pub fn add_contact_request(&self, pubkey: Vec<u8>, message: String, nickname: String, info: String, avatar_bytes: Option<Vec<u8>>) -> Result<i64, MimirError> {
        self.inner.storage.add_contact_request(pubkey, message, nickname, info, avatar_bytes)
    }
    pub fn accept_contact_request(&self, request_id: i64) -> Result<i64, MimirError> {
        let contact_id = self.inner.storage.accept_contact_request(request_id)?;
        // Both sides may have added each other at the same time. Accepting
        // theirs settles ours too, so drop any request we still had queued.
        if let Some(contact) = self.inner.storage.get_contact(contact_id) {
            let _ = self.inner.storage.clear_outgoing_request(contact.pubkey);
        }
        Ok(contact_id)
    }
    pub fn delete_contact_request(&self, request_id: i64) -> Result<(), MimirError> {
        self.inner.storage.delete_contact_request(request_id)
    }

    // Reactions (1-to-1)
    pub fn get_reactions_for_message(&self, contact_id: i64, target_guid: i64) -> Vec<Reaction> {
        self.inner.storage.get_reactions_for_message(contact_id, target_guid)
    }
    pub fn get_user_reaction(&self, contact_id: i64, target_guid: i64) -> Option<String> {
        self.inner.storage.get_user_reaction(contact_id, target_guid)
    }
    pub fn get_unseen_reactions_count(&self, contact_id: i64) -> u32 {
        self.inner.storage.get_unseen_reactions_count(contact_id)
    }
    pub fn get_first_unseen_reaction(&self, contact_id: i64) -> Option<ReactionTarget> {
        self.inner.storage.get_first_unseen_reaction(contact_id)
    }
    pub fn mark_reaction_as_seen(&self, contact_id: i64, reaction_guid: i64) -> Result<(), MimirError> {
        self.inner.storage.mark_reaction_as_seen(contact_id, reaction_guid)
    }
    pub fn mark_reactions_as_seen_for_message(&self, contact_id: i64, target_guid: i64) -> u32 {
        self.inner.storage.mark_reactions_as_seen_for_message(contact_id, target_guid)
    }

    // Reactions (group)
    pub fn get_reactions_for_group_message(&self, chat_id: i64, target_guid: i64) -> Vec<Reaction> {
        self.inner.storage.get_reactions_for_group_message(chat_id, target_guid)
    }
    pub fn get_user_group_reaction(&self, chat_id: i64, target_guid: i64) -> Option<String> {
        self.inner.storage.get_user_group_reaction(chat_id, target_guid)
    }
    pub fn get_group_unseen_reactions_count(&self, chat_id: i64) -> u32 {
        self.inner.storage.get_group_unseen_reactions_count(chat_id)
    }
    pub fn get_first_unseen_group_reaction(&self, chat_id: i64) -> Option<ReactionTarget> {
        self.inner.storage.get_first_unseen_group_reaction(chat_id)
    }
    pub fn mark_group_reaction_as_seen(&self, chat_id: i64, reaction_guid: i64) -> Result<(), MimirError> {
        self.inner.storage.mark_group_reaction_as_seen(chat_id, reaction_guid)
    }
    pub fn mark_group_reactions_as_seen_for_message(&self, chat_id: i64, target_guid: i64) -> u32 {
        self.inner.storage.mark_group_reactions_as_seen_for_message(chat_id, target_guid)
    }

    // Drafts
    pub fn cleanup_old_drafts(&self, max_age_days: i32) -> i32 {
        self.inner.storage.cleanup_old_drafts(max_age_days)
    }

    // Migration
    pub fn migrate_from_android(&self, old_db_path: String) -> Result<bool, MimirError> {
        self.inner.storage.migrate_from_android(old_db_path)
    }

    // Maintenance
    pub fn checkpoint(&self) -> Result<(), MimirError> {
        self.inner.storage.checkpoint()
    }
    pub fn backup_to(&self, dest_path: String) -> Result<(), MimirError> {
        self.inner.storage.backup_to(dest_path)
    }
}

/// Decode a file-attachment encryption key from its metadata string.
///
/// The wire format is currently **base64** (`Base64.encodeToString(..., NO_WRAP)`
/// on the Android sender side). Hex is also accepted so that we can migrate to
/// the protocol-standard encoding later without breaking this release:
///
/// 1. **This release:** decoder accepts both, sender keeps writing base64 so
///    older peers that only know base64 can still decode us.
/// 2. **Once the accepts-both build is widely deployed:** flip the sender to
///    hex (matching `server`/`hash` and every other 32-byte blob in the protocol).
/// 3. **Eventually:** drop the base64 branch.
/// Best-effort: unlink the listed attachment storage files from
/// `attachments_dir`. Used by `delete_group_chat` (and friends) to clean up
/// after the storage layer drops the rows. Errors are logged but ignored —
/// the DB deletion already succeeded and we don't want to roll that back
/// over a stray missing file.
fn remove_attachment_files(attachments_dir: &str, names: &[String]) {
    if names.is_empty() { return; }
    let dir = std::path::Path::new(attachments_dir);
    for name in names {
        // Defensive: refuse anything that looks like a path component.
        // Storage names produced by stage_attachment are random alphanum +
        // a short extension, so a `/` or `\\` would mean someone fed us a
        // hand-crafted blob.
        if name.contains('/') || name.contains('\\') || name == "." || name == ".." {
            eprintln!("remove_attachment_files: refusing suspicious name {name}");
            continue;
        }
        let path = dir.join(name);
        if path.exists() {
            if let Err(e) = std::fs::remove_file(&path) {
                eprintln!("remove_attachment_files: {path:?}: {e}");
            }
        }
    }
}

/// Generate a random, non-zero, positive `client_id` for this device. Kept in
/// the positive `i32` range so it round-trips losslessly between the storage
/// column (`i32`), the Hello (`i32`), and the tracker record (`u32`).
fn gen_client_id() -> i32 {
    loop {
        let v = (rand::random::<u32>() & 0x7fff_ffff) as i32;
        if v != 0 {
            return v;
        }
    }
}

/// Body of [`MimirApp::download_group_file`], callable from the internal
/// handlers (which hold an `AppInner`, not a `MimirApp`). Blocks until the
/// transfer finishes — call it on a dedicated thread, never from a callback.
pub(crate) fn download_group_file_inner(
    inner: &AppInner, chat_id: i64, guid: i64, dest_path: String,
) -> Result<(), MimirError> {
    let files = inner.files()
        .ok_or_else(|| MimirError::Connection("files node not ready".into()))?;
    let msg = inner.storage.get_group_message_by_guid(chat_id, guid)
        .ok_or_else(|| MimirError::Protocol(format!("group message {guid} not found in chat {chat_id}")))?;
    let data = msg.data
        .ok_or_else(|| MimirError::Protocol("group message has no metadata".into()))?;
    let meta: serde_json::Value = serde_json::from_slice(&data)
        .map_err(|e| MimirError::Protocol(format!("invalid file metadata JSON: {e}")))?;

    let server_hex = meta.get("server").and_then(|v| v.as_str())
        .ok_or_else(|| MimirError::Protocol("missing 'server' field".into()))?;
    let hash_hex = meta.get("hash").and_then(|v| v.as_str())
        .ok_or_else(|| MimirError::Protocol("missing 'hash' field".into()))?;
    let key_str = meta.get("key").and_then(|v| v.as_str())
        .ok_or_else(|| MimirError::Protocol("missing 'key' field".into()))?;

    let server_pubkey = hex::decode(server_hex)
        .map_err(|e| MimirError::Protocol(format!("invalid server hex: {e}")))?;
    let file_hash = hex::decode(hash_hex)
        .map_err(|e| MimirError::Protocol(format!("invalid hash hex: {e}")))?;
    let encryption_key = decode_file_key(key_str)?;

    files.download_file(server_pubkey, file_hash, guid, dest_path, encryption_key)
}

fn decode_file_key(s: &str) -> Result<Vec<u8>, MimirError> {
    // Hex-encoded 32-byte key: 64 chars, all [0-9a-fA-F].
    if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return hex::decode(s)
            .map_err(|e| MimirError::Protocol(format!("invalid key hex: {e}")));
    }
    // Legacy base64 fallback.
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .map_err(|e| MimirError::Protocol(format!("key is neither hex nor base64: {e}")))
}

/// Periodic task: find contacts with unsent messages and try to connect.
/// Once connected, `InternalPeerHandler::on_contact_connected` resends automatically.
fn retry_unsent_connections(inner: &AppInner) {
    let peer = match inner.peer() {
        Some(p) => p,
        None => return,
    };
    // Undelivered invite notices need a connection just as much as unsent
    // messages do, and nothing else would ever dial for them.
    let mut contacts_with_unsent = inner.storage.get_contacts_with_unsent();
    for pubkey in inner.storage.get_contacts_with_pending_notices() {
        if !contacts_with_unsent.contains(&pubkey) {
            contacts_with_unsent.push(pubkey);
        }
    }
    if contacts_with_unsent.is_empty() {
        return;
    }
    info!("Retrying connections for {} contacts with unsent data", contacts_with_unsent.len());
    for pubkey in contacts_with_unsent {
        if let Err(e) = peer.connect_to_contact(pubkey) {
            tracing::debug!("retry connect failed: {e}");
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}

#[cfg(test)]
mod tests {
    use super::decode_file_key;

    #[test]
    fn decode_file_key_accepts_hex() {
        let key = [0x42u8; 32];
        let hex = hex::encode(key);
        assert_eq!(decode_file_key(&hex).unwrap(), key.to_vec());
    }

    #[test]
    fn decode_file_key_accepts_legacy_base64() {
        // Mimics android.util.Base64.encodeToString(key, Base64.NO_WRAP).
        use base64::Engine;
        let key = [0x17u8; 32];
        let b64 = base64::engine::general_purpose::STANDARD.encode(key);
        assert_eq!(decode_file_key(&b64).unwrap(), key.to_vec());
    }

    #[test]
    fn decode_file_key_rejects_garbage() {
        assert!(decode_file_key("definitely not a key !@#").is_err());
    }
}
