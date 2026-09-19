use crate::types::{CallStatus, ContactInfo, MemberInfoData};

/// Provides local user info and stores contact info received from contacts.
/// All methods are called from Rust connection tasks — must return quickly.
pub trait InfoProvider: Send + Sync {
    /// Return our current contact info if updated after `since_time`, else None.
    fn get_my_info(&self, since_time: i64) -> Option<ContactInfo>;
    /// Return the last known update timestamp for a contact's info.
    fn get_contact_update_time(&self, pubkey: Vec<u8>) -> i64;
    /// Called when a contact sent us their updated contact info.
    fn update_contact_info(&self, pubkey: Vec<u8>, info: ContactInfo);
    /// Return the directory path where file attachments are stored.
    fn get_files_dir(&self) -> String;
    /// Return permission flags for a contact.
    /// 0 = unknown/stranger (only contact requests allowed),
    /// 1 = contact (full messaging allowed).
    fn get_contact_flags(&self, pubkey: Vec<u8>) -> i32;
    /// Whether `pubkey` may send us a contact request. Kept separate from
    /// `get_contact_flags` because it answers a different question: the flags
    /// say what an established relationship permits, this says who is allowed
    /// to ask for one in the first place.
    fn allow_contact_request(&self, pubkey: Vec<u8>) -> bool;
    /// Return the message of a contact request we queued for `pubkey` and that
    /// is still awaiting an answer, else None. Called once per connection so a
    /// request queued while the peer was offline gets delivered on connect.
    fn get_pending_contact_request(&self, pubkey: Vec<u8>) -> Option<String>;
    /// Mediator pubkeys for group-invite notices queued for `pubkey` and not
    /// yet delivered. Called once per connection, mirroring
    /// `get_pending_contact_request`.
    fn get_pending_invite_notices(&self, pubkey: Vec<u8>) -> Vec<Vec<u8>>;
    /// Drop a queued notice once it has been handed to the connection writer.
    fn clear_invite_notice(&self, pubkey: Vec<u8>, mediator_pubkey: Vec<u8>);
}

/// Receives sibling-sync transport events. A "sibling" is another of our own
/// clients (a device sharing our identity key). PeerNode handles the transport
/// (discovery, authenticated connections, keep-alive, framing); the
/// implementor speaks the sync sub-protocol over the opaque payloads.
/// All callbacks are invoked from Rust connection tasks and must return quickly.
pub trait SiblingSyncListener: Send + Sync {
    /// A sibling connection (identified by its stable `client_id`) is up.
    /// A good moment to start on-connect reconciliation.
    fn on_sibling_connected(&self, client_id: u32);
    /// A sibling connection dropped.
    fn on_sibling_disconnected(&self, client_id: u32);
    /// A sync payload arrived from the sibling `client_id`.
    fn on_sibling_sync(&self, client_id: u32, payload: Vec<u8>);
    /// A file/image blob requested from a sibling finished downloading and is
    /// now on disk under `name` in the attachments dir. `contact_pubkey`
    /// identifies the conversation it belongs to (for a UI refresh).
    fn on_blob_received(&self, contact_pubkey: Vec<u8>, name: String);
}

/// Receives P2P networking events. All callbacks are invoked from Rust
/// connection tasks and must return quickly.
pub trait PeerEventListener: Send + Sync {
    /// Fired when the Yggdrasil overlay network goes online (first peer connects)
    /// or offline (last peer disconnects).  Use this to show the connectivity badge.
    fn on_connectivity_changed(&self, is_online: bool);
    fn on_contact_connected(&self, pubkey: Vec<u8>, address: String);
    fn on_contact_disconnected(&self, pubkey: Vec<u8>, address: String, dead_contact: bool);
    fn on_message_received(
        &self,
        pubkey: Vec<u8>,
        guid: i64,
        reply_to: i64,
        send_time: i64,
        edit_time: i64,
        msg_type: i32,
        data: Vec<u8>,
    );
    fn on_message_delivered(&self, pubkey: Vec<u8>, guid: i64);
    fn on_incoming_call(&self, pubkey: Vec<u8>);
    fn on_call_status_changed(&self, status: CallStatus, pubkey: Option<Vec<u8>>);
    fn on_call_packet(&self, pubkey: Vec<u8>, data: Vec<u8>);
    fn on_file_receive_progress(&self, pubkey: Vec<u8>, guid: i64, bytes_received: i64, total_bytes: i64);
    fn on_file_send_progress(&self, pubkey: Vec<u8>, guid: i64, bytes_sent: i64, total_bytes: i64);
    /// A file has been fully received and streamed to disk.
    /// `meta_json` is the JSON metadata from the stream header.
    /// `file_path` is the absolute path to the temp file on disk.
    /// The receiver should move/rename the file to its final location.
    fn on_file_received(
        &self,
        pubkey: Vec<u8>,
        guid: i64,
        reply_to: i64,
        send_time: i64,
        edit_time: i64,
        msg_type: i32,
        meta_json: String,
        file_path: String,
    );
    /// A contact request arrived from a remote user.
    fn on_contact_request(&self, pubkey: Vec<u8>, message: String, nickname: String, info: String, avatar: Option<Vec<u8>>);
    /// A contact response arrived (accepted or rejected).
    fn on_contact_response(&self, pubkey: Vec<u8>, accepted: bool);
    /// A contact says a group invite is waiting for us on `mediator_pubkey`.
    /// Only fires for established contacts.
    fn on_group_invite_notice(&self, pubkey: Vec<u8>, mediator_pubkey: Vec<u8>);
    /// Tracker announce completed.
    /// `ok` = true if at least one tracker accepted the announce.
    /// `ttl` = TTL in seconds returned by the tracker (0 on failure).
    fn on_tracker_announce(&self, ok: bool, ttl: i32);
}

/// Receives file server upload/download events.
/// All callbacks are invoked from Rust async tasks — must return quickly.
pub trait FilesEventListener: Send + Sync {
    fn on_upload_progress(&self, file_hash: Vec<u8>, message_guid: i64, bytes_sent: u64, total_bytes: u64);
    fn on_upload_complete(&self, file_hash: Vec<u8>, message_guid: i64);
    fn on_upload_error(&self, file_hash: Vec<u8>, message_guid: i64, error: String);
    fn on_download_progress(&self, file_hash: Vec<u8>, message_guid: i64, bytes_received: u64, total_bytes: u64);
    fn on_download_complete(&self, file_hash: Vec<u8>, message_guid: i64, file_path: String);
    fn on_download_error(&self, file_hash: Vec<u8>, message_guid: i64, error: String);
}

/// Receives mediator (group-chat server) events.
/// All callbacks are invoked from Rust async tasks — must return quickly.
///
/// Note: encryption/decryption of message blobs is done by the caller (Kotlin/Swift).
/// Rust only handles the wire protocol; it passes encrypted bytes through unchanged.
pub trait MediatorEventListener: Send + Sync {
    /// About to dial and authenticate with a mediator.
    fn on_connecting(&self, mediator_pubkey: Vec<u8>);

    /// Authenticated connection to this mediator established.
    fn on_connected(&self, mediator_pubkey: Vec<u8>);

    /// Subscription to `chat_id` confirmed.  `last_message_id` is the highest
    /// message ID currently stored on the mediator for this chat.
    ///
    /// Use this to detect missed messages: if `last_message_id` exceeds your
    /// locally stored last ID, call `get_messages_since` to catch up.
    /// For a fresh join pass `since_id = 0` to retrieve the full history.
    fn on_subscribed(&self, mediator_pubkey: Vec<u8>, chat_id: i64, last_message_id: i64);

    /// A group chat message arrived (data is the encrypted blob from the sender).
    fn on_push_message(
        &self,
        chat_id: i64,
        message_id: i64,
        guid: i64,
        timestamp: i64,
        author: Vec<u8>,
        data: Vec<u8>,
    );

    /// A mediator-generated system message arrived (always unencrypted).
    ///
    /// Body format: `[event_code(1)][event-specific bytes...]`
    /// event codes: SYS_USER_ADDED=0x01, SYS_USER_LEFT=0x03, SYS_USER_BANNED=0x04,
    ///              SYS_CHAT_DELETED=0x05, SYS_CHAT_INFO_CHANGE=0x06,
    ///              SYS_PERMS_CHANGED=0x07, SYS_MESSAGE_DELETED=0x08,
    ///              SYS_MEMBER_ONLINE=0x09
    fn on_system_message(&self, chat_id: i64, message_id: i64, guid: i64, timestamp: i64, body: Vec<u8>);

    /// A group chat invitation arrived.
    /// `encrypted_data` is the AES-wrapped shared key (to be decrypted by the recipient).
    /// `chat_flags` carries the chat kind (`CHAT_FLAG_CHANNEL` / `CHAT_FLAG_PUBLIC`):
    /// the invite is the only place a private channel can announce itself as one,
    /// since the joiner never sees a member list to infer it from.
    fn on_push_invite(
        &self,
        invite_id: i64,
        chat_id: i64,
        from_pubkey: Vec<u8>,
        timestamp: i64,
        chat_name: String,
        chat_desc: String,
        chat_avatar: Option<Vec<u8>>,
        chat_flags: u8,
        encrypted_data: Vec<u8>,
        mediator_pubkey: Vec<u8>,
    );

    /// Mediator is asking us to (re-)send our member profile for a chat.
    ///
    /// Return `Some(MemberInfoData)` with the pre-encrypted blob + timestamp if an
    /// update is needed (i.e. our profile is newer than `last_update`), or `None`
    /// to tell the mediator nothing changed.
    fn on_member_info_request(&self, chat_id: i64, last_update: i64) -> Option<MemberInfoData>;

    /// Mediator broadcast: another member's encrypted profile was updated.
    fn on_member_info_update(&self, chat_id: i64, member_pubkey: Vec<u8>, encrypted_info: Option<Vec<u8>>, timestamp: i64);

    /// Mediator broadcast: a member came online or went offline.
    /// `timestamp` is Unix seconds.
    fn on_member_online_status_changed(&self, chat_id: i64, member_pubkey: Vec<u8>, is_online: bool, timestamp: i64);

    /// Connection to this mediator ended (error or explicit stop).
    fn on_disconnected(&self, mediator_pubkey: Vec<u8>);
}
