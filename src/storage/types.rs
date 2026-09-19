//! Data types returned by MimirStorage methods.
//! These are UniFFI dictionaries — no derives needed (UDL scaffolding adds them).

pub struct StoredAccount {
    pub name: String,
    pub info: String,
    pub avatar: String,
    pub pubkey: Vec<u8>,
    pub client_id: i32,
    pub updated_at: i64,
}

pub struct StoredContact {
    pub id: i64,
    pub pubkey: Vec<u8>,
    pub name: String,
    pub info: String,
    pub avatar: String,
    pub updated_at: i64,
    pub renamed: bool,
    pub last_seen: i64,
    pub muted: bool,
}

pub struct PeerAddress {
    pub address: String,
    pub client_id: i32,
    pub priority: i32,
    pub expiration: i64,
}

pub struct StoredMessage {
    pub id: i64,
    pub contact_id: i64,
    pub guid: i64,
    pub reply_to: i64,
    pub incoming: bool,
    pub delivered: bool,
    pub read: bool,
    pub send_time: i64,
    pub edit_time: i64,
    pub msg_type: i32,
    pub data: Option<Vec<u8>>,
}

pub struct StoredGroupChat {
    pub chat_id: i64,
    pub name: String,
    pub description: String,
    pub avatar: String,
    pub mediator_pubkey: Vec<u8>,
    pub owner_pubkey: Vec<u8>,
    pub shared_key: Vec<u8>,
    pub created_at: i64,
    pub updated_at: i64,
    pub last_message_time: i64,
    pub last_msg_id: i64,
    pub unread_count: i32,
    pub muted: bool,
    pub read_only: bool,
    /// Broadcast-only chat. Only the owner (and any admins) may post; nobody
    /// is shown a member list and there is no presence.
    pub is_channel: bool,
    /// Public channel: joinable by anyone holding the invite link, which
    /// carries the shared key in its fragment.
    pub is_public: bool,
    /// Last known counts from the mediator. 0 until the first subscribe.
    pub subscriber_count: i32,
    pub online_count: i32,
}

pub struct StoredGroupMessage {
    pub id: i64,
    pub chat_id: i64,
    pub msg_id: i64,
    pub guid: i64,
    pub sender_id: i64,
    pub incoming: bool,
    pub send_time: i64,
    pub msg_type: i32,
    pub system: bool,
    pub data: Option<Vec<u8>>,
    pub delivered: bool,
    pub read: bool,
    pub reply_to: i64,
}

pub struct StoredMember {
    pub id: i64,
    pub chat_id: i64,
    pub pubkey: Vec<u8>,
    pub nickname: String,
    pub info: String,
    pub avatar: String,
    pub permissions: i32,
    pub joined_at: i64,
    pub updated_at: i64,
    pub banned: bool,
    pub online: bool,
    pub gone: bool,
    pub last_seen: i64,
}

pub struct StoredInvite {
    pub id: i64,
    pub chat_id: i64,
    pub from_pubkey: Vec<u8>,
    pub timestamp: i64,
    pub chat_name: String,
    pub chat_description: String,
    pub chat_avatar: String,
    pub encrypted_data: Vec<u8>,
    pub status: i32,
    pub mediator_pubkey: Vec<u8>,
    /// Chat kind flags as reported by the mediator (1 = channel, 2 = public).
    pub flags: i32,
}

pub struct StoredContactRequest {
    pub id: i64,
    pub pubkey: Vec<u8>,
    pub message: String,
    pub nickname: String,
    pub info: String,
    pub avatar: String,
    pub time: i64,
}

pub struct StoredDraft {
    pub chat_type: i32,
    pub chat_id: i64,
    pub text: Option<String>,
    pub media_uri: Option<String>,
    pub media_type: i32,
    pub timestamp: i64,
}

/// Used by `update_members_bulk` to push mediator member status.
pub struct MemberUpdate {
    pub pubkey: Vec<u8>,
    pub permissions: u32,
    pub online: bool,
    pub last_seen: i64,
}

/// Aggregated reactions for a single target message.
/// `senders` contains distinct sender identities that reacted with `emoji`:
/// for P2P chats, -1 means "me" and the contact_id means the peer;
/// for group chats, the group_members.id of each sender.
/// `user_reacted` is true if the caller's own latest reaction matches `emoji`.
pub struct Reaction {
    pub emoji: String,
    pub count: u32,
    pub senders: Vec<i64>,
    pub user_reacted: bool,
}

/// Returned by `get_first_unseen_reaction` / `get_first_unseen_group_reaction`.
pub struct ReactionTarget {
    pub reaction_guid: i64,
    pub target_guid: i64,
}

/// Returned by `fix_corrupted_group_messages`.
pub struct FixStats {
    pub scanned: u32,
    pub fixed: u32,
}

/// A single file attachment recorded in either a P2P or group chat message.
/// `contact_id` is 0 for group-chat items; `chat_id` is 0 for P2P items —
/// exactly one of them is non-zero. `storage_name` is the on-disk filename;
/// `original_name` is the human-readable name to show the user.
pub struct FileItem {
    pub storage_name: String,
    pub original_name: String,
    pub size: i64,
    pub mime_type: String,
    pub send_time: i64,
    pub is_image: bool,
    pub contact_id: i64,
    pub chat_id: i64,
}

/// A mediator the user has registered. `name` is a purely local label — the
/// mediator protocol has no concept of a server name, so it is whatever the
/// user typed (empty until they name it). `chat_count` is how many group
/// chats currently live on this mediator; deleting one that still hosts
/// chats is refused, and the UI uses the count to say why.
pub struct StoredMediator {
    pub pubkey: Vec<u8>,
    pub name: String,
    pub added_at: i64,
    pub is_default: bool,
    pub chat_count: i32,
}

/// A pending "there is a group invite for you on this mediator" notice from a
/// contact. Accepting it registers the mediator and connects, after which the
/// mediator pushes the real invite through the normal path.
pub struct StoredMediatorInvitation {
    pub mediator_pubkey: Vec<u8>,
    pub from_pubkey: Vec<u8>,
    pub time: i64,
}
