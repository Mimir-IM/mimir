uniffi::include_scaffolding!("mimir");

pub mod app;
pub mod call;
pub mod callbacks;
pub mod config;
pub mod crypto;
pub mod error;
pub mod files;
pub mod identity;
pub mod mediator;
pub mod messages;
pub mod peer;
pub mod storage;
pub mod tlv;
pub mod types;

pub use callbacks::{FilesEventListener, InfoProvider, MediatorEventListener, PeerEventListener, SiblingSyncListener};
pub use crypto::{decrypt_message, decrypt_shared_key, encrypt_message, encrypt_shared_key, generate_shared_key};
pub use error::MimirError;
pub use messages::{parse_system_message, serialize_group_payload, deserialize_group_payload, validate_message_data, GroupPayload, SystemMessage};
// NOTE: serialize_group_payload / deserialize_group_payload / validate_message_data / GroupPayload
// are kept as Rust-internal helpers (used by app::*), but no longer exposed via UniFFI — see mimir.udl.
pub use app::{MimirApp, AppEventListener};
pub use app::send::AttachmentSpec;
pub use config::{AppConfig, load_config, save_config, default_config, default_ygg_peers};
pub use identity::{KeyPair, generate_keypair, keypair_from_seed};
pub use storage::{StoredAccount, StoredContact, PeerAddress, StoredMessage, StoredGroupChat, StoredGroupMessage, StoredMediator, StoredMediatorInvitation, StoredMember, StoredInvite, StoredContactRequest, StoredDraft, MemberUpdate, Reaction, ReactionTarget, FileItem, FixStats};
// MimirStorage itself is internal now (only MimirApp wraps it) and no longer
// surfaced across the UniFFI boundary.
pub use files::FilesNode;
pub use mediator::MediatorNode;
pub use peer::PeerNode;
pub use types::{AndroidNetworkInterface, CallStatus, ChannelInfo, ChatStats, ContactInfo, FileInfo, GroupCallParticipant, GroupCallSession, GroupMember, GroupMemberInfo, GroupMessage, MemberInfoData, YggPeerInfo};
