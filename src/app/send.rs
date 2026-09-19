//! High-level message-send helpers.
//!
//! These wrap the low-level `send_message` / `send_group_message` primitives
//! and absorb all attachment preparation (copy → `<attachments_dir>/<random>.<ext>`,
//! SHA-256 hash, JSON metadata, optional file-server upload for group chats)
//! so clients don't have to reassemble the same logic. Thin-client rule: if
//! you can pass raw bytes from a picker and get a sent message back, Rust
//! handles the middle.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use rand::RngCore;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::MimirError;
use super::MimirApp;

/// Sentinel contact_id for the "Saved Messages" chat. Must match the Kotlin
/// constant `ChatListItem.SAVED_MESSAGES_CONTACT_ID` so UI queries
/// (`getLastMessage`, `getDraft`, etc.) hit the rows we write here.
const SAVED_MESSAGES_CONTACT_ID: i64 = -100;

/// A single attachment that Rust should stage and include in the outgoing
/// message. The `file_path` is a source path the caller has produced (from
/// an Android `Uri` copy, or a direct filesystem path) — the helper reads
/// those bytes, copies them into the attachments directory with a fresh
/// random filename, and never mutates the source.
pub struct AttachmentSpec {
    /// Absolute path to the source file. Read-only.
    pub file_path: String,
    /// User-visible filename ("vacation.jpg"). Preserved in the metadata as
    /// `originalName` so recipients see the real name regardless of how
    /// we rewrite the on-disk storage filename.
    pub original_name: String,
    /// MIME type as detected by the caller (content-resolver on Android,
    /// mimetype sniffing elsewhere). Stored verbatim in the metadata.
    pub mime_type: String,
    /// Mimir message type: `1` for images, `3` for files / voice / other.
    pub msg_type: i32,
}

/// Result of staging an attachment on disk: what went into
/// `<attachments_dir>/<storage_name>`, its size, and its SHA-256.
struct StagedAttachment {
    storage_name: String,
    absolute_path: String,
    size: i64,
    hash: [u8; 32],
}

impl MimirApp {
    /// Send a 1:1 message to `pubkey`. Two-phase: store the row first so the
    /// UI can render in "sending…" state (`on_outgoing_message_stored` fires),
    /// then dispatch via PeerNode. On peer ACK, the existing
    /// `on_message_delivered` callback flips the delivered indicator.
    ///
    /// Self-sends (pubkey == our own) are stored with delivered=true and
    /// skip network dispatch.
    pub fn send_contact_message(
        &self,
        pubkey: Vec<u8>,
        reply_to: i64,
        text: String,
        attachment: Option<AttachmentSpec>,
    ) -> Result<i64, MimirError> {
        let send_time = current_time_ms();
        let (msg_type, data) = match attachment {
            Some(att) => {
                let staged = stage_attachment(&self.inner.attachments_dir(), &att)?;
                let mut meta = json!({
                    "name": staged.storage_name,
                    "originalName": att.original_name,
                    "size": staged.size,
                    "hash": hex::encode(staged.hash),
                    "mimeType": att.mime_type,
                });
                if !text.is_empty() {
                    meta["text"] = serde_json::Value::String(text);
                }
                (att.msg_type, meta.to_string().into_bytes())
            }
            None => (0, text.into_bytes()),
        };

        let guid = self.inner.storage.generate_guid(send_time, data.clone());
        let is_saved_messages = pubkey == self.inner.my_pubkey;

        // Self-sends go straight into the Saved Messages sentinel contact_id.
        // Routing them through add_message would auto-create a real contact
        // row for our own pubkey and bury the message under an "Unknown"
        // chat instead of Saved Messages.
        if is_saved_messages {
            let local_id = self.inner.storage.add_local_message(
                SAVED_MESSAGES_CONTACT_ID, guid, reply_to,
                false,  // incoming
                true,   // delivered (self-send: instant)
                send_time, 0, msg_type, data,
            )?;
            self.inner.listener().on_outgoing_message_stored(false, SAVED_MESSAGES_CONTACT_ID, local_id);
            // Mirror this note to our other clients (siblings).
            if let Some(m) = self.inner.storage.get_message(local_id) {
                super::sibling_sync::forward_note(&self.inner, &m);
            }
            return Ok(local_id);
        }

        // Phase 1: persist + fire stored event so UI renders immediately.
        let local_id = self.inner.storage.add_message(
            pubkey.clone(), guid, reply_to,
            false,                    // incoming
            false,                    // delivered — set true only on peer ACK
            send_time, 0, msg_type, data.clone(),
        )?;
        let contact_id = self.inner.storage.get_contact_id(pubkey.clone());
        self.inner.listener().on_outgoing_message_stored(false, contact_id, local_id);

        // Mirror this outgoing message to our other clients (siblings).
        if let Some(m) = self.inner.storage.get_message(local_id) {
            super::sibling_sync::forward_message(&self.inner, &pubkey, &m);
        }

        // Phase 2: dispatch. peer.send_message doesn't double-store.
        if let Some(peer) = self.inner.peer() {
            peer.send_message(pubkey, guid, reply_to, send_time, 0, msg_type, data)?;
        }
        Ok(local_id)
    }

    /// Send a message to a group chat. Three phases:
    ///   1. Stage the attachment (if any) and persist the message with a
    ///      local-only metadata JSON — `on_outgoing_message_stored` fires
    ///      so the UI renders the row immediately in "sending…" state.
    ///   2. Upload the encrypted file to `file_server_pubkey` and overwrite
    ///      the row's JSON to include `{key (base64), server (hex),
    ///      hash (hex, ciphertext SHA-256)}`. Skipped when `attachment` is
    ///      `None`.
    ///   3. Encrypt with the chat's shared key, dispatch to the mediator,
    ///      flip the delivered flag, and fire `on_group_message_delivered`.
    ///
    /// `file_server_pubkey` is required only when `attachment` is `Some`.
    pub fn send_group_chat_message(
        &self,
        chat_id: i64,
        reply_to: i64,
        text: String,
        attachment: Option<AttachmentSpec>,
        file_server_pubkey: Option<Vec<u8>>,
    ) -> Result<i64, MimirError> {
        use crate::{crypto, messages};

        let send_time = current_time_ms();

        // Stage attachment (fast — just copies bytes locally + hashes).
        let staged_with_key = match &attachment {
            Some(att) => {
                let server_pk = file_server_pubkey.clone().ok_or_else(|| {
                    MimirError::Protocol("file_server_pubkey required for group attachments".into())
                })?;
                let staged = stage_attachment(&self.inner.attachments_dir(), att)?;
                let mut key = [0u8; 32];
                rand::thread_rng().fill_bytes(&mut key);
                Some((staged, key, server_pk))
            }
            None => None,
        };

        // Build the local-only metadata JSON (no server fields yet).
        let (msg_type, initial_data) = match (&attachment, &staged_with_key) {
            (Some(att), Some((staged, _, _))) => {
                let mut meta = json!({
                    "name": staged.storage_name,
                    "originalName": att.original_name,
                    "size": staged.size,
                    "mimeType": att.mime_type,
                    "hash": hex::encode(staged.hash),
                });
                if !text.is_empty() {
                    meta["text"] = serde_json::Value::String(text.clone());
                }
                (att.msg_type, meta.to_string().into_bytes())
            }
            _ => (0, text.clone().into_bytes()),
        };

        // Phase 1: persist locally, fire stored event.
        let guid = self.inner.storage.generate_guid(send_time, initial_data.clone());
        let local_id = self.inner.storage.add_group_message(
            chat_id, 0, guid, self.inner.my_pubkey.clone(), &self.inner.my_pubkey,
            send_time, msg_type, false, initial_data.clone(), reply_to, false,
        )?;
        self.inner.listener().on_outgoing_message_stored(true, chat_id, local_id);

        // Phase 2: upload attachment (if any) and update the stored JSON with
        // the server-side fields. Do this BEFORE dispatch so recipients see
        // the full metadata the first time they receive the message.
        let final_data = if let Some((staged, key, server_pk)) = staged_with_key {
            let files = self.inner.files().ok_or_else(|| {
                MimirError::Connection("files node not ready".into())
            })?;
            let server_hash = files.upload_file(
                server_pk.clone(),
                staged.absolute_path.clone(),
                guid,           // correlation id for upload progress events
                key.to_vec(),
            )?;
            let mut meta: serde_json::Value = serde_json::from_slice(&initial_data)
                .map_err(|e| MimirError::Io(format!("parse initial meta: {e}")))?;
            // Overwrite `hash` with the ciphertext hash (what the file server
            // uses to key downloads). `key` / `server` are fresh additions.
            meta["hash"] = json!(hex::encode(&server_hash));
            meta["key"] = json!(base64::engine::general_purpose::STANDARD.encode(key));
            meta["server"] = json!(hex::encode(&server_pk));
            let final_bytes = meta.to_string().into_bytes();
            self.inner.storage.update_group_message_data(chat_id, guid, final_bytes.clone())?;
            final_bytes
        } else {
            initial_data
        };

        // Phase 3: encrypt and dispatch to the mediator.
        let mediator = self.inner.mediator()
            .ok_or(MimirError::Connection("no mediator".into()))?;
        let chat = self.inner.storage.get_group_chat(chat_id)
            .ok_or(MimirError::Io(format!("chat {chat_id} not found")))?;
        let signature = self.inner.sign_group_message(chat_id, guid, send_time, msg_type, &final_data);
        let serialized = messages::serialize_group_payload_signed(
            guid, reply_to, send_time, 0, msg_type, final_data, Some(&signature),
        );
        let encrypted = crypto::encrypt_message_internal(&serialized, &chat.shared_key)?;
        let server_id = mediator.send_group_message(
            chat.mediator_pubkey, chat_id, guid, send_time, encrypted,
        )?;
        let _ = self.inner.storage.update_group_message_server_id(chat_id, guid, server_id);
        let _ = self.inner.storage.set_group_message_delivered(chat_id, guid, true);
        self.inner.listener().on_group_message_delivered(chat_id, guid);

        Ok(local_id)
    }
}

/// Copy `spec.file_path` into `attachments_dir/<random>.<ext>`, hash it,
/// and return staging details.
fn stage_attachment(attachments_dir: &str, spec: &AttachmentSpec) -> Result<StagedAttachment, MimirError> {
    let dir = Path::new(attachments_dir);
    fs::create_dir_all(dir).map_err(|e| MimirError::Io(format!("create attachments dir: {e}")))?;

    let ext = derive_extension(&spec.original_name, &spec.mime_type);
    let storage_name = format!("{}.{}", random_alphanum(16), ext);
    let dest: PathBuf = dir.join(&storage_name);

    let size = fs::copy(&spec.file_path, &dest)
        .map_err(|e| MimirError::Io(format!("copy attachment: {e}")))? as i64;
    let hash = sha256_file(&dest)?;

    Ok(StagedAttachment {
        storage_name,
        absolute_path: dest.to_string_lossy().into_owned(),
        size,
        hash,
    })
}

/// Pick a filename extension: prefer the one on `original_name`; otherwise
/// derive from the MIME type; fall back to `bin`.
fn derive_extension(original_name: &str, mime_type: &str) -> String {
    if let Some(pos) = original_name.rfind('.') {
        let ext = &original_name[pos + 1..];
        if !ext.is_empty() && ext.len() <= 8 && ext.chars().all(|c| c.is_ascii_alphanumeric()) {
            return ext.to_ascii_lowercase();
        }
    }
    match mime_type {
        "image/jpeg" => "jpg".into(),
        "image/png" => "png".into(),
        "image/gif" => "gif".into(),
        "image/webp" => "webp".into(),
        "audio/mp4" | "audio/m4a" => "m4a".into(),
        "audio/mpeg" => "mp3".into(),
        "audio/ogg" => "ogg".into(),
        "application/pdf" => "pdf".into(),
        "text/plain" => "txt".into(),
        _ => "bin".into(),
    }
}

fn random_alphanum(n: usize) -> String {
    const CHARSET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut rng = rand::thread_rng();
    (0..n)
        .map(|_| CHARSET[(rng.next_u32() as usize) % CHARSET.len()] as char)
        .collect()
}

fn sha256_file(path: &Path) -> Result<[u8; 32], MimirError> {
    let mut f = fs::File::open(path)
        .map_err(|e| MimirError::Io(format!("open for hash: {e}")))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| MimirError::Io(format!("read for hash: {e}")))?;
        if n == 0 { break; }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

fn current_time_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extension_from_original_name() {
        assert_eq!(derive_extension("vacation.JPG", "image/jpeg"), "jpg");
        assert_eq!(derive_extension("notes.pdf", "application/pdf"), "pdf");
    }

    #[test]
    fn extension_from_mime_when_name_has_none() {
        assert_eq!(derive_extension("voicemessage", "audio/mp4"), "m4a");
        assert_eq!(derive_extension("blob", "image/png"), "png");
        assert_eq!(derive_extension("", "application/octet-stream"), "bin");
    }

    #[test]
    fn extension_rejects_weird_suffixes() {
        // Suffixes that don't look like a real extension fall through to MIME.
        assert_eq!(derive_extension("file.name_with_underscore", "image/png"), "png");
        assert_eq!(derive_extension("file.toolongextensionhere", "image/png"), "png");
    }

    #[test]
    fn random_alphanum_has_expected_length() {
        assert_eq!(random_alphanum(16).len(), 16);
        assert_eq!(random_alphanum(0).len(), 0);
    }

    #[test]
    fn stage_attachment_copies_and_hashes() {
        use std::io::Write;
        let src = tempfile::NamedTempFile::new().unwrap();
        let mut f = std::fs::File::create(src.path()).unwrap();
        f.write_all(b"hello world").unwrap();
        drop(f);

        let dest_dir = tempfile::tempdir().unwrap();
        let spec = AttachmentSpec {
            file_path: src.path().to_string_lossy().into_owned(),
            original_name: "greeting.txt".into(),
            mime_type: "text/plain".into(),
            msg_type: 3,
        };
        let staged = stage_attachment(
            &dest_dir.path().to_string_lossy(),
            &spec,
        ).unwrap();

        assert!(staged.storage_name.ends_with(".txt"));
        assert_eq!(staged.size, 11);
        // SHA-256("hello world")
        assert_eq!(
            hex::encode(staged.hash),
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9",
        );
        assert!(std::path::Path::new(&staged.absolute_path).exists());
    }
}
