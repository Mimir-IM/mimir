//! Sibling sync: replicate 1:1 message rows + read/delivered state between our
//! own clients (devices sharing this identity key) over the PeerNode sibling
//! channel.
//!
//! ## Wire payload
//! Each payload is `[kind:1][TLV body]`. The TLV helpers from [`crate::tlv`]
//! encode the body; batch kinds use repeated `T_RECORD` entries parsed with
//! `parse_tlvs_multi`.
//!
//! Kinds:
//! - `K_MSG`        — one full message (live-forward or pull response)
//! - `K_READ`       — a single read-mark change `(contact, guid, read)`
//! - `K_READ_ALL`   — mark all of a contact's messages read
//! - `K_DELIVERED`  — an outgoing message was delivered `(contact, guid)`
//! - `K_INDEX`      — compact per-contact `(guid, read, delivered)` index, sent
//!                    by the lower-client_id side on connect to drive reconcile
//! - `K_PULL`       — request full messages by `(contact, [guid])`
//!
//! ## Loop-safety
//! Applying a received payload writes to storage and fires the
//! `AppEventListener`, but **never** re-forwards. Only locally-originated
//! changes are forwarded, via the `forward_*` helpers called from app hooks.
//!
//! ## Reconciliation (offline catch-up)
//! On connect the lower-`client_id` side sends `K_INDEX` (its recent index for
//! every contact). The higher side is the reconciler: it diffs the index
//! against its own store and drives full convergence — `K_PULL`s what it lacks,
//! pushes `K_MSG` for what the sender lacks, and merges read/delivered flags
//! ("read wins", "delivered wins") in both directions. Steady state (already in
//! sync) transfers only the compact index and pulls nothing.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use tracing::warn;

use crate::callbacks::SiblingSyncListener;
use crate::storage::StoredMessage;
use crate::tlv::{parse_tlvs, parse_tlvs_multi, write_tlv, write_tlv_u8, TlvExt};

use super::inner::AppInner;

// ── Payload kinds ─────────────────────────────────────────────────────────────
const K_MSG: u8 = 1;
const K_READ: u8 = 2;
const K_READ_ALL: u8 = 3;
const K_DELIVERED: u8 = 4;
const K_INDEX: u8 = 5;
const K_PULL: u8 = 6;
const K_BLOB_REQ: u8 = 7;
// Saved-Messages notes (self-chat) — own dedicated sub-protocol so it can carry
// edit_time (LWW) and tombstones, which the message `K_*` path can't.
const K_NOTE: u8 = 8; // one full note (live-forward or pull response)
const K_NOTE_DEL: u8 = 9; // a note tombstone (guid, del_time)
const K_NOTE_INDEX: u8 = 10; // note (guid, edit_time) index + tombstones, on connect
const K_NOTE_PULL: u8 = 11; // request full notes by [guid]
const K_DRAFT: u8 = 12; // a draft change (save or tombstone), LWW by timestamp

// ── TLV tags ──────────────────────────────────────────────────────────────────
const T_CONTACT: u8 = 0x01; // 32-byte pubkey
const T_GUID: u8 = 0x02; // i64 (8 bytes BE)
const T_REPLY_TO: u8 = 0x03; // i64
const T_FLAGS: u8 = 0x04; // u8 bitfield (F_*)
const T_SEND_TIME: u8 = 0x05; // i64
const T_EDIT_TIME: u8 = 0x06; // i64
const T_MSG_TYPE: u8 = 0x07; // i64 (msg_type widened to 8 bytes)
const T_DATA: u8 = 0x08; // bytes
const T_READ: u8 = 0x09; // u8 (0/1)
const T_RECORD: u8 = 0x0A; // nested per-contact record (repeated)
const T_ENTRIES: u8 = 0x0B; // packed [guid:8][read:1][deliv:1]*
const T_GUIDS: u8 = 0x0C; // packed [guid:8]*
const T_NAME: u8 = 0x0D; // attachment storage filename (string)
const T_DEL_TIME: u8 = 0x0E; // i64 (note deletion timestamp)
const T_NOTE_ENTRIES: u8 = 0x0F; // packed [guid:8][edit_time:8]*
const T_TOMBSTONES: u8 = 0x10; // packed [guid:8][del_time:8]*
const T_CHAT_TYPE: u8 = 0x11; // u8 (0 = contact, 1 = group)
const T_CHAT_ID: u8 = 0x12; // i64 (stable chat id: group id or -100 sentinel)
const T_DRAFT_TEXT: u8 = 0x13; // string
const T_TIMESTAMP: u8 = 0x14; // i64 (draft LWW clock)
const T_DELETED: u8 = 0x15; // u8 (0/1) — draft tombstone marker

/// Sentinel contact_id for "Saved Messages" notes (mirror of app/send.rs and the
/// Kotlin `ChatListItem.SAVED_MESSAGES_CONTACT_ID`).
const SAVED_MESSAGES_CONTACT_ID: i64 = -100;

// ── Flag bits (T_FLAGS) ───────────────────────────────────────────────────────
const F_INCOMING: u8 = 1;
const F_DELIVERED: u8 = 2;
const F_READ: u8 = 4;

/// Per-contact cap on how many recent messages the reconcile index covers.
/// Older messages beyond this window are not reconciled on connect (they are
/// already replicated by the live-forward path when first seen).
const INDEX_RECENT_LIMIT: i32 = 1000;

/// Per-contact cap on how many recent messages the on-connect blob scan checks
/// for a missing local attachment.
const BLOB_SCAN_LIMIT: i32 = 200;

// ── Listener (transport → logic) ──────────────────────────────────────────────

pub(crate) struct InternalSiblingHandler {
    pub inner: Arc<AppInner>,
}

impl SiblingSyncListener for InternalSiblingHandler {
    fn on_sibling_connected(&self, client_id: u32) {
        // The lower-client_id side initiates reconcile by sending its index;
        // the higher side reconciles. (Matches the dial-dedup rule, so the
        // dialer initiates.)
        let our = self.inner.storage.get_account(1).map(|a| a.client_id as u32).unwrap_or(0);
        if our < client_id {
            if let Some(peer) = self.inner.peer() {
                peer.send_to_sibling(client_id, build_index_payload(&self.inner));
                // Notes reconcile the same way: the lower-id side sends its
                // index, the higher side reconciles.
                peer.send_to_sibling(client_id, build_note_index_payload(&self.inner));
            }
        }
        // Drafts use no diff index — push our full draft state regardless of
        // which side we are; LWW by timestamp converges either way.
        push_all_drafts(&self.inner, client_id);
        // Both sides: request any missing file blobs for recent messages from
        // this sibling. Covers retries (a transfer that failed earlier) and
        // blobs for messages both devices already had.
        scan_missing_blobs(&self.inner, client_id);
    }

    fn on_sibling_disconnected(&self, _client_id: u32) {}

    fn on_sibling_sync(&self, client_id: u32, payload: Vec<u8>) {
        handle_payload(&self.inner, client_id, &payload);
    }

    fn on_blob_received(&self, contact_pubkey: Vec<u8>, _name: String) {
        // The blob is already on disk; nudge the UI to reload this conversation
        // so the image/file now renders.
        let cid = self.inner.storage.get_contact_id(contact_pubkey);
        if cid != 0 {
            self.inner.listener().on_messages_synced(cid);
        }
    }
}

// ── Forward helpers (local change → siblings) ─────────────────────────────────

/// Forward a newly-stored 1:1 message (incoming or outgoing) to all siblings.
pub(crate) fn forward_message(inner: &Arc<AppInner>, contact_pubkey: &[u8], m: &StoredMessage) {
    if let Some(peer) = inner.peer() {
        peer.broadcast_to_siblings(encode_msg(contact_pubkey, m));
    }
}

/// Forward a single read-mark change to all siblings.
pub(crate) fn forward_read(inner: &Arc<AppInner>, contact_pubkey: &[u8], guid: i64, read: bool) {
    if let Some(peer) = inner.peer() {
        peer.broadcast_to_siblings(encode_read(contact_pubkey, guid, read));
    }
}

/// Forward a "mark all read for this contact" to all siblings.
pub(crate) fn forward_mark_all_read(inner: &Arc<AppInner>, contact_pubkey: &[u8]) {
    if let Some(peer) = inner.peer() {
        peer.broadcast_to_siblings(encode_read_all(contact_pubkey));
    }
}

/// Forward an outgoing-message delivery confirmation to all siblings.
pub(crate) fn forward_delivered(inner: &Arc<AppInner>, contact_pubkey: &[u8], guid: i64) {
    if let Some(peer) = inner.peer() {
        peer.broadcast_to_siblings(encode_delivered(contact_pubkey, guid));
    }
}

/// Forward a newly-saved (or edited) Saved-Messages note to all siblings.
pub(crate) fn forward_note(inner: &Arc<AppInner>, m: &StoredMessage) {
    if let Some(peer) = inner.peer() {
        peer.broadcast_to_siblings(encode_note(m));
    }
}

/// Forward a note deletion (tombstone) to all siblings.
pub(crate) fn forward_note_delete(inner: &Arc<AppInner>, guid: i64, del_time: i64) {
    if let Some(peer) = inner.peer() {
        peer.broadcast_to_siblings(encode_note_del(guid, del_time));
    }
}

/// Forward a draft change (save or tombstone) to all siblings. Translates the
/// local `(chat_type, chat_id)` into a device-stable key (group/saved → chat_id;
/// contact → pubkey). No-op if the key can't be resolved (unknown contact).
pub(crate) fn forward_draft(
    inner: &Arc<AppInner>, chat_type: i32, chat_id: i64,
    text: Option<String>, timestamp: i64, deleted: bool,
) {
    let peer = match inner.peer() { Some(p) => p, None => return };
    if let Some(payload) = encode_draft(inner, chat_type, chat_id, text.as_deref(), timestamp, deleted) {
        peer.broadcast_to_siblings(payload);
    }
}

// ── Encoders ──────────────────────────────────────────────────────────────────

fn frame(kind: u8, body: Vec<u8>) -> Vec<u8> {
    let mut v = Vec::with_capacity(1 + body.len());
    v.push(kind);
    v.extend_from_slice(&body);
    v
}

fn encode_msg(contact: &[u8], m: &StoredMessage) -> Vec<u8> {
    let mut flags = 0u8;
    if m.incoming { flags |= F_INCOMING; }
    if m.delivered { flags |= F_DELIVERED; }
    if m.read { flags |= F_READ; }

    let mut body = Vec::new();
    write_tlv(&mut body, T_CONTACT, contact);
    write_tlv(&mut body, T_GUID, &m.guid.to_be_bytes());
    write_tlv(&mut body, T_REPLY_TO, &m.reply_to.to_be_bytes());
    write_tlv_u8(&mut body, T_FLAGS, flags);
    write_tlv(&mut body, T_SEND_TIME, &m.send_time.to_be_bytes());
    write_tlv(&mut body, T_EDIT_TIME, &m.edit_time.to_be_bytes());
    write_tlv(&mut body, T_MSG_TYPE, &(m.msg_type as i64).to_be_bytes());
    if let Some(d) = &m.data {
        write_tlv(&mut body, T_DATA, d);
    }
    frame(K_MSG, body)
}

fn encode_read(contact: &[u8], guid: i64, read: bool) -> Vec<u8> {
    let mut body = Vec::new();
    write_tlv(&mut body, T_CONTACT, contact);
    write_tlv(&mut body, T_GUID, &guid.to_be_bytes());
    write_tlv_u8(&mut body, T_READ, if read { 1 } else { 0 });
    frame(K_READ, body)
}

fn encode_read_all(contact: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    write_tlv(&mut body, T_CONTACT, contact);
    frame(K_READ_ALL, body)
}

fn encode_delivered(contact: &[u8], guid: i64) -> Vec<u8> {
    let mut body = Vec::new();
    write_tlv(&mut body, T_CONTACT, contact);
    write_tlv(&mut body, T_GUID, &guid.to_be_bytes());
    frame(K_DELIVERED, body)
}

/// Build a `K_INDEX` payload covering every contact's recent message index.
fn build_index_payload(inner: &Arc<AppInner>) -> Vec<u8> {
    let mut body = Vec::new();
    for c in inner.storage.get_contacts() {
        let idx = inner.storage.get_message_index(c.id, INDEX_RECENT_LIMIT);
        if idx.is_empty() {
            continue;
        }
        let mut rec = Vec::new();
        write_tlv(&mut rec, T_CONTACT, &c.pubkey);
        write_tlv(&mut rec, T_ENTRIES, &pack_entries(&idx));
        write_tlv(&mut body, T_RECORD, &rec);
    }
    frame(K_INDEX, body)
}

fn encode_pull(records: &[(Vec<u8>, Vec<i64>)]) -> Vec<u8> {
    let mut body = Vec::new();
    for (contact, guids) in records {
        let mut rec = Vec::new();
        write_tlv(&mut rec, T_CONTACT, contact);
        let mut packed = Vec::with_capacity(guids.len() * 8);
        for g in guids {
            packed.extend_from_slice(&g.to_be_bytes());
        }
        write_tlv(&mut rec, T_GUIDS, &packed);
        write_tlv(&mut body, T_RECORD, &rec);
    }
    frame(K_PULL, body)
}

fn pack_entries(idx: &[(i64, bool, bool)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(idx.len() * 10);
    for (guid, read, deliv) in idx {
        out.extend_from_slice(&guid.to_be_bytes());
        out.push(if *read { 1 } else { 0 });
        out.push(if *deliv { 1 } else { 0 });
    }
    out
}

fn unpack_entries(b: &[u8]) -> HashMap<i64, (bool, bool)> {
    let mut m = HashMap::new();
    let mut i = 0;
    while i + 10 <= b.len() {
        let guid = i64::from_be_bytes(b[i..i + 8].try_into().unwrap());
        m.insert(guid, (b[i + 8] != 0, b[i + 9] != 0));
        i += 10;
    }
    m
}

fn unpack_guids(b: &[u8]) -> Vec<i64> {
    let mut v = Vec::with_capacity(b.len() / 8);
    let mut i = 0;
    while i + 8 <= b.len() {
        v.push(i64::from_be_bytes(b[i..i + 8].try_into().unwrap()));
        i += 8;
    }
    v
}

// ── Note / draft encoders ─────────────────────────────────────────────────────

/// Encode one Saved-Messages note. No `T_CONTACT` — notes are implicitly self.
fn encode_note(m: &StoredMessage) -> Vec<u8> {
    let mut body = Vec::new();
    write_tlv(&mut body, T_GUID, &m.guid.to_be_bytes());
    write_tlv(&mut body, T_REPLY_TO, &m.reply_to.to_be_bytes());
    write_tlv(&mut body, T_SEND_TIME, &m.send_time.to_be_bytes());
    write_tlv(&mut body, T_EDIT_TIME, &m.edit_time.to_be_bytes());
    write_tlv(&mut body, T_MSG_TYPE, &(m.msg_type as i64).to_be_bytes());
    if let Some(d) = &m.data {
        write_tlv(&mut body, T_DATA, d);
    }
    frame(K_NOTE, body)
}

fn encode_note_del(guid: i64, del_time: i64) -> Vec<u8> {
    let mut body = Vec::new();
    write_tlv(&mut body, T_GUID, &guid.to_be_bytes());
    write_tlv(&mut body, T_DEL_TIME, &del_time.to_be_bytes());
    frame(K_NOTE_DEL, body)
}

fn encode_note_pull(guids: &[i64]) -> Vec<u8> {
    let mut body = Vec::new();
    let mut packed = Vec::with_capacity(guids.len() * 8);
    for g in guids {
        packed.extend_from_slice(&g.to_be_bytes());
    }
    write_tlv(&mut body, T_GUIDS, &packed);
    frame(K_NOTE_PULL, body)
}

/// Build a `K_NOTE_INDEX`: our recent note `(guid, edit_time)` set + tombstones.
fn build_note_index_payload(inner: &Arc<AppInner>) -> Vec<u8> {
    let mut body = Vec::new();
    write_tlv(&mut body, T_NOTE_ENTRIES, &pack_pairs(&inner.storage.get_note_index(INDEX_RECENT_LIMIT)));
    write_tlv(&mut body, T_TOMBSTONES, &pack_pairs(&inner.storage.get_note_tombstones()));
    frame(K_NOTE_INDEX, body)
}

/// Encode a draft change. Returns `None` when the stable key can't be resolved
/// (a contact draft whose contact isn't in our store).
fn encode_draft(
    inner: &Arc<AppInner>, chat_type: i32, chat_id: i64,
    text: Option<&str>, timestamp: i64, deleted: bool,
) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    write_tlv_u8(&mut body, T_CHAT_TYPE, chat_type as u8);
    // Group chats + Saved Messages have device-stable ids; contact drafts must
    // travel keyed by the contact pubkey (local contact_id differs per device).
    if chat_type == 1 || chat_id == SAVED_MESSAGES_CONTACT_ID {
        write_tlv(&mut body, T_CHAT_ID, &chat_id.to_be_bytes());
    } else {
        let pubkey = inner.storage.get_contact(chat_id).map(|c| c.pubkey)?;
        write_tlv(&mut body, T_CONTACT, &pubkey);
    }
    if let Some(t) = text {
        if !t.is_empty() {
            write_tlv(&mut body, T_DRAFT_TEXT, t.as_bytes());
        }
    }
    write_tlv(&mut body, T_TIMESTAMP, &timestamp.to_be_bytes());
    write_tlv_u8(&mut body, T_DELETED, if deleted { 1 } else { 0 });
    Some(frame(K_DRAFT, body))
}

/// Pack `(i64, i64)` pairs (note entries: guid+edit_time, or tombstones:
/// guid+del_time) into `[a:8][b:8]*`.
fn pack_pairs(pairs: &[(i64, i64)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(pairs.len() * 16);
    for (a, b) in pairs {
        out.extend_from_slice(&a.to_be_bytes());
        out.extend_from_slice(&b.to_be_bytes());
    }
    out
}

fn unpack_pairs(b: &[u8]) -> HashMap<i64, i64> {
    let mut m = HashMap::new();
    let mut i = 0;
    while i + 16 <= b.len() {
        let k = i64::from_be_bytes(b[i..i + 8].try_into().unwrap());
        let v = i64::from_be_bytes(b[i + 8..i + 16].try_into().unwrap());
        m.insert(k, v);
        i += 16;
    }
    m
}

/// Remove a note attachment file by storage name (defensive path check).
fn remove_note_attachment(inner: &Arc<AppInner>, name: &str) {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") {
        return;
    }
    let _ = std::fs::remove_file(format!("{}/{}", inner.attachments_dir(), name));
}

// ── Dispatch + apply ──────────────────────────────────────────────────────────

fn handle_payload(inner: &Arc<AppInner>, from_client_id: u32, payload: &[u8]) {
    if payload.is_empty() {
        return;
    }
    let kind = payload[0];
    let body = &payload[1..];
    match kind {
        K_MSG => {
            if let Ok(m) = parse_tlvs(body) {
                apply_msg(inner, from_client_id, &m);
            }
        }
        K_BLOB_REQ => {
            if let Ok(m) = parse_tlvs(body) {
                handle_blob_req(inner, from_client_id, &m);
            }
        }
        K_READ => {
            if let Ok(m) = parse_tlvs(body) {
                apply_read(inner, &m);
            }
        }
        K_READ_ALL => {
            if let Ok(m) = parse_tlvs(body) {
                apply_read_all(inner, &m);
            }
        }
        K_DELIVERED => {
            if let Ok(m) = parse_tlvs(body) {
                apply_delivered(inner, &m);
            }
        }
        K_INDEX => handle_index(inner, from_client_id, body),
        K_PULL => handle_pull(inner, from_client_id, body),
        K_NOTE => {
            if let Ok(m) = parse_tlvs(body) {
                apply_note(inner, &m);
            }
        }
        K_NOTE_DEL => {
            if let Ok(m) = parse_tlvs(body) {
                apply_note_delete(inner, &m);
            }
        }
        K_NOTE_INDEX => handle_note_index(inner, from_client_id, body),
        K_NOTE_PULL => handle_note_pull(inner, from_client_id, body),
        K_DRAFT => {
            if let Ok(m) = parse_tlvs(body) {
                apply_draft(inner, &m);
            }
        }
        other => warn!("sibling sync: unknown payload kind {other}"),
    }
}

fn contact_of(map: &HashMap<u8, Vec<u8>>) -> Option<Vec<u8>> {
    match map.get_bytes(T_CONTACT) {
        Ok(b) if b.len() == 32 => Some(b.to_vec()),
        _ => None,
    }
}

fn apply_msg(inner: &Arc<AppInner>, from_client_id: u32, map: &HashMap<u8, Vec<u8>>) {
    let contact = match contact_of(map) { Some(c) => c, None => return };
    let guid = match map.get_i64(T_GUID) { Ok(v) => v, Err(_) => return };
    let reply_to = map.get_i64(T_REPLY_TO).unwrap_or(0);
    let flags = map.get_u8(T_FLAGS).unwrap_or(0);
    let send_time = map.get_i64(T_SEND_TIME).unwrap_or(0);
    let edit_time = map.get_i64(T_EDIT_TIME).unwrap_or(0);
    let msg_type = map.get_i64(T_MSG_TYPE).unwrap_or(0) as i32;
    let data = map.opt_bytes(T_DATA).unwrap_or_default();

    let incoming = flags & F_INCOMING != 0;
    // Rule: a synced *outgoing* message is stored delivered=true on the sibling
    // so its resend loop (incoming=0 AND delivered=0) never double-sends a
    // message another device owns.
    let delivered = if incoming { flags & F_DELIVERED != 0 } else { true };
    let read = flags & F_READ != 0;

    match inner.storage.add_synced_message(
        contact.clone(), guid, reply_to, incoming, delivered, read, send_time, edit_time, msg_type, data.clone(),
    ) {
        Ok(Some(message_id)) => {
            let contact_id = inner.storage.get_message(message_id).map(|m| m.contact_id).unwrap_or(0);
            if incoming {
                inner.listener().on_message_received(contact_id, message_id, msg_type, reply_to);
            } else {
                inner.listener().on_outgoing_message_stored(false, contact_id, message_id);
            }
        }
        Ok(None) => { /* already had this message — dedup */ }
        Err(e) => warn!("sibling apply_msg failed: {e}"),
    }

    // If this is a file/image message whose blob we lack (and it's within the
    // eager-fetch size cap), request the bytes from the sibling that sent it.
    // Checked even on dedup so a redundant re-send acts as a retry.
    maybe_request_blob(inner, from_client_id, &contact, msg_type, &data);
}

/// On (re)connect, scan recent messages for file attachments whose blob is
/// missing locally and request them from `client_id`. The holder ignores
/// requests for files it doesn't have, so requesting from any sibling is safe.
fn scan_missing_blobs(inner: &Arc<AppInner>, client_id: u32) {
    for c in inner.storage.get_contacts() {
        for m in inner.storage.get_messages(c.id, 0, BLOB_SCAN_LIMIT) {
            if let Some(data) = &m.data {
                maybe_request_blob(inner, client_id, &c.pubkey, m.msg_type, data);
            }
        }
    }
}

/// Request a file blob from ALL connected siblings (whoever has it streams it
/// back). Used for on-demand (on-tap) download of files above the eager cap —
/// no size limit. Idempotent: duplicate responses just overwrite the same file.
pub(crate) fn request_blob(inner: &Arc<AppInner>, contact_pubkey: &[u8], name: &str) {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") {
        return;
    }
    if let Some(peer) = inner.peer() {
        let mut body = Vec::new();
        write_tlv(&mut body, T_CONTACT, contact_pubkey);
        write_tlv(&mut body, T_NAME, name.as_bytes());
        peer.broadcast_to_siblings(frame(K_BLOB_REQ, body));
    }
}

/// If `data` is file/image metadata whose blob is missing on disk and within
/// the auto-download size cap, send a `K_BLOB_REQ` to `from_client_id`.
fn maybe_request_blob(inner: &Arc<AppInner>, from_client_id: u32, contact: &[u8], msg_type: i32, data: &[u8]) {
    let (name, size) = match file_attachment(msg_type, data) {
        Some(v) => v,
        None => return,
    };
    // Blobs from our own devices are governed by the contact cap.
    let cap = inner.auto_download_contacts.load(std::sync::atomic::Ordering::Relaxed);
    if !super::auto_download::within_cap(cap, size) {
        return;
    }
    // Already on disk?
    let path = format!("{}/{}", inner.attachments_dir(), name);
    if std::path::Path::new(&path).exists() {
        return;
    }
    let peer = match inner.peer() { Some(p) => p, None => return };
    let mut body = Vec::new();
    write_tlv(&mut body, T_CONTACT, contact);
    write_tlv(&mut body, T_NAME, name.as_bytes());
    peer.send_to_sibling(from_client_id, frame(K_BLOB_REQ, body));
}

/// Holder side: serve a requested blob by streaming the file to the asker over
/// a dedicated sibling-data stream.
fn handle_blob_req(inner: &Arc<AppInner>, from_client_id: u32, map: &HashMap<u8, Vec<u8>>) {
    let contact = match contact_of(map) { Some(c) => c, None => return };
    let name = match map.get_str(T_NAME) {
        Ok(s) => s,
        Err(_) => return,
    };
    // Reject path-unsafe names defensively (also re-checked on the receiver).
    if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") {
        return;
    }
    let path = format!("{}/{}", inner.attachments_dir(), name);
    if !std::path::Path::new(&path).exists() {
        return; // we don't have it
    }
    if let Some(peer) = inner.peer() {
        peer.send_blob_to_sibling(from_client_id, name, contact, path);
    }
}

/// Parse `(storage_name, size)` from an attachment message's metadata JSON.
/// Returns `None` for non-attachment messages.
fn file_attachment(msg_type: i32, data: &[u8]) -> Option<(String, i64)> {
    super::auto_download::parse_attachment(msg_type, data).map(|a| (a.name, a.size))
}

fn apply_read(inner: &Arc<AppInner>, map: &HashMap<u8, Vec<u8>>) {
    let contact = match contact_of(map) { Some(c) => c, None => return };
    let guid = match map.get_i64(T_GUID) { Ok(v) => v, Err(_) => return };
    let read = map.get_u8(T_READ).unwrap_or(1) != 0;
    let _ = inner.storage.set_read_by_guid(contact.clone(), guid, read);
    let cid = inner.storage.get_contact_id(contact);
    if cid != 0 {
        inner.listener().on_messages_synced(cid);
    }
}

fn apply_read_all(inner: &Arc<AppInner>, map: &HashMap<u8, Vec<u8>>) {
    let contact = match contact_of(map) { Some(c) => c, None => return };
    let cid = inner.storage.get_contact_id(contact);
    if cid != 0 {
        let _ = inner.storage.mark_all_read(cid);
        inner.listener().on_messages_synced(cid);
    }
}

fn apply_delivered(inner: &Arc<AppInner>, map: &HashMap<u8, Vec<u8>>) {
    let contact = match contact_of(map) { Some(c) => c, None => return };
    let guid = match map.get_i64(T_GUID) { Ok(v) => v, Err(_) => return };
    let _ = inner.storage.set_message_delivered(contact.clone(), guid, true);
    inner.listener().on_message_delivered(contact, guid);
}

// ── Note / draft apply ────────────────────────────────────────────────────────

fn apply_note(inner: &Arc<AppInner>, map: &HashMap<u8, Vec<u8>>) {
    let guid = match map.get_i64(T_GUID) { Ok(v) => v, Err(_) => return };
    let reply_to = map.get_i64(T_REPLY_TO).unwrap_or(0);
    let send_time = map.get_i64(T_SEND_TIME).unwrap_or(0);
    let edit_time = map.get_i64(T_EDIT_TIME).unwrap_or(0);
    let msg_type = map.get_i64(T_MSG_TYPE).unwrap_or(0) as i32;
    let data = map.opt_bytes(T_DATA).unwrap_or_default();

    // Don't resurrect a note we deleted at/after this copy was last edited.
    if let Some(del) = inner.storage.note_tombstone_at(guid) {
        if del >= edit_time {
            return;
        }
    }
    match inner.storage.add_synced_local_message(
        SAVED_MESSAGES_CONTACT_ID, guid, reply_to,
        false /* incoming */, true /* delivered */, true /* read */,
        send_time, edit_time, msg_type, data,
    ) {
        Ok(Some(_)) => inner.listener().on_messages_synced(SAVED_MESSAGES_CONTACT_ID),
        Ok(None) => { /* already had an equal-or-newer copy */ }
        Err(e) => warn!("sibling apply_note failed: {e}"),
    }
}

fn apply_note_delete(inner: &Arc<AppInner>, map: &HashMap<u8, Vec<u8>>) {
    let guid = match map.get_i64(T_GUID) { Ok(v) => v, Err(_) => return };
    let del_time = map.get_i64(T_DEL_TIME).unwrap_or(0);

    // A strictly-newer local edit wins over an older delete.
    if let Some(m) = inner.storage.get_message_by_guid(guid) {
        if m.contact_id == SAVED_MESSAGES_CONTACT_ID && m.edit_time > del_time {
            return;
        }
    }
    let filename = inner.storage.delete_note_by_guid(guid);
    inner.storage.add_note_tombstone(guid, del_time);
    if let Some(name) = filename {
        remove_note_attachment(inner, &name);
    }
    inner.listener().on_messages_synced(SAVED_MESSAGES_CONTACT_ID);
}

fn apply_draft(inner: &Arc<AppInner>, map: &HashMap<u8, Vec<u8>>) {
    let chat_type = map.get_u8(T_CHAT_TYPE).unwrap_or(0) as i32;
    let timestamp = map.get_i64(T_TIMESTAMP).unwrap_or(0);
    let deleted = map.get_u8(T_DELETED).unwrap_or(0) != 0;
    let text = map.get_str(T_DRAFT_TEXT).ok();

    // Resolve the device-stable key back to a local chat_id.
    let chat_id = if let Ok(cid) = map.get_i64(T_CHAT_ID) {
        cid // group chat_id (stable) or the -100 Saved-Messages sentinel
    } else if let Some(pk) = contact_of(map) {
        let cid = inner.storage.get_contact_id(pk);
        if cid == 0 {
            return; // contact unknown locally — can't key the draft
        }
        cid
    } else {
        return;
    };

    // LWW: ignore if our draft/tombstone for this slot is equal-or-newer.
    if let Some(local_ts) = inner.storage.draft_timestamp(chat_type, chat_id) {
        if local_ts >= timestamp {
            return;
        }
    }

    if deleted || text.as_deref().map_or(true, |t| t.is_empty()) {
        let _ = inner.storage.delete_draft_at(chat_type, chat_id, timestamp);
    } else {
        let _ = inner.storage.save_draft_at(chat_type, chat_id, text, None, 0, timestamp);
    }
    inner.listener().on_draft_synced(chat_type, chat_id);
}

/// Reconciler side: diff the sender's note index + tombstones against ours and
/// drive convergence (pull, push, apply/propagate tombstones; newest wins by
/// `edit_time` vs `del_time`).
fn handle_note_index(inner: &Arc<AppInner>, from_client_id: u32, body: &[u8]) {
    let map = match parse_tlvs(body) { Ok(m) => m, Err(_) => return };
    let sender_notes = unpack_pairs(&map.opt_bytes(T_NOTE_ENTRIES).unwrap_or_default()); // guid → edit_time
    let sender_tombs = unpack_pairs(&map.opt_bytes(T_TOMBSTONES).unwrap_or_default()); // guid → del_time

    let local_notes: HashMap<i64, i64> =
        inner.storage.get_note_index(INDEX_RECENT_LIMIT).into_iter().collect();
    let local_tombs: HashMap<i64, i64> =
        inner.storage.get_note_tombstones().into_iter().collect();

    let peer = match inner.peer() { Some(p) => p, None => return };
    let mut want: Vec<i64> = Vec::new();

    // Notes the sender advertises.
    for (g, se) in &sender_notes {
        if let Some(ld) = local_tombs.get(g) {
            if *ld >= *se {
                peer.send_to_sibling(from_client_id, encode_note_del(*g, *ld));
                continue; // our delete wins
            }
        }
        match local_notes.get(g) {
            None => want.push(*g), // we lack it (no newer tombstone) → pull
            Some(le) => {
                if *se > *le {
                    want.push(*g); // sender's edit is newer → pull
                } else if *le > *se {
                    if let Some(m) = inner.storage.get_message_by_guid(*g) {
                        peer.send_to_sibling(from_client_id, encode_note(&m)); // ours newer → push
                    }
                }
            }
        }
    }

    // Tombstones the sender advertises.
    for (g, sd) in &sender_tombs {
        if let Some(le) = local_notes.get(g) {
            if *le > *sd {
                if let Some(m) = inner.storage.get_message_by_guid(*g) {
                    peer.send_to_sibling(from_client_id, encode_note(&m)); // our note is newer → push
                }
                continue;
            }
        }
        let local_del = local_tombs.get(g).copied().unwrap_or(i64::MIN);
        if *sd > local_del {
            let filename = inner.storage.delete_note_by_guid(*g);
            inner.storage.add_note_tombstone(*g, *sd);
            if let Some(name) = filename {
                remove_note_attachment(inner, &name);
            }
        }
    }

    // Notes we have that the sender never mentioned → it lacks them; push.
    for g in local_notes.keys() {
        if !sender_notes.contains_key(g) && !sender_tombs.contains_key(g) {
            if let Some(m) = inner.storage.get_message_by_guid(*g) {
                peer.send_to_sibling(from_client_id, encode_note(&m));
            }
        }
    }

    // Tombstones we have that the sender never mentioned → push.
    for (g, ld) in &local_tombs {
        if !sender_notes.contains_key(g) && !sender_tombs.contains_key(g) {
            peer.send_to_sibling(from_client_id, encode_note_del(*g, *ld));
        }
    }

    if !want.is_empty() {
        peer.send_to_sibling(from_client_id, encode_note_pull(&want));
    }
    inner.listener().on_messages_synced(SAVED_MESSAGES_CONTACT_ID);
}

/// Answer a `K_NOTE_PULL`: send a full `K_NOTE` for each requested note we hold.
fn handle_note_pull(inner: &Arc<AppInner>, from_client_id: u32, body: &[u8]) {
    let map = match parse_tlvs(body) { Ok(m) => m, Err(_) => return };
    let peer = match inner.peer() { Some(p) => p, None => return };
    for g in unpack_guids(&map.opt_bytes(T_GUIDS).unwrap_or_default()) {
        if let Some(m) = inner.storage.get_message_by_guid(g) {
            if m.contact_id == SAVED_MESSAGES_CONTACT_ID {
                peer.send_to_sibling(from_client_id, encode_note(&m));
            }
        }
    }
}

/// Push our full draft state to a sibling on connect. Drafts use no diff index;
/// LWW by timestamp converges regardless of which side sends. Text-only:
/// media-only drafts are not synced.
fn push_all_drafts(inner: &Arc<AppInner>, client_id: u32) {
    let peer = match inner.peer() { Some(p) => p, None => return };
    for d in inner.storage.get_all_drafts() {
        let has_text = d.text.as_deref().map_or(false, |t| !t.is_empty());
        let is_tombstone = !has_text && d.media_uri.is_none();
        let payload = if has_text {
            encode_draft(inner, d.chat_type, d.chat_id, d.text.as_deref(), d.timestamp, false)
        } else if is_tombstone {
            encode_draft(inner, d.chat_type, d.chat_id, None, d.timestamp, true)
        } else {
            None // media-only draft → not synced (text-only policy)
        };
        if let Some(p) = payload {
            peer.send_to_sibling(client_id, p);
        }
    }
}

/// Reconciler side: diff the sender's index against our store and drive full
/// convergence (pull what we lack, push what they lack, merge flags).
fn handle_index(inner: &Arc<AppInner>, from_client_id: u32, body: &[u8]) {
    let multi = match parse_tlvs_multi(body) {
        Ok(m) => m,
        Err(_) => return,
    };
    let records = match multi.get(&T_RECORD) {
        Some(r) => r,
        None => return,
    };

    let mut mentioned: HashSet<Vec<u8>> = HashSet::new();
    let mut pull_records: Vec<(Vec<u8>, Vec<i64>)> = Vec::new();

    for rec in records {
        let rec_map = match parse_tlvs(rec) {
            Ok(m) => m,
            Err(_) => continue,
        };
        let contact = match contact_of(&rec_map) { Some(c) => c, None => continue };
        mentioned.insert(contact.clone());

        let sender = unpack_entries(&rec_map.opt_bytes(T_ENTRIES).unwrap_or_default());

        let cid = inner.storage.get_contact_id(contact.clone());
        let local: HashMap<i64, (bool, bool)> = if cid != 0 {
            inner.storage.get_message_index(cid, INDEX_RECENT_LIMIT)
                .into_iter().map(|(g, r, d)| (g, (r, d))).collect()
        } else {
            HashMap::new()
        };

        // Messages the sender has: pull those we lack; merge flags for those we
        // both have (read wins, delivered wins).
        let mut want: Vec<i64> = Vec::new();
        for (g, (sr, sd)) in &sender {
            match local.get(g) {
                None => want.push(*g),
                Some((lr, ld)) => {
                    if *sr && !*lr {
                        let _ = inner.storage.set_read_by_guid(contact.clone(), *g, true);
                    }
                    if *sd && !*ld {
                        let _ = inner.storage.set_message_delivered(contact.clone(), *g, true);
                    }
                }
            }
        }

        // Messages we have within our window that the sender lacks (or whose
        // flags are behind ours): push them.
        for (g, (lr, ld)) in &local {
            match sender.get(g) {
                None => {
                    if let Some(m) = inner.storage.get_message_by_guid(*g) {
                        if let Some(peer) = inner.peer() {
                            peer.send_to_sibling(from_client_id, encode_msg(&contact, &m));
                        }
                    }
                }
                Some((sr, sd)) => {
                    if *lr && !*sr {
                        if let Some(peer) = inner.peer() {
                            peer.send_to_sibling(from_client_id, encode_read(&contact, *g, true));
                        }
                    }
                    if *ld && !*sd {
                        if let Some(peer) = inner.peer() {
                            peer.send_to_sibling(from_client_id, encode_delivered(&contact, *g));
                        }
                    }
                }
            }
        }

        if !want.is_empty() {
            pull_records.push((contact, want));
        }
        if cid != 0 {
            inner.listener().on_messages_synced(cid);
        }
    }

    // Contacts we have that the sender never mentioned → it lacks them entirely.
    // Push their recent messages.
    for c in inner.storage.get_contacts() {
        if mentioned.contains(&c.pubkey) {
            continue;
        }
        for (g, _, _) in inner.storage.get_message_index(c.id, INDEX_RECENT_LIMIT) {
            if let Some(m) = inner.storage.get_message_by_guid(g) {
                if let Some(peer) = inner.peer() {
                    peer.send_to_sibling(from_client_id, encode_msg(&c.pubkey, &m));
                }
            }
        }
    }

    if !pull_records.is_empty() {
        let payload = encode_pull(&pull_records);
        if let Some(peer) = inner.peer() {
            peer.send_to_sibling(from_client_id, payload);
        }
    }
}

/// Answer a `K_PULL`: send a full `K_MSG` for each requested guid we hold.
fn handle_pull(inner: &Arc<AppInner>, from_client_id: u32, body: &[u8]) {
    let multi = match parse_tlvs_multi(body) {
        Ok(m) => m,
        Err(_) => return,
    };
    let records = match multi.get(&T_RECORD) {
        Some(r) => r,
        None => return,
    };
    for rec in records {
        let rec_map = match parse_tlvs(rec) {
            Ok(m) => m,
            Err(_) => continue,
        };
        let contact = match contact_of(&rec_map) { Some(c) => c, None => continue };
        for guid in unpack_guids(&rec_map.opt_bytes(T_GUIDS).unwrap_or_default()) {
            if let Some(m) = inner.storage.get_message_by_guid(guid) {
                if let Some(peer) = inner.peer() {
                    peer.send_to_sibling(from_client_id, encode_msg(&contact, &m));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_msg() -> StoredMessage {
        StoredMessage {
            id: 1,
            contact_id: 7,
            guid: 0x0123_4567_89ab_cdef,
            reply_to: 42,
            incoming: true,
            delivered: true,
            read: false,
            send_time: 1_700_000_000,
            edit_time: 0,
            msg_type: 0,
            data: Some(b"hello sibling".to_vec()),
        }
    }

    #[test]
    fn msg_roundtrip_via_tlv() {
        let contact = [9u8; 32];
        let payload = encode_msg(&contact, &sample_msg());
        assert_eq!(payload[0], K_MSG);
        let map = parse_tlvs(&payload[1..]).unwrap();
        assert_eq!(map.get_bytes(T_CONTACT).unwrap(), &contact);
        assert_eq!(map.get_i64(T_GUID).unwrap(), 0x0123_4567_89ab_cdef);
        assert_eq!(map.get_i64(T_REPLY_TO).unwrap(), 42);
        let flags = map.get_u8(T_FLAGS).unwrap();
        assert_eq!(flags & F_INCOMING, F_INCOMING);
        assert_eq!(flags & F_DELIVERED, F_DELIVERED);
        assert_eq!(flags & F_READ, 0);
        assert_eq!(map.opt_bytes(T_DATA).unwrap(), b"hello sibling");
    }

    #[test]
    fn entries_pack_roundtrip() {
        let idx = vec![
            (1i64, true, false),
            (2, false, true),
            (-9_000_000_000, true, true),
        ];
        let packed = pack_entries(&idx);
        assert_eq!(packed.len(), 30);
        let map = unpack_entries(&packed);
        assert_eq!(map.get(&1), Some(&(true, false)));
        assert_eq!(map.get(&2), Some(&(false, true)));
        assert_eq!(map.get(&-9_000_000_000), Some(&(true, true)));
    }

    #[test]
    fn guids_pack_roundtrip() {
        let guids = vec![1i64, -2, 0x7fff_ffff_ffff_ffff];
        let mut packed = Vec::new();
        for g in &guids {
            packed.extend_from_slice(&g.to_be_bytes());
        }
        assert_eq!(unpack_guids(&packed), guids);
    }

    #[test]
    fn read_payload_roundtrip() {
        let contact = [3u8; 32];
        let payload = encode_read(&contact, 99, true);
        assert_eq!(payload[0], K_READ);
        let map = parse_tlvs(&payload[1..]).unwrap();
        assert_eq!(map.get_bytes(T_CONTACT).unwrap(), &contact);
        assert_eq!(map.get_i64(T_GUID).unwrap(), 99);
        assert_eq!(map.get_u8(T_READ).unwrap(), 1);
    }

    #[test]
    fn file_attachment_parses_image_and_file() {
        let json = br#"{"name":"abc123.jpg","originalName":"x.jpg","size":2048,"hash":"dead","mimeType":"image/jpeg"}"#;
        assert_eq!(file_attachment(1, json), Some(("abc123.jpg".to_string(), 2048)));
        assert_eq!(file_attachment(3, json), Some(("abc123.jpg".to_string(), 2048)));
        // Text message (type 0) is not an attachment.
        assert_eq!(file_attachment(0, json), None);
        // Missing name → None.
        assert_eq!(file_attachment(1, br#"{"size":10}"#), None);
        // Missing size defaults to 0.
        assert_eq!(file_attachment(3, br#"{"name":"f.bin"}"#), Some(("f.bin".to_string(), 0)));
    }

    #[test]
    fn blob_req_roundtrip() {
        let contact = [5u8; 32];
        let mut body = Vec::new();
        write_tlv(&mut body, T_CONTACT, &contact);
        write_tlv(&mut body, T_NAME, b"photo.png");
        let payload = frame(K_BLOB_REQ, body);
        assert_eq!(payload[0], K_BLOB_REQ);
        let map = parse_tlvs(&payload[1..]).unwrap();
        assert_eq!(map.get_bytes(T_CONTACT).unwrap(), &contact);
        assert_eq!(map.get_str(T_NAME).unwrap(), "photo.png");
    }

    #[test]
    fn note_roundtrip_via_tlv() {
        let m = sample_msg();
        let payload = encode_note(&m);
        assert_eq!(payload[0], K_NOTE);
        let map = parse_tlvs(&payload[1..]).unwrap();
        assert_eq!(map.get_i64(T_GUID).unwrap(), m.guid);
        assert_eq!(map.get_i64(T_REPLY_TO).unwrap(), m.reply_to);
        assert_eq!(map.get_i64(T_SEND_TIME).unwrap(), m.send_time);
        assert_eq!(map.get_i64(T_EDIT_TIME).unwrap(), m.edit_time);
        assert_eq!(map.get_i64(T_MSG_TYPE).unwrap(), m.msg_type as i64);
        assert_eq!(map.opt_bytes(T_DATA).unwrap(), b"hello sibling");
        // Notes carry no contact tag.
        assert!(map.get_bytes(T_CONTACT).is_err());
    }

    #[test]
    fn note_del_roundtrip() {
        let payload = encode_note_del(123, 456);
        assert_eq!(payload[0], K_NOTE_DEL);
        let map = parse_tlvs(&payload[1..]).unwrap();
        assert_eq!(map.get_i64(T_GUID).unwrap(), 123);
        assert_eq!(map.get_i64(T_DEL_TIME).unwrap(), 456);
    }

    #[test]
    fn pairs_pack_roundtrip() {
        let pairs = vec![(1i64, 100i64), (-2, 200), (0x7fff_ffff_ffff_ffff, -1)];
        let packed = pack_pairs(&pairs);
        assert_eq!(packed.len(), 48);
        let map = unpack_pairs(&packed);
        assert_eq!(map.get(&1), Some(&100));
        assert_eq!(map.get(&-2), Some(&200));
        assert_eq!(map.get(&0x7fff_ffff_ffff_ffff), Some(&-1));
    }

    #[test]
    fn draft_body_roundtrip() {
        // Mirror encode_draft's group branch without needing an AppInner.
        let mut body = Vec::new();
        write_tlv_u8(&mut body, T_CHAT_TYPE, 1);
        write_tlv(&mut body, T_CHAT_ID, &42i64.to_be_bytes());
        write_tlv(&mut body, T_DRAFT_TEXT, b"hi there");
        write_tlv(&mut body, T_TIMESTAMP, &1700i64.to_be_bytes());
        write_tlv_u8(&mut body, T_DELETED, 0);
        let payload = frame(K_DRAFT, body);
        assert_eq!(payload[0], K_DRAFT);
        let map = parse_tlvs(&payload[1..]).unwrap();
        assert_eq!(map.get_u8(T_CHAT_TYPE).unwrap(), 1);
        assert_eq!(map.get_i64(T_CHAT_ID).unwrap(), 42);
        assert_eq!(map.get_str(T_DRAFT_TEXT).unwrap(), "hi there");
        assert_eq!(map.get_i64(T_TIMESTAMP).unwrap(), 1700);
        assert_eq!(map.get_u8(T_DELETED).unwrap(), 0);
    }
}
