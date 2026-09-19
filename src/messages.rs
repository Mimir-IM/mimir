//! Message types, system message parsing, and group payload serialization.
//!
//! Moves pure parsing/serialization logic from Kotlin (Messages.kt, MessageTools.kt)
//! into Rust so every platform client gets it for free.

use crate::error::MimirError;
use crate::mediator::protocol::{
    SYS_CHAT_DELETED, SYS_CHAT_INFO_CHANGE, SYS_MESSAGE_DELETED, SYS_PERMS_CHANGED,
    SYS_USER_ADDED, SYS_USER_BANNED, SYS_USER_LEFT,
    TAG_CHAT_AVATAR, TAG_CHAT_DESC, TAG_CHAT_NAME, TAG_PUBKEY,
};
use crate::tlv::{parse_tlvs, TlvExt};

// ── SystemMessage ────────────────────────────────────────────────────────────

/// Parsed mediator system message.
/// The `random` anti-replay padding from the mediator is intentionally dropped.
pub enum SystemMessage {
    UserAdded { target: Vec<u8>, actor: Vec<u8> },
    UserLeft { user: Vec<u8> },
    UserBanned { target: Vec<u8>, actor: Vec<u8> },
    ChatDeleted { actor: Vec<u8> },
    ChatInfoChanged {
        actor: Vec<u8>,
        name: Option<String>,
        description: Option<String>,
        avatar: Option<Vec<u8>>,
    },
    PermsChanged { target: Vec<u8>, new_permissions: u8, actor: Vec<u8> },
    MessageDeleted { guid: i64, deleter: Vec<u8> },
    Unknown { event_code: u8, data: Vec<u8> },
}

/// Parse a raw system message body (as delivered by `on_system_message`).
///
/// `data[0]` is the event code; the rest depends on the code.
/// Returns `Unknown` for unrecognized event codes (forward-compatible).
pub fn parse_system_message(data: Vec<u8>) -> Result<SystemMessage, MimirError> {
    if data.is_empty() {
        return Err(MimirError::Protocol("system message: empty data".into()));
    }
    let code = data[0];
    match code {
        SYS_USER_ADDED => {
            // [event(1)][target(32)][actor(32)][random(32)] = 97 bytes min
            if data.len() < 97 {
                return Err(MimirError::Protocol(format!(
                    "UserAdded: need 97 bytes, got {}", data.len()
                )));
            }
            Ok(SystemMessage::UserAdded {
                target: data[1..33].to_vec(),
                actor: data[33..65].to_vec(),
            })
        }
        SYS_USER_LEFT => {
            // [event(1)][user(32)][random(32)] = 65 bytes min
            if data.len() < 65 {
                return Err(MimirError::Protocol(format!(
                    "UserLeft: need 65 bytes, got {}", data.len()
                )));
            }
            Ok(SystemMessage::UserLeft {
                user: data[1..33].to_vec(),
            })
        }
        SYS_USER_BANNED => {
            // [event(1)][target(32)][actor(32)][random(32)] = 97 bytes min
            if data.len() < 97 {
                return Err(MimirError::Protocol(format!(
                    "UserBanned: need 97 bytes, got {}", data.len()
                )));
            }
            Ok(SystemMessage::UserBanned {
                target: data[1..33].to_vec(),
                actor: data[33..65].to_vec(),
            })
        }
        SYS_CHAT_DELETED => {
            // [event(1)][actor(32)][random(32)] = 65 bytes min
            if data.len() < 65 {
                return Err(MimirError::Protocol(format!(
                    "ChatDeleted: need 65 bytes, got {}", data.len()
                )));
            }
            Ok(SystemMessage::ChatDeleted {
                actor: data[1..33].to_vec(),
            })
        }
        SYS_CHAT_INFO_CHANGE => {
            // [event(1)][TLV fields...]
            if data.len() < 2 {
                return Err(MimirError::Protocol("ChatInfoChanged: no TLV data".into()));
            }
            let tlvs = parse_tlvs(&data[1..])?;
            let actor = tlvs.get_bytes(TAG_PUBKEY)?.to_vec();
            let name = tlvs.get(&TAG_CHAT_NAME)
                .and_then(|b| String::from_utf8(b.clone()).ok());
            let description = tlvs.get(&TAG_CHAT_DESC)
                .and_then(|b| String::from_utf8(b.clone()).ok());
            let avatar = tlvs.opt_bytes(TAG_CHAT_AVATAR);
            Ok(SystemMessage::ChatInfoChanged { actor, name, description, avatar })
        }
        SYS_PERMS_CHANGED => {
            // [event(1)][target(32)][perms(1)][actor(32)][random(32)] = 98 bytes min
            if data.len() < 98 {
                return Err(MimirError::Protocol(format!(
                    "PermsChanged: need 98 bytes, got {}", data.len()
                )));
            }
            Ok(SystemMessage::PermsChanged {
                target: data[1..33].to_vec(),
                new_permissions: data[33],
                actor: data[34..66].to_vec(),
            })
        }
        SYS_MESSAGE_DELETED => {
            // [event(1)][guid(8 BE)][deleter(32)] = 41 bytes min
            if data.len() < 41 {
                return Err(MimirError::Protocol(format!(
                    "MessageDeleted: need 41 bytes, got {}", data.len()
                )));
            }
            let guid = i64::from_be_bytes(data[1..9].try_into().unwrap());
            let deleter = data[9..41].to_vec();
            Ok(SystemMessage::MessageDeleted { guid, deleter })
        }
        _ => Ok(SystemMessage::Unknown {
            event_code: code,
            data,
        }),
    }
}

// ── GroupPayload ─────────────────────────────────────────────────────────────

/// The inner (decrypted) payload of a group chat message.
///
/// Wire format is identical to the P2P message format:
/// `[Header(16)][jsonSize(4 BE)][json][data]`
pub struct GroupPayload {
    pub guid: i64,
    pub reply_to: i64,
    pub send_time: i64,
    pub edit_time: i64,
    pub msg_type: i32,
    pub data: Vec<u8>,
    /// Author's Ed25519 signature over [`group_signing_bytes`], if the sender
    /// produced one. Absent from every message written before channels, and
    /// from any client that does not sign.
    pub signature: Option<Vec<u8>>,
}

/// Bytes an author signs to prove a group/channel post is theirs.
///
/// The mediator stamps authorship from the authenticated connection, so
/// without this a server that holds the shared key — which is every server
/// hosting a *public* channel, since the key travels in the invite link —
/// could post as the channel owner. Domain-separated and bound to the chat so
/// a signature cannot be replayed into another chat.
pub fn group_signing_bytes(chat_id: i64, guid: i64, send_time: i64, msg_type: i32, data: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let mut out = Vec::with_capacity(18 + 8 + 8 + 8 + 4 + 32);
    out.extend_from_slice(b"mimir-group-msg-v1");
    out.extend_from_slice(&chat_id.to_be_bytes());
    out.extend_from_slice(&guid.to_be_bytes());
    out.extend_from_slice(&send_time.to_be_bytes());
    out.extend_from_slice(&msg_type.to_be_bytes());
    out.extend_from_slice(&Sha256::digest(data));
    out
}

/// Serialize a group payload into the wire format.
///
/// Format: `[stream(4 BE)=0][type(4 BE)][size(8 BE)][jsonSize(4 BE)][json][data]`
///
/// The JSON envelope contains: `guid`, `sendTime`, `type`,
/// optional `replyTo` (if != 0), optional `editTime` (if != 0),
/// optional `payloadSize` (if data is non-empty).
pub fn serialize_group_payload(
    guid: i64,
    reply_to: i64,
    send_time: i64,
    edit_time: i64,
    msg_type: i32,
    data: Vec<u8>,
) -> Vec<u8> {
    serialize_group_payload_signed(guid, reply_to, send_time, edit_time, msg_type, data, None)
}

/// Same wire format, with the author's signature carried in the JSON envelope
/// as `sig` (base64). Older clients ignore the unknown field, so signing is
/// backwards compatible.
pub fn serialize_group_payload_signed(
    guid: i64,
    reply_to: i64,
    send_time: i64,
    edit_time: i64,
    msg_type: i32,
    data: Vec<u8>,
    signature: Option<&[u8]>,
) -> Vec<u8> {
    let mut json = serde_json::json!({
        "guid": guid,
        "sendTime": send_time,
        "type": msg_type,
    });
    if reply_to != 0 {
        json["replyTo"] = serde_json::json!(reply_to);
    }
    if edit_time != 0 {
        json["editTime"] = serde_json::json!(edit_time);
    }
    if !data.is_empty() {
        json["payloadSize"] = serde_json::json!(data.len());
    }
    if let Some(sig) = signature {
        json["sig"] = serde_json::json!(b64_encode(sig));
    }

    let json_bytes = json.to_string().into_bytes();
    let body_len = 4 + json_bytes.len() + data.len();

    let mut buf = Vec::with_capacity(16 + body_len);
    // Header: [stream(4)=0][type(4 BE)][size(8 BE)]
    buf.extend_from_slice(&[0u8; 4]); // stream = 0
    buf.extend_from_slice(&msg_type.to_be_bytes());
    buf.extend_from_slice(&(body_len as i64).to_be_bytes());
    // JSON envelope
    buf.extend_from_slice(&(json_bytes.len() as i32).to_be_bytes());
    buf.extend_from_slice(&json_bytes);
    // Payload data
    buf.extend_from_slice(&data);
    buf
}

/// Deserialize a group payload from the wire format.
///
/// Input: `[Header(16)][jsonSize(4 BE)][json][data]`
pub fn deserialize_group_payload(data: Vec<u8>) -> Result<GroupPayload, MimirError> {
    if data.len() < 20 {
        return Err(MimirError::Protocol(format!(
            "group payload too short: {} bytes (need at least 20)", data.len()
        )));
    }

    // Skip header bytes 0..4 (stream), read type at 4..8, skip size at 8..16
    let msg_type_header = i32::from_be_bytes(data[4..8].try_into().unwrap());

    // JSON size at offset 16
    let json_size = i32::from_be_bytes(data[16..20].try_into().unwrap()) as usize;
    let json_end = 20 + json_size;
    if json_end > data.len() {
        return Err(MimirError::Protocol(format!(
            "JSON size {} exceeds data length {}", json_size, data.len()
        )));
    }

    let json: serde_json::Value = serde_json::from_slice(&data[20..json_end])
        .map_err(|e| MimirError::Protocol(format!("bad group payload JSON: {}", e)))?;

    let guid = json["guid"].as_i64().unwrap_or(0);
    let reply_to = json["replyTo"].as_i64().unwrap_or(0);
    let send_time = json["sendTime"].as_i64().unwrap_or(0);
    let edit_time = json["editTime"].as_i64().unwrap_or(0);
    let msg_type = json["type"].as_i64().unwrap_or(msg_type_header as i64) as i32;
    let payload_size = json["payloadSize"].as_i64().unwrap_or(0) as usize;

    let payload = if payload_size > 0 && json_end + payload_size <= data.len() {
        data[json_end..json_end + payload_size].to_vec()
    } else if json_end < data.len() {
        // Fallback: take whatever is left after JSON
        data[json_end..].to_vec()
    } else {
        vec![]
    };

    let signature = json["sig"].as_str().and_then(b64_decode);

    Ok(GroupPayload {
        guid,
        reply_to,
        send_time,
        edit_time,
        msg_type,
        data: payload,
        signature,
    })
}

// Standard base64, no padding dependency beyond what we emit ourselves.
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { B64[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { B64[n as usize & 63] as char } else { '=' });
    }
    out
}

fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let mut acc: u32 = 0;
    let mut bits = 0;
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    for c in s.bytes() {
        if c == b'=' { break; }
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'\n' | b'\r' => continue,
            _ => return None,
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

// ── Validation ───────────────────────────────────────────────────────────────

const CORRUPTED_MARKER: &[u8] = b"{\"text\":\"<Message data corrupted>\",\"name\":\"\"}";

/// Validate message data for attachment types (1=image, 3=file).
///
/// Returns the data unchanged if valid, or a corruption marker JSON if not.
/// Text messages (other types) always pass through unchanged.
pub fn validate_message_data(data: Vec<u8>, msg_type: i32) -> Vec<u8> {
    // Only validate attachment types
    if msg_type != 1 && msg_type != 3 {
        return data;
    }
    if data.is_empty() {
        return CORRUPTED_MARKER.to_vec();
    }
    // Must be valid UTF-8 JSON starting with '{'
    match std::str::from_utf8(&data) {
        Ok(s) if s.starts_with('{') => {
            // Verify it parses as JSON
            match serde_json::from_str::<serde_json::Value>(s) {
                Ok(_) => data,
                Err(_) => CORRUPTED_MARKER.to_vec(),
            }
        }
        _ => CORRUPTED_MARKER.to_vec(),
    }
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tlv::{write_tlv, write_tlv_str};

    // ── System message parsing ───────────────────────────────────────────────

    fn make_key(fill: u8) -> Vec<u8> {
        vec![fill; 32]
    }

    #[test]
    fn parse_user_added() {
        let mut data = vec![SYS_USER_ADDED];
        data.extend_from_slice(&make_key(0xAA)); // target
        data.extend_from_slice(&make_key(0xBB)); // actor
        data.extend_from_slice(&make_key(0xCC)); // random
        let msg = parse_system_message(data).unwrap();
        match msg {
            SystemMessage::UserAdded { target, actor } => {
                assert_eq!(target, make_key(0xAA));
                assert_eq!(actor, make_key(0xBB));
            }
            _ => panic!("expected UserAdded"),
        }
    }

    #[test]
    fn parse_user_left() {
        let mut data = vec![SYS_USER_LEFT];
        data.extend_from_slice(&make_key(0x11)); // user
        data.extend_from_slice(&make_key(0x22)); // random
        let msg = parse_system_message(data).unwrap();
        match msg {
            SystemMessage::UserLeft { user } => {
                assert_eq!(user, make_key(0x11));
            }
            _ => panic!("expected UserLeft"),
        }
    }

    #[test]
    fn parse_user_banned() {
        let mut data = vec![SYS_USER_BANNED];
        data.extend_from_slice(&make_key(0xDD)); // target
        data.extend_from_slice(&make_key(0xEE)); // actor
        data.extend_from_slice(&make_key(0xFF)); // random
        let msg = parse_system_message(data).unwrap();
        match msg {
            SystemMessage::UserBanned { target, actor } => {
                assert_eq!(target, make_key(0xDD));
                assert_eq!(actor, make_key(0xEE));
            }
            _ => panic!("expected UserBanned"),
        }
    }

    #[test]
    fn parse_chat_deleted() {
        let mut data = vec![SYS_CHAT_DELETED];
        data.extend_from_slice(&make_key(0x33)); // actor
        data.extend_from_slice(&make_key(0x44)); // random
        let msg = parse_system_message(data).unwrap();
        match msg {
            SystemMessage::ChatDeleted { actor } => {
                assert_eq!(actor, make_key(0x33));
            }
            _ => panic!("expected ChatDeleted"),
        }
    }

    #[test]
    fn parse_chat_info_changed() {
        let mut data = vec![SYS_CHAT_INFO_CHANGE];
        // Build TLV body
        let mut tlv = Vec::new();
        write_tlv(&mut tlv, TAG_PUBKEY, &make_key(0x55)); // actor
        write_tlv_str(&mut tlv, TAG_CHAT_NAME, "New Name");
        write_tlv_str(&mut tlv, TAG_CHAT_DESC, "New Description");
        write_tlv(&mut tlv, TAG_CHAT_AVATAR, &[0xAB, 0xCD]);
        data.extend_from_slice(&tlv);

        let msg = parse_system_message(data).unwrap();
        match msg {
            SystemMessage::ChatInfoChanged { actor, name, description, avatar } => {
                assert_eq!(actor, make_key(0x55));
                assert_eq!(name.as_deref(), Some("New Name"));
                assert_eq!(description.as_deref(), Some("New Description"));
                assert_eq!(avatar.as_deref(), Some(&[0xAB, 0xCD][..]));
            }
            _ => panic!("expected ChatInfoChanged"),
        }
    }

    #[test]
    fn parse_chat_info_changed_partial_fields() {
        let mut data = vec![SYS_CHAT_INFO_CHANGE];
        let mut tlv = Vec::new();
        write_tlv(&mut tlv, TAG_PUBKEY, &make_key(0x66));
        write_tlv_str(&mut tlv, TAG_CHAT_NAME, "Only Name");
        // No description or avatar
        data.extend_from_slice(&tlv);

        let msg = parse_system_message(data).unwrap();
        match msg {
            SystemMessage::ChatInfoChanged { actor, name, description, avatar } => {
                assert_eq!(actor, make_key(0x66));
                assert_eq!(name.as_deref(), Some("Only Name"));
                assert!(description.is_none());
                assert!(avatar.is_none());
            }
            _ => panic!("expected ChatInfoChanged"),
        }
    }

    #[test]
    fn parse_perms_changed() {
        let mut data = vec![SYS_PERMS_CHANGED];
        data.extend_from_slice(&make_key(0x77)); // target
        data.push(0x08); // new_permissions
        data.extend_from_slice(&make_key(0x88)); // actor
        data.extend_from_slice(&make_key(0x99)); // random
        let msg = parse_system_message(data).unwrap();
        match msg {
            SystemMessage::PermsChanged { target, new_permissions, actor } => {
                assert_eq!(target, make_key(0x77));
                assert_eq!(new_permissions, 0x08);
                assert_eq!(actor, make_key(0x88));
            }
            _ => panic!("expected PermsChanged"),
        }
    }

    #[test]
    fn parse_message_deleted() {
        let mut data = vec![SYS_MESSAGE_DELETED];
        data.extend_from_slice(&42i64.to_be_bytes()); // guid
        data.extend_from_slice(&make_key(0xAA)); // deleter
        let msg = parse_system_message(data).unwrap();
        match msg {
            SystemMessage::MessageDeleted { guid, deleter } => {
                assert_eq!(guid, 42);
                assert_eq!(deleter, make_key(0xAA));
            }
            _ => panic!("expected MessageDeleted"),
        }
    }

    #[test]
    fn parse_unknown_event_code() {
        let data = vec![0xFE, 0x01, 0x02, 0x03];
        let msg = parse_system_message(data.clone()).unwrap();
        match msg {
            SystemMessage::Unknown { event_code, data: d } => {
                assert_eq!(event_code, 0xFE);
                assert_eq!(d, data);
            }
            _ => panic!("expected Unknown"),
        }
    }

    #[test]
    fn parse_empty_data_is_error() {
        assert!(parse_system_message(vec![]).is_err());
    }

    #[test]
    fn parse_truncated_user_added_is_error() {
        let mut data = vec![SYS_USER_ADDED];
        data.extend_from_slice(&make_key(0xAA)); // target only, missing actor+random
        assert!(parse_system_message(data).is_err());
    }

    // ── GroupPayload serialization ───────────────────────────────────────────

    #[test]
    fn group_payload_roundtrip() {
        let original_data = b"Hello, group!".to_vec();
        let serialized = serialize_group_payload(
            12345, 0, 1000000, 0, 0, original_data.clone(),
        );
        let parsed = deserialize_group_payload(serialized).unwrap();
        assert_eq!(parsed.guid, 12345);
        assert_eq!(parsed.reply_to, 0);
        assert_eq!(parsed.send_time, 1000000);
        assert_eq!(parsed.edit_time, 0);
        assert_eq!(parsed.msg_type, 0);
        assert_eq!(parsed.data, original_data);
    }

    #[test]
    fn group_payload_with_optional_fields() {
        let serialized = serialize_group_payload(
            99, 42, 2000000, 3000000, 1, b"image data".to_vec(),
        );
        let parsed = deserialize_group_payload(serialized).unwrap();
        assert_eq!(parsed.guid, 99);
        assert_eq!(parsed.reply_to, 42);
        assert_eq!(parsed.send_time, 2000000);
        assert_eq!(parsed.edit_time, 3000000);
        assert_eq!(parsed.msg_type, 1);
        assert_eq!(parsed.data, b"image data");
    }

    #[test]
    fn group_payload_empty_data() {
        let serialized = serialize_group_payload(1, 0, 100, 0, 0, vec![]);
        let parsed = deserialize_group_payload(serialized).unwrap();
        assert_eq!(parsed.guid, 1);
        assert!(parsed.data.is_empty());
    }

    #[test]
    fn group_payload_omits_zero_optional_fields_from_json() {
        let serialized = serialize_group_payload(1, 0, 100, 0, 0, vec![]);
        // Extract JSON from the serialized bytes
        let json_size = i32::from_be_bytes(serialized[16..20].try_into().unwrap()) as usize;
        let json_str = std::str::from_utf8(&serialized[20..20 + json_size]).unwrap();
        assert!(!json_str.contains("replyTo"), "replyTo=0 should be omitted");
        assert!(!json_str.contains("editTime"), "editTime=0 should be omitted");
        assert!(!json_str.contains("payloadSize"), "empty data should omit payloadSize");
    }

    #[test]
    fn group_payload_too_short_is_error() {
        assert!(deserialize_group_payload(vec![0u8; 10]).is_err());
    }

    #[test]
    fn group_payload_header_format() {
        let serialized = serialize_group_payload(1, 0, 100, 0, 1000, b"test".to_vec());
        // stream = 0
        assert_eq!(&serialized[0..4], &[0, 0, 0, 0]);
        // type = 1000 (0x000003E8)
        let msg_type = i32::from_be_bytes(serialized[4..8].try_into().unwrap());
        assert_eq!(msg_type, 1000);
        // size = body length (4 + json_len + data_len)
        let size = i64::from_be_bytes(serialized[8..16].try_into().unwrap());
        assert!(size > 0);
    }

    // ── validate_message_data ────────────────────────────────────────────────

    #[test]
    fn validate_text_passes_through() {
        let data = b"just text".to_vec();
        assert_eq!(validate_message_data(data.clone(), 0), data);
    }

    #[test]
    fn validate_valid_json_attachment() {
        let data = b"{\"name\":\"file.jpg\",\"text\":\"\"}".to_vec();
        assert_eq!(validate_message_data(data.clone(), 1), data);
    }

    #[test]
    fn validate_empty_attachment_returns_marker() {
        let result = validate_message_data(vec![], 1);
        assert_eq!(result, CORRUPTED_MARKER);
    }

    #[test]
    fn validate_non_json_attachment_returns_marker() {
        let result = validate_message_data(b"not json".to_vec(), 3);
        assert_eq!(result, CORRUPTED_MARKER);
    }

    #[test]
    fn validate_invalid_json_attachment_returns_marker() {
        let result = validate_message_data(b"{broken json".to_vec(), 1);
        assert_eq!(result, CORRUPTED_MARKER);
    }

    #[test]
    fn validate_non_object_json_returns_marker() {
        // Starts with '[' not '{'
        let result = validate_message_data(b"[1,2,3]".to_vec(), 1);
        assert_eq!(result, CORRUPTED_MARKER);
    }

    // ── Signed group payloads ────────────────────────────────────────────

    #[test]
    fn unsigned_payload_roundtrips_without_signature() {
        let wire = serialize_group_payload(7, 0, 1234, 0, 1000, b"hi".to_vec());
        let got = deserialize_group_payload(wire).unwrap();
        assert_eq!(got.guid, 7);
        assert_eq!(got.data, b"hi");
        assert!(got.signature.is_none());
    }

    #[test]
    fn signed_payload_roundtrips_and_verifies() {
        let kp = crate::identity::generate_keypair();
        let seed: [u8; 32] = kp.private_key.clone().try_into().unwrap();
        let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
        let pk: [u8; 32] = kp.public_key.clone().try_into().unwrap();

        let (chat_id, guid, send_time, msg_type) = (42i64, 7i64, 1234i64, 1000i32);
        let data = b"hello channel".to_vec();
        let sig = crate::crypto::sign(&sk, &group_signing_bytes(chat_id, guid, send_time, msg_type, &data));

        let wire = serialize_group_payload_signed(guid, 0, send_time, 0, msg_type, data.clone(), Some(&sig));
        let got = deserialize_group_payload(wire).unwrap();

        assert_eq!(got.data, data);
        let got_sig = got.signature.expect("signature survives the round-trip");
        assert_eq!(got_sig, sig);
        assert!(crate::crypto::verify(
            &pk, &group_signing_bytes(chat_id, got.guid, got.send_time, got.msg_type, &got.data), &got_sig,
        ).is_ok());
    }

    #[test]
    fn signature_does_not_transfer_to_another_chat() {
        let kp = crate::identity::generate_keypair();
        let seed: [u8; 32] = kp.private_key.clone().try_into().unwrap();
        let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
        let pk: [u8; 32] = kp.public_key.try_into().unwrap();

        let data = b"post".to_vec();
        let sig = crate::crypto::sign(&sk, &group_signing_bytes(1, 5, 900, 1000, &data));
        // Same post, replayed into a different chat: must not verify.
        assert!(crate::crypto::verify(&pk, &group_signing_bytes(2, 5, 900, 1000, &data), &sig).is_err());
    }

    #[test]
    fn base64_roundtrips_every_length() {
        for len in 0..=64usize {
            let data: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
            assert_eq!(b64_decode(&b64_encode(&data)).unwrap(), data, "len {len}");
        }
    }
}
