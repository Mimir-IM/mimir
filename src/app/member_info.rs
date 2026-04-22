//! Member profile binary serialization/deserialization.
//!
//! Format: `[nick_len:u16 BE][nick][info_len:u16 BE][info][avatar_len:u32 BE][avatar]`
//! Encrypted/decrypted with the group chat's shared key.

use crate::MimirError;

pub struct MemberProfile {
    pub nickname: String,
    pub info: String,
    pub avatar: Option<Vec<u8>>,
}

/// Serialize a member profile into the binary format.
pub fn serialize_member_info(nickname: &str, info: &str, avatar: Option<&[u8]>) -> Vec<u8> {
    let nick_bytes = nickname.as_bytes();
    let info_bytes = info.as_bytes();
    let avatar_bytes = avatar.unwrap_or(&[]);

    let total = 2 + nick_bytes.len() + 2 + info_bytes.len() + 4 + avatar_bytes.len();
    let mut buf = Vec::with_capacity(total);

    buf.extend_from_slice(&(nick_bytes.len() as u16).to_be_bytes());
    buf.extend_from_slice(nick_bytes);
    buf.extend_from_slice(&(info_bytes.len() as u16).to_be_bytes());
    buf.extend_from_slice(info_bytes);
    buf.extend_from_slice(&(avatar_bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(avatar_bytes);

    buf
}

/// Deserialize a member profile from the binary format.
pub fn deserialize_member_info(data: &[u8]) -> Result<MemberProfile, MimirError> {
    if data.len() < 4 {
        return Err(MimirError::Protocol("member info too short".into()));
    }
    let mut offset = 0;

    // Nickname
    let nick_len = u16::from_be_bytes(data[offset..offset + 2].try_into().unwrap()) as usize;
    offset += 2;
    if offset + nick_len > data.len() {
        return Err(MimirError::Protocol("nickname length exceeds data".into()));
    }
    let nickname = String::from_utf8_lossy(&data[offset..offset + nick_len]).into_owned();
    offset += nick_len;

    // Info
    if offset + 2 > data.len() {
        return Err(MimirError::Protocol("missing info length".into()));
    }
    let info_len = u16::from_be_bytes(data[offset..offset + 2].try_into().unwrap()) as usize;
    offset += 2;
    if offset + info_len > data.len() {
        return Err(MimirError::Protocol("info length exceeds data".into()));
    }
    let info = String::from_utf8_lossy(&data[offset..offset + info_len]).into_owned();
    offset += info_len;

    // Avatar (optional — may be absent in older data)
    let avatar = if offset + 4 <= data.len() {
        let avatar_len = u32::from_be_bytes(data[offset..offset + 4].try_into().unwrap()) as usize;
        offset += 4;
        if avatar_len > 0 && offset + avatar_len <= data.len() {
            Some(data[offset..offset + avatar_len].to_vec())
        } else {
            None
        }
    } else {
        None
    };

    Ok(MemberProfile { nickname, info, avatar })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_with_avatar() {
        let data = serialize_member_info("Alice", "Hello!", Some(&[0xAB, 0xCD]));
        let p = deserialize_member_info(&data).unwrap();
        assert_eq!(p.nickname, "Alice");
        assert_eq!(p.info, "Hello!");
        assert_eq!(p.avatar.as_deref(), Some(&[0xAB, 0xCD][..]));
    }

    #[test]
    fn roundtrip_no_avatar() {
        let data = serialize_member_info("Bob", "bio", None);
        let p = deserialize_member_info(&data).unwrap();
        assert_eq!(p.nickname, "Bob");
        assert_eq!(p.info, "bio");
        assert!(p.avatar.is_none());
    }

    #[test]
    fn empty_strings() {
        let data = serialize_member_info("", "", None);
        let p = deserialize_member_info(&data).unwrap();
        assert_eq!(p.nickname, "");
        assert_eq!(p.info, "");
    }

    #[test]
    fn too_short_is_error() {
        assert!(deserialize_member_info(&[0]).is_err());
    }
}
