//! Wire protocol shared with `mimir-call-mediator`.
//!
//! Control frames over reliable ygg_stream::AsyncConn:
//!     [u8 version][u8 cmd][u32 be length][TLV payload...]
//!
//! Datagrams:
//!     [u8 type][u8 version][session_id 16][from_pubkey 32][u32 be seq][payload...]

use std::sync::Arc;

use ygg_stream::AsyncConn;

use crate::MimirError;

// ── Versioning / ports ──────────────────────────────────────────────────────

pub const VERSION: u8 = 1;
pub const SERVER_PORT: u16 = 70;

// ── Control-plane commands ─────────────────────────────────────────────────

pub const CMD_HELLO: u8 = 0x01;
pub const CMD_HELLO_ACK: u8 = 0x02;
pub const CMD_CALL_CREATE: u8 = 0x10;
pub const CMD_CALL_CREATE_ACK: u8 = 0x11;
pub const CMD_CALL_JOIN: u8 = 0x12;
pub const CMD_CALL_JOIN_ACK: u8 = 0x13;
pub const CMD_CALL_LEAVE: u8 = 0x14;
pub const CMD_CALL_PARTICIPANT_UPDATE: u8 = 0x20;
pub const CMD_CALL_PARTICIPANT_EVENT: u8 = 0x21;
pub const CMD_ERROR: u8 = 0x7F;

// ── Data-plane datagram type byte ──────────────────────────────────────────

pub const DG_CALL_PACKET: u8 = 0x01;

// ── Error codes (CMD_ERROR TAG_ERROR_CODE) ─────────────────────────────────

pub const ERR_UNKNOWN_SESSION: u8 = 0x01;
#[allow(dead_code)]
pub const ERR_NOT_A_MEMBER: u8 = 0x02;
pub const ERR_SESSION_FULL: u8 = 0x03;
#[allow(dead_code)]
pub const ERR_BAD_SIGNATURE: u8 = 0x04;
pub const ERR_MODE_UNSUPPORTED: u8 = 0x05;
pub const ERR_MALFORMED: u8 = 0x06;

// ── Participant event sub-types ────────────────────────────────────────────

pub const EVT_JOINED: u8 = 0x01;
pub const EVT_LEFT: u8 = 0x02;

// ── Call modes (TAG_MODE) ──────────────────────────────────────────────────

pub const MODE_SFU: u8 = 0x00;
pub const MODE_MCU: u8 = 0x01;

// ── Sizes / limits ─────────────────────────────────────────────────────────

pub const SESSION_ID_LEN: usize = 16;
pub const SESSION_KEY_LEN: usize = 32;
pub const DATAGRAM_HEADER_LEN: usize = 1 /*type*/ + 1 /*version*/ + SESSION_ID_LEN + 32 /*pubkey*/ + 4 /*seq*/;
pub const MAX_CONTROL_FRAME: u32 = 64 * 1024;
pub const MAX_DATAGRAM: usize = 4 * 1024;

// ── TLV tag numbering (must match mimir-call-mediator/src/tlv.rs) ──────────

pub const TAG_SESSION_ID: u8 = 0x01;
pub const TAG_PUBKEY: u8 = 0x02;
#[allow(dead_code)]
pub const TAG_SIGNATURE: u8 = 0x03;
pub const TAG_DISPLAY_NAME: u8 = 0x04;
pub const TAG_MODE: u8 = 0x05;
pub const TAG_AUDIO_CONFIG: u8 = 0x06;
#[allow(dead_code)]
pub const TAG_SAMPLE_RATE: u8 = 0x07;
#[allow(dead_code)]
pub const TAG_CHANNELS: u8 = 0x08;
pub const TAG_PARTICIPANT: u8 = 0x09;
pub const TAG_EVENT_TYPE: u8 = 0x0A;
pub const TAG_ERROR_CODE: u8 = 0x0B;
pub const TAG_ERROR_MSG: u8 = 0x0C;
pub const TAG_CREATED_AT: u8 = 0x0D;
pub const TAG_JOINED_AT: u8 = 0x0E;
/// Permanent Ed25519 identity pubkey (distinct from the ephemeral Yggdrasil
/// routing key the ygg_stream auth uses). Sent in CALL_JOIN so the server can
/// key the participants map by identity while still remembering the ygg addr.
pub const TAG_IDENTITY_PUBKEY: u8 = 0x0F;

// ── Read / write helpers ───────────────────────────────────────────────────

const READ_TIMEOUT_MS: i64 = 300_000;

/// Read exactly `buf.len()` bytes from an AsyncConn. Returns Err on close / timeout.
pub async fn read_exact(conn: &AsyncConn, buf: &mut [u8]) -> Result<(), MimirError> {
    let mut off = 0;
    while off < buf.len() {
        match conn.read_with_timeout(&mut buf[off..], READ_TIMEOUT_MS).await {
            Ok(0) => return Err(MimirError::Connection("connection closed".into())),
            Ok(n) => off += n,
            Err(e) => return Err(MimirError::Io(e)),
        }
    }
    Ok(())
}

/// Read one framed control message.
pub async fn read_control_frame(conn: &AsyncConn) -> Result<(u8, Vec<u8>), MimirError> {
    let mut hdr = [0u8; 6];
    read_exact(conn, &mut hdr).await?;
    if hdr[0] != VERSION {
        return Err(MimirError::Protocol(format!("call-mediator version {}", hdr[0])));
    }
    let cmd = hdr[1];
    let len = u32::from_be_bytes([hdr[2], hdr[3], hdr[4], hdr[5]]);
    if len > MAX_CONTROL_FRAME {
        return Err(MimirError::Protocol(format!("control frame too large: {len}")));
    }
    let mut body = vec![0u8; len as usize];
    if len > 0 {
        read_exact(conn, &mut body).await?;
    }
    Ok((cmd, body))
}

/// Encode a control frame into a fresh Vec, ready to hand to `conn.write`.
pub fn encode_control_frame(cmd: u8, body: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(6 + body.len());
    buf.push(VERSION);
    buf.push(cmd);
    buf.extend_from_slice(&(body.len() as u32).to_be_bytes());
    buf.extend_from_slice(body);
    buf
}

/// Write a control frame through the shared write mutex.
pub async fn write_control_frame(
    conn: &Arc<AsyncConn>,
    write_mu: &tokio::sync::Mutex<()>,
    cmd: u8,
    body: &[u8],
) -> Result<(), MimirError> {
    let frame = encode_control_frame(cmd, body);
    let _g = write_mu.lock().await;
    conn.write(&frame).await.map_err(MimirError::Io)?;
    Ok(())
}

// ── Datagram framing ───────────────────────────────────────────────────────

/// Build a full `CALL_PACKET` datagram including the 54-byte header and the
/// already-encrypted payload.
pub fn build_call_packet(
    session_id: &[u8; SESSION_ID_LEN],
    from_pubkey: &[u8; 32],
    seq: u32,
    encrypted_payload: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(DATAGRAM_HEADER_LEN + encrypted_payload.len());
    buf.push(DG_CALL_PACKET);
    buf.push(VERSION);
    buf.extend_from_slice(session_id);
    buf.extend_from_slice(from_pubkey);
    buf.extend_from_slice(&seq.to_be_bytes());
    buf.extend_from_slice(encrypted_payload);
    buf
}

pub struct CallPacket<'a> {
    pub session_id: &'a [u8; SESSION_ID_LEN],
    pub from_pubkey: &'a [u8; 32],
    pub seq: u32,
    pub encrypted_payload: &'a [u8],
}

pub fn parse_call_packet(buf: &[u8]) -> Result<CallPacket<'_>, &'static str> {
    if buf.len() < DATAGRAM_HEADER_LEN {
        return Err("datagram too short");
    }
    if buf[0] != DG_CALL_PACKET {
        return Err("wrong datagram type");
    }
    if buf[1] != VERSION {
        return Err("wrong version");
    }
    let session_id: &[u8; SESSION_ID_LEN] = (&buf[2..2 + SESSION_ID_LEN]).try_into().unwrap();
    let pk_start = 2 + SESSION_ID_LEN;
    let from_pubkey: &[u8; 32] = (&buf[pk_start..pk_start + 32]).try_into().unwrap();
    let seq_start = pk_start + 32;
    let seq = u32::from_be_bytes([
        buf[seq_start],
        buf[seq_start + 1],
        buf[seq_start + 2],
        buf[seq_start + 3],
    ]);
    Ok(CallPacket {
        session_id,
        from_pubkey,
        seq,
        encrypted_payload: &buf[DATAGRAM_HEADER_LEN..],
    })
}

// ── TLV payload builders ────────────────────────────────────────────────────

use crate::tlv::*;

pub fn build_create_request(mode: u8) -> Vec<u8> {
    let mut buf = Vec::with_capacity(4);
    write_tlv_u8(&mut buf, TAG_MODE, mode);
    buf
}

pub fn build_join_request(
    session_id: &[u8; SESSION_ID_LEN],
    identity_pubkey: &[u8; 32],
    display_name: &str,
    audio_config: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::new();
    write_tlv(&mut buf, TAG_SESSION_ID, session_id);
    write_tlv(&mut buf, TAG_IDENTITY_PUBKEY, identity_pubkey);
    write_tlv_str(&mut buf, TAG_DISPLAY_NAME, display_name);
    if !audio_config.is_empty() {
        write_tlv(&mut buf, TAG_AUDIO_CONFIG, audio_config);
    }
    buf
}

pub fn build_leave_request(session_id: &[u8; SESSION_ID_LEN]) -> Vec<u8> {
    let mut buf = Vec::new();
    write_tlv(&mut buf, TAG_SESSION_ID, session_id);
    buf
}
