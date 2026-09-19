//! Per-contact async connection handler.
//!
//! Each P2P connection (inbound or outbound) is driven by a single tokio task
//! spawned from PeerManager.  The task:
//!   1. Runs the mutual-auth handshake (linear, no select! during auth).
//!   2. Registers an outgoing-command channel in the shared contacts map.
//!   3. Enters the message loop: reader sub-task + writer sub-task +
//!      control loop that select!s between incoming frames, outgoing
//!      commands, and the keep-alive ping timer.
//!
//! # Keep-alive
//!   - Pings are sent every 60 s (or every 2 s during an active call).
//!   - If no pong arrives within 7 s of sending a ping the connection is
//!     declared dead and closed.
//!   - If no meaningful activity occurs for 10 minutes the connection is
//!     also closed.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use rand::RngCore;
use tokio::sync::mpsc;
use ygg_stream::{AsyncConn, AsyncNode};

use crate::{
    CallStatus, ContactInfo, InfoProvider, MimirError, PeerEventListener, SiblingSyncListener,
};
use super::data_stream::encode_data_frame;
use super::protocol::*;

// ── Thresholds ────────────────────────────────────────────────────────────────

/// Payloads larger than this are sent over the persistent data stream instead
/// of the control stream, so that pings, pongs, and text messages are never
/// blocked by a large file transfer.
const FILE_STREAM_THRESHOLD: usize = 64 * 1024;

// ── Timeouts / intervals ──────────────────────────────────────────────────────

const AUTH_TIMEOUT: Duration = Duration::from_secs(15);
const PING_INTERVAL: Duration = Duration::from_secs(50);
const CALL_PING_INTERVAL: Duration = Duration::from_millis(2000);
const PING_TIMEOUT: Duration = Duration::from_secs(7);
const IDLE_TIMEOUT: Duration = Duration::from_secs(600);      // 10 min — no call in progress
const CALL_IDLE_TIMEOUT: Duration = Duration::from_millis(3500); // InCall only: audio must flow
const CALL_RING_TIMEOUT: Duration = Duration::from_secs(30);  // Calling: auto-hangup if callee doesn't answer

// ── Commands sent from PeerNode into a connection task ────────────────────────

pub enum OutgoingCmd {
    Message {
        guid: i64,
        reply_to: i64,
        send_time: i64,
        edit_time: i64,
        msg_type: i32,
        data: Vec<u8>,
    },
    StartCall,
    AnswerCall(bool),
    HangupCall,
    CallPacket(Vec<u8>),
    ContactRequest { message: String },
    ContactResponse { accepted: bool },
    /// "A group invite is waiting for you at this mediator." See
    /// `protocol::encode_group_invite_notice`.
    GroupInviteNotice { mediator_pubkey: Vec<u8> },
    FileRequest { guid: i64, name: String, hash: String, size: i64 },
    Disconnect,
    /// Sent by register_contact when a newer connection replaces this one.
    /// Causes the loop to exit cleanly WITHOUT firing the HANGUP callback,
    /// so the Android side can retry the call on the new connection.
    Replaced,
}

// ── Shared state passed into connection tasks ─────────────────────────────────

pub struct ConnContext {
    pub signing_key: Arc<SigningKey>,
    pub our_pubkey: [u8; 32],
    pub client_id: i32,
    pub event_cb: Arc<dyn PeerEventListener>,
    pub info_cb: Arc<dyn InfoProvider>,
    pub node: Arc<AsyncNode>,
    pub peer_port: u16,
    /// Maps ephemeral Yggdrasil routing key → permanent identity key.
    /// Populated right after auth; removed when the message loop exits.
    /// Used by the accept loop to identify the sender of incoming data streams.
    pub eph_to_perm: Arc<Mutex<HashMap<[u8; 32], [u8; 32]>>>,
    /// Maps permanent contact key → control-stream write channel.
    /// Allows data_recv_task to send MSG_TYPE_OK acknowledgements back over
    /// the control stream after a large file is fully received.
    pub ctrl_write_txs: Arc<Mutex<HashMap<[u8; 32], mpsc::UnboundedSender<Vec<u8>>>>>,
    /// Maps file name → declared size (bytes) for pending file requests.
    /// Populated by `request_file`, checked by `data_recv_task` to reject
    /// responses whose actual size exceeds the declared size.
    pub pending_file_sizes: Arc<Mutex<HashMap<String, i64>>>,
    /// Live sibling connections (our own clients): client_id → raw control-frame
    /// sender. Populated/cleared by `sibling_loop`; read by
    /// `PeerNode::send_to_sibling` / `broadcast_to_siblings`.
    pub sibling_registry: Arc<Mutex<HashMap<u32, mpsc::UnboundedSender<Vec<u8>>>>>,
    /// Sibling client_id → its current ephemeral Yggdrasil key. Lets us open a
    /// blob (`STREAM_ROLE_SIBLING_DATA`) stream to a sibling by client_id, and
    /// lets the accept loop verify an inbound blob stream is from a known
    /// sibling. Populated/cleared by `sibling_loop`.
    pub sibling_eph: Arc<Mutex<HashMap<u32, [u8; 32]>>>,
    /// Sink for sibling-sync events + payloads. `None` until sibling sync is
    /// enabled via `PeerNode::set_sibling_sync_listener`.
    pub sibling_listener: Option<Arc<dyn SiblingSyncListener>>,
}

// ── Entry points ──────────────────────────────────────────────────────────────

/// Drive an **inbound** connection to completion.
/// Returns the contact's pubkey and an outgoing-command sender on success.
pub async fn run_inbound(conn: Arc<AsyncConn>, ctx: Arc<ConnContext>) -> Option<([u8; 32], mpsc::UnboundedSender<OutgoingCmd>)> {
    let auth_result = tokio::time::timeout(
        AUTH_TIMEOUT,
        auth_inbound(&conn, &ctx),
    )
        .await;

    match auth_result {
        Ok(Ok((contact_key, remote_client_id))) => {
            // Sibling connection: the authenticated remote holds OUR identity
            // key. Don't register it as a contact and don't open a data stream —
            // just run the lightweight sibling loop.
            if contact_key == ctx.our_pubkey {
                let (write_tx, write_rx) = mpsc::unbounded_channel::<Vec<u8>>();
                tokio::spawn(sibling_loop(conn, remote_client_id as u32, write_tx, write_rx, ctx));
                return None;
            }

            // Contact's ephemeral Yggdrasil routing key (used to open/accept data streams).
            let contact_eph: [u8; 32] = match conn.public_key().try_into() {
                Ok(k) => k,
                Err(_) => {
                    tracing::warn!("Inbound: unexpected eph key length");
                    return None;
                }
            };

            // Register eph→perm before opening the data stream so the accept
            // loop can identify us when our send-data stream arrives there.
            ctx.eph_to_perm.lock().unwrap().insert(contact_eph, contact_key);

            // Open our persistent send-data stream to this contact (same port,
            // new stream on the same underlying Yggdrasil session).
            let send_data_conn = match ctx.node.connect(&contact_eph, ctx.peer_port).await {
                Ok(c) => Arc::new(c),
                Err(e) => {
                    tracing::warn!("Inbound: failed to open data stream to {}: {}",
                               hex::encode(contact_key), e);
                    ctx.eph_to_perm.lock().unwrap().remove(&contact_eph);
                    return None;
                }
            };
            // Mark this stream as a data stream.
            if send_data_conn.write(&[STREAM_ROLE_DATA]).await.is_err() {
                tracing::warn!("Inbound: failed to write data stream role byte");
                ctx.eph_to_perm.lock().unwrap().remove(&contact_eph);
                return None;
            }

            // Create the control-stream write channel here (before spawning)
            // so data_recv_task can find it in ctrl_write_txs immediately.
            let (write_tx, write_rx) = mpsc::unbounded_channel::<Vec<u8>>();
            ctx.ctrl_write_txs.lock().unwrap().insert(contact_key, write_tx.clone());

            let (tx, rx) = mpsc::unbounded_channel();
            tokio::spawn(message_loop(conn, send_data_conn, contact_key, write_tx, write_rx, rx, ctx));
            Some((contact_key, tx))
        }
        Ok(Err(e)) => {
            tracing::warn!("Inbound auth failed: {}", e);
            None
        }
        Err(_) => {
            tracing::warn!("Inbound auth timed out");
            None
        }
    }
}

/// Drive an **outbound** connection to completion.
/// Returns the outgoing-command sender on success.
pub async fn run_outbound(conn: Arc<AsyncConn>, contact_key: [u8; 32], ctx: Arc<ConnContext>) -> Option<mpsc::UnboundedSender<OutgoingCmd>> {
    // Write the control-stream role byte before the auth handshake.
    // The inbound accept loop reads this first to distinguish control from data streams.
    if conn.write(&[STREAM_ROLE_CONTROL]).await.is_err() {
        tracing::warn!("Outbound: failed to write control role byte");
        return None;
    }

    let auth_result = tokio::time::timeout(AUTH_TIMEOUT, auth_outbound(&conn, &ctx, &contact_key)).await;

    match auth_result {
        Ok(Ok(())) => {
            // Contact's ephemeral key = the routing key we used to connect.
            let contact_eph: [u8; 32] = match conn.public_key().try_into() {
                Ok(k) => k,
                Err(_) => {
                    tracing::warn!("Outbound: unexpected eph key length");
                    return None;
                }
            };

            // Register eph→perm before opening the data stream.
            ctx.eph_to_perm.lock().unwrap().insert(contact_eph, contact_key);

            // Open our persistent send-data stream (same port, new stream on
            // the same underlying Yggdrasil session).
            let send_data_conn = match ctx.node.connect(&contact_eph, ctx.peer_port).await {
                Ok(c) => Arc::new(c),
                Err(e) => {
                    tracing::warn!("Outbound: failed to open data stream to {}: {}",
                               hex::encode(contact_key), e);
                    ctx.eph_to_perm.lock().unwrap().remove(&contact_eph);
                    return None;
                }
            };
            if send_data_conn.write(&[STREAM_ROLE_DATA]).await.is_err() {
                tracing::warn!("Outbound: failed to write data stream role byte");
                ctx.eph_to_perm.lock().unwrap().remove(&contact_eph);
                return None;
            }

            let (write_tx, write_rx) = mpsc::unbounded_channel::<Vec<u8>>();
            ctx.ctrl_write_txs.lock().unwrap().insert(contact_key, write_tx.clone());

            let (tx, rx) = mpsc::unbounded_channel();
            tokio::spawn(message_loop(conn, send_data_conn, contact_key, write_tx, write_rx, rx, ctx));
            Some(tx)
        }
        Ok(Err(e)) => {
            tracing::warn!("Outbound auth to {} failed: {}", hex::encode(contact_key), e);
            None
        }
        Err(_) => {
            tracing::warn!("Outbound auth to {} timed out", hex::encode(contact_key));
            None
        }
    }
}

/// Drive an **outbound sibling** connection (to one of our own clients).
/// Returns `true` if auth succeeded and the sibling loop was spawned.
///
/// A sibling holds our own identity key, so the peer we authenticate against is
/// effectively ourselves (`contact_key = our_pubkey`). No data stream is opened.
pub async fn run_sibling_outbound(
    conn: Arc<AsyncConn>,
    remote_client_id: u32,
    ctx: Arc<ConnContext>,
) -> bool {
    if conn.write(&[STREAM_ROLE_CONTROL]).await.is_err() {
        tracing::warn!("Sibling outbound: failed to write control role byte");
        return false;
    }

    let our_pubkey = ctx.our_pubkey;
    let auth_result = tokio::time::timeout(AUTH_TIMEOUT, auth_outbound(&conn, &ctx, &our_pubkey)).await;
    match auth_result {
        Ok(Ok(())) => {
            let (write_tx, write_rx) = mpsc::unbounded_channel::<Vec<u8>>();
            tokio::spawn(sibling_loop(conn, remote_client_id, write_tx, write_rx, ctx));
            true
        }
        Ok(Err(e)) => {
            tracing::warn!("Sibling outbound auth failed: {}", e);
            false
        }
        Err(_) => {
            tracing::warn!("Sibling outbound auth timed out");
            false
        }
    }
}

/// Post-auth loop for a sibling connection. Much simpler than `message_loop`:
/// keep-alive ping/pong plus delivery of opaque sync frames to/from the
/// `SiblingSyncListener`. Outgoing sync frames are pushed by
/// `PeerNode::send_to_sibling` through `write_tx`, which is registered in
/// `sibling_registry` under `remote_client_id`.
async fn sibling_loop(
    conn: Arc<AsyncConn>,
    remote_client_id: u32,
    write_tx: mpsc::UnboundedSender<Vec<u8>>,
    write_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    ctx: Arc<ConnContext>,
) {
    // Register so siblings can be reached by client_id. A second connection to
    // the same sibling simply overwrites the sender (last writer wins); the
    // older loop's cleanup is guarded by `same_channel` below.
    ctx.sibling_registry.lock().unwrap().insert(remote_client_id, write_tx.clone());
    // Remember the sibling's ephemeral key so we can open a blob stream to it.
    let remote_eph: [u8; 32] = conn.public_key().try_into().unwrap_or([0u8; 32]);
    if remote_eph != [0u8; 32] {
        ctx.sibling_eph.lock().unwrap().insert(remote_client_id, remote_eph);
    }
    if let Some(l) = &ctx.sibling_listener {
        l.on_sibling_connected(remote_client_id);
    }

    let (frame_tx, mut frame_rx) = mpsc::unbounded_channel::<IncomingFrame>();
    tokio::spawn(reader_task(Arc::clone(&conn), frame_tx));
    tokio::spawn(writer_task(Arc::clone(&conn), write_rx));

    let mut last_activity = Instant::now();
    let mut last_ping_sent: Option<Instant> = None;
    let mut last_pong = Instant::now();

    'main: loop {
        let now = Instant::now();
        if now.duration_since(last_activity) >= IDLE_TIMEOUT {
            tracing::info!("Sibling {} idle timeout", remote_client_id);
            break 'main;
        }
        if let Some(sent) = last_ping_sent {
            if sent > last_pong && now.duration_since(sent) >= PING_TIMEOUT {
                tracing::warn!("Sibling {} pong timeout", remote_client_id);
                break 'main;
            }
        }
        let ping_pending = last_ping_sent.map_or(false, |sent| last_pong < sent);
        let next_wake = if ping_pending {
            last_ping_sent.unwrap() + PING_TIMEOUT
        } else {
            last_ping_sent.map(|t| t + PING_INTERVAL).unwrap_or_else(|| now + PING_INTERVAL)
        };
        let until_ping = next_wake.saturating_duration_since(now);

        tokio::select! {
            frame = frame_rx.recv() => {
                match frame {
                    Some(IncomingFrame::Ping) => {
                        if write_tx.send(build_pong_frame()).is_err() { break 'main; }
                    }
                    Some(IncomingFrame::Pong) => { last_pong = Instant::now(); }
                    Some(IncomingFrame::Sync(payload)) => {
                        last_activity = Instant::now();
                        if let Some(l) = &ctx.sibling_listener {
                            l.on_sibling_sync(remote_client_id, payload);
                        }
                    }
                    Some(_) => { last_activity = Instant::now(); }
                    None => break 'main,
                }
            }

            _ = tokio::time::sleep(until_ping) => {
                let answered = last_ping_sent.map_or(true, |sent| last_pong >= sent);
                if answered {
                    if write_tx.send(build_ping_frame()).is_err() { break 'main; }
                    last_ping_sent = Some(Instant::now());
                }
            }
        }
    }

    conn.close().await;

    // Only drop the registry entry (and fire disconnected) if it still points
    // at THIS connection — a newer connection may have replaced us.
    let was_current = {
        let mut map = ctx.sibling_registry.lock().unwrap();
        if map.get(&remote_client_id).map_or(false, |tx| tx.same_channel(&write_tx)) {
            map.remove(&remote_client_id);
            true
        } else {
            false
        }
    };
    if was_current {
        // Drop the eph entry too, but only if it still points at this
        // connection's key (a newer connection may have replaced it).
        let mut ephs = ctx.sibling_eph.lock().unwrap();
        if ephs.get(&remote_client_id) == Some(&remote_eph) {
            ephs.remove(&remote_client_id);
        }
        drop(ephs);
        if let Some(l) = &ctx.sibling_listener {
            l.on_sibling_disconnected(remote_client_id);
        }
    }
}

// ── Auth handshakes ───────────────────────────────────────────────────────────

/// Inbound mutual auth handshake.  Returns the contact's public key.
///
/// Flow (inbound perspective):
///   recv Hello  → send Challenge  → recv ChallengeAnswer → verify → send OK
///   recv Challenge2 → sign → send ChallengeAnswer2 → recv OK
async fn auth_inbound(conn: &AsyncConn, ctx: &ConnContext) -> Result<([u8; 32], i32), MimirError> {
    // Step 1: receive Hello
    let header = read_header(conn).await?;
    if header.msg_type != MSG_TYPE_HELLO {
        return Err(MimirError::Auth(format!(
            "expected HELLO (1), got {}", header.msg_type
        )));
    }
    let hello = read_hello(conn, header.size > 80).await?;

    if hello.receiver != ctx.our_pubkey {
        return Err(MimirError::Auth("Hello is not addressed to us".to_string()));
    }

    // Step 2: challenge the client
    let challenge = random_bytes(32);
    write_challenge(conn, &challenge, MSG_TYPE_CHALLENGE).await?;

    // Step 3: receive and verify client's answer
    let header = read_header(conn).await?;
    if header.msg_type != MSG_TYPE_CHALLENGE_ANSWER {
        return Err(MimirError::Auth(format!(
            "expected CHALLENGE_ANSWER (3), got {}", header.msg_type
        )));
    }
    let answer = read_challenge_answer(conn).await?;
    crate::crypto::verify(&hello.pubkey, &challenge, &answer)?;

    // Step 4: send OK — client is authenticated
    write_ok(conn, 0).await?;

    // Step 5: receive Challenge2 from client (they now authenticate us)
    let header = read_header(conn).await?;
    if header.msg_type != MSG_TYPE_CHALLENGE2 {
        return Err(MimirError::Auth(format!(
            "expected CHALLENGE2 (4), got {}", header.msg_type
        )));
    }
    let challenge2 = read_challenge(conn).await?;

    // Step 6: sign and send our answer
    let answer2 = crate::crypto::sign(&ctx.signing_key, &challenge2);
    write_challenge_answer(conn, &answer2, MSG_TYPE_CHALLENGE_ANSWER2).await?;

    // Step 7: receive final OK from client
    let header = read_header(conn).await?;
    if header.msg_type != MSG_TYPE_OK {
        return Err(MimirError::Auth(format!(
            "expected OK (32767), got {}", header.msg_type
        )));
    }
    read_ok(conn).await?; // consume the id field

    Ok((hello.pubkey, hello.client_id))
}

/// Outbound mutual auth handshake.
///
/// Flow (outbound perspective):
///   send Hello → recv Challenge → sign → send ChallengeAnswer → recv OK
///   send Challenge2 → recv ChallengeAnswer2 → verify → send OK
async fn auth_outbound(conn: &AsyncConn, ctx: &ConnContext, contact_key: &[u8; 32]) -> Result<(), MimirError> {
    // Step 1: send Hello
    write_hello(conn, &ctx.our_pubkey, contact_key, ctx.client_id).await?;

    // Step 2: receive Challenge from server
    let header = read_header(conn).await?;
    if header.msg_type != MSG_TYPE_CHALLENGE {
        return Err(MimirError::Auth(format!(
            "expected CHALLENGE (2), got {}", header.msg_type
        )));
    }
    let challenge = read_challenge(conn).await?;

    // Step 3: sign and send our answer
    let answer = crate::crypto::sign(&ctx.signing_key, &challenge);
    write_challenge_answer(conn, &answer, MSG_TYPE_CHALLENGE_ANSWER).await?;

    // Step 4: receive OK — server accepted us
    let header = read_header(conn).await?;
    if header.msg_type != MSG_TYPE_OK {
        return Err(MimirError::Auth(format!(
            "expected OK (32767), got {}", header.msg_type
        )));
    }
    read_ok(conn).await?; // consume the id field

    // Step 5: send Challenge2 to authenticate the server
    let challenge2 = random_bytes(32);
    write_challenge(conn, &challenge2, MSG_TYPE_CHALLENGE2).await?;

    // Step 6: receive server's ChallengeAnswer2
    let header = read_header(conn).await?;
    if header.msg_type != MSG_TYPE_CHALLENGE_ANSWER2 {
        return Err(MimirError::Auth(format!(
            "expected CHALLENGE_ANSWER2 (5), got {}", header.msg_type
        )));
    }
    let answer2 = read_challenge_answer(conn).await?;
    crate::crypto::verify(contact_key, &challenge2, &answer2)?;

    // Step 7: send final OK — server is authenticated
    write_ok(conn, 0).await?;

    Ok(())
}

// ── Message loop ──────────────────────────────────────────────────────────────

/// Post-auth message loop.  Runs until the connection dies or is explicitly
/// closed.
async fn message_loop(
    conn: Arc<AsyncConn>,
    send_data_conn: Arc<AsyncConn>,
    contact_key: [u8; 32],
    write_tx: mpsc::UnboundedSender<Vec<u8>>,
    write_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    mut cmd_rx: mpsc::UnboundedReceiver<OutgoingCmd>,
    ctx: Arc<ConnContext>,
) {
    let address = hex::encode(contact_key);

    // Resolve the contact's ephemeral key (for eph_to_perm cleanup on exit).
    // public_key() returns the stored key — safe to call even after close.
    let contact_eph: [u8; 32] = conn.public_key()
        .try_into()
        .unwrap_or([0u8; 32]);

    ctx.event_cb.on_contact_connected(contact_key.to_vec(), address.clone());

    // Check permission flags for this contact.
    let mut contact_flags = ctx.info_cb.get_contact_flags(contact_key.to_vec());

    // Request contact's info once, right after auth — only if allowed.
    if contact_flags > 0 {
        let since = ctx.info_cb.get_contact_update_time(contact_key.to_vec());
        let _ = write_info_request(&conn, since as i64).await;
    }

    // The reader sub-task owns a clone of conn for reading.
    let (frame_tx, mut frame_rx) = mpsc::unbounded_channel::<IncomingFrame>();
    let (data_write_tx, data_write_rx) = mpsc::unbounded_channel::<(i64, Vec<u8>)>();

    let read_conn = Arc::clone(&conn);
    let write_conn = Arc::clone(&conn);

    tokio::spawn(reader_task(read_conn, frame_tx));
    tokio::spawn(writer_task(write_conn, write_rx));
    tokio::spawn(data_sender_task(Arc::clone(&send_data_conn), data_write_rx, contact_key, Arc::clone(&ctx.event_cb)));

    // Control state
    let mut call_status = CallStatus::Idle;
    let mut last_activity = Instant::now();
    let mut last_ping_sent: Option<Instant> = None;
    let mut last_pong: Instant = Instant::now();
    let mut ping_interval = tokio::time::interval(PING_INTERVAL);
    ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let _ = ping_interval.tick().await; // consume the immediate first tick

    let mut dead_contact = false;
    let mut call_ring_start: Option<Instant> = None;

    // Flush a contact request queued while this peer was unreachable.
    //
    // This lives here rather than behind `on_contact_connected` because that
    // callback fires (above) before `run_outbound`/`run_inbound` return and
    // register this connection's command channel — a `send_cmd` from the
    // callback would race the registration and usually be dropped. Writing
    // straight to `write_tx` is race-free, and covers both the first send and
    // the retry after a reconnect with one code path.
    if let Some(message) = ctx.info_cb.get_pending_contact_request(contact_key.to_vec()) {
        if let Err(e) = handle_outgoing(
            OutgoingCmd::ContactRequest { message },
            &write_tx, &data_write_tx, &mut call_status, &ctx, &contact_key, &mut last_pong,
        ).await {
            tracing::warn!("Failed to send queued contact request to {}: {}", &address, e);
        }
    }

    // Same idea for group-invite notices queued while this peer was offline —
    // which is exactly when they matter, since the recipient not knowing the
    // mediator is the problem the notice exists to solve. Cleared only on a
    // successful hand-off to the writer, so a failed send is retried next time.
    for mediator_pubkey in ctx.info_cb.get_pending_invite_notices(contact_key.to_vec()) {
        match handle_outgoing(
            OutgoingCmd::GroupInviteNotice { mediator_pubkey: mediator_pubkey.clone() },
            &write_tx, &data_write_tx, &mut call_status, &ctx, &contact_key, &mut last_pong,
        ).await {
            Ok(()) => ctx.info_cb.clear_invite_notice(contact_key.to_vec(), mediator_pubkey),
            Err(e) => tracing::warn!("Failed to send queued invite notice to {}: {}", &address, e),
        }
    }

    'main: loop {
        // Dynamic ping interval and idle timeout based on call state.
        //
        // InCall:    3.5 s  — audio packets must flow (last_pong OR last_activity)
        // No call:  10 min  — normal keep-alive via last_activity
        //
        // Calling/Receiving use the normal idle timeout; PING_TIMEOUT (7 s) catches
        // dead connections, and CALL_RING_TIMEOUT (30 s) handles unanswered calls.
        let is_in_call = matches!(call_status, CallStatus::Calling | CallStatus::InCall | CallStatus::Receiving);
        let (idle_timeout, last_act) = match call_status {
            CallStatus::InCall => (CALL_IDLE_TIMEOUT, last_pong.max(last_activity)),
            _ => (IDLE_TIMEOUT, last_activity),
        };
        let ping_deadline = if is_in_call { CALL_PING_INTERVAL } else { PING_INTERVAL };

        // Check timeouts before blocking
        let now = Instant::now();
        if now.duration_since(last_act) >= idle_timeout {
            tracing::info!("Contact {} idle timeout", &address);
            dead_contact = true;
            break 'main;
        }
        // Ring timeout: auto-hangup if we've been in Calling state too long.
        if let Some(ring_start) = call_ring_start {
            if matches!(call_status, CallStatus::Calling)
                && now.duration_since(ring_start) >= CALL_RING_TIMEOUT
            {
                tracing::info!("Contact {} ring timeout after {:?}", &address, CALL_RING_TIMEOUT);
                call_status = CallStatus::Idle;
                call_ring_start = None;
                ctx.event_cb.on_call_status_changed(CallStatus::Hangup, Some(contact_key.to_vec()));
                // Send hangup so callee stops ringing too
                if let Ok(bytes) = encode_call_hangup() {
                    let _ = write_tx.send(bytes);
                }
            }
        }
        if let Some(sent) = last_ping_sent {
            if sent > last_pong && now.duration_since(sent) >= PING_TIMEOUT {
                tracing::warn!("Contact {} pong timeout", &address);
                dead_contact = true;
                break 'main;
            }
        }

        // Time until the next loop iteration must run.
        // If there is an unanswered ping, wake up after PING_TIMEOUT so the
        // check at the top of the loop can declare the contact dead.
        // Otherwise, schedule the next outgoing ping after ping_deadline.
        let ping_pending = last_ping_sent
            .map_or(false, |sent| last_pong < sent);
        let next_wake = if ping_pending {
            last_ping_sent.unwrap() + PING_TIMEOUT
        } else {
            last_ping_sent
                .map(|t| t + ping_deadline)
                .unwrap_or_else(|| now + ping_deadline)
        };
        let until_ping = next_wake.saturating_duration_since(now);

        let prev_call_status = call_status.clone();

        tokio::select! {
            // Incoming frame from the reader task
            frame = frame_rx.recv() => {
                match frame {
                    Some(f) => {
                        let is_keepalive = matches!(f, IncomingFrame::Ping | IncomingFrame::Pong);
                        if !is_keepalive {
                            last_activity = Instant::now();
                        }
                        if let Err(e) = handle_incoming(
                            f, &contact_key, &ctx, &write_tx, &data_write_tx, &mut call_status, &mut last_pong, &mut contact_flags,
                        ).await {
                            tracing::error!("Error handling frame from {}: {}", &address, e);
                            break 'main;
                        }
                    }
                    None => {
                        // Reader task died — connection closed.
                        break 'main;
                    }
                }
            }

            // Outgoing command from PeerNode
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(OutgoingCmd::Disconnect) | None => break 'main,
                    Some(OutgoingCmd::Replaced) => {
                        // A newer connection to this contact has taken over.
                        // Exit cleanly without firing HANGUP so the Android side
                        // can retry the call on the new connection.
                        call_status = CallStatus::Idle;
                        break 'main;
                    }
                    Some(c) => {
                        // Sending a contact request/response can change our own
                        // permission for this peer — accepting a request creates
                        // the contact. Without re-reading the flags afterwards
                        // the cached value stays at "stranger" and we keep
                        // dropping everything this peer sends until the
                        // connection is torn down and rebuilt.
                        let permission_changed = matches!(
                            c,
                            OutgoingCmd::ContactRequest { .. } | OutgoingCmd::ContactResponse { .. }
                        );
                        if let Err(e) = handle_outgoing(
                            c, &write_tx, &data_write_tx, &mut call_status,
                            &ctx, &contact_key, &mut last_pong,
                        ).await {
                            tracing::error!("Error sending to {}: {}", &address, e);
                            break 'main;
                        }
                        if permission_changed {
                            let was_allowed = contact_flags > 0;
                            contact_flags = ctx.info_cb.get_contact_flags(contact_key.to_vec());
                            // Just became a contact: fetch the profile we were
                            // not allowed to ask for when this connection opened.
                            if !was_allowed && contact_flags > 0 {
                                let since = ctx.info_cb.get_contact_update_time(contact_key.to_vec());
                                let _ = write_info_request(&conn, since as i64).await;
                            }
                        }
                    }
                }
            }

            // Ping timer
            _ = tokio::time::sleep(until_ping) => {
                // Only send a new ping (and update the timestamp) if the
                // previous ping was already answered.  Otherwise, keep the
                // original send time so that the PING_TIMEOUT check at the
                // top of the loop can fire correctly.
                let ping_answered = last_ping_sent
                    .map_or(true, |sent| last_pong >= sent);
                if ping_answered {
                    let frame = build_ping_frame();
                    if write_tx.send(frame).is_err() { break 'main; }
                    last_ping_sent = Some(Instant::now());
                }
            }
        }

        // Track ring timeout: set when entering Calling, clear when leaving.
        if call_status != prev_call_status {
            if matches!(call_status, CallStatus::Calling) {
                call_ring_start = Some(Instant::now());
            } else {
                call_ring_start = None;
            }
        }
    }

    conn.close().await;
    send_data_conn.close().await;

    // Clean up per-contact maps now that this connection is gone.
    if contact_eph != [0u8; 32] {
        ctx.eph_to_perm.lock().unwrap().remove(&contact_eph);
    }
    ctx.ctrl_write_txs.lock().unwrap().remove(&contact_key);

    // Notify call hangup if a call was in progress.
    if !matches!(call_status, CallStatus::Idle) {
        ctx.event_cb.on_call_status_changed(CallStatus::Hangup, Some(contact_key.to_vec()));
    }
    ctx.event_cb.on_contact_disconnected(contact_key.to_vec(), address, dead_contact);
}

// ── Incoming frame handling ───────────────────────────────────────────────────

/// Dispatch a fully-parsed incoming frame.
///
/// `contact_flags` is re-queried after contact request/response events so
/// permission changes take effect immediately on the live connection.
async fn handle_incoming(
    frame: IncomingFrame,
    contact_key: &[u8; 32],
    ctx: &ConnContext,
    write_tx: &mpsc::UnboundedSender<Vec<u8>>,
    data_write_tx: &mpsc::UnboundedSender<(i64, Vec<u8>)>,
    call_status: &mut CallStatus,
    last_pong: &mut Instant,
    contact_flags: &mut i32,
) -> Result<(), MimirError> {
    match frame {
        IncomingFrame::Ping => {
            write_tx.send(build_pong_frame())
                .map_err(|_| MimirError::Io("write channel closed".to_string()))?;
        }

        IncomingFrame::Pong => {
            *last_pong = Instant::now();
        }

        IncomingFrame::Message(msg) => {
            if *contact_flags <= 0 {
                tracing::debug!("Dropping message from non-contact {}", hex::encode(contact_key));
                return Ok(());
            }
            // Acknowledge receipt.
            let ok = build_ok_frame(msg.guid);
            write_tx.send(ok)
                .map_err(|_| MimirError::Io("write channel closed".to_string()))?;

            if msg.msg_type == MSG_TYPE_FILE_RESPONSE {
                // A small file (below FILE_STREAM_THRESHOLD) the peer delivered
                // inline over the control stream. The payload is
                // [metaJsonSize(4 BE)][metaJson][fileBytes]; extract the bytes to
                // disk and deliver via on_file_received — same as the data-stream
                // path — instead of storing the raw blob as a bogus message.
                handle_inline_file_response(ctx, contact_key, &msg);
            } else {
                ctx.event_cb.on_message_received(
                    contact_key.to_vec(),
                    msg.guid,
                    msg.reply_to,
                    msg.send_time,
                    msg.edit_time,
                    msg.msg_type,
                    msg.data,
                );
            }
        }

        IncomingFrame::Ok(id) => {
            if id != 0 {
                ctx.event_cb.on_message_delivered(contact_key.to_vec(), id);
            }
        }

        IncomingFrame::InfoRequest(since) => {
            if *contact_flags <= 0 {
                tracing::debug!("Ignoring info request from non-contact {}", hex::encode(contact_key));
                return Ok(());
            }
            let info = ctx.info_cb.get_my_info(since);
            if let Some(i) = info {
                let resp = InfoResponse {
                    time: i.update_time as i64,
                    nickname: i.nickname,
                    info: i.info,
                    avatar: i.avatar,
                };
                let bytes = encode_info_response(&resp)?;
                write_tx.send(bytes)
                    .map_err(|_| MimirError::Io("write channel closed".to_string()))?;
            }
        }

        IncomingFrame::InfoResponse(r) => {
            if *contact_flags <= 0 {
                tracing::debug!("Ignoring info response from non-contact {}", hex::encode(contact_key));
                return Ok(());
            }
            ctx.info_cb.update_contact_info(contact_key.to_vec(), ContactInfo {
                nickname: r.nickname,
                info: r.info,
                avatar: r.avatar,
                update_time: r.time,
            });
        }

        IncomingFrame::ContactRequest(req) => {
            // Covers both an explicit block and the user's "who can send you
            // contact requests" policy. Asked fresh rather than read off the
            // cached flags, so a policy change applies to live connections.
            if !ctx.info_cb.allow_contact_request(contact_key.to_vec()) {
                tracing::debug!("Ignoring contact request from {}", hex::encode(contact_key));
                return Ok(());
            }
            ctx.event_cb.on_contact_request(
                contact_key.to_vec(),
                req.message,
                req.nickname,
                req.info,
                req.avatar,
            );
            // Re-query flags in case the app auto-accepts or creates the contact.
            *contact_flags = ctx.info_cb.get_contact_flags(contact_key.to_vec());
        }

        IncomingFrame::GroupInviteNotice(mediator_pubkey) => {
            // Contacts only. The notice makes the recipient dial a server they
            // have never heard of, so a stranger must not be able to send one.
            if *contact_flags <= 0 {
                tracing::debug!("Ignoring invite notice from non-contact {}", hex::encode(contact_key));
                return Ok(());
            }
            ctx.event_cb.on_group_invite_notice(contact_key.to_vec(), mediator_pubkey);
        }

        IncomingFrame::ContactResponse(accepted) => {
            ctx.event_cb.on_contact_response(contact_key.to_vec(), accepted);
            // Re-query flags — if accepted, the app will have created the contact.
            *contact_flags = ctx.info_cb.get_contact_flags(contact_key.to_vec());
        }

        IncomingFrame::FileRequest(req) => {
            if *contact_flags <= 0 {
                tracing::debug!("Ignoring file request from non-contact {}", hex::encode(contact_key));
                return Ok(());
            }
            // Serve the requested file asynchronously to avoid blocking the message loop.
            let files_dir = ctx.info_cb.get_files_dir();
            let write_tx = write_tx.clone();
            let data_write_tx = data_write_tx.clone();
            let contact_key_copy = *contact_key;
            let event_cb = Arc::clone(&ctx.event_cb);
            tokio::spawn(async move {
                serve_file_request(files_dir, req.guid, req.name, req.hash, write_tx, data_write_tx, contact_key_copy, event_cb).await;
            });
        }

        IncomingFrame::CallOffer(_offer) => {
            if *contact_flags <= 0 {
                tracing::debug!("Dropping call offer from non-contact {}", hex::encode(contact_key));
                return Ok(());
            }
            if matches!(*call_status, CallStatus::Idle) {
                *call_status = CallStatus::Receiving;
                *last_pong = Instant::now();
                ctx.event_cb.on_incoming_call(contact_key.to_vec());
            }
        }

        IncomingFrame::CallAnswer(ok, _err) => {
            if matches!(*call_status, CallStatus::Calling) {
                if ok {
                    *call_status = CallStatus::InCall;
                    ctx.event_cb.on_call_status_changed(CallStatus::InCall, Some(contact_key.to_vec()));
                } else {
                    *call_status = CallStatus::Idle;
                    ctx.event_cb.on_call_status_changed(CallStatus::Hangup, Some(contact_key.to_vec()));
                }
            }
        }

        IncomingFrame::CallHangup => {
            *call_status = CallStatus::Idle;
            ctx.event_cb.on_call_status_changed(CallStatus::Hangup, Some(contact_key.to_vec()));
        }

        IncomingFrame::CallPacket(data) => {
            ctx.event_cb.on_call_packet(contact_key.to_vec(), data);
        }

        IncomingFrame::Sync(_) => {
            // Sync frames only flow on sibling connections, which run their own
            // loop. Receiving one on a contact connection is unexpected — ignore.
            tracing::debug!("Ignoring SYNC frame on contact connection {}", hex::encode(contact_key));
        }

        IncomingFrame::Unknown(msg_type, size) => {
            tracing::debug!("Unknown message type {} ({} bytes) from {}", msg_type, size, hex::encode(contact_key));
        }
    }
    Ok(())
}

// ── Outgoing command handling ─────────────────────────────────────────────────

async fn handle_outgoing(
    cmd: OutgoingCmd,
    write_tx: &mpsc::UnboundedSender<Vec<u8>>,
    data_write_tx: &mpsc::UnboundedSender<(i64, Vec<u8>)>,
    call_status: &mut CallStatus,
    ctx: &ConnContext,
    contact_key: &[u8; 32],
    last_pong: &mut Instant,
) -> Result<(), MimirError> {
    match cmd {
        OutgoingCmd::Message { guid, reply_to, send_time, edit_time, msg_type, data } => {
            if data.len() > FILE_STREAM_THRESHOLD {
                // Large payload → send over the persistent data stream so that
                // pings, pongs, and text messages on the control stream are
                // never blocked by a large file transfer.
                let frame = encode_data_frame(guid, reply_to, send_time, edit_time, msg_type, &data);
                data_write_tx.send((guid, frame))
                    .map_err(|_| MimirError::Io("data write channel closed".to_string()))?;
            } else {
                // Small payload → inline in the control stream frame as before.
                let msg = P2pMessage { guid, reply_to, send_time, edit_time, msg_type, data };
                let bytes = encode_message(&msg)?;
                write_tx.send(bytes)
                    .map_err(|_| MimirError::Io("write channel closed".to_string()))?;
            }
        }

        OutgoingCmd::ContactRequest { message } => {
            // Build the contact request with our own info.
            let my_info = ctx.info_cb.get_my_info(0);
            let (nickname, info, avatar) = match my_info {
                Some(ci) => (ci.nickname, ci.info, ci.avatar),
                None => (String::new(), String::new(), None),
            };
            let req = super::protocol::ContactRequest { message, nickname, info, avatar };
            let bytes = encode_contact_request(&req)?;
            write_tx.send(bytes)
                .map_err(|_| MimirError::Io("write channel closed".to_string()))?;
        }

        OutgoingCmd::ContactResponse { accepted } => {
            let bytes = encode_contact_response(accepted)?;
            write_tx.send(bytes)
                .map_err(|_| MimirError::Io("write channel closed".to_string()))?;
        }

        OutgoingCmd::GroupInviteNotice { mediator_pubkey } => {
            let bytes = encode_group_invite_notice(&mediator_pubkey);
            write_tx.send(bytes)
                .map_err(|_| MimirError::Io("write channel closed".to_string()))?;
        }

        OutgoingCmd::FileRequest { guid, name, hash, size: _ } => {
            let req = super::protocol::FileRequest { guid, name, hash };
            let bytes = encode_file_request(&req)?;
            write_tx.send(bytes)
                .map_err(|_| MimirError::Io("write channel closed".to_string()))?;
        }

        OutgoingCmd::StartCall => {
            if matches!(*call_status, CallStatus::Idle) {
                let offer = CallOffer {
                    mime_type: "audio/aac".to_string(),
                    sample_rate: 44100,
                    channel_count: 1,
                };
                let bytes = encode_call_offer(&offer)?;
                write_tx.send(bytes)
                    .map_err(|_| MimirError::Io("write channel closed".to_string()))?;
                *call_status = CallStatus::Calling;
                // Reset so CALL_IDLE_TIMEOUT counts from when the call is initiated,
                // not from whenever the last pong happened to arrive.
                *last_pong = Instant::now();
                ctx.event_cb.on_call_status_changed(CallStatus::Calling, Some(contact_key.to_vec()));
            }
        }

        OutgoingCmd::AnswerCall(accept) => {
            if matches!(*call_status, CallStatus::Receiving) {
                let bytes = encode_call_answer(accept, "")?;
                write_tx.send(bytes)
                    .map_err(|_| MimirError::Io("write channel closed".to_string()))?;
                if accept {
                    *call_status = CallStatus::InCall;
                    // Reset so CALL_IDLE_TIMEOUT counts from call acceptance.
                    *last_pong = Instant::now();
                    ctx.event_cb.on_call_status_changed(CallStatus::InCall, Some(contact_key.to_vec()));
                } else {
                    *call_status = CallStatus::Idle;
                    ctx.event_cb.on_call_status_changed(CallStatus::Hangup, Some(contact_key.to_vec()));
                }
            }
        }

        OutgoingCmd::HangupCall => {
            let bytes = encode_call_hangup()?;
            write_tx.send(bytes)
                .map_err(|_| MimirError::Io("write channel closed".to_string()))?;
            *call_status = CallStatus::Idle;
            ctx.event_cb.on_call_status_changed(CallStatus::Hangup, Some(contact_key.to_vec()));
        }

        OutgoingCmd::CallPacket(data) => {
            let bytes = encode_call_packet(&data)?;
            write_tx.send(bytes)
                .map_err(|_| MimirError::Io("write channel closed".to_string()))?;
        }

        OutgoingCmd::Disconnect | OutgoingCmd::Replaced => {
            // These are handled in the message_loop cmd branch before calling
            // handle_outgoing; they should never reach here.
        }
    }
    Ok(())
}

// ── Reader sub-task ───────────────────────────────────────────────────────────

/// Parsed, complete incoming frames passed from the reader task to the
/// control loop via an mpsc channel.
pub enum IncomingFrame {
    Ping,
    Pong,
    InfoRequest(i64),
    InfoResponse(InfoResponse),
    Message(P2pMessage),
    CallOffer(CallOffer),
    CallAnswer(bool, String),
    CallHangup,
    CallPacket(Vec<u8>),
    ContactRequest(super::protocol::ContactRequest),
    GroupInviteNotice(Vec<u8>),
    ContactResponse(bool),
    FileRequest(super::protocol::FileRequest),
    Ok(i64),
    /// Sibling-sync payload (only meaningful on a sibling connection).
    Sync(Vec<u8>),
    Unknown(i32, i64),
}

/// Runs in its own tokio task.  Reads frames from the connection
/// indefinitely and forwards them to the control loop.  Exits when the
/// connection closes or the receiver is dropped.
async fn reader_task(
    conn: Arc<AsyncConn>,
    tx: mpsc::UnboundedSender<IncomingFrame>,
) {
    loop {
        let frame = match read_one_frame(&conn).await {
            Ok(f) => f,
            Err(e) => {
                tracing::info!("Reader task: connection closed ({})", e);
                break;
            }
        };
        if tx.send(frame).is_err() {
            break; // control loop gone
        }
    }
}

/// Read exactly one frame from the connection (header + body).
async fn read_one_frame(conn: &AsyncConn) -> Result<IncomingFrame, MimirError> {
    let header = read_header(conn).await?;
    let frame = match header.msg_type {
        MSG_TYPE_PING => IncomingFrame::Ping,
        MSG_TYPE_PONG => IncomingFrame::Pong,

        MSG_TYPE_INFO_REQUEST => {
            let since = read_info_request(conn).await?;
            IncomingFrame::InfoRequest(since)
        }

        MSG_TYPE_INFO_RESPONSE => {
            let r = read_info_response(conn).await?;
            IncomingFrame::InfoResponse(r)
        }

        MSG_TYPE_MESSAGE_TEXT => {
            let msg = read_message(conn).await?;
            IncomingFrame::Message(msg)
        }

        MSG_TYPE_OK => {
            let id = read_ok(conn).await?;
            IncomingFrame::Ok(id)
        }

        MSG_TYPE_SYNC => {
            let payload = read_sync(conn).await?;
            IncomingFrame::Sync(payload)
        }

        MSG_TYPE_CALL_OFFER => {
            let offer = read_call_offer(conn).await?;
            IncomingFrame::CallOffer(offer)
        }

        MSG_TYPE_CALL_ANSWER => {
            let (ok, err) = read_call_answer(conn).await?;
            IncomingFrame::CallAnswer(ok, err)
        }

        MSG_TYPE_CALL_HANG => IncomingFrame::CallHangup,

        MSG_TYPE_CONTACT_REQUEST => {
            let req = read_contact_request(conn).await?;
            IncomingFrame::ContactRequest(req)
        }

        MSG_TYPE_GROUP_INVITE => {
            let mediator_pubkey = read_group_invite_notice(conn).await?;
            IncomingFrame::GroupInviteNotice(mediator_pubkey)
        }

        MSG_TYPE_FILE_REQUEST => {
            let req = read_file_request(conn).await?;
            IncomingFrame::FileRequest(req)
        }

        MSG_TYPE_CONTACT_RESPONSE => {
            let accepted = read_contact_response(conn).await?;
            IncomingFrame::ContactResponse(accepted)
        }

        MSG_TYPE_CALL_PACKET => {
            let data = read_call_packet(conn).await?;
            IncomingFrame::CallPacket(data)
        }

        other => {
            // Unknown type: discard the declared payload bytes.
            if header.size > 0 {
                discard(conn, header.size as usize).await?;
            }
            IncomingFrame::Unknown(other, header.size)
        }
    };
    Ok(frame)
}

// ── Writer sub-task ───────────────────────────────────────────────────────────

/// Runs in its own tokio task.  Drains the write channel and sends each
/// pre-serialized frame to the connection.  Exits when the channel closes
/// or a write fails.
async fn writer_task(conn: Arc<AsyncConn>, mut rx: mpsc::UnboundedReceiver<Vec<u8>>) {
    while let Some(bytes) = rx.recv().await {
        if let Err(e) = conn.write(&bytes).await {
            tracing::info!("Writer task: write failed ({})", e);
            break;
        }
    }
}

/// Runs in its own tokio task for the persistent data stream.
/// Receives `(guid, full_frame)` items, writes the 44-byte header atomically,
/// then streams the data payload in 64 KiB chunks while reporting send progress.
async fn data_sender_task(
    conn: Arc<AsyncConn>,
    mut rx: mpsc::UnboundedReceiver<(i64, Vec<u8>)>,
    contact_key: [u8; 32],
    event_cb: Arc<dyn PeerEventListener>,
) {
    const HEADER_LEN: usize = 44; // 8+8+8+8+4+8
    while let Some((guid, frame)) = rx.recv().await {
        let total_data = frame.len().saturating_sub(HEADER_LEN);

        // Write header
        if conn.write(&frame[..HEADER_LEN]).await.is_err() {
            break;
        }

        // Write data in 64 KiB chunks, reporting progress after each
        let mut sent = 0;
        while sent < total_data {
            let end = (sent + 65536).min(total_data);
            if conn.write(&frame[HEADER_LEN + sent..HEADER_LEN + end]).await.is_err() {
                return;
            }
            sent = end;
            event_cb.on_file_send_progress(
                contact_key.to_vec(),
                guid,
                sent as i64,
                total_data as i64,
            );
        }
    }
}

// ── Pre-serialisation helpers (avoid async for encode-only paths) ─────────────

fn build_ping_frame() -> Vec<u8> {
    build_header(MSG_TYPE_PING, 0).to_vec()
}

fn build_pong_frame() -> Vec<u8> {
    build_header(MSG_TYPE_PONG, 0).to_vec()
}

fn build_ok_frame(id: i64) -> Vec<u8> {
    let mut buf = vec![0u8; 24];
    buf[..16].copy_from_slice(&build_header(MSG_TYPE_OK, 8));
    buf[16..].copy_from_slice(&id.to_be_bytes());
    buf
}

fn encode_info_response(r: &InfoResponse) -> Result<Vec<u8>, MimirError> {
    let nick = r.nickname.as_bytes();
    let inf = r.info.as_bytes();
    let av = r.avatar.as_deref().unwrap_or(&[]);
    let payload_len = 8 + 4 + nick.len() + 4 + inf.len() + 4 + av.len();

    let mut buf = Vec::with_capacity(16 + payload_len);
    buf.extend_from_slice(&build_header(MSG_TYPE_INFO_RESPONSE, payload_len as i64));
    buf.extend_from_slice(&r.time.to_be_bytes());
    buf.extend_from_slice(&(nick.len() as i32).to_be_bytes());
    buf.extend_from_slice(nick);
    buf.extend_from_slice(&(inf.len() as i32).to_be_bytes());
    buf.extend_from_slice(inf);
    buf.extend_from_slice(&(av.len() as i32).to_be_bytes());
    buf.extend_from_slice(av);
    Ok(buf)
}

fn encode_message(msg: &P2pMessage) -> Result<Vec<u8>, MimirError> {
    let mut json = serde_json::json!({
        "guid":     msg.guid,
        "sendTime": msg.send_time,
        "type":     msg.msg_type,
    });
    if msg.reply_to != 0 { json["replyTo"] = serde_json::json!(msg.reply_to); }
    if msg.edit_time != 0 { json["editTime"] = serde_json::json!(msg.edit_time); }
    if !msg.data.is_empty() { json["payloadSize"] = serde_json::json!(msg.data.len()); }

    let json_bytes = json.to_string().into_bytes();
    let payload_len = 4 + json_bytes.len() + msg.data.len();

    let mut buf = Vec::with_capacity(16 + payload_len);
    buf.extend_from_slice(&build_header(MSG_TYPE_MESSAGE_TEXT, payload_len as i64));
    buf.extend_from_slice(&(json_bytes.len() as i32).to_be_bytes());
    buf.extend_from_slice(&json_bytes);
    buf.extend_from_slice(&msg.data);
    Ok(buf)
}

fn encode_call_offer(offer: &CallOffer) -> Result<Vec<u8>, MimirError> {
    let mime = offer.mime_type.as_bytes();
    let payload_len = 4 + mime.len() + 4 + 4;
    let mut buf = Vec::with_capacity(16 + payload_len);
    buf.extend_from_slice(&build_header(MSG_TYPE_CALL_OFFER, payload_len as i64));
    buf.extend_from_slice(&(mime.len() as i32).to_be_bytes());
    buf.extend_from_slice(mime);
    buf.extend_from_slice(&offer.sample_rate.to_be_bytes());
    buf.extend_from_slice(&offer.channel_count.to_be_bytes());
    Ok(buf)
}

fn encode_call_answer(ok: bool, error: &str) -> Result<Vec<u8>, MimirError> {
    let err_bytes = error.as_bytes();
    let payload_len = 1 + 4 + err_bytes.len();
    let mut buf = Vec::with_capacity(16 + payload_len);
    buf.extend_from_slice(&build_header(MSG_TYPE_CALL_ANSWER, payload_len as i64));
    buf.push(if ok { 1 } else { 0 });
    buf.extend_from_slice(&(err_bytes.len() as i32).to_be_bytes());
    buf.extend_from_slice(err_bytes);
    Ok(buf)
}

fn encode_call_hangup() -> Result<Vec<u8>, MimirError> {
    Ok(build_header(MSG_TYPE_CALL_HANG, 0).to_vec())
}

fn encode_call_packet(data: &[u8]) -> Result<Vec<u8>, MimirError> {
    let payload_len = 4 + data.len();
    let mut buf = Vec::with_capacity(16 + payload_len);
    buf.extend_from_slice(&build_header(MSG_TYPE_CALL_PACKET, payload_len as i64));
    buf.extend_from_slice(&(data.len() as i32).to_be_bytes());
    buf.extend_from_slice(data);
    Ok(buf)
}

// ── File serving ──────────────────────────────────────────────────────────────

/// Reads a file from disk, verifies its hash, and sends it back as a
/// MSG_TYPE_FILE_RESPONSE to the requesting contact.  Runs in a spawned task
/// so the message loop is never blocked by file I/O.
async fn serve_file_request(
    files_dir: String,
    guid: i64,
    name: String,
    hash: String,
    write_tx: mpsc::UnboundedSender<Vec<u8>>,
    data_write_tx: mpsc::UnboundedSender<(i64, Vec<u8>)>,
    contact_key: [u8; 32],
    _event_cb: Arc<dyn PeerEventListener>,
) {
    let path = std::path::PathBuf::from(&files_dir).join(&name);
    let path2 = path.clone();

    // Read the file on a blocking thread to avoid stalling the Tokio runtime.
    let file_bytes = match tokio::task::spawn_blocking(move || std::fs::read(&path2)).await {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(e)) => {
            tracing::warn!("File request for {}: read error ({})", name, e);
            return;
        }
        Err(e) => {
            tracing::warn!("File request for {}: spawn_blocking failed ({})", name, e);
            return;
        }
    };

    // Verify SHA-256 hash.
    use sha2::{Sha256, Digest};
    let computed_hash = hex::encode(Sha256::digest(&file_bytes));
    if computed_hash != hash {
        tracing::warn!("File request hash mismatch for {}: expected {}, got {}", name, hash, &computed_hash[..16]);
        return;
    }

    // Build response payload: [metaJsonSize:4 BE][metaJson][fileBytes]
    let meta_json = serde_json::json!({
        "name": name,
        "hash": hash,
        "size": file_bytes.len(),
    });
    let meta_bytes = meta_json.to_string().into_bytes();
    let meta_size = meta_bytes.len();
    let mut payload = Vec::with_capacity(4 + meta_size + file_bytes.len());
    payload.extend_from_slice(&(meta_size as i32).to_be_bytes());
    payload.extend_from_slice(&meta_bytes);
    payload.extend_from_slice(&file_bytes);

    // Use the original message guid so both sides can correlate progress.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64;

    if payload.len() > FILE_STREAM_THRESHOLD {
        let frame = encode_data_frame(guid, 0, now, 0, MSG_TYPE_FILE_RESPONSE, &payload);
        if let Err(e) = data_write_tx.send((guid, frame)) {
            tracing::warn!("File response send failed (data stream): {}", e);
        }
    } else {
        let msg = P2pMessage {
            guid,
            reply_to: 0,
            send_time: now,
            edit_time: 0,
            msg_type: MSG_TYPE_FILE_RESPONSE,
            data: payload,
        };
        match encode_message(&msg) {
            Ok(bytes) => {
                if let Err(e) = write_tx.send(bytes) {
                    tracing::warn!("File response send failed (control): {}", e);
                }
            }
            Err(e) => tracing::warn!("File response encode failed: {}", e),
        }
    }

    tracing::info!("Served file {} ({} bytes) to {}", name, file_bytes.len(), hex::encode(&contact_key[..4]));
}

/// Handle a FILE_RESPONSE delivered inline over the control stream — what the
/// sender does for files below `FILE_STREAM_THRESHOLD`. The message `data` is
/// `[metaJsonSize(4 BE)][metaJson][fileBytes]`; write the bytes to a temp file in
/// the attachments dir (`get_files_dir()`) and deliver via `on_file_received`,
/// matching the data-stream path. On a malformed payload the response is dropped.
fn handle_inline_file_response(ctx: &ConnContext, contact_key: &[u8; 32], msg: &P2pMessage) {
    let data = &msg.data;
    if data.len() < 4 {
        tracing::warn!("Inline file response from {}: payload too short ({} bytes)",
            hex::encode(&contact_key[..4]), data.len());
        return;
    }
    let meta_size = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
    if data.len() < 4 + meta_size {
        tracing::warn!("Inline file response from {}: meta size {} exceeds payload {}",
            hex::encode(&contact_key[..4]), meta_size, data.len());
        return;
    }
    let meta_str = String::from_utf8_lossy(&data[4..4 + meta_size]).into_owned();
    let file_bytes = &data[4 + meta_size..];

    let files_dir = ctx.info_cb.get_files_dir();
    if let Err(e) = std::fs::create_dir_all(&files_dir) {
        tracing::warn!("Inline file response: cannot create files dir {}: {}", files_dir, e);
        return;
    }
    let temp_path = format!("{}/.recv_{}.tmp", files_dir, msg.guid);
    if let Err(e) = std::fs::write(&temp_path, file_bytes) {
        tracing::warn!("Inline file response: write temp {} failed: {}", temp_path, e);
        return;
    }

    ctx.event_cb.on_file_received(
        contact_key.to_vec(),
        msg.guid,
        msg.reply_to,
        msg.send_time,
        msg.edit_time,
        msg.msg_type,
        meta_str,
        temp_path,
    );
}

// ── Misc helpers ──────────────────────────────────────────────────────────────

fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut buf);
    buf
}
