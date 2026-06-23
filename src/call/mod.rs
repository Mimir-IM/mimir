//! Group-call client. Connects to a `mimir-call-mediator` server, joins a
//! session, sends and receives AEAD-wrapped AAC audio frames.
//!
//! # Architecture
//!
//! [`CallClient`] wraps an outbound ygg_stream connection to one
//! call-mediator. A single call at a time is supported; higher-level code
//! calls `create_or_join` → `send_audio` → `leave`.
//!
//! - Reliable control stream carries `CMD_CALL_*` frames; client maintains
//!   a reader task that dispatches server pushes into
//!   [`CallEventListener`] callbacks.
//! - Datagrams (`CALL_PACKET`) carry encrypted AAC frames. A dedicated
//!   datagram-receiver task decrypts and dispatches each frame.
//!
//! The session key is generated client-side by the creator and shared
//! out-of-band through the invite link. The call-mediator never sees it.

pub mod crypto;
pub mod protocol;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use ed25519_dalek::SigningKey;
use tokio::sync::{Mutex, broadcast};
use tracing::{debug, info, warn};
use ygg_stream::{Addr, AsyncConn, AsyncNode};

use crate::peer::PeerNode;
use crate::tlv::{TlvExt, parse_tlvs};
use crate::MimirError;

use protocol::*;

// ── Public types ───────────────────────────────────────────────────────────

/// One participant as seen by the client (decoded from CALL_PARTICIPANT_UPDATE).
#[derive(Clone, Debug)]
pub struct CallParticipant {
    pub pubkey: [u8; 32],
    pub display_name: String,
    pub audio_config: Vec<u8>,
    pub joined_at: i64,
}

/// Events surfaced from the call layer up to `MimirApp`/`AppEventListener`.
pub trait CallEventListener: Send + Sync {
    /// Our CALL_JOIN was accepted. Fires before the participant-update.
    fn on_joined(&self, session_id: [u8; SESSION_ID_LEN]);
    /// Full roster snapshot (fires right after we join; also on server re-push).
    fn on_participants(&self, session_id: [u8; SESSION_ID_LEN], participants: Vec<CallParticipant>);
    /// A single join/leave event for someone else in the call.
    fn on_participant_event(&self, session_id: [u8; SESSION_ID_LEN], event: u8, pubkey: [u8; 32], display_name: String);
    /// A decrypted AAC frame arrived from `from_pubkey`.
    fn on_audio(&self, session_id: [u8; SESSION_ID_LEN], from_pubkey: [u8; 32], seq: u32, aac_frame: Vec<u8>);
    /// Server-reported error.
    fn on_error(&self, code: u8, msg: String);
    /// Control stream to the call-mediator dropped.
    fn on_disconnected(&self);
}

// ── CallClient ─────────────────────────────────────────────────────────────

/// A live or pending call session. Cheap to clone (all state behind `Arc`).
#[derive(Clone)]
pub struct CallClient {
    inner: Arc<CallInner>,
}

struct CallInner {
    rt: Arc<tokio::runtime::Runtime>,
    node: Arc<AsyncNode>,
    my_pubkey: [u8; 32],
    /// Live session, if any. `Some` after a successful create/join returns.
    session: Mutex<Option<ActiveSession>>,
    listener: Arc<dyn CallEventListener>,
    #[allow(dead_code)]
    sk: Arc<SigningKey>,
}

struct ActiveSession {
    mediator_pubkey: [u8; 32],
    session_id: [u8; SESSION_ID_LEN],
    session_key: [u8; SESSION_KEY_LEN],
    conn: Arc<AsyncConn>,
    write_mu: Arc<Mutex<()>>,
    stop_tx: broadcast::Sender<()>,
    /// Monotonic send counter for nonce derivation.
    seq: Arc<AtomicU32>,
    /// First-detector guard for disconnect notifications.
    disconnected: Arc<AtomicBool>,
}

impl CallClient {
    pub fn new(peer_node: Arc<PeerNode>, listener: Arc<dyn CallEventListener>) -> Self {
        let inner = Arc::new(CallInner {
            rt: peer_node.runtime(),
            node: peer_node.ygg_node(),
            my_pubkey: derive_pubkey(peer_node.signing_key().as_ref()),
            session: Mutex::new(None),
            listener,
            sk: peer_node.signing_key(),
        });
        CallClient { inner }
    }

    /// Create a new call session on `mediator_pubkey`, then join it. Returns
    /// the server-assigned session_id and a freshly-generated session key
    /// (caller embeds this in the `mimir://gc/...` invite link).
    pub fn create_and_join(
        &self,
        mediator_pubkey: [u8; 32],
        mode: u8,
        display_name: String,
        audio_config: Vec<u8>,
    ) -> Result<([u8; SESSION_ID_LEN], [u8; SESSION_KEY_LEN]), MimirError> {
        use rand::RngCore;
        let mut session_key = [0u8; SESSION_KEY_LEN];
        rand::thread_rng().fill_bytes(&mut session_key);

        let inner = Arc::clone(&self.inner);
        self.inner.rt.clone().block_on(async move {
            let (conn, write_mu, stop_tx) = inner.connect(&mediator_pubkey).await?;

            // CALL_CREATE → CALL_CREATE_ACK.
            write_control_frame(&conn, &write_mu, CMD_CALL_CREATE, &build_create_request(mode)).await?;
            let session_id = wait_for_create_ack(&conn).await?;

            // CALL_JOIN → CALL_JOIN_ACK.
            write_control_frame(
                &conn,
                &write_mu,
                CMD_CALL_JOIN,
                &build_join_request(&session_id, &inner.my_pubkey, &display_name, &audio_config),
            ).await?;
            wait_for_join_ack(&conn, &session_id).await?;

            inner.store_session(ActiveSession {
                mediator_pubkey,
                session_id,
                session_key,
                conn: Arc::clone(&conn),
                write_mu: Arc::clone(&write_mu),
                stop_tx: stop_tx.clone(),
                seq: Arc::new(AtomicU32::new(0)),
                disconnected: Arc::new(AtomicBool::new(false)),
            }).await;

            spawn_reader_loop(Arc::clone(&inner), conn, stop_tx.clone());
            spawn_datagram_loop(Arc::clone(&inner), mediator_pubkey, session_id, session_key, stop_tx);

            inner.listener.on_joined(session_id);
            Ok::<_, MimirError>((session_id, session_key))
        })
    }

    /// Join an existing call session using values parsed from the invite link.
    pub fn join(
        &self,
        mediator_pubkey: [u8; 32],
        session_id: [u8; SESSION_ID_LEN],
        session_key: [u8; SESSION_KEY_LEN],
        display_name: String,
        audio_config: Vec<u8>,
    ) -> Result<(), MimirError> {
        let inner = Arc::clone(&self.inner);
        self.inner.rt.clone().block_on(async move {
            let (conn, write_mu, stop_tx) = inner.connect(&mediator_pubkey).await?;

            write_control_frame(
                &conn,
                &write_mu,
                CMD_CALL_JOIN,
                &build_join_request(&session_id, &inner.my_pubkey, &display_name, &audio_config),
            ).await?;
            wait_for_join_ack(&conn, &session_id).await?;

            inner.store_session(ActiveSession {
                mediator_pubkey,
                session_id,
                session_key,
                conn: Arc::clone(&conn),
                write_mu: Arc::clone(&write_mu),
                stop_tx: stop_tx.clone(),
                seq: Arc::new(AtomicU32::new(0)),
                disconnected: Arc::new(AtomicBool::new(false)),
            }).await;

            spawn_reader_loop(Arc::clone(&inner), conn, stop_tx.clone());
            spawn_datagram_loop(Arc::clone(&inner), mediator_pubkey, session_id, session_key, stop_tx);

            inner.listener.on_joined(session_id);
            Ok(())
        })
    }

    /// Encrypt `aac_frame` and send as a CALL_PACKET datagram. No-op if we
    /// aren't in a call.
    pub fn send_audio(&self, aac_frame: Vec<u8>) -> Result<(), MimirError> {
        let inner = Arc::clone(&self.inner);
        self.inner.rt.clone().block_on(async move {
            let guard = inner.session.lock().await;
            let sess = match guard.as_ref() {
                Some(s) => s,
                None => return Ok(()),
            };
            let seq = sess.seq.fetch_add(1, Ordering::Relaxed);
            let ct = crypto::seal(&sess.session_key, &inner.my_pubkey, seq, &aac_frame)?;
            let datagram = build_call_packet(&sess.session_id, &inner.my_pubkey, seq, &ct);
            if datagram.len() > MAX_DATAGRAM {
                return Err(MimirError::Protocol(format!("audio datagram {}B > cap {}B", datagram.len(), MAX_DATAGRAM)));
            }
            let addr = Addr::from(sess.mediator_pubkey);
            inner.node.handle().send_datagram(&addr, SERVER_PORT, datagram).await
                .map_err(|e| MimirError::Io(e.to_string()))?;
            Ok(())
        })
    }

    /// Leave the active call. Sends CALL_LEAVE, stops loops, closes the stream.
    pub fn leave(&self) {
        let inner = Arc::clone(&self.inner);
        self.inner.rt.clone().block_on(async move {
            inner.teardown().await;
        });
    }
}

impl CallInner {
    async fn connect(
        &self,
        mediator_pubkey: &[u8; 32],
    ) -> Result<(Arc<AsyncConn>, Arc<Mutex<()>>, broadcast::Sender<()>), MimirError> {
        // Tear down any previous session before starting a new one so we don't
        // leak connections if a caller forgets to leave() first.
        self.teardown().await;

        let conn = self.node.connect(mediator_pubkey, SERVER_PORT).await
            .map_err(|e| MimirError::Connection(e.to_string()))?;
        let conn = Arc::new(conn);
        let write_mu = Arc::new(Mutex::new(()));
        let (stop_tx, _) = broadcast::channel::<()>(1);
        Ok((conn, write_mu, stop_tx))
    }

    async fn store_session(&self, sess: ActiveSession) {
        *self.session.lock().await = Some(sess);
    }

    async fn teardown(&self) {
        let sess = self.session.lock().await.take();
        if let Some(sess) = sess {
            // Best-effort CALL_LEAVE; drop errors.
            let _ = write_control_frame(&sess.conn, &sess.write_mu, CMD_CALL_LEAVE, &build_leave_request(&sess.session_id)).await;
            let _ = sess.stop_tx.send(());
            sess.conn.abort().await;
        }
    }
}

// ── Control-stream helpers ──────────────────────────────────────────────────

async fn wait_for_create_ack(conn: &AsyncConn) -> Result<[u8; SESSION_ID_LEN], MimirError> {
    loop {
        let (cmd, body) = read_control_frame(conn).await?;
        match cmd {
            CMD_HELLO_ACK => continue,
            CMD_CALL_CREATE_ACK => {
                let m = parse_tlvs(&body)?;
                let sid_bytes = m.get_bytes(TAG_SESSION_ID)?;
                if sid_bytes.len() != SESSION_ID_LEN {
                    return Err(MimirError::Protocol("CREATE_ACK: bad session_id length".into()));
                }
                let mut sid = [0u8; SESSION_ID_LEN];
                sid.copy_from_slice(sid_bytes);
                return Ok(sid);
            }
            CMD_ERROR => return Err(err_from_body(&body)),
            _ => return Err(MimirError::Protocol(format!("unexpected cmd 0x{cmd:02X} awaiting CREATE_ACK"))),
        }
    }
}

async fn wait_for_join_ack(conn: &AsyncConn, expected: &[u8; SESSION_ID_LEN]) -> Result<(), MimirError> {
    loop {
        let (cmd, body) = read_control_frame(conn).await?;
        match cmd {
            CMD_HELLO_ACK => continue,
            CMD_CALL_JOIN_ACK => {
                let m = parse_tlvs(&body)?;
                let sid = m.get_bytes(TAG_SESSION_ID)?;
                if sid != expected {
                    return Err(MimirError::Protocol("JOIN_ACK: session_id mismatch".into()));
                }
                return Ok(());
            }
            CMD_ERROR => return Err(err_from_body(&body)),
            _ => return Err(MimirError::Protocol(format!("unexpected cmd 0x{cmd:02X} awaiting JOIN_ACK"))),
        }
    }
}

fn err_from_body(body: &[u8]) -> MimirError {
    match parse_tlvs(body) {
        Ok(m) => {
            let code = m.get_u8(TAG_ERROR_CODE).unwrap_or(0);
            let msg = m.get_str(TAG_ERROR_MSG).unwrap_or_default();
            MimirError::Protocol(format!("call-mediator error (code {code}): {msg}"))
        }
        Err(e) => e,
    }
}

fn spawn_reader_loop(inner: Arc<CallInner>, conn: Arc<AsyncConn>, stop_tx: broadcast::Sender<()>) {
    let rt = inner.rt.clone();
    let listener = Arc::clone(&inner.listener);
    let mut stop_rx = stop_tx.subscribe();
    rt.spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = stop_rx.recv() => break,
                res = read_control_frame(&conn) => {
                    match res {
                        Ok((cmd, body)) => {
                            if let Err(e) = handle_server_push(cmd, &body, &inner, listener.as_ref()).await {
                                debug!("call reader: server push cmd 0x{cmd:02X} failed: {e}");
                            }
                        }
                        Err(e) => {
                            debug!("call reader ended: {e}");
                            break;
                        }
                    }
                }
            }
        }
        // Signal disconnect exactly once.
        let guard = inner.session.lock().await;
        if let Some(sess) = guard.as_ref() {
            if !sess.disconnected.swap(true, Ordering::SeqCst) {
                drop(guard);
                listener.on_disconnected();
            }
        }
    });
}

async fn handle_server_push(
    cmd: u8,
    body: &[u8],
    _inner: &CallInner,
    listener: &dyn CallEventListener,
) -> Result<(), MimirError> {
    match cmd {
        CMD_CALL_PARTICIPANT_UPDATE => {
            let (session_id, participants) = decode_participant_update(body)?;
            listener.on_participants(session_id, participants);
        }
        CMD_CALL_PARTICIPANT_EVENT => {
            let m = parse_tlvs(body)?;
            let sid_bytes = m.get_bytes(TAG_SESSION_ID)?;
            if sid_bytes.len() != SESSION_ID_LEN {
                return Err(MimirError::Protocol("PARTICIPANT_EVENT: bad session_id".into()));
            }
            let mut sid = [0u8; SESSION_ID_LEN];
            sid.copy_from_slice(sid_bytes);
            let event = m.get_u8(TAG_EVENT_TYPE)?;
            let pk_bytes = m.get_bytes(TAG_PUBKEY)?;
            if pk_bytes.len() != 32 {
                return Err(MimirError::Protocol("PARTICIPANT_EVENT: bad pubkey".into()));
            }
            let mut pk = [0u8; 32];
            pk.copy_from_slice(pk_bytes);
            let display_name = m.get_str(TAG_DISPLAY_NAME).unwrap_or_default();
            listener.on_participant_event(sid, event, pk, display_name);
        }
        CMD_ERROR => {
            let m = parse_tlvs(body)?;
            let code = m.get_u8(TAG_ERROR_CODE).unwrap_or(0);
            let msg = m.get_str(TAG_ERROR_MSG).unwrap_or_default();
            listener.on_error(code, msg);
        }
        _ => {
            debug!("call reader: ignoring cmd 0x{cmd:02X}");
        }
    }
    Ok(())
}

fn decode_participant_update(body: &[u8]) -> Result<([u8; SESSION_ID_LEN], Vec<CallParticipant>), MimirError> {
    // PARTICIPANT_UPDATE carries TAG_SESSION_ID followed by one or more
    // TAG_PARTICIPANT blobs (each itself a nested TLV payload). We walk the
    // bytes manually rather than relying on the tag-dedup map.
    let mut offset = 0;
    let mut session_id_opt: Option<[u8; SESSION_ID_LEN]> = None;
    let mut participants: Vec<CallParticipant> = Vec::new();

    while offset < body.len() {
        let tag = body[offset];
        offset += 1;
        let (len, consumed) = crate::tlv::read_varint(body, offset)?;
        offset += consumed;
        let end = offset + len as usize;
        if end > body.len() {
            return Err(MimirError::Protocol(format!("PARTICIPANT_UPDATE: tag 0x{tag:02X} overruns body")));
        }
        let value = &body[offset..end];
        offset = end;

        match tag {
            TAG_SESSION_ID => {
                if value.len() != SESSION_ID_LEN {
                    return Err(MimirError::Protocol("PARTICIPANT_UPDATE: bad session_id length".into()));
                }
                let mut sid = [0u8; SESSION_ID_LEN];
                sid.copy_from_slice(value);
                session_id_opt = Some(sid);
            }
            TAG_PARTICIPANT => {
                let inner = parse_tlvs(value)?;
                let pk_bytes = inner.get_bytes(TAG_PUBKEY)?;
                if pk_bytes.len() != 32 {
                    return Err(MimirError::Protocol("PARTICIPANT_UPDATE: bad pubkey".into()));
                }
                let mut pubkey = [0u8; 32];
                pubkey.copy_from_slice(pk_bytes);
                participants.push(CallParticipant {
                    pubkey,
                    display_name: inner.get_str(TAG_DISPLAY_NAME).unwrap_or_default(),
                    audio_config: inner.opt_bytes(TAG_AUDIO_CONFIG).unwrap_or_default(),
                    joined_at: inner.get_u64(TAG_JOINED_AT).map(|v| v as i64).unwrap_or(0),
                });
            }
            _ => {} // ignore unknown
        }
    }

    let session_id = session_id_opt
        .ok_or_else(|| MimirError::Protocol("PARTICIPANT_UPDATE: missing session_id".into()))?;
    Ok((session_id, participants))
}

// ── Datagram receive loop ───────────────────────────────────────────────────

fn spawn_datagram_loop(
    inner: Arc<CallInner>,
    mediator_pubkey: [u8; 32],
    session_id: [u8; SESSION_ID_LEN],
    session_key: [u8; SESSION_KEY_LEN],
    stop_tx: broadcast::Sender<()>,
) {
    let rt = inner.rt.clone();
    let listener = Arc::clone(&inner.listener);
    let node = Arc::clone(&inner.node);
    let my_pubkey = inner.my_pubkey;
    let mut stop_rx = stop_tx.subscribe();
    let expected_from = Addr::from(mediator_pubkey);

    rt.spawn(async move {
        let handle = node.handle();
        let mut dg = handle.listen_datagram(SERVER_PORT).await;
        info!("call datagram listener up on port {}", SERVER_PORT);

        loop {
            tokio::select! {
                biased;
                _ = stop_rx.recv() => break,
                res = dg.recv() => {
                    let (data, sender) = match res {
                        Ok(v) => v,
                        Err(e) => {
                            debug!("call datagram listener ended: {e}");
                            break;
                        }
                    };
                    // We only accept datagrams from our call-mediator. Arbitrary
                    // peers could bind port 70 too; reject so they can't inject
                    // forged CALL_PACKETs.
                    if sender != expected_from {
                        continue;
                    }
                    let pkt = match parse_call_packet(&data) {
                        Ok(p) => p,
                        Err(_) => continue,
                    };
                    if pkt.session_id != &session_id {
                        continue;
                    }
                    // Drop our own echoes — server shouldn't send them, but be defensive.
                    if pkt.from_pubkey == &my_pubkey {
                        continue;
                    }
                    let frame = match crypto::open(&session_key, pkt.from_pubkey, pkt.seq, pkt.encrypted_payload) {
                        Ok(f) => f,
                        Err(_) => {
                            // Wrong key, wrong sender, or forged packet. Drop.
                            continue;
                        }
                    };
                    listener.on_audio(session_id, *pkt.from_pubkey, pkt.seq, frame);
                }
            }
        }
        warn!("call datagram loop exited");
    });
}

// ── Helpers ─────────────────────────────────────────────────────────────────

fn derive_pubkey(sk: &SigningKey) -> [u8; 32] {
    sk.verifying_key().to_bytes()
}
