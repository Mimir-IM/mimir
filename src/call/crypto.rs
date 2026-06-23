//! AEAD wrap/unwrap for group-call audio packets.
//!
//! ChaCha20-Poly1305 with a 12-byte nonce derived as
//! `nonce[0..8] = sender_pubkey[0..8]`, `nonce[8..12] = seq.to_be_bytes()`.
//!
//! Why this nonce shape:
//! - ChaCha20-Poly1305 needs a 96-bit nonce that's unique per (key, nonce) pair.
//! - The session key is shared across all participants, so nonces must be
//!   unique across all senders, not just per-sender.
//! - Using the sender's pubkey prefix guarantees inter-sender uniqueness with
//!   overwhelming probability (first 8 bytes of Ed25519 pubkeys collide only
//!   at ~2^-64 for a random pair).
//! - Appending a monotonically-increasing per-sender seq guarantees
//!   intra-sender uniqueness.
//! - This is simpler than a real 96-bit hash and strictly avoids nonce reuse
//!   so long as senders don't roll seq.

use chacha20poly1305::aead::Aead;
use chacha20poly1305::{ChaCha20Poly1305, Key, KeyInit, Nonce};

use crate::MimirError;

/// Build the 12-byte AEAD nonce for a `(sender, seq)` pair.
pub fn nonce_for(sender_pubkey: &[u8; 32], seq: u32) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..8].copy_from_slice(&sender_pubkey[..8]);
    nonce[8..].copy_from_slice(&seq.to_be_bytes());
    nonce
}

/// Encrypt one AAC frame with the session key.
pub fn seal(session_key: &[u8; 32], sender_pubkey: &[u8; 32], seq: u32, frame: &[u8]) -> Result<Vec<u8>, MimirError> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(session_key));
    let nonce = nonce_for(sender_pubkey, seq);
    cipher
        .encrypt(Nonce::from_slice(&nonce), frame)
        .map_err(|e| MimirError::Crypto(format!("call seal: {e}")))
}

/// Decrypt one CALL_PACKET payload with the session key.
pub fn open(session_key: &[u8; 32], sender_pubkey: &[u8; 32], seq: u32, ciphertext: &[u8]) -> Result<Vec<u8>, MimirError> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(session_key));
    let nonce = nonce_for(sender_pubkey, seq);
    cipher
        .decrypt(Nonce::from_slice(&nonce), ciphertext)
        .map_err(|e| MimirError::Crypto(format!("call open: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip() {
        let key = [7u8; 32];
        let pk = [9u8; 32];
        let frame = b"AAC frame bytes";
        let ct = seal(&key, &pk, 42, frame).unwrap();
        assert_ne!(ct, frame); // actually encrypted
        let pt = open(&key, &pk, 42, &ct).unwrap();
        assert_eq!(pt, frame);
    }

    #[test]
    fn open_wrong_seq_fails() {
        let key = [7u8; 32];
        let pk = [9u8; 32];
        let ct = seal(&key, &pk, 42, b"x").unwrap();
        assert!(open(&key, &pk, 43, &ct).is_err());
    }

    #[test]
    fn open_wrong_pubkey_fails() {
        let key = [7u8; 32];
        let pk1 = [9u8; 32];
        let mut pk2 = [9u8; 32]; pk2[0] = 1;
        let ct = seal(&key, &pk1, 42, b"x").unwrap();
        assert!(open(&key, &pk2, 42, &ct).is_err());
    }

    #[test]
    fn nonce_differs_per_sender_and_seq() {
        let a = nonce_for(&[1u8; 32], 0);
        let b = nonce_for(&[2u8; 32], 0);
        let c = nonce_for(&[1u8; 32], 1);
        assert_ne!(a, b);
        assert_ne!(a, c);
    }
}
