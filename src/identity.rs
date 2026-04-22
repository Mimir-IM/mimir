//! Ed25519 key generation for account identity.
//!
//! Replaces BouncyCastle key generation in Kotlin (Sign.kt / SqlStorage.generateNewAccount).

use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;

/// An Ed25519 key pair (32-byte seed + 32-byte public key).
pub struct KeyPair {
    /// 32-byte Ed25519 signing key seed (private key).
    pub private_key: Vec<u8>,
    /// 32-byte Ed25519 public key.
    pub public_key: Vec<u8>,
}

/// Generate a new random Ed25519 key pair.
pub fn generate_keypair() -> KeyPair {
    let signing_key = SigningKey::generate(&mut OsRng);
    KeyPair {
        private_key: signing_key.to_bytes().to_vec(),
        public_key: signing_key.verifying_key().to_bytes().to_vec(),
    }
}

/// Derive an Ed25519 key pair from a 32-byte seed.
///
/// Deterministic: same seed always produces the same key pair.
/// Use this to restore a key pair from a stored seed.
pub fn keypair_from_seed(seed: Vec<u8>) -> Result<KeyPair, crate::MimirError> {
    if seed.len() != 32 {
        return Err(crate::MimirError::Crypto(format!(
            "seed must be 32 bytes, got {}", seed.len()
        )));
    }
    let bytes: [u8; 32] = seed.try_into().unwrap();
    let signing_key = SigningKey::from_bytes(&bytes);
    Ok(KeyPair {
        private_key: signing_key.to_bytes().to_vec(),
        public_key: signing_key.verifying_key().to_bytes().to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_produces_valid_lengths() {
        let kp = generate_keypair();
        assert_eq!(kp.private_key.len(), 32);
        assert_eq!(kp.public_key.len(), 32);
    }

    #[test]
    fn generate_produces_different_keys() {
        let kp1 = generate_keypair();
        let kp2 = generate_keypair();
        assert_ne!(kp1.private_key, kp2.private_key);
    }

    #[test]
    fn from_seed_is_deterministic() {
        let seed = vec![42u8; 32];
        let kp1 = keypair_from_seed(seed.clone()).unwrap();
        let kp2 = keypair_from_seed(seed).unwrap();
        assert_eq!(kp1.private_key, kp2.private_key);
        assert_eq!(kp1.public_key, kp2.public_key);
    }

    #[test]
    fn from_seed_wrong_length_fails() {
        assert!(keypair_from_seed(vec![0u8; 16]).is_err());
    }
}
