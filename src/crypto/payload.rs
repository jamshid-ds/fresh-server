use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use anyhow::{anyhow, Result};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use zeroize::Zeroizing;

use super::PAYLOAD_KEY_INFO_SUFFIX;

/// Derive the per-device AES-256-GCM payload key:
///   key = HKDF-SHA256(salt=None, ikm=seed, info=device_serial || "payload-key")
///
/// Wrapped in `Zeroizing` so the key bytes are wiped when dropped.
pub fn derive_payload_key(seed: &[u8; 32], device_serial: &str) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(None, seed);
    let mut info = Vec::with_capacity(device_serial.len() + PAYLOAD_KEY_INFO_SUFFIX.len());
    info.extend_from_slice(device_serial.as_bytes());
    info.extend_from_slice(PAYLOAD_KEY_INFO_SUFFIX);

    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(&info, key.as_mut())
        .expect("HKDF expand with 32-byte output cannot fail");
    key
}

/// Encrypt `plaintext` with AES-256-GCM using a freshly generated 12-byte
/// nonce. Returns (nonce, ciphertext_with_tag).
pub fn encrypt(key: &[u8; 32], plaintext: &[u8]) -> Result<([u8; 12], Vec<u8>)> {
    let cipher = Aes256Gcm::new(key.into());
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad: &[] })
        .map_err(|_| anyhow!("AES-GCM encrypt failed"))?;
    Ok((nonce, ct))
}

/// Decrypt a payload. Used by tests only on the server side (the device
/// decrypts in production).
#[allow(dead_code)]
pub fn decrypt(key: &[u8; 32], nonce: &[u8; 12], ciphertext: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new(key.into());
    cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ciphertext, aad: &[] })
        .map_err(|_| anyhow!("AES-GCM decrypt failed (tag mismatch or key wrong)"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_roundtrip() {
        let seed = [0x42u8; 32];
        let serial = "edf9aa8e";
        let key = derive_payload_key(&seed, serial);
        let plaintext = b"hello fresh payload";

        let (nonce, ct) = encrypt(&key, plaintext).unwrap();
        let pt = decrypt(&key, &nonce, &ct).unwrap();
        assert_eq!(pt, plaintext);
    }

    #[test]
    fn payload_key_is_serial_bound() {
        let seed = [0x42u8; 32];
        let a = derive_payload_key(&seed, "serial-a");
        let b = derive_payload_key(&seed, "serial-b");
        assert_ne!(a.as_ref(), b.as_ref());
    }

    #[test]
    fn wrong_key_fails_decrypt() {
        let key = [1u8; 32];
        let wrong = [2u8; 32];
        let (nonce, ct) = encrypt(&key, b"secret").unwrap();
        assert!(decrypt(&wrong, &nonce, &ct).is_err());
    }
}
