use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand_core::OsRng;
use sha2::{Digest, Sha256};
use x25519_dalek::{EphemeralSecret, PublicKey};
use zeroize::Zeroize;

use super::{SEED_HKDF_INFO, SEED_HKDF_SALT};

type HmacSha256 = Hmac<Sha256>;

/// Output of the server-side ECDH ceremony step.
///
/// `shared_secret` is zeroized on drop so the raw DH output can't linger.
pub struct Ceremony {
    pub server_eph_public: [u8; 32],
    pub seed: [u8; 32],
    pub seed_hash: [u8; 32],
}

/// Run the server side of the V4 ceremony:
///
/// 1. Generate a server-ephemeral X25519 keypair.
/// 2. DH with the client's ephemeral public.
/// 3. HKDF-SHA256 the shared secret into a 32-byte seed using v4 salt/info.
/// 4. SHA-256 the seed so the client can verify it derived the same bytes.
///
/// The ephemeral private key is consumed by `diffie_hellman` and never leaves
/// this function; the DH output is zeroized before we return.
pub fn run_ceremony(client_eph_public: &[u8; 32]) -> Ceremony {
    let server_eph = EphemeralSecret::random_from_rng(OsRng);
    let server_eph_public: [u8; 32] = PublicKey::from(&server_eph).to_bytes();

    let client_pub = PublicKey::from(*client_eph_public);
    let shared = server_eph.diffie_hellman(&client_pub);

    let mut seed = [0u8; 32];
    Hkdf::<Sha256>::new(Some(SEED_HKDF_SALT), shared.as_bytes())
        .expand(SEED_HKDF_INFO, &mut seed)
        .expect("HKDF expand with 32 bytes output cannot fail");

    let mut shared_bytes = *shared.as_bytes();
    shared_bytes.zeroize();
    drop(shared);

    let seed_hash: [u8; 32] = Sha256::digest(seed).into();

    Ceremony {
        server_eph_public,
        seed,
        seed_hash,
    }
}

/// Constant-time verify that `mac == HMAC-SHA256(device_token, eph_public)`.
///
/// Returns Ok(()) on match. Constant-time is delegated to `verify_slice`.
pub fn verify_registration_hmac(
    device_token: &[u8],
    eph_public: &[u8; 32],
    mac: &[u8],
) -> Result<(), HmacError> {
    let mut hmac =
        HmacSha256::new_from_slice(device_token).map_err(|_| HmacError::InvalidKey)?;
    hmac.update(eph_public);
    hmac.verify_slice(mac).map_err(|_| HmacError::Mismatch)
}

/// HMAC-SHA256 a message under `key`, returning the 32-byte tag.
/// Used to MAC request bodies in /api/report.
pub fn hmac_sign(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut hmac = HmacSha256::new_from_slice(key).expect("HMAC key of any length is valid");
    hmac.update(msg);
    hmac.finalize().into_bytes().into()
}

/// Constant-time verify HMAC-SHA256(key, msg) == tag.
pub fn hmac_verify(key: &[u8], msg: &[u8], tag: &[u8]) -> bool {
    let mut hmac = match HmacSha256::new_from_slice(key) {
        Ok(h) => h,
        Err(_) => return false,
    };
    hmac.update(msg);
    hmac.verify_slice(tag).is_ok()
}

#[derive(Debug, thiserror::Error)]
pub enum HmacError {
    #[error("hmac key invalid")]
    InvalidKey,
    #[error("hmac mismatch")]
    Mismatch,
}

#[cfg(test)]
mod tests {
    use super::*;
    use x25519_dalek::StaticSecret;

    #[test]
    fn ceremony_both_sides_derive_identical_seed() {
        // Pretend client: generate a static secret so we can reproduce its side.
        let client_secret = StaticSecret::random_from_rng(OsRng);
        let client_public: [u8; 32] = PublicKey::from(&client_secret).to_bytes();

        let server = run_ceremony(&client_public);

        // Client reconstructs shared secret and derives seed the same way.
        let client_shared = client_secret.diffie_hellman(&PublicKey::from(server.server_eph_public));
        let mut client_seed = [0u8; 32];
        Hkdf::<Sha256>::new(Some(SEED_HKDF_SALT), client_shared.as_bytes())
            .expand(SEED_HKDF_INFO, &mut client_seed)
            .unwrap();

        assert_eq!(server.seed, client_seed);
        let client_hash: [u8; 32] = Sha256::digest(client_seed).into();
        assert_eq!(server.seed_hash, client_hash);
    }

    #[test]
    fn registration_hmac_roundtrip() {
        let token = [7u8; 32];
        let eph = [9u8; 32];
        let mac = hmac_sign(&token, &eph);
        verify_registration_hmac(&token, &eph, &mac).unwrap();

        // Flip a byte -> fail.
        let mut bad = mac;
        bad[0] ^= 1;
        assert!(verify_registration_hmac(&token, &eph, &bad).is_err());
    }
}
