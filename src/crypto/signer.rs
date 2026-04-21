use std::{fs, path::Path, sync::Arc};

use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};

/// Abstraction over the two server private keys.
///
/// The in-memory impl below is for development only. A production deployment
/// swaps this for an HSM-backed implementation (AWS KMS, YubiHSM, ...) that
/// keeps the private material off the server process. The trait is what the
/// request handlers depend on.
pub trait ServerSigner: Send + Sync {
    /// Sign `msg` with the server's Ed25519 signing key. Returns the 64-byte
    /// raw signature. Callers are responsible for prefixing the correct
    /// domain-separation tag before invoking this.
    fn ed25519_sign(&self, msg: &[u8]) -> [u8; 64];

    /// Compute the X25519 shared secret between the server's *static* private
    /// key and the given peer public. Most ceremony paths use an ephemeral
    /// server key and don't call this, but it's here for future endpoints
    /// that need static-key ECDH.
    fn x25519_dh_static(&self, peer_public: &[u8; 32]) -> [u8; 32];

    /// Server's Ed25519 public key (verify key) — safe to expose.
    fn ed25519_verify_key(&self) -> [u8; 32];

    /// Server's static X25519 public key — safe to expose.
    fn x25519_public(&self) -> [u8; 32];
}

/// Dev-only in-memory signer. Keys are persisted to a JSON file so they
/// survive restarts; the file itself is a secret.
pub struct InMemorySigner {
    x25519_private: X25519Secret,
    x25519_public: [u8; 32],
    ed25519_signing: SigningKey,
    ed25519_verify: [u8; 32],
}

#[derive(Serialize, Deserialize)]
struct PersistedKeys {
    x25519_private_b64: String,
    ed25519_seed_b64: String,
}

impl InMemorySigner {
    /// Load keys from `path` or generate + persist a new set.
    pub fn load_or_generate(path: &Path) -> Result<Arc<dyn ServerSigner>> {
        if path.exists() {
            Self::load(path)
        } else {
            Self::generate_and_persist(path)
        }
    }

    fn load(path: &Path) -> Result<Arc<dyn ServerSigner>> {
        let bytes = fs::read(path)
            .with_context(|| format!("read server keys from {}", path.display()))?;
        let persisted: PersistedKeys = serde_json::from_slice(&bytes)
            .context("parse server keys JSON")?;

        let x_bytes: [u8; 32] = B64
            .decode(&persisted.x25519_private_b64)
            .context("decode x25519 private")?
            .try_into()
            .map_err(|_| anyhow::anyhow!("x25519 private must be 32 bytes"))?;
        let e_bytes: [u8; 32] = B64
            .decode(&persisted.ed25519_seed_b64)
            .context("decode ed25519 seed")?
            .try_into()
            .map_err(|_| anyhow::anyhow!("ed25519 seed must be 32 bytes"))?;

        let x25519_private = X25519Secret::from(x_bytes);
        let x25519_public = X25519Public::from(&x25519_private).to_bytes();
        let ed25519_signing = SigningKey::from_bytes(&e_bytes);
        let ed25519_verify = ed25519_signing.verifying_key().to_bytes();

        tracing::info!("loaded server keys from {}", path.display());

        Ok(Arc::new(Self {
            x25519_private,
            x25519_public,
            ed25519_signing,
            ed25519_verify,
        }))
    }

    fn generate_and_persist(path: &Path) -> Result<Arc<dyn ServerSigner>> {
        let x25519_private = X25519Secret::random_from_rng(OsRng);
        let x25519_public = X25519Public::from(&x25519_private).to_bytes();
        let ed25519_signing = SigningKey::generate(&mut OsRng);
        let ed25519_verify = ed25519_signing.verifying_key().to_bytes();

        let persisted = PersistedKeys {
            x25519_private_b64: B64.encode(x25519_private.to_bytes()),
            ed25519_seed_b64: B64.encode(ed25519_signing.to_bytes()),
        };

        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).ok();
        }
        fs::write(path, serde_json::to_vec_pretty(&persisted)?)
            .with_context(|| format!("write server keys to {}", path.display()))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        }

        tracing::warn!(
            path = %path.display(),
            "generated fresh dev server keys — DO NOT USE IN PRODUCTION"
        );

        Ok(Arc::new(Self {
            x25519_private,
            x25519_public,
            ed25519_signing,
            ed25519_verify,
        }))
    }
}

impl ServerSigner for InMemorySigner {
    fn ed25519_sign(&self, msg: &[u8]) -> [u8; 64] {
        self.ed25519_signing.sign(msg).to_bytes()
    }

    fn x25519_dh_static(&self, peer_public: &[u8; 32]) -> [u8; 32] {
        self.x25519_private
            .diffie_hellman(&X25519Public::from(*peer_public))
            .to_bytes()
    }

    fn ed25519_verify_key(&self) -> [u8; 32] {
        self.ed25519_verify
    }

    fn x25519_public(&self) -> [u8; 32] {
        self.x25519_public
    }
}

#[cfg(test)]
pub fn test_signer() -> Arc<dyn ServerSigner> {
    let x25519_private = X25519Secret::random_from_rng(OsRng);
    let x25519_public = X25519Public::from(&x25519_private).to_bytes();
    let ed25519_signing = SigningKey::generate(&mut OsRng);
    let ed25519_verify = ed25519_signing.verifying_key().to_bytes();
    Arc::new(InMemorySigner {
        x25519_private,
        x25519_public,
        ed25519_signing,
        ed25519_verify,
    })
}

/// Helper for unit tests that want to verify a signature the server produced.
#[allow(dead_code)]
pub fn verify_ed25519(pubkey: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let vk = match VerifyingKey::from_bytes(pubkey) {
        Ok(k) => k,
        Err(_) => return false,
    };
    let sig = match ed25519_dalek::Signature::from_slice(sig) {
        Ok(s) => s,
        Err(_) => return false,
    };
    vk.verify_strict(msg, &sig).is_ok()
}
