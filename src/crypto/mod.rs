pub mod ceremony;
pub mod payload;
pub mod signer;

/// Domain-separation tag prefix for payload signatures (spec §2).
pub const PAYLOAD_SIG_TAG: &[u8] = b"FRESH-PAYLOAD-V1:";

/// Domain-separation tag prefix for Lua script signatures (spec §2).
pub const SCRIPT_SIG_TAG: &[u8] = b"FRESH-SCRIPT-V1:";

/// HKDF salt used when deriving the per-device seed from ECDH output
/// during the V4 ceremony (spec §2).
pub const SEED_HKDF_SALT: &[u8] = b"magisk-seed-v4-salt";

/// HKDF info string for the seed derivation (spec §2).
pub const SEED_HKDF_INFO: &[u8] = b"magisk-seed-v4-info";

/// HKDF info suffix for per-device payload keys.
///
/// The full info string is `device_serial || "payload-key"`.
pub const PAYLOAD_KEY_INFO_SUFFIX: &[u8] = b"payload-key";
