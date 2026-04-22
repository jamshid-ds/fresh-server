//! DEV-ONLY ENDPOINTS — never mount in production.
//!
//! These do what the on-device client normally does (ECDH, HMAC, AES-GCM
//! decrypt) server-side so a human with just curl can exercise the full
//! flow over a LAN. Gated behind `ENABLE_DEV_ENDPOINTS=1`.

use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};
use axum::{
    extract::{Query, State},
    Json,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use hkdf::Hkdf;
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::{
    crypto::{ceremony, payload as payload_crypto, SEED_HKDF_INFO, SEED_HKDF_SALT},
    db::{artifacts, devices},
    error::{ApiError, ApiResult},
    state::AppState,
};

// ── /dev/ceremony ─────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct CeremonyReq {
    pub device_id: String,
    /// Optional serial. If absent, reused from DB (if present) or defaults
    /// to `"sim-<device_id>"`.
    pub serial: Option<String>,
}

#[derive(Serialize)]
pub struct CeremonyResp {
    pub device_id: String,
    pub serial: String,
    pub seed_hex: String,
    pub seed_hash_b64: String,
    pub registration_count: i64,
}

/// POST /dev/ceremony  { device_id, serial? }
///
/// Runs ECDH + HKDF **entirely inside the server** (both halves of the
/// handshake) and stores the resulting seed on the device row. Useful for
/// curl-only testing where the caller doesn't have a crypto-capable client.
pub async fn post_ceremony(
    State(state): State<AppState>,
    Json(req): Json<CeremonyReq>,
) -> ApiResult<Json<CeremonyResp>> {
    if !state.config.enable_dev_endpoints {
        return Err(ApiError::NotFound);
    }

    let token = devices::token_for_device_id(&state.db, &req.device_id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let existing = devices::get_by_token(&state.db, &token)
        .await?
        .ok_or(ApiError::NotFound)?;

    // Idempotent: if the device already has a seed and (when supplied) the
    // serial matches, return the existing values instead of re-running the
    // ceremony. Re-running would invalidate every payload encrypted with
    // the old seed — likely not what the caller wants.
    if let (Some(seed_bytes), Some(existing_serial)) =
        (existing.seed.as_ref(), existing.device_serial.as_ref())
    {
        if seed_bytes.len() == 32
            && req.serial.as_deref().map_or(true, |s| s == existing_serial)
        {
            let mut seed_arr = [0u8; 32];
            seed_arr.copy_from_slice(seed_bytes);
            let seed_hash: [u8; 32] = Sha256::digest(seed_arr).into();
            return Ok(Json(CeremonyResp {
                device_id: req.device_id,
                serial: existing_serial.clone(),
                seed_hex: hex::encode(seed_arr),
                seed_hash_b64: B64.encode(seed_hash),
                registration_count: existing.registration_count,
            }));
        }
    }

    // No seed yet (or serial conflict) — run a fresh ceremony.
    let client_secret = StaticSecret::random_from_rng(OsRng);
    let client_public = PublicKey::from(&client_secret).to_bytes();
    let c = ceremony::run_ceremony(&client_public);

    // Device-side re-derivation (same as real device):
    let shared = client_secret.diffie_hellman(&PublicKey::from(c.server_eph_public));
    let mut seed = [0u8; 32];
    Hkdf::<Sha256>::new(Some(SEED_HKDF_SALT), shared.as_bytes())
        .expand(SEED_HKDF_INFO, &mut seed)
        .unwrap();
    debug_assert_eq!(seed, c.seed);

    let serial = req
        .serial
        .or(existing.device_serial.clone())
        .unwrap_or_else(|| format!("sim-{}", &req.device_id));

    let outcome = devices::complete_registration(
        &state.db,
        &token,
        &serial,
        &seed,
        u32::MAX, // bypass rate limit in dev mode
    )
    .await?;

    let count = match outcome {
        devices::RegistrationOutcome::Ok { count, .. } => count,
        _ => return Err(ApiError::Unauthorized),
    };

    Ok(Json(CeremonyResp {
        device_id: req.device_id,
        serial,
        seed_hex: hex::encode(seed),
        seed_hash_b64: B64.encode(c.seed_hash),
        registration_count: count,
    }))
}

// ── /dev/fetch ────────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct FetchQuery {
    pub serial: String,
}

#[derive(Serialize)]
pub struct FetchResp {
    pub fresh: Option<FreshPart>,
    pub payload: Option<PayloadPart>,
    pub script: Option<ScriptPart>,
}

#[derive(Serialize)]
pub struct FreshPart {
    pub version: String,
    pub bytes_len: usize,
    pub sha256_hex: String,
    pub signature_valid: bool,
}

#[derive(Serialize)]
pub struct PayloadPart {
    pub version: i64,
    pub nonce_b64: String,
    pub ciphertext_len: usize,
    pub signature_valid: bool,
    /// Decrypted bytes, UTF-8 if possible otherwise base64.
    pub plaintext: String,
    pub plaintext_is_base64: bool,
}

#[derive(Serialize)]
pub struct ScriptPart {
    pub version: i64,
    pub signature_valid: bool,
    pub script: String,
}

/// GET /dev/fetch?serial=X
///
/// Returns everything a device would get, with signatures pre-verified and
/// the payload pre-decrypted. Human-readable.
pub async fn get_fetch(
    State(state): State<AppState>,
    Query(q): Query<FetchQuery>,
) -> ApiResult<Json<FetchResp>> {
    if !state.config.enable_dev_endpoints {
        return Err(ApiError::NotFound);
    }

    let device = devices::get_by_serial(&state.db, &q.serial)
        .await?
        .ok_or(ApiError::NotFound)?;
    let seed_raw = device
        .seed
        .as_deref()
        .ok_or_else(|| ApiError::BadRequest("device has no seed yet — run /dev/ceremony".into()))?;
    let mut seed_arr_inner = [0u8; 32];
    if seed_raw.len() != 32 {
        return Err(ApiError::BadRequest("seed length wrong in DB".into()));
    }
    seed_arr_inner.copy_from_slice(seed_raw);
    // Wipe seed bytes from RAM when this scope exits.
    let seed_arr = Zeroizing::new(seed_arr_inner);

    // Fresh.
    let fresh = match artifacts::active_fresh_binary(&state.db).await? {
        Some(b) => {
            let sha256 = Sha256::digest(&b.bytes);
            let mut msg = Vec::new();
            msg.extend_from_slice(q.serial.as_bytes());
            msg.extend_from_slice(&sha256);
            let sig = state.signer.ed25519_sign(&msg);
            let vk = state.signer.ed25519_verify_key();
            let valid = crate::crypto::signer::verify_ed25519(&vk, &msg, &sig);
            Some(FreshPart {
                version: b.version,
                bytes_len: b.bytes.len(),
                sha256_hex: hex::encode(sha256),
                signature_valid: valid,
            })
        }
        None => None,
    };

    // Payload — decrypt.
    let payload = match artifacts::latest_payload(&state.db, &device.device_token).await? {
        Some(p) => {
            let nonce: [u8; 12] = p
                .nonce
                .as_slice()
                .try_into()
                .map_err(|_| ApiError::BadRequest("stored nonce length wrong".into()))?;
            // Verify signature.
            let mut msg = Vec::new();
            msg.extend_from_slice(crate::crypto::PAYLOAD_SIG_TAG);
            msg.extend_from_slice(q.serial.as_bytes());
            msg.extend_from_slice(&nonce);
            msg.extend_from_slice(&p.ciphertext);
            let sig_bytes: [u8; 64] = p
                .signature
                .as_slice()
                .try_into()
                .map_err(|_| ApiError::BadRequest("stored sig length wrong".into()))?;
            let vk = state.signer.ed25519_verify_key();
            let sig_valid = crate::crypto::signer::verify_ed25519(&vk, &msg, &sig_bytes);

            // Derive key + decrypt.
            let key = payload_crypto::derive_payload_key(&seed_arr, &q.serial);
            let cipher = Aes256Gcm::new(key.as_ref().into());
            let pt = cipher
                .decrypt(Nonce::from_slice(&nonce), p.ciphertext.as_slice())
                .map_err(|_| ApiError::BadRequest("decrypt failed".into()))?;

            let (plaintext, is_b64) = match std::str::from_utf8(&pt) {
                Ok(s) => (s.to_string(), false),
                Err(_) => (B64.encode(&pt), true),
            };
            Some(PayloadPart {
                version: p.version,
                nonce_b64: B64.encode(nonce),
                ciphertext_len: p.ciphertext.len(),
                signature_valid: sig_valid,
                plaintext,
                plaintext_is_base64: is_b64,
            })
        }
        None => None,
    };

    // Script.
    let script = match artifacts::latest_script(&state.db, &device.device_token).await? {
        Some(s) => {
            let mut msg = Vec::new();
            msg.extend_from_slice(crate::crypto::SCRIPT_SIG_TAG);
            msg.extend_from_slice(q.serial.as_bytes());
            msg.extend_from_slice(&s.script);
            let sig_bytes: [u8; 64] = s
                .signature
                .as_slice()
                .try_into()
                .map_err(|_| ApiError::BadRequest("stored sig length wrong".into()))?;
            let vk = state.signer.ed25519_verify_key();
            let sig_valid = crate::crypto::signer::verify_ed25519(&vk, &msg, &sig_bytes);
            let text = std::str::from_utf8(&s.script)
                .map(|x| x.to_string())
                .unwrap_or_else(|_| B64.encode(&s.script));
            Some(ScriptPart {
                version: s.version,
                signature_valid: sig_valid,
                script: text,
            })
        }
        None => None,
    };

    Ok(Json(FetchResp { fresh, payload, script }))
}

// ── /dev/report ───────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct ReportQuery {
    pub serial: String,
}

#[derive(Serialize)]
pub struct ReportResp {
    pub stored: bool,
    pub mac_b64: String,
}

/// POST /dev/report?serial=X   body: arbitrary bytes
///
/// Server computes HMAC(seed, body) itself and records the telemetry as if
/// it came through /api/report. Saves the caller from computing HMACs.
pub async fn post_report(
    State(state): State<AppState>,
    Query(q): Query<ReportQuery>,
    body: axum::body::Bytes,
) -> ApiResult<Json<ReportResp>> {
    if !state.config.enable_dev_endpoints {
        return Err(ApiError::NotFound);
    }

    let device = devices::get_by_serial(&state.db, &q.serial)
        .await?
        .ok_or(ApiError::NotFound)?;
    let seed_raw = device
        .seed
        .as_deref()
        .ok_or_else(|| ApiError::BadRequest("device has no seed — run /dev/ceremony".into()))?;
    let seed = Zeroizing::new(seed_raw.to_vec());

    let tag = ceremony::hmac_sign(&seed, &body);
    artifacts::record_telemetry(&state.db, &device.device_token, &body).await?;

    Ok(Json(ReportResp {
        stored: true,
        mac_b64: B64.encode(tag),
    }))
}

// ── /dev/device ───────────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct DeviceQuery {
    pub device_id: Option<String>,
    pub serial: Option<String>,
}

#[derive(Serialize)]
pub struct DeviceResp {
    pub device_id: String,
    pub device_token_hex: String,
    pub device_serial: Option<String>,
    pub seed_hex: Option<String>,
    pub registration_count: i64,
    pub approval_state: String,
}

/// GET /dev/device?device_id=X  or  ?serial=X
/// Inspect a device row (including its seed). Useful for colleagues who
/// want to check state without sqlite3 access.
pub async fn get_device(
    State(state): State<AppState>,
    Query(q): Query<DeviceQuery>,
) -> ApiResult<Json<DeviceResp>> {
    if !state.config.enable_dev_endpoints {
        return Err(ApiError::NotFound);
    }

    let device = match (q.device_id.as_deref(), q.serial.as_deref()) {
        (Some(id), _) => {
            let token = devices::token_for_device_id(&state.db, id)
                .await?
                .ok_or(ApiError::NotFound)?;
            devices::get_by_token(&state.db, &token).await?
        }
        (None, Some(s)) => devices::get_by_serial(&state.db, s).await?,
        _ => return Err(ApiError::BadRequest("need device_id or serial".into())),
    };
    let device = device.ok_or(ApiError::NotFound)?;

    Ok(Json(DeviceResp {
        device_id: device.device_id,
        device_token_hex: hex::encode(&device.device_token),
        device_serial: device.device_serial,
        seed_hex: device.seed.as_ref().map(hex::encode),
        registration_count: device.registration_count,
        approval_state: device.approval_state,
    }))
}
