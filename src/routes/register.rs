use axum::{extract::State, Json};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    crypto::ceremony::{run_ceremony, verify_registration_hmac},
    db::devices::{self, RegistrationOutcome},
    error::{ApiError, ApiResult},
    state::AppState,
};

#[derive(Deserialize)]
pub struct RegisterRequest {
    /// Device token (base64 32 bytes) — identifies the device.
    pub device_token: String,
    /// Client ephemeral X25519 public key (base64 32 bytes).
    pub eph_public: String,
    /// HMAC-SHA256(device_token, eph_public) (base64).
    pub hmac: String,
    /// Device serial from /proc/cmdline (androidboot.serialno).
    pub device_serial: String,
}

#[derive(Serialize)]
pub struct RegisterResponse {
    pub server_eph_public: String,
    pub seed_hash: String,
    pub device_id: String,
    /// Placeholder payload — will be replaced by /api/payload once modules
    /// pipeline lands. Kept here so the prototype keeps working end-to-end.
    pub payload: String,
    pub payload_signature: String,
}

pub async fn post_register(
    State(state): State<AppState>,
    Json(req): Json<RegisterRequest>,
) -> ApiResult<Json<RegisterResponse>> {
    let device_token = decode_fixed::<32>(&req.device_token, "device_token")?;
    let eph_public = decode_fixed::<32>(&req.eph_public, "eph_public")?;
    let mac = B64
        .decode(&req.hmac)
        .map_err(|_| ApiError::BadRequest("bad base64 in hmac".into()))?;

    if req.device_serial.is_empty() || req.device_serial.len() > 128 {
        return Err(ApiError::BadRequest("device_serial length invalid".into()));
    }

    // Verify the device actually holds the device_token before doing any
    // crypto work. Unknown token -> opaque 401.
    let device = devices::get_by_token(&state.db, &device_token)
        .await?
        .ok_or(ApiError::Unauthorized)?;

    if device.approval_state == "blocked" {
        return Err(ApiError::Forbidden);
    }

    verify_registration_hmac(&device_token, &eph_public, &mac)
        .map_err(|_| ApiError::Unauthorized)?;

    // ECDH + HKDF. `seed` is wrapped in Zeroizing so it clears on drop.
    let ceremony = run_ceremony(&eph_public);
    let seed = Zeroizing::new(ceremony.seed);

    // Persist + counter bump. Serial is pinned on first success.
    let outcome = devices::complete_registration(
        &state.db,
        &device_token,
        &req.device_serial,
        &seed,
        state.config.registration_threshold,
    )
    .await?;

    let (device_id, count) = match outcome {
        RegistrationOutcome::Ok { device_id, count } => (device_id, count),
        RegistrationOutcome::Unknown => return Err(ApiError::Unauthorized),
        RegistrationOutcome::Blocked => return Err(ApiError::Forbidden),
        RegistrationOutcome::SerialMismatch => return Err(ApiError::Unauthorized),
        RegistrationOutcome::RateLimited { .. } => return Err(ApiError::TooManyRegistrations),
    };

    tracing::info!(
        device_id = %device_id,
        registration_count = count,
        "registration ok"
    );

    // Temporary registration payload. Once /api/payload is live, devices
    // should fetch the real encrypted TAR from there; this payload is a
    // metadata blob the bootstrap can use immediately.
    let payload_json = serde_json::json!({
        "device_id": device_id,
        "seed_hash": B64.encode(ceremony.seed_hash),
        "version": env!("CARGO_PKG_VERSION"),
        "timestamp": crate::db::now_unix(),
    });
    let payload_bytes = serde_json::to_vec(&payload_json)
        .map_err(|e| ApiError::Other(e.into()))?;

    // Domain-tagged signature: "FRESH-PAYLOAD-V1:" || serial || payload.
    // Matches the tag used by /api/payload so the device can verify with one
    // code path. The full signed format there includes `nonce`; here there
    // is no nonce, so we use an empty field (12 zero bytes) to keep the
    // layout stable. Devices treat this payload as a registration receipt,
    // not an encrypted bundle.
    let mut signed = Vec::with_capacity(
        crate::crypto::PAYLOAD_SIG_TAG.len()
            + req.device_serial.len()
            + 12
            + payload_bytes.len(),
    );
    signed.extend_from_slice(crate::crypto::PAYLOAD_SIG_TAG);
    signed.extend_from_slice(req.device_serial.as_bytes());
    signed.extend_from_slice(&[0u8; 12]);
    signed.extend_from_slice(&payload_bytes);
    let sig = state.signer.ed25519_sign(&signed);

    Ok(Json(RegisterResponse {
        server_eph_public: B64.encode(ceremony.server_eph_public),
        seed_hash: B64.encode(ceremony.seed_hash),
        device_id,
        payload: B64.encode(&payload_bytes),
        payload_signature: B64.encode(sig),
    }))
}

fn decode_fixed<const N: usize>(b64: &str, field: &'static str) -> ApiResult<[u8; N]> {
    let bytes = B64
        .decode(b64)
        .map_err(|_| ApiError::BadRequest(format!("bad base64 in {field}")))?;
    bytes
        .try_into()
        .map_err(|_| ApiError::BadRequest(format!("{field} must be {N} bytes")))
}
