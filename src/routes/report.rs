use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use zeroize::Zeroizing;

use crate::{
    crypto::ceremony::hmac_verify,
    db::{artifacts, devices},
    error::{ApiError, ApiResult},
    state::AppState,
};

/// POST /api/report
///
/// Headers:
///   X-Fresh-Device: <device_serial>
///   X-Fresh-MAC:    <base64 HMAC-SHA256(seed, raw_body)>
///
/// Body: arbitrary bytes (typically JSON produced by the Lua script).
/// Server authenticates the body with the device's stored seed and writes
/// it to the `telemetry` table. Returns 204 on success.
///
/// The body is MACed **exactly as received** (spec §6, canonical option 1):
/// no re-serialization, no header inclusion. This keeps the client and
/// server in lockstep without a canonicalization library.
pub async fn post_report(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<axum::response::Response> {
    let serial = headers
        .get("x-fresh-device")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::BadRequest("missing X-Fresh-Device".into()))?;

    let mac_b64 = headers
        .get("x-fresh-mac")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::BadRequest("missing X-Fresh-MAC".into()))?;
    let mac = B64
        .decode(mac_b64)
        .map_err(|_| ApiError::BadRequest("bad base64 in X-Fresh-MAC".into()))?;

    let device = devices::get_by_serial(&state.db, serial)
        .await?
        .ok_or(ApiError::Unauthorized)?;

    if device.approval_state == "blocked" {
        return Err(ApiError::Forbidden);
    }

    // Seed must be present (device completed registration). Wrap in
    // Zeroizing per spec §10.2 — seed is wiped from RAM after MAC check.
    let seed_raw = device.seed.as_deref().ok_or(ApiError::Unauthorized)?;
    let seed = Zeroizing::new(seed_raw.to_vec());

    // Constant-time HMAC verify. Opaque rejection on mismatch.
    if !hmac_verify(&seed, &body, &mac) {
        return Err(ApiError::Unauthorized);
    }

    artifacts::record_telemetry(&state.db, &device.device_token, &body).await?;

    Ok((StatusCode::NO_CONTENT, ()).into_response())
}
