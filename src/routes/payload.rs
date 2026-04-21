use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};

use crate::{
    db::{artifacts, devices},
    error::{ApiError, ApiResult},
    state::AppState,
};

#[derive(Deserialize)]
pub struct PayloadQuery {
    pub serial: String,
    /// Optional: if present, server returns 304 when the device already has
    /// this version. If absent, server always returns the latest.
    pub version: Option<i64>,
}

#[derive(Serialize)]
pub struct PayloadResponse {
    pub nonce: String,
    pub ciphertext: String,
    pub signature: String,
    pub version: i64,
}

/// GET /api/payload?serial=X&version=N
///
/// Returns the latest encrypted payload for the device, or a specific
/// version if `version` is supplied. The ciphertext is AES-256-GCM under
/// `HKDF(seed, serial || "payload-key")`. The signature covers
/// `"FRESH-PAYLOAD-V1:" || serial || nonce || ciphertext`.
pub async fn get_payload(
    State(state): State<AppState>,
    Query(q): Query<PayloadQuery>,
) -> ApiResult<axum::response::Response> {
    let device = devices::get_by_serial(&state.db, &q.serial)
        .await?
        .ok_or(ApiError::Unauthorized)?;

    if device.approval_state == "blocked" {
        return Err(ApiError::Forbidden);
    }

    let row = match q.version {
        Some(v) => artifacts::get_payload(&state.db, &device.device_token, v).await?,
        None => artifacts::latest_payload(&state.db, &device.device_token).await?,
    };

    let row = row.ok_or(ApiError::NotFound)?;

    // If the device asked for a specific version and got it, 304 is
    // semantically wrong (they wanted the bytes); only 304 when the client
    // explicitly says "I have version N, give me latest only if newer".
    // We support that via `version` treated as "client's current version".
    if let Some(v) = q.version {
        if row.version == v {
            return Ok((StatusCode::NOT_MODIFIED, ()).into_response());
        }
    }

    Ok(Json(PayloadResponse {
        nonce: B64.encode(&row.nonce),
        ciphertext: B64.encode(&row.ciphertext),
        signature: B64.encode(&row.signature),
        version: row.version,
    })
    .into_response())
}
