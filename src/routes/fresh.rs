use axum::{
    extract::{Query, State},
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
pub struct FreshQuery {
    pub serial: String,
}

#[derive(Serialize)]
pub struct FreshResponse {
    pub binary: String,
    pub signature: String,
    pub version: String,
}

/// GET /api/fresh?serial=X
///
/// Return the active fresh binary, signed for this device:
///
///     sig = Ed25519(server_key, device_serial || SHA256(binary))
pub async fn get_fresh(
    State(state): State<AppState>,
    Query(q): Query<FreshQuery>,
) -> ApiResult<Json<FreshResponse>> {
    // Device must exist and be approved. Unknown serial -> 401 (opaque).
    let device = devices::get_by_serial(&state.db, &q.serial)
        .await?
        .ok_or(ApiError::Unauthorized)?;

    if device.approval_state == "blocked" {
        return Err(ApiError::Forbidden);
    }

    let bin = artifacts::active_fresh_binary(&state.db)
        .await?
        .ok_or(ApiError::NotFound)?;

    // message = serial || sha256(binary)
    let mut msg = Vec::with_capacity(q.serial.len() + bin.sha256.len());
    msg.extend_from_slice(q.serial.as_bytes());
    msg.extend_from_slice(&bin.sha256);
    let sig = state.signer.ed25519_sign(&msg);

    Ok(Json(FreshResponse {
        binary: B64.encode(&bin.bytes),
        signature: B64.encode(sig),
        version: bin.version,
    }))
}
