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
pub struct ScriptQuery {
    pub serial: String,
    /// Optional: if present and matches latest, server returns 304.
    pub version: Option<i64>,
}

#[derive(Serialize)]
pub struct ScriptResponse {
    pub script: String,
    pub signature: String,
    pub version: i64,
}

/// GET /api/script?serial=X&version=N
///
/// Returns the signed Lua script for this device. Signature covers
/// `"FRESH-SCRIPT-V1:" || serial || script_bytes`.
pub async fn get_script(
    State(state): State<AppState>,
    Query(q): Query<ScriptQuery>,
) -> ApiResult<axum::response::Response> {
    let device = devices::get_by_serial(&state.db, &q.serial)
        .await?
        .ok_or(ApiError::Unauthorized)?;

    if device.approval_state == "blocked" {
        return Err(ApiError::Forbidden);
    }

    let row = match q.version {
        Some(v) => artifacts::get_script(&state.db, &device.device_token, v).await?,
        None => artifacts::latest_script(&state.db, &device.device_token).await?,
    };

    let row = row.ok_or(ApiError::NotFound)?;

    if let Some(v) = q.version {
        if row.version == v {
            return Ok((StatusCode::NOT_MODIFIED, ()).into_response());
        }
    }

    // Script bytes are UTF-8 Lua source; forward as-is in the JSON string
    // field if valid, otherwise base64. Device code accepts either — the
    // signature is over the raw bytes regardless.
    let script_str = std::str::from_utf8(&row.script)
        .map(|s| s.to_string())
        .unwrap_or_else(|_| B64.encode(&row.script));

    Ok(Json(ScriptResponse {
        script: script_str,
        signature: B64.encode(&row.signature),
        version: row.version,
    })
    .into_response())
}
