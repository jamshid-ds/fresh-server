use axum::{extract::State, Json};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::Serialize;

use crate::state::AppState;

#[derive(Serialize)]
pub struct InfoResponse {
    pub server_pub: String,
    pub ed25519_verify: String,
}

/// GET /api/info — returns public keys. Intended for bring-up only.
pub async fn get_info(State(state): State<AppState>) -> Json<InfoResponse> {
    Json(InfoResponse {
        server_pub: B64.encode(state.signer.x25519_public()),
        ed25519_verify: B64.encode(state.signer.ed25519_verify_key()),
    })
}
