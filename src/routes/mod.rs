pub mod fresh;
pub mod info;
pub mod payload;
pub mod register;
pub mod report;
pub mod script;

use axum::{
    middleware,
    routing::{get, post},
    Router,
};

use crate::{metrics, state::AppState};

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/api/info", get(info::get_info))
        .route("/api/register", post(register::post_register))
        .route("/api/fresh", get(fresh::get_fresh))
        .route("/api/payload", get(payload::get_payload))
        .route("/api/script", get(script::get_script))
        .route("/api/report", post(report::post_report))
        .route("/metrics", get(metrics::get_metrics))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            metrics::track_request,
        ))
        .with_state(state)
}
