pub mod dev;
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
    let mut r = Router::new()
        .route("/api/info", get(info::get_info))
        .route("/api/register", post(register::post_register))
        .route("/api/fresh", get(fresh::get_fresh))
        .route("/api/payload", get(payload::get_payload))
        .route("/api/script", get(script::get_script))
        .route("/api/report", post(report::post_report))
        .route("/metrics", get(metrics::get_metrics));

    if state.config.enable_dev_endpoints {
        r = r
            .route("/dev/ceremony", post(dev::post_ceremony))
            .route("/dev/fetch", get(dev::get_fetch))
            .route("/dev/report", post(dev::post_report))
            .route("/dev/device", get(dev::get_device));
    }

    r.layer(middleware::from_fn_with_state(
        state.clone(),
        metrics::track_request,
    ))
    .with_state(state)
}
