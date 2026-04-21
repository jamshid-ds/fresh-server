use std::sync::Arc;

use sqlx::SqlitePool;

use crate::{config::Config, crypto::signer::ServerSigner};

#[derive(Clone)]
pub struct AppState {
    pub db: SqlitePool,
    pub signer: Arc<dyn ServerSigner>,
    pub config: Arc<Config>,
}
