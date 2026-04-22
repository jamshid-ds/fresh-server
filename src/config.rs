use anyhow::{Context, Result};

#[derive(Clone, Debug)]
pub struct Config {
    pub database_url: String,
    pub bind_addr: String,
    pub server_keys_path: String,
    pub registration_threshold: u32,
    /// When true, `/dev/*` helper endpoints are mounted. These bypass the
    /// normal client-side crypto so humans can drive the flow with curl.
    /// NEVER enable in production — anyone on the network can extract
    /// seeds and decrypted payloads.
    pub enable_dev_endpoints: bool,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        Ok(Self {
            database_url: env_or(
                "DATABASE_URL",
                "sqlite://data/fresh.db?mode=rwc",
            ),
            bind_addr: env_or("BIND_ADDR", "0.0.0.0:8080"),
            server_keys_path: env_or("SERVER_KEYS_PATH", "data/server-keys.json"),
            registration_threshold: env_or("REGISTRATION_THRESHOLD", "10")
                .parse()
                .context("REGISTRATION_THRESHOLD must be a non-negative integer")?,
            enable_dev_endpoints: matches!(
                env_or("ENABLE_DEV_ENDPOINTS", "0").as_str(),
                "1" | "true" | "yes"
            ),
        })
    }
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}
