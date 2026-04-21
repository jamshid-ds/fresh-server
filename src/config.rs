use anyhow::{Context, Result};

#[derive(Clone, Debug)]
pub struct Config {
    pub database_url: String,
    pub bind_addr: String,
    pub server_keys_path: String,
    pub registration_threshold: u32,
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
        })
    }
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}
