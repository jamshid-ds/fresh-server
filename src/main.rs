mod config;
mod crypto;
mod db;
mod error;
mod metrics;
mod routes;
mod state;

use std::{net::SocketAddr, path::PathBuf, sync::Arc};

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use clap::{Parser, Subcommand};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use tower_http::trace::TraceLayer;
use tracing_subscriber::{fmt, prelude::*, EnvFilter};

use crate::{
    config::Config,
    crypto::{payload as payload_crypto, signer::InMemorySigner, signer::ServerSigner},
    state::AppState,
};

#[derive(Parser)]
#[command(name = "fresh-server", version)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the HTTP server.
    Serve,
    /// Provision a new device.
    Provision {
        /// Device serial (androidboot.serialno). Optional — pinned on first ceremony.
        #[arg(long)]
        serial: Option<String>,
        /// Hex-encoded SHA-256 hw_hash. If omitted, a dev placeholder is stored.
        #[arg(long)]
        hw_hash_hex: Option<String>,
        /// JSON blob of hardware parameters.
        #[arg(long)]
        hw_params: Option<String>,
    },
    /// Print the server public keys.
    Keys,

    /// Approve a device previously put into 'requires_review'.
    Approve {
        #[arg(long)]
        device_id: String,
    },
    /// Block a device.
    Block {
        #[arg(long)]
        device_id: String,
    },
    /// Unblock a previously blocked device.
    Unblock {
        #[arg(long)]
        device_id: String,
    },

    /// Upload a fresh binary version. If --activate, make it current.
    UploadFresh {
        #[arg(long)]
        version: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long, default_value_t = false)]
        activate: bool,
    },

    /// Encrypt + sign + store a per-device payload TAR.
    UploadPayload {
        #[arg(long)]
        device_id: String,
        #[arg(long)]
        version: i64,
        #[arg(long)]
        file: PathBuf,
    },

    /// Sign + store a per-device Lua script.
    UploadScript {
        #[arg(long)]
        device_id: String,
        #[arg(long)]
        version: i64,
        #[arg(long)]
        file: PathBuf,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    init_tracing();
    let cli = Cli::parse();
    let config = Config::from_env()?;

    match cli.cmd {
        Cmd::Serve => serve(config).await,
        Cmd::Provision { serial, hw_hash_hex, hw_params } => {
            provision(config, serial, hw_hash_hex, hw_params).await
        }
        Cmd::Keys => keys(config),
        Cmd::Approve { device_id } => approve_cli(config, device_id).await,
        Cmd::Block { device_id } => block_cli(config, device_id).await,
        Cmd::Unblock { device_id } => unblock_cli(config, device_id).await,
        Cmd::UploadFresh { version, file, activate } => {
            upload_fresh(config, version, file, activate).await
        }
        Cmd::UploadPayload { device_id, version, file } => {
            upload_payload(config, device_id, version, file).await
        }
        Cmd::UploadScript { device_id, version, file } => {
            upload_script(config, device_id, version, file).await
        }
    }
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("fresh_server=info,tower_http=info"));

    // LOG_FORMAT=json emits structured JSON; anything else (or unset) uses
    // the compact human-readable format.
    let json_mode = std::env::var("LOG_FORMAT")
        .map(|v| v.eq_ignore_ascii_case("json"))
        .unwrap_or(false);

    if json_mode {
        tracing_subscriber::registry()
            .with(filter)
            .with(fmt::layer().json().with_current_span(false))
            .init();
    } else {
        tracing_subscriber::registry()
            .with(filter)
            .with(fmt::layer().with_target(false).compact())
            .init();
    }
}

async fn serve(config: Config) -> Result<()> {
    let db_pool = db::connect(&config.database_url).await?;

    let signer = InMemorySigner::load_or_generate(&PathBuf::from(&config.server_keys_path))?;
    tracing::info!(
        x25519_public = %B64.encode(signer.x25519_public()),
        ed25519_verify = %B64.encode(signer.ed25519_verify_key()),
        "server public keys"
    );
    if config.enable_dev_endpoints {
        tracing::warn!(
            "ENABLE_DEV_ENDPOINTS=1 — /dev/* helper routes are mounted. \
             Never run this configuration in production."
        );
    }

    let state = AppState {
        db: db_pool,
        signer,
        config: Arc::new(config.clone()),
    };

    let app = routes::router(state).layer(TraceLayer::new_for_http());

    let listener = tokio::net::TcpListener::bind(&config.bind_addr)
        .await
        .with_context(|| format!("bind {}", config.bind_addr))?;
    tracing::info!(addr = %config.bind_addr, "fresh-server listening");

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .context("axum serve")?;
    Ok(())
}

async fn provision(
    config: Config,
    serial: Option<String>,
    hw_hash_hex: Option<String>,
    hw_params: Option<String>,
) -> Result<()> {
    let db_pool = db::connect(&config.database_url).await?;

    let mut token = [0u8; 32];
    OsRng.fill_bytes(&mut token);

    let hw_hash = match hw_hash_hex {
        Some(hex_str) => hex::decode(hex_str.trim()).context("hw_hash_hex is not hex")?,
        None => {
            tracing::warn!("no hw_hash supplied — using zero hash (dev only)");
            Sha256::digest(b"dev-zero-hw").to_vec()
        }
    };

    let device_id = format!("dev_{}", hex::encode(&token[..4]));

    db::devices::insert(
        &db_pool,
        &token,
        &device_id,
        &hw_hash,
        hw_params.as_deref(),
    )
    .await?;

    if let Some(s) = serial {
        sqlx::query("UPDATE devices SET device_serial = ?1 WHERE device_token = ?2")
            .bind(&s)
            .bind(&token[..])
            .execute(&db_pool)
            .await?;
    }

    println!("device provisioned");
    println!("  device_id     : {device_id}");
    println!("  device_token  : {} (base64)", B64.encode(token));
    println!("  device_token  : {} (hex)", hex::encode(token));
    println!("  hw_hash       : {} (hex)", hex::encode(&hw_hash));
    println!();
    println!("Bake these constants into the device boot image (magiskinit):");
    println!("  DEVICE_TOKEN = {}", hex::encode(token));
    println!("  HW_HASH      = {}", hex::encode(&hw_hash));
    Ok(())
}

fn keys(config: Config) -> Result<()> {
    let signer = InMemorySigner::load_or_generate(&PathBuf::from(&config.server_keys_path))?;
    println!("SERVER_X25519_PUBLIC = {}", B64.encode(signer.x25519_public()));
    println!("ED25519_VERIFY_KEY   = {}", B64.encode(signer.ed25519_verify_key()));
    Ok(())
}

async fn approve_cli(config: Config, device_id: String) -> Result<()> {
    let pool = db::connect(&config.database_url).await?;
    let ok = db::devices::approve(&pool, &device_id).await?;
    if ok {
        println!("approved: {device_id}");
    } else {
        println!("no such device: {device_id}");
    }
    Ok(())
}

async fn block_cli(config: Config, device_id: String) -> Result<()> {
    let pool = db::connect(&config.database_url).await?;
    let ok = db::devices::block(&pool, &device_id).await?;
    if ok {
        println!("blocked: {device_id}");
    } else {
        println!("no such device: {device_id}");
    }
    Ok(())
}

async fn unblock_cli(config: Config, device_id: String) -> Result<()> {
    let pool = db::connect(&config.database_url).await?;
    let ok = db::devices::unblock(&pool, &device_id).await?;
    if ok {
        println!("unblocked: {device_id}");
    } else {
        println!("no blocked device with id: {device_id}");
    }
    Ok(())
}

async fn upload_fresh(
    config: Config,
    version: String,
    file: PathBuf,
    activate: bool,
) -> Result<()> {
    let bytes =
        std::fs::read(&file).with_context(|| format!("read {}", file.display()))?;
    let sha256: [u8; 32] = Sha256::digest(&bytes).into();
    let pool = db::connect(&config.database_url).await?;
    db::artifacts::upsert_fresh_binary(&pool, &version, &bytes, &sha256, activate).await?;
    println!(
        "uploaded fresh version={version} size={} sha256={} active={activate}",
        bytes.len(),
        hex::encode(sha256)
    );
    Ok(())
}

async fn upload_payload(
    config: Config,
    device_id: String,
    version: i64,
    file: PathBuf,
) -> Result<()> {
    let plaintext =
        std::fs::read(&file).with_context(|| format!("read {}", file.display()))?;

    let pool = db::connect(&config.database_url).await?;
    let signer = InMemorySigner::load_or_generate(&PathBuf::from(&config.server_keys_path))?;

    // Resolve device and pull its seed + serial.
    let token = db::devices::token_for_device_id(&pool, &device_id)
        .await?
        .ok_or_else(|| anyhow!("unknown device_id {device_id}"))?;
    let device = db::devices::get_by_token(&pool, &token)
        .await?
        .ok_or_else(|| anyhow!("device vanished"))?;
    let serial = device
        .device_serial
        .clone()
        .ok_or_else(|| anyhow!("device has no serial yet — run the ceremony first"))?;
    let seed_bytes = device
        .seed
        .ok_or_else(|| anyhow!("device has no seed yet — run the ceremony first"))?;
    let seed: [u8; 32] = seed_bytes
        .try_into()
        .map_err(|_| anyhow!("stored seed is not 32 bytes"))?;

    // Encrypt + sign.
    let key = payload_crypto::derive_payload_key(&seed, &serial);
    let (nonce, ciphertext) = payload_crypto::encrypt(&key, &plaintext)?;

    let mut signed = Vec::with_capacity(
        crate::crypto::PAYLOAD_SIG_TAG.len() + serial.len() + nonce.len() + ciphertext.len(),
    );
    signed.extend_from_slice(crate::crypto::PAYLOAD_SIG_TAG);
    signed.extend_from_slice(serial.as_bytes());
    signed.extend_from_slice(&nonce);
    signed.extend_from_slice(&ciphertext);
    let sig = signer.ed25519_sign(&signed);

    db::artifacts::insert_payload(&pool, &token, version, &nonce, &ciphertext, &sig).await?;

    println!(
        "uploaded payload device_id={device_id} version={version} \
         plaintext={} ciphertext={}",
        plaintext.len(),
        ciphertext.len()
    );
    Ok(())
}

async fn upload_script(
    config: Config,
    device_id: String,
    version: i64,
    file: PathBuf,
) -> Result<()> {
    let bytes =
        std::fs::read(&file).with_context(|| format!("read {}", file.display()))?;

    let pool = db::connect(&config.database_url).await?;
    let signer = InMemorySigner::load_or_generate(&PathBuf::from(&config.server_keys_path))?;

    let token = db::devices::token_for_device_id(&pool, &device_id)
        .await?
        .ok_or_else(|| anyhow!("unknown device_id {device_id}"))?;
    let device = db::devices::get_by_token(&pool, &token)
        .await?
        .ok_or_else(|| anyhow!("device vanished"))?;
    let serial = device
        .device_serial
        .clone()
        .ok_or_else(|| anyhow!("device has no serial yet — run the ceremony first"))?;

    let mut signed =
        Vec::with_capacity(crate::crypto::SCRIPT_SIG_TAG.len() + serial.len() + bytes.len());
    signed.extend_from_slice(crate::crypto::SCRIPT_SIG_TAG);
    signed.extend_from_slice(serial.as_bytes());
    signed.extend_from_slice(&bytes);
    let sig = signer.ed25519_sign(&signed);

    db::artifacts::insert_script(&pool, &token, version, &bytes, &sig).await?;

    println!(
        "uploaded script device_id={device_id} version={version} size={}",
        bytes.len()
    );
    Ok(())
}

