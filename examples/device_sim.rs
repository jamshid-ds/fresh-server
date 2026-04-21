//! Device-side simulator for the Fresh ceremony + artifact pipeline.
//!
//! Replays exactly what a real device would do: ECDH with the server,
//! HKDF the seed, verify signatures, decrypt payload, POST telemetry.
//!
//! Usage:
//!   device-sim register  --token <hex> --serial <S> --verify-key <b64>
//!   device-sim fetch     --serial <S> --seed <hex> --verify-key <b64>
//!   device-sim report    --serial <S> --seed <hex>
//!
//! The `register` subcommand prints the derived `seed` as hex on stdout so
//! it can be fed into `fetch` and `report`.

use std::{fs, path::PathBuf};

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use clap::{Parser, Subcommand};
use ed25519_dalek::{Signature, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand_core::OsRng;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

type HmacSha256 = Hmac<Sha256>;

fn server_url() -> String {
    std::env::var("FRESH_SERVER").unwrap_or_else(|_| "http://127.0.0.1:8080".to_string())
}

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    Register {
        #[arg(long)]
        token_hex: String,
        #[arg(long)]
        serial: String,
    },
    Fetch {
        #[arg(long)]
        serial: String,
        #[arg(long)]
        seed_hex: String,
        /// Server Ed25519 public key (base64).
        #[arg(long)]
        verify_key: String,
        /// Where to write the decrypted payload TAR.
        #[arg(long, default_value = "/tmp/fresh-payload-plaintext")]
        out_dir: PathBuf,
    },
    Report {
        #[arg(long)]
        serial: String,
        #[arg(long)]
        seed_hex: String,
        #[arg(long, default_value = r#"{"status":"ok","modules":3}"#)]
        body: String,
    },
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Register { token_hex, serial } => do_register(&token_hex, &serial),
        Cmd::Fetch { serial, seed_hex, verify_key, out_dir } => {
            do_fetch(&serial, &seed_hex, &verify_key, &out_dir)
        }
        Cmd::Report { serial, seed_hex, body } => do_report(&serial, &seed_hex, &body),
    }
}

fn do_register(token_hex: &str, serial: &str) -> Result<()> {
    let server = server_url();
    let token: [u8; 32] = hex::decode(token_hex)
        .context("token_hex")?
        .try_into()
        .map_err(|_| anyhow!("token must be 32 bytes"))?;

    // 1. Device generates an ephemeral X25519 keypair.
    let client_secret = StaticSecret::random_from_rng(OsRng);
    let client_public = PublicKey::from(&client_secret).to_bytes();
    eprintln!("→ eph_public: {}", B64.encode(client_public));

    // 2. Device computes HMAC(device_token, eph_public) to prove it knows the token.
    let mut mac = HmacSha256::new_from_slice(&token).unwrap();
    mac.update(&client_public);
    let tag = mac.finalize().into_bytes();
    eprintln!("→ hmac: {}", B64.encode(tag));

    // 3. Device POSTs to /api/register.
    let body = serde_json::json!({
        "device_token": B64.encode(token),
        "eph_public":   B64.encode(client_public),
        "hmac":         B64.encode(tag),
        "device_serial": serial,
    });
    eprintln!("→ POST {server}/api/register");
    let client = reqwest::blocking::Client::new();
    let resp = client
        .post(format!("{server}/api/register"))
        .json(&body)
        .send()?;
    let status = resp.status();
    let text = resp.text()?;
    eprintln!("← status {status}");
    eprintln!("← body  {text}");
    if !status.is_success() {
        return Err(anyhow!("register failed"));
    }
    let v: serde_json::Value = serde_json::from_str(&text)?;
    let server_eph_pub: [u8; 32] = B64
        .decode(v["server_eph_public"].as_str().unwrap())?
        .try_into()
        .map_err(|_| anyhow!("server_eph_public length"))?;

    // 4. Device does ECDH on its side: shared = server_eph × client_private.
    let shared = client_secret.diffie_hellman(&PublicKey::from(server_eph_pub));

    // 5. Device derives the seed with the exact same HKDF parameters the server uses.
    let mut seed = [0u8; 32];
    Hkdf::<Sha256>::new(Some(b"magisk-seed-v4-salt"), shared.as_bytes())
        .expand(b"magisk-seed-v4-info", &mut seed)
        .unwrap();

    // 6. Verify the server actually derived the same seed by comparing hashes.
    let server_seed_hash = B64.decode(v["seed_hash"].as_str().unwrap())?;
    let client_seed_hash: [u8; 32] = Sha256::digest(seed).into();
    if server_seed_hash != client_seed_hash {
        return Err(anyhow!("seed_hash MISMATCH — ceremony failed"));
    }
    eprintln!("✓ seed_hash matches — shared seed established");

    // 7. Persist the seed on the device (in production: import into TEE).
    println!("{}", hex::encode(seed));
    eprintln!();
    eprintln!("seed (hex) printed to stdout — save it for later subcommands");
    Ok(())
}

fn do_fetch(
    serial: &str,
    seed_hex: &str,
    verify_key_b64: &str,
    out_dir: &PathBuf,
) -> Result<()> {
    let seed: [u8; 32] = hex::decode(seed_hex)?
        .try_into()
        .map_err(|_| anyhow!("seed_hex must be 32 bytes"))?;
    let vk_bytes: [u8; 32] = B64.decode(verify_key_b64)?
        .try_into()
        .map_err(|_| anyhow!("verify_key must be 32 bytes"))?;
    let vk = VerifyingKey::from_bytes(&vk_bytes)?;
    fs::create_dir_all(out_dir)?;
    let server = server_url();

    let client = reqwest::blocking::Client::new();

    // ── /api/fresh ─────────────────────────────────────────────────────
    eprintln!("→ GET {server}/api/fresh?serial={serial}");
    let r = client
        .get(format!("{server}/api/fresh?serial={serial}"))
        .send()?;
    let v: serde_json::Value = r.json()?;
    let binary = B64.decode(v["binary"].as_str().unwrap())?;
    let sig_bytes: [u8; 64] = B64.decode(v["signature"].as_str().unwrap())?
        .try_into()
        .map_err(|_| anyhow!("bad sig"))?;
    let sig = Signature::from_bytes(&sig_bytes);
    let mut msg = Vec::new();
    msg.extend_from_slice(serial.as_bytes());
    msg.extend_from_slice(&Sha256::digest(&binary));
    vk.verify_strict(&msg, &sig)
        .context("fresh binary signature verify")?;
    let bin_path = out_dir.join("fresh_bin");
    fs::write(&bin_path, &binary)?;
    eprintln!(
        "✓ fresh binary: {} bayt, sha256={}, imzo OK → {}",
        binary.len(),
        hex::encode(Sha256::digest(&binary)),
        bin_path.display()
    );

    // ── /api/payload ───────────────────────────────────────────────────
    eprintln!("→ GET {server}/api/payload?serial={serial}");
    let r = client
        .get(format!("{server}/api/payload?serial={serial}"))
        .send()?;
    let v: serde_json::Value = r.json()?;
    let nonce: [u8; 12] = B64.decode(v["nonce"].as_str().unwrap())?
        .try_into()
        .map_err(|_| anyhow!("bad nonce"))?;
    let ct = B64.decode(v["ciphertext"].as_str().unwrap())?;
    let sig_bytes: [u8; 64] = B64.decode(v["signature"].as_str().unwrap())?
        .try_into()
        .map_err(|_| anyhow!("bad sig"))?;
    let sig = Signature::from_bytes(&sig_bytes);

    // 1) Verify signature: "FRESH-PAYLOAD-V1:" || serial || nonce || ct
    let mut msg = Vec::new();
    msg.extend_from_slice(b"FRESH-PAYLOAD-V1:");
    msg.extend_from_slice(serial.as_bytes());
    msg.extend_from_slice(&nonce);
    msg.extend_from_slice(&ct);
    vk.verify_strict(&msg, &sig).context("payload sig verify")?;

    // 2) Derive the payload key from seed + serial (exactly as server did).
    let hk = Hkdf::<Sha256>::new(None, &seed);
    let mut info = Vec::new();
    info.extend_from_slice(serial.as_bytes());
    info.extend_from_slice(b"payload-key");
    let mut key = [0u8; 32];
    hk.expand(&info, &mut key).unwrap();

    // 3) AES-256-GCM decrypt.
    use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};
    let cipher = Aes256Gcm::new((&key).into());
    let plaintext = cipher
        .decrypt(Nonce::from_slice(&nonce), ct.as_slice())
        .map_err(|_| anyhow!("AES-GCM decrypt failed"))?;
    let pl_path = out_dir.join("payload.bin");
    fs::write(&pl_path, &plaintext)?;
    eprintln!(
        "✓ payload: {} bayt shifrlangan → {} bayt ochilgan, imzo OK → {}",
        ct.len(),
        plaintext.len(),
        pl_path.display()
    );

    // ── /api/script ────────────────────────────────────────────────────
    eprintln!("→ GET {server}/api/script?serial={serial}");
    let r = client
        .get(format!("{server}/api/script?serial={serial}"))
        .send()?;
    let v: serde_json::Value = r.json()?;
    let script_str = v["script"].as_str().unwrap().to_string();
    let sig_bytes: [u8; 64] = B64.decode(v["signature"].as_str().unwrap())?
        .try_into()
        .map_err(|_| anyhow!("bad sig"))?;
    let sig = Signature::from_bytes(&sig_bytes);
    let mut msg = Vec::new();
    msg.extend_from_slice(b"FRESH-SCRIPT-V1:");
    msg.extend_from_slice(serial.as_bytes());
    msg.extend_from_slice(script_str.as_bytes());
    vk.verify_strict(&msg, &sig).context("script sig verify")?;
    let s_path = out_dir.join("config.lua");
    fs::write(&s_path, script_str.as_bytes())?;
    eprintln!(
        "✓ script: {} bayt, imzo OK → {}",
        script_str.len(),
        s_path.display()
    );

    Ok(())
}

fn do_report(serial: &str, seed_hex: &str, body_str: &str) -> Result<()> {
    let server = server_url();
    let seed: [u8; 32] = hex::decode(seed_hex)?
        .try_into()
        .map_err(|_| anyhow!("seed_hex must be 32 bytes"))?;

    let body = body_str.as_bytes();
    let mut mac = HmacSha256::new_from_slice(&seed).unwrap();
    mac.update(body);
    let tag = mac.finalize().into_bytes();

    eprintln!("→ POST {server}/api/report");
    eprintln!("  X-Fresh-Device: {serial}");
    eprintln!("  X-Fresh-MAC:    {}", B64.encode(tag));
    eprintln!("  body:           {}", body_str);

    let client = reqwest::blocking::Client::new();
    let resp = client
        .post(format!("{server}/api/report"))
        .header("X-Fresh-Device", serial)
        .header("X-Fresh-MAC", B64.encode(tag))
        .header("content-type", "application/json")
        .body(body.to_vec())
        .send()?;
    eprintln!("← status {}", resp.status());
    Ok(())
}
