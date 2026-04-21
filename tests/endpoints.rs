//! End-to-end tests for the full API: provision -> register -> upload
//! fresh/payload/script -> device fetches everything -> report telemetry.

use std::{path::PathBuf, process::Output};

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signature, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand_core::OsRng;
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use x25519_dalek::{PublicKey, StaticSecret};

type HmacSha256 = Hmac<Sha256>;

#[tokio::test]
async fn full_lifecycle() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("fresh.db");
    let keys_path = dir.path().join("server-keys.json");

    // ── provision a device ──────────────────────────────────────────────
    let out = run_cli(&db_path, &keys_path, &["provision"]).await;
    assert!(out.status.success(), "provision failed");
    let token = parse_token_hex(&out.stdout);
    let device_id = parse_device_id(&out.stdout);

    // ── fetch server verify key ─────────────────────────────────────────
    let out = run_cli(&db_path, &keys_path, &["keys"]).await;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let verify_key = parse_kv(&stdout, "ED25519_VERIFY_KEY");
    let verify_key_bytes: [u8; 32] = B64.decode(&verify_key).unwrap().try_into().unwrap();
    let vk = VerifyingKey::from_bytes(&verify_key_bytes).unwrap();

    // ── start server ────────────────────────────────────────────────────
    let port = pick_port();
    let serve = spawn_serve(&db_path, &keys_path, port);
    wait_for_port(port).await;

    // ── /api/register (ceremony) ────────────────────────────────────────
    let client_secret = StaticSecret::random_from_rng(OsRng);
    let client_public = PublicKey::from(&client_secret).to_bytes();
    let serial = "edf9aa8e";

    let mut mac = HmacSha256::new_from_slice(&token).unwrap();
    mac.update(&client_public);
    let tag = mac.finalize().into_bytes();

    let body = serde_json::json!({
        "device_token": B64.encode(token),
        "eph_public": B64.encode(client_public),
        "hmac": B64.encode(tag),
        "device_serial": serial,
    });
    let r = reqwest::Client::new()
        .post(format!("http://127.0.0.1:{port}/api/register"))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let v: serde_json::Value = r.json().await.unwrap();

    // Device-side seed derivation.
    let server_eph_pub: [u8; 32] = B64
        .decode(v["server_eph_public"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let shared = client_secret.diffie_hellman(&PublicKey::from(server_eph_pub));
    let mut seed = [0u8; 32];
    Hkdf::<Sha256>::new(Some(b"magisk-seed-v4-salt"), shared.as_bytes())
        .expand(b"magisk-seed-v4-info", &mut seed)
        .unwrap();
    let expected_seed_hash: [u8; 32] = Sha256::digest(seed).into();
    let server_seed_hash: Vec<u8> = B64.decode(v["seed_hash"].as_str().unwrap()).unwrap();
    assert_eq!(server_seed_hash, expected_seed_hash.to_vec());

    // Stop server so subsequent CLI commands can write to the DB without
    // contending for the SQLite lock (WAL allows concurrent reads but CLI
    // mutates, so let's be simple).
    serve.abort();
    let _ = serve.await;

    // ── upload fresh binary ─────────────────────────────────────────────
    let bin = dir.path().join("fresh_bin");
    std::fs::write(&bin, b"MZ\x90\x00FAKE FRESH BINARY PAYLOAD").unwrap();
    let out = run_cli(
        &db_path,
        &keys_path,
        &[
            "upload-fresh",
            "--version", "0.2.0",
            "--file", bin.to_str().unwrap(),
            "--activate",
        ],
    ).await;
    assert!(out.status.success(), "upload-fresh failed: {:?}", out);

    // ── upload payload (encrypted + signed) ─────────────────────────────
    let pl = dir.path().join("modules.tar");
    std::fs::write(&pl, b"TAR FAKE MODULE BUNDLE CONTENTS").unwrap();
    let out = run_cli(
        &db_path,
        &keys_path,
        &[
            "upload-payload",
            "--device-id", &device_id,
            "--version", "1",
            "--file", pl.to_str().unwrap(),
        ],
    ).await;
    assert!(out.status.success(), "upload-payload failed: {:?}", out);

    // ── upload script ───────────────────────────────────────────────────
    let script = dir.path().join("config.lua");
    std::fs::write(&script, b"fresh.log('hello')\n").unwrap();
    let out = run_cli(
        &db_path,
        &keys_path,
        &[
            "upload-script",
            "--device-id", &device_id,
            "--version", "1",
            "--file", script.to_str().unwrap(),
        ],
    ).await;
    assert!(out.status.success(), "upload-script failed: {:?}", out);

    // ── restart server ──────────────────────────────────────────────────
    let port = pick_port();
    let serve = spawn_serve(&db_path, &keys_path, port);
    wait_for_port(port).await;

    // ── GET /api/fresh verifies signature over serial || sha256(binary) ─
    let r = reqwest::Client::new()
        .get(format!("http://127.0.0.1:{port}/api/fresh?serial={serial}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let v: serde_json::Value = r.json().await.unwrap();
    let binary_bytes = B64.decode(v["binary"].as_str().unwrap()).unwrap();
    let sig_bytes: [u8; 64] = B64
        .decode(v["signature"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let sig = Signature::from_bytes(&sig_bytes);
    let mut msg = Vec::new();
    msg.extend_from_slice(serial.as_bytes());
    msg.extend_from_slice(&Sha256::digest(&binary_bytes));
    vk.verify_strict(&msg, &sig).expect("fresh binary signature must verify");

    // ── GET /api/payload: verify sig + decrypt + check plaintext ────────
    let r = reqwest::Client::new()
        .get(format!("http://127.0.0.1:{port}/api/payload?serial={serial}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let v: serde_json::Value = r.json().await.unwrap();
    let nonce: [u8; 12] = B64.decode(v["nonce"].as_str().unwrap()).unwrap().try_into().unwrap();
    let ct = B64.decode(v["ciphertext"].as_str().unwrap()).unwrap();
    let sig_bytes: [u8; 64] = B64
        .decode(v["signature"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let sig = Signature::from_bytes(&sig_bytes);

    let mut msg = Vec::new();
    msg.extend_from_slice(b"FRESH-PAYLOAD-V1:");
    msg.extend_from_slice(serial.as_bytes());
    msg.extend_from_slice(&nonce);
    msg.extend_from_slice(&ct);
    vk.verify_strict(&msg, &sig).expect("payload signature must verify");

    // Decrypt using the same HKDF the server did.
    let key = derive_payload_key(&seed, serial);
    let pt = aes_gcm_decrypt(&key, &nonce, &ct).expect("decrypt");
    assert_eq!(pt, b"TAR FAKE MODULE BUNDLE CONTENTS".to_vec());

    // ── GET /api/payload?version=1 returns 304 (device already has it) ──
    let r = reqwest::Client::new()
        .get(format!("http://127.0.0.1:{port}/api/payload?serial={serial}&version=1"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 304);

    // ── GET /api/script verifies signature ──────────────────────────────
    let r = reqwest::Client::new()
        .get(format!("http://127.0.0.1:{port}/api/script?serial={serial}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let v: serde_json::Value = r.json().await.unwrap();
    let script_str = v["script"].as_str().unwrap().to_string();
    let sig_bytes: [u8; 64] = B64
        .decode(v["signature"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let sig = Signature::from_bytes(&sig_bytes);
    let mut msg = Vec::new();
    msg.extend_from_slice(b"FRESH-SCRIPT-V1:");
    msg.extend_from_slice(serial.as_bytes());
    msg.extend_from_slice(script_str.as_bytes());
    vk.verify_strict(&msg, &sig).expect("script signature must verify");

    // ── POST /api/report: MAC body with seed, expect 204 ────────────────
    let body = br#"{"status":"ok","modules":3}"#;
    let mut mac = HmacSha256::new_from_slice(&seed).unwrap();
    mac.update(body);
    let tag = mac.finalize().into_bytes();

    let r = reqwest::Client::new()
        .post(format!("http://127.0.0.1:{port}/api/report"))
        .header("X-Fresh-Device", serial)
        .header("X-Fresh-MAC", B64.encode(tag))
        .header("content-type", "application/json")
        .body(body.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 204);

    // ── POST /api/report with wrong MAC: 401 ────────────────────────────
    let r = reqwest::Client::new()
        .post(format!("http://127.0.0.1:{port}/api/report"))
        .header("X-Fresh-Device", serial)
        .header("X-Fresh-MAC", B64.encode([0u8; 32]))
        .header("content-type", "application/json")
        .body(body.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);

    // ── /metrics returns Prometheus text ────────────────────────────────
    let r = reqwest::Client::new()
        .get(format!("http://127.0.0.1:{port}/metrics"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let body = r.text().await.unwrap();
    assert!(body.contains("fresh_requests_total"), "metrics body: {body}");

    serve.abort();
    let _ = serve.await;
}

#[tokio::test]
async fn approve_and_block_cli() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("fresh.db");
    let keys_path = dir.path().join("server-keys.json");

    let out = run_cli(&db_path, &keys_path, &["provision"]).await;
    let device_id = parse_device_id(&out.stdout);

    let out = run_cli(&db_path, &keys_path, &["block", "--device-id", &device_id]).await;
    assert!(String::from_utf8_lossy(&out.stdout).contains("blocked"));

    let out = run_cli(&db_path, &keys_path, &["unblock", "--device-id", &device_id]).await;
    assert!(String::from_utf8_lossy(&out.stdout).contains("unblocked"));

    let out = run_cli(&db_path, &keys_path, &["approve", "--device-id", &device_id]).await;
    assert!(String::from_utf8_lossy(&out.stdout).contains("approved"));
}

// ── helpers ───────────────────────────────────────────────────────────────

fn pick_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

async fn wait_for_port(port: u16) {
    for _ in 0..200 {
        if tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("server at {port} did not come up");
}

fn spawn_serve(
    db_path: &PathBuf,
    keys_path: &PathBuf,
    port: u16,
) -> tokio::task::JoinHandle<()> {
    let db = db_path.display().to_string();
    let keys = keys_path.display().to_string();
    tokio::spawn(async move {
        let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_fresh-server"))
            .env("DATABASE_URL", format!("sqlite://{db}?mode=rwc"))
            .env("SERVER_KEYS_PATH", &keys)
            .env("BIND_ADDR", format!("127.0.0.1:{port}"))
            .arg("serve")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let _ = child.wait().await;
    })
}

async fn run_cli(db_path: &PathBuf, keys_path: &PathBuf, args: &[&str]) -> Output {
    tokio::process::Command::new(env!("CARGO_BIN_EXE_fresh-server"))
        .env(
            "DATABASE_URL",
            format!("sqlite://{}?mode=rwc", db_path.display()),
        )
        .env("SERVER_KEYS_PATH", keys_path.display().to_string())
        .args(args)
        .output()
        .await
        .unwrap_or_else(|e| panic!("spawn CLI {args:?}: {e}"))
}

fn parse_token_hex(stdout: &[u8]) -> [u8; 32] {
    let s = String::from_utf8_lossy(stdout);
    for line in s.lines() {
        if line.contains("device_token") && line.contains("(hex)") {
            let hex_str = line.split_whitespace().nth(2).unwrap();
            return hex::decode(hex_str).unwrap().try_into().unwrap();
        }
    }
    panic!("no hex token in provision stdout: {s}");
}

fn parse_device_id(stdout: &[u8]) -> String {
    let s = String::from_utf8_lossy(stdout);
    for line in s.lines() {
        if line.trim_start().starts_with("device_id") {
            return line.split_whitespace().nth(2).unwrap().to_string();
        }
    }
    panic!("no device_id in stdout: {s}");
}

fn parse_kv(stdout: &str, key: &str) -> String {
    for line in stdout.lines() {
        if line.starts_with(key) {
            // "KEY = VALUE" — take the part after '='.
            let eq = line.find('=').unwrap();
            return line[eq + 1..].trim().to_string();
        }
    }
    panic!("no {key} in stdout: {stdout}");
}

fn derive_payload_key(seed: &[u8; 32], serial: &str) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(None, seed);
    let mut info = Vec::new();
    info.extend_from_slice(serial.as_bytes());
    info.extend_from_slice(b"payload-key");
    let mut key = [0u8; 32];
    hk.expand(&info, &mut key).unwrap();
    key
}

fn aes_gcm_decrypt(key: &[u8; 32], nonce: &[u8; 12], ct: &[u8]) -> Option<Vec<u8>> {
    use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};
    let cipher = Aes256Gcm::new(key.into());
    cipher.decrypt(Nonce::from_slice(nonce), ct).ok()
}
