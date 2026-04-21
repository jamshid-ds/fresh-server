//! End-to-end test of the registration ceremony against an in-process
//! axum router backed by a tempfile SQLite DB.

use std::path::PathBuf;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand_core::OsRng;
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use x25519_dalek::{PublicKey, StaticSecret};

// The binary crate's internals aren't re-exported as a library, so this test
// spins up the public HTTP surface by binding a real TCP port. It exercises
// the crypto and DB layers exactly the way a device would.

type HmacSha256 = Hmac<Sha256>;

#[tokio::test]
async fn register_happy_path_produces_matching_seed() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("fresh.db");
    let keys_path = dir.path().join("server-keys.json");

    std::env::set_var(
        "DATABASE_URL",
        format!("sqlite://{}?mode=rwc", db_path.display()),
    );
    std::env::set_var("SERVER_KEYS_PATH", keys_path.display().to_string());
    std::env::set_var("BIND_ADDR", "127.0.0.1:0");

    // Spin the server up on a random port. We shell out to the binary so the
    // test doesn't depend on internal module paths.
    let port = pick_port();
    std::env::set_var("BIND_ADDR", format!("127.0.0.1:{port}"));

    // Pre-provision a device.
    let token = provision_device(&db_path, &keys_path).await;
    let device_serial = "edf9aa8e";

    // Start the server in a background task.
    let serve_handle = spawn_serve(&db_path, &keys_path, port);

    wait_for_port(port).await;

    // Device side: generate ephemeral X25519, HMAC(token, eph_pub).
    let client_secret = StaticSecret::random_from_rng(OsRng);
    let client_public = PublicKey::from(&client_secret).to_bytes();

    let mut mac = HmacSha256::new_from_slice(&token).unwrap();
    mac.update(&client_public);
    let tag = mac.finalize().into_bytes();

    let body = serde_json::json!({
        "device_token": B64.encode(token),
        "eph_public": B64.encode(client_public),
        "hmac": B64.encode(tag),
        "device_serial": device_serial,
    });

    let url = format!("http://127.0.0.1:{port}/api/register");
    let resp = reqwest::Client::new()
        .post(&url)
        .json(&body)
        .send()
        .await
        .expect("post /register");
    assert_eq!(resp.status(), 200, "body: {:?}", resp.text().await);
    let v: serde_json::Value = resp.json().await.unwrap();

    // Device derives the seed the same way the server did.
    let server_eph_pub_b64 = v["server_eph_public"].as_str().unwrap();
    let seed_hash_b64 = v["seed_hash"].as_str().unwrap();

    let server_eph_pub: [u8; 32] = B64
        .decode(server_eph_pub_b64)
        .unwrap()
        .try_into()
        .unwrap();
    let shared = client_secret.diffie_hellman(&PublicKey::from(server_eph_pub));
    let mut seed = [0u8; 32];
    Hkdf::<Sha256>::new(Some(b"magisk-seed-v4-salt"), shared.as_bytes())
        .expand(b"magisk-seed-v4-info", &mut seed)
        .unwrap();

    let expected_hash: [u8; 32] = Sha256::digest(seed).into();
    let server_hash: Vec<u8> = B64.decode(seed_hash_b64).unwrap();
    assert_eq!(
        server_hash,
        expected_hash.to_vec(),
        "device-derived seed must match server seed_hash"
    );

    serve_handle.abort();
    let _ = serve_handle.await;
}

#[tokio::test]
async fn register_rejects_unknown_device_token() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("fresh.db");
    let keys_path = dir.path().join("server-keys.json");

    let port = pick_port();
    let serve_handle = spawn_serve(&db_path, &keys_path, port);
    wait_for_port(port).await;

    // Random token that was never provisioned.
    let token = [0xAAu8; 32];
    let client_public = [0xBBu8; 32];
    let mut mac = HmacSha256::new_from_slice(&token).unwrap();
    mac.update(&client_public);
    let tag = mac.finalize().into_bytes();

    let body = serde_json::json!({
        "device_token": B64.encode(token),
        "eph_public": B64.encode(client_public),
        "hmac": B64.encode(tag),
        "device_serial": "unknown-serial",
    });

    let url = format!("http://127.0.0.1:{port}/api/register");
    let resp = reqwest::Client::new()
        .post(&url)
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);

    serve_handle.abort();
    let _ = serve_handle.await;
}

// ── helpers ───────────────────────────────────────────────────────────────

fn pick_port() -> u16 {
    // Bind ephemeral, grab port, drop listener. Small race window but fine for tests.
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

async fn wait_for_port(port: u16) {
    let addr = format!("127.0.0.1:{port}");
    for _ in 0..200 {
        if tokio::net::TcpStream::connect(&addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("server at {addr} did not come up in 10s");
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
            .expect("spawn fresh-server");
        // Wait until aborted.
        let _ = child.wait().await;
    })
}

async fn provision_device(db_path: &PathBuf, keys_path: &PathBuf) -> [u8; 32] {
    // Call the provision subcommand to insert a row, then read the token back
    // out of the DB directly.
    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_fresh-server"))
        .env(
            "DATABASE_URL",
            format!("sqlite://{}?mode=rwc", db_path.display()),
        )
        .env("SERVER_KEYS_PATH", keys_path.display().to_string())
        .arg("provision")
        .output()
        .await
        .expect("run provision");
    assert!(output.status.success(), "provision failed: {:?}", output);

    let stdout = String::from_utf8_lossy(&output.stdout);
    let line = stdout
        .lines()
        .find(|l| l.contains("device_token") && l.contains("(hex)"))
        .expect("provision output did not contain hex token");
    let hex_str = line.split_whitespace().nth(2).unwrap();
    let bytes = hex::decode(hex_str).unwrap();
    bytes.try_into().unwrap()
}
