use anyhow::{Context, Result};
use sqlx::{Row, SqlitePool};

use super::now_unix;

// ── fresh_binaries ────────────────────────────────────────────────────────

pub struct FreshBinary {
    pub version: String,
    pub bytes: Vec<u8>,
    pub sha256: Vec<u8>,
}

/// Insert a new fresh binary. If `activate` is true, this version becomes
/// the current active one (previous active row is demoted).
pub async fn upsert_fresh_binary(
    pool: &SqlitePool,
    version: &str,
    bytes: &[u8],
    sha256: &[u8],
    activate: bool,
) -> Result<()> {
    let mut tx = pool.begin().await?;

    sqlx::query(
        r#"
        INSERT INTO fresh_binaries (version, bytes, sha256, created_at, is_active)
        VALUES (?1, ?2, ?3, ?4, 0)
        ON CONFLICT(version) DO UPDATE SET
            bytes = excluded.bytes,
            sha256 = excluded.sha256
        "#,
    )
    .bind(version)
    .bind(bytes)
    .bind(sha256)
    .bind(now_unix())
    .execute(&mut *tx)
    .await?;

    if activate {
        sqlx::query("UPDATE fresh_binaries SET is_active = 0 WHERE is_active = 1")
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE fresh_binaries SET is_active = 1 WHERE version = ?1")
            .bind(version)
            .execute(&mut *tx)
            .await?;
    }

    tx.commit().await?;
    Ok(())
}

pub async fn active_fresh_binary(pool: &SqlitePool) -> Result<Option<FreshBinary>> {
    let row = sqlx::query(
        r#"
        SELECT version, bytes, sha256
        FROM fresh_binaries
        WHERE is_active = 1
        LIMIT 1
        "#,
    )
    .fetch_optional(pool)
    .await?;

    Ok(row.map(|r| FreshBinary {
        version: r.get(0),
        bytes: r.get(1),
        sha256: r.get(2),
    }))
}

// ── payloads ──────────────────────────────────────────────────────────────

pub struct PayloadRow {
    pub version: i64,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub signature: Vec<u8>,
}

pub async fn insert_payload(
    pool: &SqlitePool,
    device_token: &[u8],
    version: i64,
    nonce: &[u8; 12],
    ciphertext: &[u8],
    signature: &[u8; 64],
) -> Result<()> {
    sqlx::query(
        r#"
        INSERT INTO payloads (device_token, version, nonce, ciphertext, signature, created_at)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6)
        "#,
    )
    .bind(device_token)
    .bind(version)
    .bind(&nonce[..])
    .bind(ciphertext)
    .bind(&signature[..])
    .bind(now_unix())
    .execute(pool)
    .await
    .context("insert payload")?;
    Ok(())
}

pub async fn latest_payload(
    pool: &SqlitePool,
    device_token: &[u8],
) -> Result<Option<PayloadRow>> {
    let row = sqlx::query(
        r#"
        SELECT version, nonce, ciphertext, signature
        FROM payloads
        WHERE device_token = ?1
        ORDER BY version DESC
        LIMIT 1
        "#,
    )
    .bind(device_token)
    .fetch_optional(pool)
    .await?;

    Ok(row.map(|r| PayloadRow {
        version: r.get(0),
        nonce: r.get(1),
        ciphertext: r.get(2),
        signature: r.get(3),
    }))
}

pub async fn get_payload(
    pool: &SqlitePool,
    device_token: &[u8],
    version: i64,
) -> Result<Option<PayloadRow>> {
    let row = sqlx::query(
        r#"
        SELECT version, nonce, ciphertext, signature
        FROM payloads
        WHERE device_token = ?1 AND version = ?2
        "#,
    )
    .bind(device_token)
    .bind(version)
    .fetch_optional(pool)
    .await?;

    Ok(row.map(|r| PayloadRow {
        version: r.get(0),
        nonce: r.get(1),
        ciphertext: r.get(2),
        signature: r.get(3),
    }))
}

// ── scripts ───────────────────────────────────────────────────────────────

pub struct ScriptRow {
    pub version: i64,
    pub script: Vec<u8>,
    pub signature: Vec<u8>,
}

pub async fn insert_script(
    pool: &SqlitePool,
    device_token: &[u8],
    version: i64,
    script: &[u8],
    signature: &[u8; 64],
) -> Result<()> {
    sqlx::query(
        r#"
        INSERT INTO scripts (device_token, version, script, signature, created_at)
        VALUES (?1, ?2, ?3, ?4, ?5)
        "#,
    )
    .bind(device_token)
    .bind(version)
    .bind(script)
    .bind(&signature[..])
    .bind(now_unix())
    .execute(pool)
    .await
    .context("insert script")?;
    Ok(())
}

pub async fn latest_script(
    pool: &SqlitePool,
    device_token: &[u8],
) -> Result<Option<ScriptRow>> {
    let row = sqlx::query(
        r#"
        SELECT version, script, signature
        FROM scripts
        WHERE device_token = ?1
        ORDER BY version DESC
        LIMIT 1
        "#,
    )
    .bind(device_token)
    .fetch_optional(pool)
    .await?;

    Ok(row.map(|r| ScriptRow {
        version: r.get(0),
        script: r.get(1),
        signature: r.get(2),
    }))
}

pub async fn get_script(
    pool: &SqlitePool,
    device_token: &[u8],
    version: i64,
) -> Result<Option<ScriptRow>> {
    let row = sqlx::query(
        r#"
        SELECT version, script, signature
        FROM scripts
        WHERE device_token = ?1 AND version = ?2
        "#,
    )
    .bind(device_token)
    .bind(version)
    .fetch_optional(pool)
    .await?;

    Ok(row.map(|r| ScriptRow {
        version: r.get(0),
        script: r.get(1),
        signature: r.get(2),
    }))
}

// ── telemetry ─────────────────────────────────────────────────────────────

pub async fn record_telemetry(
    pool: &SqlitePool,
    device_token: &[u8],
    body: &[u8],
) -> Result<()> {
    sqlx::query(
        r#"
        INSERT INTO telemetry (device_token, body, received_at)
        VALUES (?1, ?2, ?3)
        "#,
    )
    .bind(device_token)
    .bind(body)
    .bind(now_unix())
    .execute(pool)
    .await?;
    Ok(())
}
