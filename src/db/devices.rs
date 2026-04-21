use anyhow::Result;
use sqlx::{Row, SqlitePool};

use super::now_unix;

#[derive(Debug, Clone)]
pub struct Device {
    pub device_token: Vec<u8>,
    pub device_id: String,
    pub device_serial: Option<String>,
    pub hw_hash: Option<Vec<u8>>,
    pub seed: Option<Vec<u8>>,
    pub registration_count: i64,
    pub approval_state: String,
}

/// Fetch by raw 32-byte token.
pub async fn get_by_token(pool: &SqlitePool, device_token: &[u8]) -> Result<Option<Device>> {
    let row = sqlx::query(
        r#"
        SELECT device_token, device_id, device_serial, hw_hash, seed,
               registration_count, approval_state
        FROM devices
        WHERE device_token = ?1
        "#,
    )
    .bind(device_token)
    .fetch_optional(pool)
    .await?;

    Ok(row.map(|r| Device {
        device_token: r.get(0),
        device_id: r.get(1),
        device_serial: r.get(2),
        hw_hash: r.get(3),
        seed: r.get(4),
        registration_count: r.get(5),
        approval_state: r.get(6),
    }))
}

pub async fn get_by_serial(pool: &SqlitePool, serial: &str) -> Result<Option<Device>> {
    let row = sqlx::query(
        r#"
        SELECT device_token, device_id, device_serial, hw_hash, seed,
               registration_count, approval_state
        FROM devices
        WHERE device_serial = ?1
        "#,
    )
    .bind(serial)
    .fetch_optional(pool)
    .await?;

    Ok(row.map(|r| Device {
        device_token: r.get(0),
        device_id: r.get(1),
        device_serial: r.get(2),
        hw_hash: r.get(3),
        seed: r.get(4),
        registration_count: r.get(5),
        approval_state: r.get(6),
    }))
}

/// Insert a pre-provisioned device. Called by the `provision` CLI subcommand.
/// `seed` is NULL until the first successful /register.
pub async fn insert(
    pool: &SqlitePool,
    device_token: &[u8],
    device_id: &str,
    hw_hash: &[u8],
    hw_params_json: Option<&str>,
) -> Result<()> {
    sqlx::query(
        r#"
        INSERT INTO devices (device_token, device_id, hw_hash, hw_params, created_at)
        VALUES (?1, ?2, ?3, ?4, ?5)
        "#,
    )
    .bind(device_token)
    .bind(device_id)
    .bind(hw_hash)
    .bind(hw_params_json)
    .bind(now_unix())
    .execute(pool)
    .await?;
    Ok(())
}

/// Atomically increment the registration counter and stash the derived seed.
///
/// Runs inside a transaction so concurrent /register calls for the same
/// device_token don't race on the counter. `device_serial` is recorded on
/// first ceremony and from then on must match.
pub async fn complete_registration(
    pool: &SqlitePool,
    device_token: &[u8],
    device_serial: &str,
    seed: &[u8; 32],
    threshold: u32,
) -> Result<RegistrationOutcome> {
    let mut tx = pool.begin().await?;

    let row = sqlx::query(
        r#"
        SELECT device_id, device_serial, registration_count, approval_state
        FROM devices
        WHERE device_token = ?1
        "#,
    )
    .bind(device_token)
    .fetch_optional(&mut *tx)
    .await?;

    let Some(row) = row else {
        return Ok(RegistrationOutcome::Unknown);
    };

    let device_id: String = row.get(0);
    let existing_serial: Option<String> = row.get(1);
    let count: i64 = row.get(2);
    let approval_state: String = row.get(3);

    if approval_state == "blocked" {
        return Ok(RegistrationOutcome::Blocked);
    }

    if let Some(existing) = existing_serial.as_deref() {
        if existing != device_serial {
            return Ok(RegistrationOutcome::SerialMismatch);
        }
    }

    let new_count = count + 1;
    let new_state = if new_count as u32 > threshold && approval_state == "auto" {
        "requires_review"
    } else {
        approval_state.as_str()
    };

    sqlx::query(
        r#"
        UPDATE devices
        SET seed = ?1,
            seed_derived_at = ?2,
            registration_count = ?3,
            last_registration = ?2,
            device_serial = COALESCE(device_serial, ?4),
            approval_state = ?5
        WHERE device_token = ?6
        "#,
    )
    .bind(&seed[..])
    .bind(now_unix())
    .bind(new_count)
    .bind(device_serial)
    .bind(new_state)
    .bind(device_token)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    if new_state == "requires_review" {
        return Ok(RegistrationOutcome::RateLimited {
            device_id,
            count: new_count,
        });
    }

    Ok(RegistrationOutcome::Ok {
        device_id,
        count: new_count,
    })
}

#[derive(Debug)]
pub enum RegistrationOutcome {
    Ok { device_id: String, count: i64 },
    Unknown,
    Blocked,
    SerialMismatch,
    RateLimited { device_id: String, count: i64 },
}

/// Look up `device_token` by `device_id` (operator-facing identifier).
pub async fn token_for_device_id(pool: &SqlitePool, device_id: &str) -> Result<Option<Vec<u8>>> {
    let row = sqlx::query("SELECT device_token FROM devices WHERE device_id = ?1")
        .bind(device_id)
        .fetch_optional(pool)
        .await?;
    Ok(row.map(|r| r.get::<Vec<u8>, _>(0)))
}

/// Reset registration counter to zero and return the device to `auto`.
/// Used after a `requires_review` case has been manually inspected.
pub async fn approve(pool: &SqlitePool, device_id: &str) -> Result<bool> {
    let res = sqlx::query(
        r#"
        UPDATE devices
        SET registration_count = 0,
            approval_state = 'auto'
        WHERE device_id = ?1
        "#,
    )
    .bind(device_id)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() > 0)
}

/// Permanently block a device. All requests will be rejected.
pub async fn block(pool: &SqlitePool, device_id: &str) -> Result<bool> {
    let res = sqlx::query("UPDATE devices SET approval_state = 'blocked' WHERE device_id = ?1")
        .bind(device_id)
        .execute(pool)
        .await?;
    Ok(res.rows_affected() > 0)
}

/// Reverse a previous `block`.
pub async fn unblock(pool: &SqlitePool, device_id: &str) -> Result<bool> {
    let res = sqlx::query(
        r#"
        UPDATE devices
        SET approval_state = 'auto'
        WHERE device_id = ?1 AND approval_state = 'blocked'
        "#,
    )
    .bind(device_id)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() > 0)
}
