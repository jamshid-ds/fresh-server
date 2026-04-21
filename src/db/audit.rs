use anyhow::Result;
use sqlx::SqlitePool;

use super::now_unix;

/// Append one audit row. `device_token` may be None (e.g. unknown-token
/// rejections before we identified the device).
pub async fn record(
    pool: &SqlitePool,
    device_token: Option<&[u8]>,
    endpoint: &str,
    remote_ip: &str,
    status: u16,
    detail: Option<&str>,
) -> Result<()> {
    sqlx::query(
        r#"
        INSERT INTO audit_log
            (device_token, endpoint, remote_ip, status, created_at, detail)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6)
        "#,
    )
    .bind(device_token)
    .bind(endpoint)
    .bind(remote_ip)
    .bind(status as i64)
    .bind(now_unix())
    .bind(detail)
    .execute(pool)
    .await?;
    Ok(())
}
