//! Profile and directory SQL. Explicit projections stay inside the split
//! API role's column grants (deploy/roles.sql).
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct User {
    pub id: Uuid,
    pub email: String,
    pub name: String,
    pub role: String,
    pub created_at: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PageMeta {
    pub page: i32,
    pub limit: i32,
    pub total: i64,
    pub total_pages: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserPage {
    pub data: Vec<User>,
    pub meta: PageMeta,
}

type Row = (Uuid, String, String, String, DateTime<Utc>);

/// Go's RFC3339Nano: UTC with trailing fractional zeros dropped.
fn rfc3339(at: DateTime<Utc>) -> String {
    let text = at.to_rfc3339_opts(SecondsFormat::Nanos, true);
    let text = text.trim_end_matches('Z').trim_end_matches('0');
    format!("{}Z", text.trim_end_matches('.'))
}

impl From<Row> for User {
    fn from((id, email, name, role, created_at): Row) -> Self {
        Self {
            id,
            email,
            name,
            role,
            created_at: rfc3339(created_at),
        }
    }
}

pub async fn find(pool: &PgPool, id: Uuid) -> sqlx::Result<Option<User>> {
    let row: Option<Row> =
        sqlx::query_as("SELECT id, email, name, role, created_at FROM users WHERE id = $1")
            .bind(id)
            .fetch_optional(pool)
            .await?;
    Ok(row.map(User::from))
}

pub async fn rename(pool: &PgPool, id: Uuid, name: &str) -> sqlx::Result<Option<User>> {
    let row: Option<Row> = sqlx::query_as(
        "UPDATE users SET name = $2, updated_at = now() WHERE id = $1 \
         RETURNING id, email, name, role, created_at",
    )
    .bind(id)
    .bind(name)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(User::from))
}

pub async fn list(pool: &PgPool, page: i32, limit: i32) -> sqlx::Result<UserPage> {
    // Count and page must describe the same snapshot during concurrent writes.
    let mut tx = pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .await?;
    // count(id), not count(*): the API role has column grants only.
    let total: i64 = sqlx::query_scalar("SELECT count(id) FROM users")
        .fetch_one(&mut *tx)
        .await?;
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT id, email, name, role, created_at FROM users \
         ORDER BY created_at DESC, id DESC LIMIT $1 OFFSET $2",
    )
    .bind(i64::from(limit))
    .bind(i64::from(page - 1) * i64::from(limit))
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(UserPage {
        data: rows.into_iter().map(User::from).collect(),
        meta: PageMeta {
            page,
            limit,
            total,
            total_pages: (total + i64::from(limit) - 1) / i64::from(limit),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_timestamps() {
        for (micros, text) in [
            (0, "2026-12-22T10:00:00Z"),
            (120_000, "2026-12-22T10:00:00.12Z"),
            (123_456, "2026-12-22T10:00:00.123456Z"),
        ] {
            let at = DateTime::parse_from_rfc3339("2026-12-22T17:00:00+07:00").unwrap()
                + chrono::TimeDelta::microseconds(micros);
            assert_eq!(rfc3339(at.with_timezone(&Utc)), text);
        }
    }
}
