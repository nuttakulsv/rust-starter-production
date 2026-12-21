//! SQL shared by the session transactions. Helpers that take part in a
//! transaction borrow its connection, so they cannot reach the pool instead.
use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use uuid::Uuid;

pub struct User {
    pub id: Uuid,
    pub role: String,
    pub password_hash: String,
    pub token_version: i32,
}

pub struct Refresh {
    pub id: Uuid,
    pub user_id: Uuid,
    pub family_id: Uuid,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

/// Serializes every session mutation of one user across processes. The UUID
/// cast gives every issuer the same canonical text key.
pub async fn lock_user(conn: &mut PgConnection, user_id: Uuid) -> sqlx::Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1::uuid::text, 0))")
        .bind(user_id)
        .execute(conn)
        .await
        .map(drop)
}

pub type UserRow = (Uuid, String, String, i32);
type RefreshRow = (Uuid, Uuid, Uuid, DateTime<Utc>, Option<DateTime<Utc>>);

impl From<UserRow> for User {
    fn from((id, role, password_hash, token_version): UserRow) -> Self {
        Self {
            id,
            role,
            password_hash,
            token_version,
        }
    }
}

impl From<RefreshRow> for Refresh {
    fn from((id, user_id, family_id, expires_at, revoked_at): RefreshRow) -> Self {
        Self {
            id,
            user_id,
            family_id,
            expires_at,
            revoked_at,
        }
    }
}

pub async fn user_by_id(conn: &mut PgConnection, id: Uuid) -> sqlx::Result<Option<User>> {
    let row: Option<UserRow> =
        sqlx::query_as("SELECT id, role, password_hash, token_version FROM users WHERE id = $1")
            .bind(id)
            .fetch_optional(conn)
            .await?;
    Ok(row.map(User::from))
}

pub async fn user_by_email(conn: &mut PgConnection, email: &str) -> sqlx::Result<Option<User>> {
    let row: Option<UserRow> =
        sqlx::query_as("SELECT id, role, password_hash, token_version FROM users WHERE email = $1")
            .bind(email)
            .fetch_optional(conn)
            .await?;
    Ok(row.map(User::from))
}

pub async fn refresh_by_hash(conn: &mut PgConnection, hash: &str) -> sqlx::Result<Option<Refresh>> {
    let row: Option<RefreshRow> = sqlx::query_as(
        "SELECT id, user_id, family_id, expires_at, revoked_at FROM refresh_tokens WHERE token_hash = $1",
    )
    .bind(hash)
    .fetch_optional(conn)
    .await?;
    Ok(row.map(Refresh::from))
}

pub async fn refresh_by_id(conn: &mut PgConnection, id: Uuid) -> sqlx::Result<Option<Refresh>> {
    let row: Option<RefreshRow> = sqlx::query_as(
        "SELECT id, user_id, family_id, expires_at, revoked_at FROM refresh_tokens WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(conn)
    .await?;
    Ok(row.map(Refresh::from))
}

pub async fn revoke_family(
    conn: &mut PgConnection,
    family_id: Uuid,
    now: DateTime<Utc>,
) -> sqlx::Result<()> {
    sqlx::query(
        "UPDATE refresh_tokens SET revoked_at = $2 WHERE family_id = $1 AND revoked_at IS NULL",
    )
    .bind(family_id)
    .bind(now)
    .execute(conn)
    .await
    .map(drop)
}

/// Removes fully expired families; an expired parent stays as replay
/// evidence while any descendant lives.
pub async fn cleanup_expired(
    conn: &mut PgConnection,
    user_id: Uuid,
    now: DateTime<Utc>,
) -> sqlx::Result<()> {
    sqlx::query(
        "DELETE FROM refresh_tokens t WHERE t.user_id = $1 AND t.expires_at < $2
         AND NOT EXISTS (SELECT 1 FROM refresh_tokens f WHERE f.family_id = t.family_id AND f.expires_at >= $2)",
    )
    .bind(user_id)
    .bind(now)
    .execute(conn)
    .await
    .map(drop)
}
