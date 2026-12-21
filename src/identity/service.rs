use super::{
    ChangePasswordInput, Failure, LoginInput, Metrics, RegisterInput, TokenPair,
    password::HashGate,
    store::{self, Refresh, User, UserRow},
};
use crate::token::{Claims, Issuer};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, TimeDelta, Utc};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Transaction};
use std::time::Duration;
use tokio::time::timeout;
use uuid::Uuid;

/// Each database phase gets this budget, including the lock wait. A dropped
/// or timed-out transaction rolls back and releases the user lock.
pub(super) const BUDGET: Duration = Duration::from_secs(5);

type Tx = Transaction<'static, Postgres>;

/// Session operations against a shared PostgreSQL pool.
pub struct Service {
    pub(super) pool: PgPool,
    issuer: Issuer,
    refresh_ttl: TimeDelta,
    pub(super) passwords: HashGate,
    dummy_hash: String,
    metrics: Metrics,
}

/// Stored form of a refresh token: unpadded base64url SHA-256 of its text.
pub fn digest(raw: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(raw.as_bytes()))
}

impl Service {
    /// Prepares the dummy hash that unknown emails are verified against.
    pub async fn new(
        pool: PgPool,
        issuer: Issuer,
        refresh_ttl: Duration,
        hash_concurrency: usize,
        metrics: Metrics,
    ) -> Result<Self, Failure> {
        let passwords = HashGate::new(hash_concurrency);
        let dummy_hash = passwords.hash(&Uuid::new_v4().to_string()).await?;
        Ok(Self {
            pool,
            issuer,
            refresh_ttl: TimeDelta::from_std(refresh_ttl).map_err(|_| Failure::Internal)?,
            passwords,
            dummy_hash,
            metrics,
        })
    }

    async fn begin(&self) -> sqlx::Result<Tx> {
        self.pool
            .begin_with("BEGIN ISOLATION LEVEL READ COMMITTED")
            .await
    }

    /// Reads outside any transaction; the connection returns before hashing.
    pub(super) async fn user_by_email(&self, email: &str) -> Result<Option<User>, Failure> {
        Ok(timeout(BUDGET, async {
            let mut conn = self.pool.acquire().await?;
            store::user_by_email(&mut conn, email).await
        })
        .await??)
    }

    /// Atomically creates a normal user and their first refresh family.
    pub async fn register(&self, input: RegisterInput) -> Result<TokenPair, Failure> {
        let hash = self.passwords.hash(&input.password).await?;
        timeout(BUDGET, async {
            let mut tx = self.begin().await?;
            let row: Option<UserRow> = sqlx::query_as(
                "INSERT INTO users (email, password_hash, name) VALUES ($1, $2, $3)
                 ON CONFLICT (email) DO NOTHING RETURNING id, role, password_hash, token_version",
            )
            .bind(&input.email)
            .bind(&hash)
            .bind(&input.name)
            .fetch_optional(&mut *tx)
            .await?;
            let user = row.map(User::from).ok_or(Failure::EmailTaken)?;
            self.issue_and_commit(tx, &user, Uuid::new_v4()).await
        })
        .await?
    }

    /// Verifies the stored or the dummy hash before opening a transaction,
    /// then issues only if the verified credentials still hold under the lock.
    pub async fn login(&self, input: LoginInput) -> Result<TokenPair, Failure> {
        let found = self.user_by_email(&input.email).await?;
        let hash = found
            .as_ref()
            .map_or(&self.dummy_hash, |u| &u.password_hash);
        let matched = self.passwords.verify(&input.password, hash).await?;
        let Some(user) = found.filter(|_| matched) else {
            return Err(self.login_failure());
        };
        timeout(BUDGET, async {
            let mut tx = self.begin().await?;
            store::lock_user(&mut tx, user.id).await?;
            let current = store::user_by_id(&mut tx, user.id)
                .await?
                .filter(|current| {
                    current.password_hash == user.password_hash
                        && current.token_version == user.token_version
                });
            let Some(current) = current else {
                return Err(self.login_failure());
            };
            self.issue_and_commit(tx, &current, Uuid::new_v4()).await
        })
        .await?
    }

    fn login_failure(&self) -> Failure {
        (self.metrics.login_failure)();
        Failure::Credentials
    }

    /// Rotates an unspent token within its family.
    pub async fn refresh(&self, raw: &str) -> Result<TokenPair, Failure> {
        timeout(BUDGET, async {
            let mut tx = self.begin().await?;
            let found = store::refresh_by_hash(&mut tx, &digest(raw))
                .await?
                .ok_or(Failure::RefreshInvalid)?;
            store::lock_user(&mut tx, found.user_id).await?;
            // READ COMMITTED: a new statement sees the row as the previous
            // lock holder left it.
            let stored = store::refresh_by_id(&mut tx, found.id)
                .await?
                .ok_or(Failure::RefreshInvalid)?;
            let now = Utc::now();
            if stored.revoked_at.is_some() {
                return Err(self.replay(tx, &stored, now).await);
            }
            if stored.expires_at <= now {
                return Err(Failure::RefreshExpired);
            }
            let claimed = sqlx::query(
                "UPDATE refresh_tokens SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL",
            )
            .bind(stored.id)
            .bind(now)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if claimed == 0 {
                let exists: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM refresh_tokens WHERE id = $1)",
                )
                .bind(stored.id)
                .fetch_one(&mut *tx)
                .await?;
                if !exists {
                    return Err(Failure::RefreshInvalid);
                }
                return Err(self.replay(tx, &stored, now).await);
            }
            let user = store::user_by_id(&mut tx, stored.user_id)
                .await?
                .ok_or(Failure::Credentials)?;
            self.issue_and_commit(tx, &user, stored.family_id).await
        })
        .await?
    }

    /// Revokes the family of a replayed token. A replay is a successful write
    /// with an unsuccessful HTTP outcome: nothing is counted or reported until
    /// the revocation has committed.
    async fn replay(&self, mut tx: Tx, stored: &Refresh, now: DateTime<Utc>) -> Failure {
        if store::revoke_family(&mut tx, stored.family_id, now)
            .await
            .is_err()
            || tx.commit().await.is_err()
        {
            return Failure::Internal;
        }
        (self.metrics.refresh_reuse)();
        tracing::warn!(user_id = %stored.user_id, family_id = %stored.family_id, "Refresh token reuse detected");
        Failure::RefreshReused
    }

    /// Revokes the family of a known token, including a spent one. An unknown
    /// token is a successful no-op.
    pub async fn logout(&self, raw: &str) -> Result<(), Failure> {
        timeout(BUDGET, async {
            let mut tx = self.begin().await?;
            let Some(stored) = store::refresh_by_hash(&mut tx, &digest(raw)).await? else {
                return Ok(());
            };
            store::lock_user(&mut tx, stored.user_id).await?;
            store::revoke_family(&mut tx, stored.family_id, Utc::now()).await?;
            Ok(tx.commit().await?)
        })
        .await?
    }

    /// Replaces the password and every refresh family in one transaction.
    pub async fn change_password(&self, input: ChangePasswordInput) -> Result<TokenPair, Failure> {
        let claims = input.claims;
        let user = timeout(BUDGET, async {
            let mut conn = self.pool.acquire().await?;
            store::user_by_id(&mut conn, claims.subject).await
        })
        .await??
        .filter(|user| user.token_version == claims.version)
        .ok_or(Failure::TokenInvalid)?;
        if !self
            .passwords
            .verify(&input.current_password, &user.password_hash)
            .await?
        {
            return Err(Failure::CurrentPassword);
        }
        let hash = self.passwords.hash(&input.new_password).await?;
        timeout(BUDGET, async {
            let mut tx = self.begin().await?;
            store::lock_user(&mut tx, user.id).await?;
            // The verified hash and the caller's version must still match.
            let row: Option<UserRow> = sqlx::query_as(
                "UPDATE users SET password_hash = $2, token_version = token_version + 1, updated_at = now()
                 WHERE id = $1 AND password_hash = $3 AND token_version = $4
                 RETURNING id, role, password_hash, token_version",
            )
            .bind(user.id)
            .bind(&hash)
            .bind(&user.password_hash)
            .bind(claims.version)
            .fetch_optional(&mut *tx)
            .await?;
            let updated = row.map(User::from).ok_or(Failure::TokenInvalid)?;
            sqlx::query("DELETE FROM refresh_tokens WHERE user_id = $1")
                .bind(user.id)
                .execute(&mut *tx)
                .await?;
            self.issue_and_commit(tx, &updated, Uuid::new_v4()).await
        })
        .await?
    }

    async fn issue_and_commit(
        &self,
        mut tx: Tx,
        user: &User,
        family: Uuid,
    ) -> Result<TokenPair, Failure> {
        let now = Utc::now();
        let mut random = [0u8; 32];
        getrandom::fill(&mut random).map_err(|_| Failure::Internal)?;
        let raw = URL_SAFE_NO_PAD.encode(random);
        store::cleanup_expired(&mut tx, user.id, now).await?;
        sqlx::query(
            "INSERT INTO refresh_tokens (user_id, family_id, token_hash, expires_at) VALUES ($1, $2, $3, $4)",
        )
        .bind(user.id)
        .bind(family)
        .bind(digest(&raw))
        .bind(now + self.refresh_ttl)
        .execute(&mut *tx)
        .await?;
        let claims = Claims {
            subject: user.id,
            role: user.role.clone(),
            version: user.token_version,
        };
        let access_token = self
            .issuer
            .issue(&claims, now)
            .map_err(|_| Failure::Internal)?;
        tx.commit().await?;
        Ok(TokenPair {
            token_type: "Bearer".into(),
            access_token,
            expires_in: self.issuer.expires_in(),
            refresh_token: raw,
        })
    }
}
