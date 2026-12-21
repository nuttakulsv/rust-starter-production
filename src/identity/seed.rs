use super::{Failure, Service, service::BUDGET};
use tokio::time::timeout;

impl Service {
    /// Creates the admin, or promotes an existing user only after verifying the
    /// configured password. A mismatch leaves the existing user alone.
    pub async fn seed_admin(&self, email: &str, password: &str) -> Result<(), Failure> {
        if email.is_empty() || password.is_empty() {
            return Ok(());
        }
        let mut found = self.user_by_email(email).await?;
        if found.is_none() {
            let hash = self.passwords.hash(password).await?;
            let inserted = timeout(
                BUDGET,
                sqlx::query(
                    "INSERT INTO users (email, name, password_hash, role) VALUES ($1, 'Admin', $2, 'admin')
                     ON CONFLICT (email) DO NOTHING",
                )
                .bind(email)
                .bind(&hash)
                .execute(&self.pool),
            )
            .await??
            .rows_affected();
            if inserted == 1 {
                return Ok(());
            }
            // Another replica or a registration won the insert: apply the
            // promotion rules to its row instead of failing startup.
            found = self.user_by_email(email).await?;
        }
        let user = found.ok_or(Failure::Internal)?;
        if user.role == "admin" {
            return Ok(());
        }
        if !self.passwords.verify(password, &user.password_hash).await? {
            tracing::warn!("Configured admin password does not match existing user");
            return Ok(());
        }
        // A concurrently changed password must prevent promotion.
        timeout(
            BUDGET,
            sqlx::query(
                "UPDATE users SET role = 'admin', updated_at = now()
                 WHERE id = $1 AND password_hash = $2 AND token_version = $3",
            )
            .bind(user.id)
            .bind(&user.password_hash)
            .bind(user.token_version)
            .execute(&self.pool),
        )
        .await??;
        Ok(())
    }
}
