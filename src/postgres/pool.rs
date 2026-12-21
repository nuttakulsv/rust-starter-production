use sqlx::{
    PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};
use std::time::Duration;

#[derive(Clone)]
pub struct DatabaseConfig {
    pub url: String,
    pub username: String,
    pub password: String,
    pub max_connections: u32,
}

impl DatabaseConfig {
    pub fn connect_options(&self) -> Result<PgConnectOptions, &'static str> {
        let url = self
            .url
            .strip_prefix("jdbc:postgresql://")
            .map(|rest| format!("postgresql://{rest}"))
            .unwrap_or_else(|| self.url.clone());
        if !(url.starts_with("postgres://") || url.starts_with("postgresql://")) {
            return Err(
                "DATABASE_URL: must be a postgres://, postgresql:// or jdbc:postgresql:// URL",
            );
        }
        let mut options: PgConnectOptions = url.parse().map_err(|_| "DATABASE_URL: is invalid")?;
        if self.max_connections == 0 {
            return Err("DATABASE_POOL_MAX: must be at least 1");
        }
        if !self.username.is_empty() {
            options = options.username(&self.username);
        }
        if !self.password.is_empty() {
            options = options.password(&self.password);
        }
        Ok(options.options([
            ("statement_timeout", "5000"),
            ("lock_timeout", "5000"),
            ("idle_in_transaction_session_timeout", "5000"),
        ]))
    }
}

pub async fn open(config: &DatabaseConfig) -> Result<PgPool, &'static str> {
    let options = config.connect_options()?;
    tokio::time::timeout(
        Duration::from_secs(5),
        PgPoolOptions::new()
            .min_connections(0)
            .max_connections(config.max_connections)
            .acquire_timeout(Duration::from_secs(2))
            .idle_timeout(Duration::from_secs(600))
            .max_lifetime(Duration::from_secs(1800))
            .connect_with(options),
    )
    .await
    .map_err(|_| "database connection check failed")?
    .map_err(|_| "database connection check failed")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn urls_and_overrides() {
        for url in [
            "postgres://old:pass@localhost/starter",
            "postgresql://localhost/starter",
            "jdbc:postgresql://localhost/starter",
        ] {
            let options = DatabaseConfig {
                url: url.into(),
                username: "app".into(),
                password: "override".into(),
                max_connections: 2,
            }
            .connect_options()
            .unwrap();
            assert_eq!(options.get_username(), "app");
            assert_eq!(options.get_database(), Some("starter"));
        }
        let error = DatabaseConfig {
            url: "postgres://user:password-secret@localhost:bad/starter".into(),
            username: "".into(),
            password: "".into(),
            max_connections: 1,
        }
        .connect_options()
        .unwrap_err();
        assert!(!error.contains("password-secret"));
    }
}
