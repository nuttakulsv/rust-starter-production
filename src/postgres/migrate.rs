use sha2::{Digest, Sha256};
use sqlx::PgPool;
use thiserror::Error;

pub const MIGRATIONS: &[(i32, &[u8])] = &[(1, include_bytes!("migrations/001_init.sql"))];

#[derive(Debug, Error)]
pub enum MigrationError {
    #[error("invalid migration sequence")]
    Sequence,
    #[error("database contains unknown migrations or gaps in history")]
    History,
    #[error("migration {0:03} checksum mismatch")]
    Checksum(i32),
    #[error("migration script is not UTF-8")]
    Encoding,
    #[error("database migration failed")]
    Database(#[from] sqlx::Error),
}

fn checksum_for(script: &[u8]) -> String {
    Sha256::digest(script)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub async fn migrate(pool: &PgPool) -> Result<(), MigrationError> {
    migrate_scripts(pool, MIGRATIONS).await
}

pub async fn migrate_scripts(
    pool: &PgPool,
    scripts: &[(i32, &'static [u8])],
) -> Result<(), MigrationError> {
    if scripts.first().is_some_and(|(version, _)| *version <= 0)
        || scripts.windows(2).any(|pair| pair[0].0 >= pair[1].0)
    {
        return Err(MigrationError::Sequence);
    }
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut *tx)
        .await?;
    // Same lock as Go, before even inspecting the history table.
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtextextended('go-starter-production:migrations', 0))",
    )
    .execute(&mut *tx)
    .await?;
    let exists: bool = sqlx::query_scalar("SELECT to_regclass('schema_migrations') IS NOT NULL")
        .fetch_one(&mut *tx)
        .await?;
    if !exists {
        sqlx::query("CREATE TABLE schema_migrations (version integer PRIMARY KEY, checksum text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())")
            .execute(&mut *tx).await?;
    }
    let history: Vec<(i32, String)> =
        sqlx::query_as("SELECT version, checksum FROM schema_migrations ORDER BY version")
            .fetch_all(&mut *tx)
            .await?;
    if history.len() > scripts.len() {
        return Err(MigrationError::History);
    }
    for ((version, script), (recorded, checksum)) in scripts.iter().zip(&history) {
        if version != recorded {
            return Err(MigrationError::History);
        }
        if checksum_for(script) != *checksum {
            return Err(MigrationError::Checksum(*version));
        }
    }
    for (version, script) in &scripts[history.len()..] {
        let sql = std::str::from_utf8(script).map_err(|_| MigrationError::Encoding)?;
        sqlx::raw_sql(sql).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO schema_migrations (version, checksum) VALUES ($1, $2)")
            .bind(version)
            .bind(checksum_for(script))
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(())
}

// API credentials can read only the explicitly granted projection.
pub async fn check_api_schema(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT id, email, name, role, created_at, token_version FROM users LIMIT 0")
        .execute(pool)
        .await?;
    Ok(())
}
