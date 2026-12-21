use localpg::Postgres;
use rust_starter_production::postgres::{self, DatabaseConfig};
use sqlx::PgPool;
use std::sync::OnceLock;
use tempfile::TempDir;
use uuid::Uuid;

pub struct Cluster {
    pub server: Postgres,
    pub directory: TempDir,
    pub admin: PgPool,
}
pub struct Case {
    pub name: String,
    pub url: String,
    pub pool: PgPool,
}

pub async fn pool(url: &str) -> PgPool {
    postgres::open(&DatabaseConfig {
        url: url.into(),
        username: String::new(),
        password: String::new(),
        max_connections: 10,
    })
    .await
    .expect("authenticated PostgreSQL connection")
}

impl Case {
    /// Applies deploy/roles.sql to this database (after a migration) and
    /// returns its URL for `starter_api`. Roles are cluster-wide, grants per
    /// database; one password per run keeps every earlier URL valid.
    pub async fn restricted_url(&self) -> String {
        static PASSWORD: OnceLock<String> = OnceLock::new();
        // Hex only, safe to inline: ALTER ROLE takes no bind parameters.
        let password = PASSWORD.get_or_init(|| Uuid::new_v4().simple().to_string());
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'starter_api')",
        )
        .fetch_one(&self.pool)
        .await
        .unwrap();
        let roles: String = include_str!("../../deploy/roles.sql")
            .lines()
            .filter(|line| !(exists && line.starts_with("CREATE ROLE")))
            .collect::<Vec<_>>()
            .join("\n");
        sqlx::raw_sql(sqlx::AssertSqlSafe(roles))
            .execute(&self.pool)
            .await
            .unwrap();
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
            "ALTER ROLE starter_api PASSWORD '{password}'"
        )))
        .execute(&self.pool)
        .await
        .unwrap();
        let mut url = reqwest::Url::parse(&self.url).unwrap();
        url.set_username("starter_api").unwrap();
        url.set_password(Some(password)).unwrap();
        url.into()
    }
}

impl Cluster {
    pub async fn start() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let server = Postgres::start(directory.path()).unwrap();
        let admin = pool(&server.url("postgres")).await;
        Self {
            server,
            directory,
            admin,
        }
    }
    pub async fn case(&self) -> Case {
        let name = format!("case_{}", Uuid::new_v4().simple());
        sqlx::raw_sql("SELECT 1")
            .execute(&self.admin)
            .await
            .unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .execute(&self.admin)
            .await
            .unwrap();
        let url = self.server.url(&name);
        let pool = pool(&url).await;
        Case { name, url, pool }
    }
    pub async fn drop_case(&self, case: Case) {
        case.pool.close().await;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP DATABASE {} WITH (FORCE)",
            case.name
        )))
        .execute(&self.admin)
        .await
        .unwrap();
    }
    pub async fn restart(&mut self) {
        self.admin.close().await;
        self.server.stop().unwrap();
        self.server = Postgres::start(self.directory.path()).unwrap();
        self.admin = pool(&self.server.url("postgres")).await;
    }
    pub async fn stop(&mut self) {
        self.admin.close().await;
        self.server.stop().unwrap();
    }
}
