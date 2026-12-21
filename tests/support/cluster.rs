use localpg::Postgres;
use rust_starter_production::postgres::{self, DatabaseConfig};
use sqlx::PgPool;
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
