use crate::support::{
    Starter, client,
    cluster::{Cluster, pool},
};
use rust_starter_production::postgres::{
    migrate,
    migrate::{MIGRATIONS, MigrationError, migrate_scripts},
};
use serde_json::Value;
use std::{
    io::{BufRead, BufReader},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

pub async fn cases(cluster: &mut Cluster) {
    let case = cluster.case().await;
    migrate(&case.pool).await.unwrap();
    migrate(&case.pool).await.unwrap();
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM schema_migrations")
        .fetch_one(&case.pool)
        .await
        .unwrap();
    assert_eq!(count, 1);
    cluster.drop_case(case).await;

    let case = cluster.case().await;
    let other = pool(&case.url).await;
    let (a, b) = tokio::join!(migrate(&case.pool), migrate(&other));
    a.unwrap();
    b.unwrap();
    other.close().await;
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM schema_migrations")
        .fetch_one(&case.pool)
        .await
        .unwrap();
    assert_eq!(count, 1);
    sqlx::query("UPDATE schema_migrations SET checksum='drift'")
        .execute(&case.pool)
        .await
        .unwrap();
    assert!(matches!(
        migrate(&case.pool).await,
        Err(MigrationError::Checksum(1))
    ));
    cluster.drop_case(case).await;

    let case = cluster.case().await;
    let broken: &[(i32, &'static [u8])] = &[
        MIGRATIONS[0],
        (2, b"CREATE TABLE partial (id int); INVALID SQL;"),
    ];
    assert!(migrate_scripts(&case.pool, broken).await.is_err());
    let absent: bool = sqlx::query_scalar("SELECT to_regclass('schema_migrations') IS NULL AND to_regclass('users') IS NULL AND to_regclass('partial') IS NULL").fetch_one(&case.pool).await.unwrap();
    assert!(absent);
    migrate(&case.pool).await.unwrap();
    sqlx::query("INSERT INTO schema_migrations(version,checksum) VALUES(5,'unknown')")
        .execute(&case.pool)
        .await
        .unwrap();
    assert!(matches!(
        migrate(&case.pool).await,
        Err(MigrationError::History)
    ));
    cluster.drop_case(case).await;

    let case = cluster.case().await;
    migrate(&case.pool).await.unwrap();
    sqlx::query("INSERT INTO users(email,password_hash,name) VALUES('persist@example.com','hash','Persist')").execute(&case.pool).await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut starter = Starter::spawn(dir.path(), &case.url, false);
    let client = client();
    starter.wait_ready(&client).await;
    case.pool.close().await;
    cluster.stop().await;
    for path in [
        starter.public("/health/ready"),
        starter.management("/actuator/health/readiness"),
    ] {
        let r = client.get(path).send().await.unwrap();
        assert_eq!(r.status(), 503);
        assert_eq!(r.json::<Value>().await.unwrap()["status"], "DOWN");
    }
    assert_eq!(
        client
            .get(starter.public("/health/live"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert!(!starter.healthcheck());
    starter.stop();
    let password_path = cluster.directory.path().join("password");
    let password_before = std::fs::read(&password_path).unwrap();
    let key_before = std::fs::read(dir.path().join("key.pem")).unwrap();
    assert_eq!(password_before.len(), 64);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&password_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    let name = case.name.clone();
    drop(case);
    cluster.restart().await;
    assert_eq!(std::fs::read(&password_path).unwrap(), password_before);
    assert_eq!(
        std::fs::read(dir.path().join("key.pem")).unwrap(),
        key_before
    );
    let url = cluster.server.url(&name);
    let pg = pool(&url).await;
    migrate(&pg).await.unwrap();
    let name_found: String =
        sqlx::query_scalar("SELECT name FROM users WHERE email='persist@example.com'")
            .fetch_one(&pg)
            .await
            .unwrap();
    assert_eq!(name_found, "Persist");
    let mut starter = Starter::spawn(dir.path(), &url, false);
    starter.wait_ready(&client).await;
    starter.stop();
    cluster
        .drop_case(crate::support::cluster::Case {
            name,
            url,
            pool: pg,
        })
        .await;
    println!(
        "postgres: idempotence, concurrent migration, drift, rollback, unknown history, readiness and persistence passed"
    );
}

pub fn parent_death() {
    let directory = tempfile::tempdir().unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .arg("--parent-death-child")
        .arg(directory.path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let port = line.trim().parse::<u16>().unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    let deadline = Instant::now() + Duration::from_secs(35);
    while directory.path().join("data/postmaster.pid").exists()
        || std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
    {
        assert!(Instant::now() < deadline, "postmaster survived its parent");
        std::thread::sleep(Duration::from_millis(100));
    }
    println!("postgres: parent-death cleanup passed");
}
