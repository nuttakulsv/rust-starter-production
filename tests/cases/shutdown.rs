//! Go's TestShutdownCommitsInFlight: a real profile write held on a
//! PostgreSQL row lock across SIGTERM still commits. Readiness fails first,
//! liveness stays up through the propagation delay, then the drain waits.
use crate::support::{
    Starter,
    api::{Api, ORIGINAL_PASSWORD, bearer, expect, unique_email},
    client,
    cluster::Cluster,
};
use reqwest::Method;
use serde_json::json;
use std::time::{Duration, Instant};

const PROPAGATION: Duration = Duration::from_millis(500);

pub async fn cases(cluster: &Cluster) {
    let case = cluster.case().await;
    let dir = tempfile::tempdir().unwrap();
    let client = client();
    let mut starter = Starter::spawn_with(
        dir.path(),
        &case.url,
        false,
        &[("SHUTDOWN_PROPAGATION_DELAY", "500ms")],
    );
    starter.wait_ready(&client).await;
    let api = Api::new(vec![starter.public("")]);
    let email = unique_email();
    let pair = api.register(&email, ORIGINAL_PASSWORD).await;
    let mut tx = case.pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM users WHERE email = $1 FOR UPDATE")
        .bind(&email)
        .execute(&mut *tx)
        .await
        .unwrap();
    let write = tokio::spawn({
        let (api, auth) = (api.clone(), bearer(&pair));
        async move {
            let body = json!({"name": "After"});
            api.request(0, Method::PATCH, "/v1/users/me", Some(body), &auth)
                .await
        }
    });
    // The update must be waiting for our lock before the signal.
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let blocked: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
             WHERE pid <> pg_backend_pid() AND wait_event_type = 'Lock' \
             AND query LIKE 'UPDATE users SET name = $2%')",
        )
        .fetch_one(&case.pool)
        .await
        .unwrap();
        if blocked {
            break;
        }
        assert!(!write.is_finished(), "write returned before lock release");
        assert!(Instant::now() < deadline, "write never reached the lock");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    starter.terminate();
    let deadline = Instant::now() + PROPAGATION;
    let status = async |path: &str| {
        let response = client.get(starter.management(path)).send().await;
        response.map(|r| r.status().as_u16()).unwrap_or(0)
    };
    while status("/actuator/health/readiness").await != 503 {
        assert!(
            Instant::now() < deadline,
            "readiness did not fail during propagation"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(status("/actuator/health/liveness").await, 200);
    // Release the row after the propagation delay, while the drain waits.
    tokio::time::sleep(PROPAGATION).await;
    tx.commit().await.unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(5), write)
        .await
        .expect("in-flight write did not complete")
        .unwrap();
    expect(&reply, 200, "");
    let stopping = Instant::now();
    starter.wait().unwrap();
    assert!(
        stopping.elapsed() < Duration::from_secs(5),
        "application did not stop after the write"
    );
    let name: String = sqlx::query_scalar("SELECT name FROM users WHERE email = $1")
        .bind(&email)
        .fetch_one(&case.pool)
        .await
        .unwrap();
    assert_eq!(name, "After", "write did not commit");
    cluster.drop_case(case).await;
    println!("shutdown: a write held across SIGTERM committed after readiness failed");
}
