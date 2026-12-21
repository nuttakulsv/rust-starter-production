//! Port of Go's test/e2e/durability_test.go, plus the commit-failure and
//! cancellation cases of the Rust design.
use crate::support::{
    Topology,
    api::{Api, ORIGINAL_PASSWORD, Replicas, SEED_ADMIN, expect, expect_pair, unique_email},
    cluster::Cluster,
};
use chrono::Utc;
use rust_starter_production::{
    identity::{Failure, LoginInput, Metrics, Service, service::digest},
    token::{Issuer, Verifier},
};
use sqlx::PgPool;
use std::{
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::Duration,
};

pub async fn cases(cluster: &Cluster) {
    let replicas = Replicas::start(cluster, Topology::All).await;
    jwks(&replicas.api).await;
    refresh_digest_expiry_and_cleanup(&replicas).await;
    issuance_rollback(&replicas).await;
    admin_seed_and_metric_hooks(&replicas).await;
    concurrent_admin_seed(&replicas).await;
    replay_commit_failure(&replicas).await;
    cancellation_before_commit(&replicas).await;
    replicas.stop(cluster).await;
    println!(
        "durability: JWKS, digest, expiry, cleanup, rollback, seed, metric hooks, commit failure and cancellation passed"
    );
}

fn issuer(replicas: &Replicas) -> Issuer {
    Issuer::new(replicas.key(), Duration::from_secs(900))
}

struct Counters {
    failures: Arc<AtomicU32>,
    reuses: Arc<AtomicU32>,
}

async fn service(replicas: &Replicas, hash_concurrency: usize) -> (Service, Counters) {
    let counters = Counters {
        failures: Arc::default(),
        reuses: Arc::default(),
    };
    let (failures, reuses) = (counters.failures.clone(), counters.reuses.clone());
    let metrics = Metrics {
        login_failure: Arc::new(move || {
            failures.fetch_add(1, Ordering::SeqCst);
        }),
        refresh_reuse: Arc::new(move || {
            reuses.fetch_add(1, Ordering::SeqCst);
        }),
    };
    let service = Service::new(
        replicas.case.pool.clone(),
        issuer(replicas),
        Duration::from_secs(30 * 86400),
        hash_concurrency,
        metrics,
    )
    .await
    .unwrap();
    (service, counters)
}

async fn jwks(api: &Api) {
    let r = api
        .request(
            0,
            reqwest::Method::GET,
            "/.well-known/jwks.json",
            None,
            "Bearer ignored",
        )
        .await;
    expect(&r, 200, "");
    let set = r.json();
    let keys = set["keys"].as_array().unwrap();
    assert!(!keys.is_empty());
    for key in keys {
        assert!(
            key["kty"] == "OKP"
                && key["crv"] == "Ed25519"
                && key["alg"] == "EdDSA"
                && key["use"] == "sig"
                && key["x"].is_string()
                && key["kid"].is_string()
                && key.get("d").is_none(),
            "unexpected JWK {key}"
        );
    }
}

async fn expire(pool: &PgPool, raw: &str) {
    let updated = sqlx::query(
        "UPDATE refresh_tokens SET expires_at = now() - interval '1 second' WHERE token_hash = $1",
    )
    .bind(digest(raw))
    .execute(pool)
    .await
    .unwrap()
    .rows_affected();
    assert_eq!(updated, 1);
}

async fn refresh_digest_expiry_and_cleanup(replicas: &Replicas) {
    let (api, pool) = (&replicas.api, &replicas.case.pool);
    let email = unique_email();
    let pair = api.register(&email, ORIGINAL_PASSWORD).await;
    let stored: String = sqlx::query_scalar(
        "SELECT r.token_hash FROM refresh_tokens r JOIN users u ON u.id = r.user_id WHERE u.email = $1",
    )
    .bind(&email)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        stored,
        digest(&pair.refresh_token),
        "stored digest differs from SHA-256 of the token text"
    );
    expire(pool, &pair.refresh_token).await;
    expect(
        &api.refresh(0, &pair.refresh_token).await,
        401,
        "AUTH_REFRESH_EXPIRED",
    );
    expect(&api.logout(1, &pair.refresh_token).await, 204, "");
    expect(
        &api.refresh(0, &pair.refresh_token).await,
        401,
        "AUTH_REFRESH_REUSED",
    );
    let new_pair = api.login(&email, ORIGINAL_PASSWORD).await;
    // Issuance removes the fully expired family.
    expect(
        &api.refresh(1, &pair.refresh_token).await,
        401,
        "AUTH_REFRESH_INVALID",
    );
    let successor = expect_pair(&api.refresh(0, &new_pair.refresh_token).await, 200);
    expire(pool, &new_pair.refresh_token).await;
    api.login(&email, ORIGINAL_PASSWORD).await;
    // The expired parent remains as replay evidence while its child lives.
    expect(
        &api.refresh(1, &new_pair.refresh_token).await,
        401,
        "AUTH_REFRESH_REUSED",
    );
    expect(
        &api.refresh(0, &successor.refresh_token).await,
        401,
        "AUTH_REFRESH_REUSED",
    );
}

async fn issuance_rollback(replicas: &Replicas) {
    let (api, pool) = (&replicas.api, &replicas.case.pool);
    let pair = api
        .register(&format!("rollback-{}", unique_email()), ORIGINAL_PASSWORD)
        .await;
    sqlx::raw_sql(
        "CREATE FUNCTION e2e_reject_refresh() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
             IF EXISTS (SELECT 1 FROM users WHERE id = NEW.user_id AND email LIKE 'rollback-%') THEN
                 RAISE EXCEPTION 'injected refresh insert failure';
             END IF;
             RETURN NEW;
         END $$;
         CREATE TRIGGER e2e_reject_refresh BEFORE INSERT ON refresh_tokens
             FOR EACH ROW EXECUTE FUNCTION e2e_reject_refresh();",
    )
    .execute(pool)
    .await
    .unwrap();
    let email = format!("rollback-{}", unique_email());
    let body = serde_json::json!({"email": email, "name": "User", "password": ORIGINAL_PASSWORD});
    expect(
        &api.post(0, "/v1/auth/register", body, "").await,
        500,
        "INTERNAL_SERVER_ERROR",
    );
    let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users WHERE email = $1)")
        .bind(&email)
        .fetch_one(pool)
        .await
        .unwrap();
    assert!(!exists, "failed registration left a user");
    expect(
        &api.refresh(1, &pair.refresh_token).await,
        500,
        "INTERNAL_SERVER_ERROR",
    );
    sqlx::raw_sql(
        "DROP TRIGGER e2e_reject_refresh ON refresh_tokens; DROP FUNCTION e2e_reject_refresh();",
    )
    .execute(pool)
    .await
    .unwrap();
    expect_pair(&api.refresh(0, &pair.refresh_token).await, 200);
}

async fn admin_seed_and_metric_hooks(replicas: &Replicas) {
    let api = &replicas.api;
    let verifier = Verifier::new([issuer(replicas).verifying_key()]);
    let (service, counters) = service(replicas, 1).await;
    let role = |email: String, password: &'static str| {
        let verifier = &verifier;
        async move {
            let pair = api.login(&email, password).await;
            verifier
                .verify(&pair.access_token, Utc::now())
                .unwrap()
                .role
        }
    };
    assert_eq!(
        role(SEED_ADMIN.into(), ORIGINAL_PASSWORD).await,
        "admin",
        "startup admin"
    );
    let email = unique_email();
    let pair = api.register(&email, ORIGINAL_PASSWORD).await;
    service
        .seed_admin(&email, "incorrect-password")
        .await
        .unwrap();
    assert_eq!(
        role(email.clone(), ORIGINAL_PASSWORD).await,
        "user",
        "wrong seed password promoted"
    );
    service.seed_admin(&email, ORIGINAL_PASSWORD).await.unwrap();
    assert_eq!(
        role(email.clone(), ORIGINAL_PASSWORD).await,
        "admin",
        "matching seed password did not promote"
    );
    service
        .seed_admin(&email, "another-password")
        .await
        .unwrap();
    assert_eq!(
        role(email.clone(), ORIGINAL_PASSWORD).await,
        "admin",
        "seeding an admin changed it"
    );

    for attempt in [email.clone(), unique_email()] {
        let input = LoginInput {
            email: attempt,
            password: "wrong-password".into(),
        };
        assert_eq!(
            service.login(input).await.unwrap_err(),
            Failure::Credentials
        );
    }
    assert_eq!(counters.failures.load(Ordering::SeqCst), 2);

    let rotated = service.refresh(&pair.refresh_token).await.unwrap();
    assert_eq!(
        service.refresh(&pair.refresh_token).await.unwrap_err(),
        Failure::RefreshReused
    );
    assert_eq!(counters.reuses.load(Ordering::SeqCst), 1);
    // A different issuer observes the committed family revocation.
    expect(
        &api.refresh(1, &rotated.refresh_token).await,
        401,
        "AUTH_REFRESH_REUSED",
    );
}

/// Replicas starting together all try to create the admin; those that lose the
/// insert must accept the winner's row instead of failing startup.
async fn concurrent_admin_seed(replicas: &Replicas) {
    let (service, _) = service(replicas, 4).await;
    let service = Arc::new(service);
    let email = unique_email();
    let seeds: Vec<_> = (0..4)
        .map(|_| {
            let (service, email) = (service.clone(), email.clone());
            tokio::spawn(async move { service.seed_admin(&email, ORIGINAL_PASSWORD).await })
        })
        .collect();
    for seed in seeds {
        assert_eq!(seed.await.unwrap(), Ok(()), "seed failed");
    }
    replicas.api.login(&email, ORIGINAL_PASSWORD).await;
}

/// A replay whose revocation fails at COMMIT returns neither 401 nor a count.
async fn replay_commit_failure(replicas: &Replicas) {
    let (api, pool) = (&replicas.api, &replicas.case.pool);
    let (service, counters) = service(replicas, 1).await;
    let email = unique_email();
    let pair = api.register(&email, ORIGINAL_PASSWORD).await;
    let rotated = service.refresh(&pair.refresh_token).await.unwrap();
    let user: uuid::Uuid = sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
        .bind(&email)
        .fetch_one(pool)
        .await
        .unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE FUNCTION e2e_fail_commit() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN RAISE EXCEPTION 'injected commit failure'; END $$;
         CREATE CONSTRAINT TRIGGER e2e_fail_commit AFTER UPDATE ON refresh_tokens
             DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
             WHEN (NEW.user_id = '{user}') EXECUTE FUNCTION e2e_fail_commit();"
    )))
    .execute(pool)
    .await
    .unwrap();
    assert_eq!(
        service.refresh(&pair.refresh_token).await.unwrap_err(),
        Failure::Internal
    );
    assert_eq!(
        counters.reuses.load(Ordering::SeqCst),
        0,
        "replay counted before commit"
    );
    let live: bool =
        sqlx::query_scalar("SELECT revoked_at IS NULL FROM refresh_tokens WHERE token_hash = $1")
            .bind(digest(&rotated.refresh_token))
            .fetch_one(pool)
            .await
            .unwrap();
    assert!(live, "failed revocation was not rolled back");
    sqlx::raw_sql(
        "DROP TRIGGER e2e_fail_commit ON refresh_tokens; DROP FUNCTION e2e_fail_commit();",
    )
    .execute(pool)
    .await
    .unwrap();
    assert_eq!(
        service.refresh(&pair.refresh_token).await.unwrap_err(),
        Failure::RefreshReused
    );
    assert_eq!(counters.reuses.load(Ordering::SeqCst), 1);
    expect(
        &api.refresh(1, &rotated.refresh_token).await,
        401,
        "AUTH_REFRESH_REUSED",
    );
}

/// A rotation dropped after its claim but before COMMIT leaves the original
/// token usable.
async fn cancellation_before_commit(replicas: &Replicas) {
    let (api, pool) = (&replicas.api, &replicas.case.pool);
    let (service, _) = service(replicas, 1).await;
    let service = Arc::new(service);
    let pair = api.register(&unique_email(), ORIGINAL_PASSWORD).await;
    // After the claim, rotation reads the user row; hold it back there.
    let mut blocker = pool.begin().await.unwrap();
    sqlx::query("LOCK TABLE users IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *blocker)
        .await
        .unwrap();
    let rotation = tokio::spawn({
        let (service, raw) = (service.clone(), pair.refresh_token.clone());
        async move { service.refresh(&raw).await }
    });
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    loop {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event_type = 'Lock'
             AND query LIKE 'SELECT id, role, password_hash, token_version FROM users%')",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        if waiting {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "rotation never reached the user read"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let locked: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND granted)",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert!(locked, "rotation does not hold the user lock");
    rotation.abort();
    assert!(rotation.await.unwrap_err().is_cancelled());
    blocker.rollback().await.unwrap();
    expect_pair(&api.refresh(0, &pair.refresh_token).await, 200);
}
