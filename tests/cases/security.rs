//! Port of Go's test/e2e/security_test.go and permissions_test.go.
use crate::{
    support::{
        api::{Api, ORIGINAL_PASSWORD, Replicas, bearer, expect, expect_pair, unique_email},
        cluster::{Case, Cluster},
    },
    wire::read_profile,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::SigningKey;
use jwt_compact::{AlgorithmExt, Header, alg::Ed25519};
use reqwest::Method;
use rust_starter_production::users::store;
use serde_json::{Value, json};
use uuid::Uuid;

pub async fn cases(cluster: &Cluster) {
    let replicas = Replicas::start(cluster).await;
    let api = &replicas.api;
    attack_bearer_tokens(api).await;
    registration_mass_assignment(api).await;
    json_and_sql(api).await;
    restricted_api_role(&replicas.case).await;
    replicas.stop(cluster).await;
    println!(
        "security: forged bearers, mass assignment, deep JSON, SQL-looking input and API role grants passed"
    );
}

async fn attack_bearer_tokens(api: &Api) {
    let pair = api.register(&unique_email(), ORIGINAL_PASSWORD).await;
    let parts: Vec<_> = pair.access_token.split('.').collect();
    assert_eq!(parts.len(), 3, "compact JWT");
    let mut claims: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
    assert_eq!(claims["role"], "user");
    claims["role"] = json!("admin");
    let edited = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
    let forged = format!("{}.{edited}.{}", parts[0], parts[2]);
    let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
    let kid = header["kid"].as_str().expect("signing key ID");
    // Claim the trusted key ID but sign with an attacker's key.
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).unwrap();
    let wrong_key = Ed25519
        .token(
            &Header::empty().with_key_id(kid),
            &jwt_compact::Claims::new(claims.clone()),
            &SigningKey::from_bytes(&seed),
        )
        .unwrap();
    let unsigned = format!(
        "{}.{edited}.",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"none","typ":"JWT"}"#)
    );
    for (auth, code) in [
        (format!("Bearer {forged}"), "AUTH_TOKEN_INVALID"),
        (format!("Bearer {wrong_key}"), "AUTH_TOKEN_INVALID"),
        (format!("Bearer {unsigned}"), "AUTH_TOKEN_INVALID"),
        (
            format!("Bearer {}", pair.refresh_token),
            "AUTH_TOKEN_INVALID",
        ),
        (pair.access_token.clone(), "AUTH_TOKEN_MISSING"),
        ("Bearer".into(), "AUTH_TOKEN_INVALID"),
        ("Bearer two words".into(), "AUTH_TOKEN_INVALID"),
        (
            format!("{}, Bearer garbage", bearer(&pair)),
            "AUTH_TOKEN_INVALID",
        ),
    ] {
        let r = api.request(0, Method::GET, "/v1/users", None, &auth).await;
        expect(&r, 401, code);
        assert_eq!(r.headers["www-authenticate"], "Bearer");
        assert_eq!(r.headers["x-content-type-options"], "nosniff");
    }
}

async fn registration_mass_assignment(api: &Api) {
    const SUPPLIED_ID: &str = "00000000-0000-0000-0000-000000000001";
    let email = unique_email();
    let body = json!({"email": email, "password": ORIGINAL_PASSWORD, "name": "Mallory",
                      "role": "admin", "id": SUPPLIED_ID});
    let pair = expect_pair(&api.post(0, "/v1/auth/register", body, "").await, 201);
    let user = read_profile(
        &api.request(0, Method::GET, "/v1/users/me", None, &bearer(&pair))
            .await,
    );
    assert_ne!(user.id.to_string(), SUPPLIED_ID);
    assert_eq!((&*user.email, &*user.role), (&*email, "user"));
    expect(
        &api.request(0, Method::GET, "/v1/users", None, &bearer(&pair))
            .await,
        403,
        "AUTH_FORBIDDEN",
    );
}

async fn json_and_sql(api: &Api) {
    let deep = format!(r#"{{"email":{}{}}}"#, "[".repeat(5000), "]".repeat(5000));
    let r = crate::support::api::send(
        api.client
            .post(api.url(0, "/v1/auth/login"))
            .header("content-type", "application/json")
            .body(deep),
    )
    .await;
    expect(&r, 400, "BAD_REQUEST");
    let text = String::from_utf8_lossy(&r.body).to_lowercase();
    for secret in ["recursion", "serde", "panic", "line ", "column"] {
        assert!(!text.contains(secret), "unreadable JSON leaked {secret}");
    }
    // A syntactically valid email with SQL syntax is still a credential
    // lookup, and its failure matches an unknown account's and a wrong
    // password's byte for byte (apart from the request ID).
    let email = unique_email();
    api.register(&email, ORIGINAL_PASSWORD).await;
    let login = async |email: &str| {
        let body = json!({"email": email, "password": "anything-at-all"});
        api.post(0, "/v1/auth/login", body, "").await
    };
    let unknown = unique_email();
    let mut answers = Vec::new();
    for email in [&*unknown, "x'or'1'='1'--@example.com", &*email] {
        let r = login(email).await;
        expect(&r, 401, "AUTH_INVALID_CREDENTIALS");
        assert_eq!(r.detail, "Invalid email or password");
        assert!(!r.headers.contains_key("www-authenticate"));
        let mut body = r.json();
        body["requestId"] = Value::Null;
        answers.push(body);
    }
    assert!(answers.iter().all(|a| *a == answers[0]), "{answers:?}");
    expect(&login("' OR 1=1 --").await, 400, "VALIDATION_FAILED");
}

/// The split API's role (deploy/roles.sql) can run the users queries and
/// nothing beyond its column grants.
async fn restricted_api_role(case: &Case) {
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'starter_api')")
            .fetch_one(&case.pool)
            .await
            .unwrap();
    // Roles are cluster-wide; grants are per database.
    let roles: String = include_str!("../../deploy/roles.sql")
        .lines()
        .filter(|line| !(exists && line.starts_with("CREATE ROLE")))
        .collect::<Vec<_>>()
        .join("\n");
    sqlx::raw_sql(sqlx::AssertSqlSafe(roles))
        .execute(&case.pool)
        .await
        .unwrap();
    // A UUID's simple form is hex only, safe to inline: ALTER ROLE takes no
    // bind parameters.
    let password = Uuid::new_v4().simple().to_string();
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "ALTER ROLE starter_api PASSWORD '{password}'"
    )))
    .execute(&case.pool)
    .await
    .unwrap();
    let mut url = reqwest::Url::parse(&case.url).unwrap();
    url.set_username("starter_api").unwrap();
    url.set_password(Some(&password)).unwrap();
    let pool = crate::support::cluster::pool(url.as_str()).await;
    let role: String = sqlx::query_scalar("SELECT current_user::text")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(role, "starter_api");
    for query in [
        "SELECT password_hash FROM users LIMIT 1",
        "SELECT * FROM users LIMIT 1",
        "UPDATE users SET role = 'admin' WHERE false",
        "UPDATE users SET token_version = 1 WHERE false",
        "UPDATE users SET password_hash = '' WHERE false",
        "DELETE FROM users WHERE false",
        "INSERT INTO users(email, password_hash, name) VALUES ('x', 'x', 'x')",
        "SELECT id FROM refresh_tokens LIMIT 1",
        "DELETE FROM refresh_tokens WHERE false",
        "CREATE TABLE public.api_should_not_create (id int)",
    ] {
        let error = sqlx::raw_sql(query).execute(&pool).await.unwrap_err();
        let code = error.as_database_error().and_then(|e| e.code());
        assert_eq!(code.as_deref(), Some("42501"), "{query}");
    }
    let page = store::list(&pool, 1, 100).await.unwrap();
    let user = page.data.first().expect("a user").clone();
    assert_eq!(
        store::find(&pool, user.id).await.unwrap(),
        Some(user.clone())
    );
    let renamed = store::rename(&pool, user.id, "Restricted").await.unwrap();
    assert_eq!(renamed.unwrap().name, "Restricted");
    assert_eq!(store::find(&pool, Uuid::new_v4()).await.unwrap(), None);
    pool.close().await;
}
