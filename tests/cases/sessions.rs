//! Port of Go's test/e2e/sessions_test.go.
use crate::support::{
    Topology,
    api::{Api, ORIGINAL_PASSWORD, Replicas, bearer, expect, expect_pair, unique_email},
    cluster::Cluster,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{TimeDelta, Utc};
use jwt_compact::{AlgorithmExt, Header, alg::Ed25519};
use rust_starter_production::{
    httpx::problem::{FieldIssue, Problem},
    token::{Issuer, Verifier, key_id},
};
use serde_json::{Value, json};
use std::time::Duration;

pub async fn cases(cluster: &Cluster, topology: Topology) {
    let replicas = Replicas::start(cluster, topology).await;
    let api = &replicas.api;
    registration_and_login(api).await;
    rotation_replay_logout_and_independent_families(api).await;
    bearer_rejections(api).await;
    signed_expired_and_version_claims(&replicas).await;
    auth_validation(api).await;
    password_change_signs_out_every_device(api).await;
    password_change_wrong_current_and_validation(api).await;
    unknown_routes_after_authentication(api).await;
    replicas.stop(cluster).await;
    println!(
        "sessions [{}]: registration, login, rotation, replay, logout, bearer, claims, validation and password change passed",
        topology.name()
    );
}

fn payload(access_token: &str) -> Value {
    let part = access_token.split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
}

async fn registration_and_login(api: &Api) {
    let email = unique_email();
    let r = api
        .post(
            0,
            "/v1/auth/register",
            json!({"email": format!("  {} ", email.to_uppercase()), "password": ORIGINAL_PASSWORD,
                   "name": "  สมชาย  ", "role": "admin", "id": "00000000-0000-0000-0000-000000000000"}),
            "Bearer ignored",
        )
        .await;
    let pair = expect_pair(&r, 201);
    let raw = URL_SAFE_NO_PAD.decode(&pair.refresh_token).unwrap();
    assert_eq!(raw.len(), 32, "refresh token format");
    let claims = payload(&pair.access_token);
    assert_eq!(
        claims["role"], "user",
        "registration accepted a supplied role"
    );
    assert_ne!(claims["sub"], "00000000-0000-0000-0000-000000000000");
    api.expect_bearer(&bearer(&pair), "").await;
    api.login(&email, ORIGINAL_PASSWORD).await;
    let duplicate =
        json!({"email": email.to_uppercase(), "password": ORIGINAL_PASSWORD, "name": "Duplicate"});
    expect(
        &api.post(1, "/v1/auth/register", duplicate, "").await,
        409,
        "AUTH_EMAIL_TAKEN",
    );
    let wrong = api
        .post(
            0,
            "/v1/auth/login",
            json!({"email": email, "password": "wrong-password"}),
            "",
        )
        .await;
    let unknown = api
        .post(
            1,
            "/v1/auth/login",
            json!({"email": unique_email(), "password": "wrong-password"}),
            "",
        )
        .await;
    expect(&wrong, 401, "AUTH_INVALID_CREDENTIALS");
    expect(&unknown, 401, "AUTH_INVALID_CREDENTIALS");
    assert_eq!(wrong.detail, "Invalid email or password");
    assert_eq!(unknown.detail, wrong.detail, "login failures differ");
    assert!(!wrong.headers.contains_key("www-authenticate"));
    assert!(!unknown.headers.contains_key("www-authenticate"));
}

async fn rotation_replay_logout_and_independent_families(api: &Api) {
    let email = unique_email();
    let first = api.register(&email, ORIGINAL_PASSWORD).await;
    let another = api.login(&email, ORIGINAL_PASSWORD).await;
    let r = api
        .post(
            1,
            "/v1/auth/refresh",
            json!({"refreshToken": first.refresh_token}),
            "Bearer expired-or-garbage",
        )
        .await;
    let second = expect_pair(&r, 200);
    let third = expect_pair(&api.refresh(0, &second.refresh_token).await, 200);
    assert_ne!(first.refresh_token, second.refresh_token);
    assert_ne!(second.refresh_token, third.refresh_token);
    let r = api.refresh(1, &first.refresh_token).await;
    expect(&r, 401, "AUTH_REFRESH_REUSED");
    assert_eq!(
        r.detail,
        "Refresh token was already used. All sessions from this sign-in have been revoked."
    );
    expect(
        &api.refresh(0, &third.refresh_token).await,
        401,
        "AUTH_REFRESH_REUSED",
    );
    // Revoking refresh tokens leaves issued access tokens valid until expiry.
    api.expect_bearer(&bearer(&first), "").await;
    let successor = expect_pair(&api.refresh(1, &another.refresh_token).await, 200);
    let r = api.logout(0, &another.refresh_token).await;
    expect(&r, 204, "");
    assert!(r.body.is_empty(), "logout returned a body");
    expect(
        &api.refresh(1, &successor.refresh_token).await,
        401,
        "AUTH_REFRESH_REUSED",
    );
    expect(&api.logout(0, "made-up").await, 204, "");
    expect(
        &api.refresh(0, "made-up").await,
        401,
        "AUTH_REFRESH_INVALID",
    );
    expect(&api.logout(1, "made-up").await, 204, "");
}

async fn bearer_rejections(api: &Api) {
    let pair = api.register(&unique_email(), ORIGINAL_PASSWORD).await;
    api.expect_bearer("", "AUTH_TOKEN_MISSING").await;
    api.expect_bearer("Basic aaa", "AUTH_TOKEN_MISSING").await;
    api.expect_bearer(&format!("{}x", bearer(&pair)), "AUTH_TOKEN_INVALID")
        .await;
    api.expect_bearer("Bearer two words", "AUTH_TOKEN_INVALID")
        .await;
    api.expect_bearer(
        &format!("Bearer {}", pair.refresh_token),
        "AUTH_TOKEN_INVALID",
    )
    .await;
    let claims = pair.access_token.split('.').nth(1).unwrap();
    let unsigned = format!(
        "{}.{claims}.",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"none","typ":"JWT"}"#)
    );
    api.expect_bearer(&format!("Bearer {unsigned}"), "AUTH_TOKEN_INVALID")
        .await;
    api.expect_bearer(&bearer(&pair), "").await;
}

async fn signed_expired_and_version_claims(replicas: &Replicas) {
    let api = &replicas.api;
    let pair = api.register(&unique_email(), ORIGINAL_PASSWORD).await;
    let key = replicas.key();
    let issuer = Issuer::new(key.clone(), Duration::from_secs(900));
    let verifier = Verifier::new([issuer.verifying_key()]);
    let identity = verifier.verify(&pair.access_token, Utc::now()).unwrap();
    let expired = issuer
        .issue(&identity, Utc::now() - TimeDelta::hours(1))
        .unwrap();
    api.expect_bearer(&format!("Bearer {expired}"), "AUTH_TOKEN_EXPIRED")
        .await;

    let header = Header::empty().with_key_id(key_id(&issuer.verifying_key()));
    let signed = |claims: &Value| {
        let claims = jwt_compact::Claims::new(claims.clone());
        format!("Bearer {}", Ed25519.token(&header, &claims, &key).unwrap())
    };
    let now = Utc::now().timestamp();
    let mut claims =
        json!({"sub": identity.subject.to_string(), "role": "user", "iat": now, "ver": 0});
    api.expect_bearer(&signed(&claims), "AUTH_TOKEN_INVALID")
        .await;
    claims["exp"] = json!(now + 60);
    claims["ver"] = json!(7);
    api.expect_bearer(&signed(&claims), "AUTH_TOKEN_INVALID")
        .await;
    claims["ver"] = json!(0);
    api.expect_bearer(&signed(&claims), "").await;
    claims["sub"] = json!("00000000-0000-0000-0000-000000000000");
    api.expect_bearer(&signed(&claims), "AUTH_TOKEN_INVALID")
        .await;
}

async fn auth_validation(api: &Api) {
    let r = api
        .post(
            0,
            "/v1/auth/register",
            json!({"email": "not-an-email", "password": "short"}),
            "",
        )
        .await;
    expect(&r, 400, "VALIDATION_FAILED");
    let problem: Problem = serde_json::from_slice(&r.body).unwrap();
    let issue = |path: &str, message: &str| FieldIssue {
        path: path.into(),
        message: message.into(),
    };
    assert_eq!(
        problem.errors,
        [
            issue("email", "must be a well-formed email address"),
            issue("name", "must not be blank"),
            issue("password", "size must be between 8 and 256"),
        ]
    );
    let body =
        json!({"email": unique_email(), "password": ORIGINAL_PASSWORD, "name": "a\u{0000}b"});
    let r = api.post(0, "/v1/auth/register", body, "").await;
    expect(&r, 400, "VALIDATION_FAILED");
    assert!(String::from_utf8_lossy(&r.body).contains("must not contain control characters"));
    expect(
        &api.post(0, "/v1/auth/logout", json!({"refreshToken": "\t  "}), "")
            .await,
        400,
        "VALIDATION_FAILED",
    );
}

async fn password_change_signs_out_every_device(api: &Api) {
    let email = unique_email();
    let phone = api.register(&email, ORIGINAL_PASSWORD).await;
    let laptop = api.login(&email, ORIGINAL_PASSWORD).await;
    let rotated = expect_pair(&api.refresh(1, &phone.refresh_token).await, 200);
    let fresh = expect_pair(
        &api.change_password(&phone, ORIGINAL_PASSWORD, "another-horse-battery")
            .await,
        200,
    );
    for old in [&phone, &laptop, &rotated] {
        api.expect_bearer(&bearer(old), "AUTH_TOKEN_INVALID").await;
        expect(
            &api.refresh(1, &old.refresh_token).await,
            401,
            "AUTH_REFRESH_INVALID",
        );
    }
    api.expect_bearer(&bearer(&fresh), "").await;
    let old = json!({"email": email, "password": ORIGINAL_PASSWORD});
    expect(
        &api.post(0, "/v1/auth/login", old, "").await,
        401,
        "AUTH_INVALID_CREDENTIALS",
    );
    api.login(&email, "another-horse-battery").await;
    expect_pair(&api.refresh(1, &fresh.refresh_token).await, 200);
}

async fn password_change_wrong_current_and_validation(api: &Api) {
    let email = unique_email();
    let pair = api.register(&email, ORIGINAL_PASSWORD).await;
    let r = api
        .change_password(&pair, "wrong-password", "another-horse-battery")
        .await;
    expect(&r, 403, "AUTH_INVALID_CREDENTIALS");
    assert_eq!(r.detail, "Current password is incorrect");
    api.expect_bearer(&bearer(&pair), "").await;
    api.login(&email, ORIGINAL_PASSWORD).await;
    expect_pair(&api.refresh(1, &pair.refresh_token).await, 200);
    let r = api.change_password(&pair, ORIGINAL_PASSWORD, "short").await;
    expect(&r, 400, "VALIDATION_FAILED");
    let problem: Problem = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(
        problem.errors,
        [FieldIssue {
            path: "newPassword".into(),
            message: "size must be between 8 and 256".into()
        }]
    );
    api.expect_bearer("", "AUTH_TOKEN_MISSING").await;
}

/// Authentication runs before routing (Go platform_test.go).
async fn unknown_routes_after_authentication(api: &Api) {
    let pair = api.register(&unique_email(), ORIGINAL_PASSWORD).await;
    for path in ["/v1/does-not-exist", "/actuator/health"] {
        let r = api.request(0, reqwest::Method::GET, path, None, "").await;
        expect(&r, 401, "AUTH_TOKEN_MISSING");
        assert_eq!(r.headers["www-authenticate"], "Bearer");
        let r = api
            .request(
                0,
                reqwest::Method::GET,
                &format!("{path}?x=1"),
                None,
                &bearer(&pair),
            )
            .await;
        expect(&r, 404, "NOT_FOUND");
        assert_eq!(r.json()["instance"], path);
    }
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
}
