//! Split-only cases, as Go's test/e2e/split_test.go: the api's JWKS cache
//! through an identity outage and a key rotation, identity's private-route
//! authentication, a lost refresh reply, and rate limits at the api only.
use crate::{
    limits::away_from_minute_boundary,
    support::{
        Starter,
        api::{
            Api, ORIGINAL_PASSWORD, Reply, at_once, bearer, expect, expect_pair, send, unique_email,
        },
        client,
        cluster::{Case, Cluster},
        internal_token,
        proxy::Proxy,
        stop_all,
    },
    wire::read_profile,
};
use reqwest::Method;
use rust_starter_production::identity::{TokenPair, service::digest};
use serde_json::{Value, json};
use std::path::Path;
use uuid::Uuid;

pub async fn cases(cluster: &Cluster) {
    let case = cluster.case().await;
    let dir = tempfile::tempdir().unwrap();
    let rotated_dir = tempfile::tempdir().unwrap();
    let client = client();
    let mut identity = Starter::identity(dir.path(), &case.url, &[]);
    identity.wait_ready(&client).await;
    let proxy = Proxy::start(&identity.public("")).await;
    let restricted = case.restricted_url().await;
    let mut api_process = Starter::api(dir.path(), &restricted, &proxy.base, &[]);
    api_process.wait_ready(&client).await;
    let api = Api::new(vec![api_process.public("")]);
    let identity = jwks_cache_and_outage(&case, &api, &proxy, identity, rotated_dir.path()).await;
    private_authentication(&api, &identity.public("")).await;
    lost_refresh_reply(&case, &api, &proxy).await;
    stop_all(&mut [api_process, identity]);
    rate_limit_only_at_api(&case, dir.path()).await;
    cluster.drop_case(case).await;
    println!(
        "split: one JWKS fetch for 100 cold requests, cached keys through an identity outage, rotation, private-route authentication, a lost refresh reply and api-only rate limits passed"
    );
}

fn kid(pair: &TokenPair) -> String {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let header = pair.access_token.split('.').next().unwrap();
    let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).unwrap()).unwrap();
    header["kid"].as_str().unwrap().into()
}

/// Returns the identity that replaced `identity`, signing with a new key.
async fn jwks_cache_and_outage(
    case: &Case,
    api: &Api,
    proxy: &Proxy,
    mut identity: Starter,
    rotated_dir: &Path,
) -> Starter {
    let email = unique_email();
    let pair = api.register(&email, ORIGINAL_PASSWORD).await;
    let me = async |pair: &TokenPair| {
        api.request(0, Method::GET, "/v1/users/me", None, &bearer(pair))
            .await
    };
    assert_eq!(
        proxy.jwks_fetches(),
        0,
        "readiness or registration warmed the JWKS cache"
    );
    let auth = bearer(&pair);
    let replies = at_once(100, |_| {
        let (api, auth) = (api.clone(), auth.clone());
        async move {
            api.request(0, Method::GET, "/v1/users/me", None, &auth)
                .await
        }
    })
    .await;
    for r in &replies {
        expect(r, 200, "");
    }
    assert_eq!(proxy.jwks_fetches(), 1, "100 cold bearer requests");

    // The rotated identity keeps trusting the current key.
    let previous = send(api.client.get(identity.public("/.well-known/jwks.json"))).await;
    expect(&previous, 200, "");
    let previous_file = rotated_dir.join("previous.json");
    std::fs::write(&previous_file, &previous.body).unwrap();

    identity.stop();
    expect(&me(&pair).await, 200, "");
    let health = async |path: &str| send(api.client.get(api.url(0, path))).await.status;
    assert_eq!(health("/health/live").await, 200);
    assert_eq!(health("/health/ready").await, 503);
    let post = async |path: &str, body: Value, auth: &str| api.post(0, path, body, auth).await;
    let refresh = json!({"refreshToken": pair.refresh_token});
    for r in [
        post(
            "/v1/auth/register",
            json!({"email": email, "password": ORIGINAL_PASSWORD, "name": "User"}),
            "",
        )
        .await,
        post(
            "/v1/auth/login",
            json!({"email": email, "password": ORIGINAL_PASSWORD}),
            "",
        )
        .await,
        post("/v1/auth/refresh", refresh.clone(), "").await,
        post("/v1/auth/logout", refresh.clone(), "").await,
        post(
            "/v1/users/me/password",
            json!({"currentPassword": ORIGINAL_PASSWORD, "newPassword": "another-password"}),
            &auth,
        )
        .await,
    ] {
        expect(&r, 503, "SERVICE_UNAVAILABLE");
        assert_eq!(r.detail, "Identity service unavailable");
        assert_eq!(r.headers["retry-after"], "1");
    }

    let path = previous_file.to_str().unwrap();
    let mut rotated = Starter::identity(rotated_dir, &case.url, &[("JWT_PUBLIC_KEYS_FILE", path)]);
    rotated.wait_ready(&client()).await;
    proxy.set_upstream(&rotated.public(""));
    assert_eq!(health("/health/ready").await, 200);
    let renewed = api.login(&email, ORIGINAL_PASSWORD).await;
    assert_ne!(kid(&renewed), kid(&pair), "rotated signing key");
    expect(&me(&renewed).await, 200, "");
    assert_eq!(
        proxy.jwks_fetches(),
        2,
        "a rotated kid triggers exactly one refresh"
    );
    expect_pair(&api.refresh(0, &pair.refresh_token).await, 200);
    expect(&me(&pair).await, 200, "");
    rotated
}

async fn private_authentication(api: &Api, identity: &str) {
    let workload = format!("Bearer {}", internal_token());
    let logout = async |authorization: &str| {
        send(
            api.client
                .post(format!("{identity}/internal/v1/auth/logout"))
                .header("authorization", authorization)
                .json(&json!({"refreshToken": "unknown-token"})),
        )
        .await
    };
    for authorization in [String::new(), format!("Bearer {}", Uuid::new_v4())] {
        let r = logout(&authorization).await;
        expect(&r, 401, "AUTH_TOKEN_INVALID");
        assert_eq!(r.headers["www-authenticate"], "Bearer");
    }
    expect(&logout(&workload).await, 204, "");
    for path in ["/health/live", "/health/ready", "/.well-known/jwks.json"] {
        let r = send(api.client.get(format!("{identity}{path}"))).await;
        assert_eq!(r.status, 200, "{path}");
    }

    let victim_email = unique_email();
    let victim = bearer(&api.register(&victim_email, ORIGINAL_PASSWORD).await);
    let attacker = bearer(&api.register(&unique_email(), "attacker-password").await);
    let me = async || {
        api.request(0, Method::GET, "/v1/users/me", None, &victim)
            .await
    };
    let id = read_profile(&me().await).id;
    const PASSWORD_PATH: &str = "/internal/v1/users/me/password";
    const CHANGED: &str = "changed-password";
    // The body names the victim; only the verified token may decide.
    let body = json!({"subject": id, "tokenVersion": 0,
                      "currentPassword": ORIGINAL_PASSWORD, "newPassword": CHANGED});
    let private_change = async |path: &str, user: &str| -> Reply {
        send(
            api.client
                .post(format!("{identity}{path}"))
                .header("authorization", &workload)
                .header("x-user-authorization", user)
                .json(&body),
        )
        .await
    };
    let by_id = format!("/internal/v1/users/{id}/password");
    expect(&private_change(&by_id, &attacker).await, 404, "NOT_FOUND");
    expect(
        &private_change(PASSWORD_PATH, "").await,
        401,
        "AUTH_TOKEN_MISSING",
    );
    expect(
        &private_change(PASSWORD_PATH, &attacker).await,
        403,
        "AUTH_INVALID_CREDENTIALS",
    );
    read_profile(&me().await);
    // The api forwards its authenticated caller's token, whatever
    // X-User-Authorization the caller adds.
    let r = send(
        api.client
            .post(api.url(0, "/v1/users/me/password"))
            .header("authorization", &victim)
            .header("x-user-authorization", &attacker)
            .json(&body),
    )
    .await;
    expect_pair(&r, 200);
    expect(
        &private_change(PASSWORD_PATH, &victim).await,
        401,
        "AUTH_TOKEN_INVALID",
    );
    let login = async |password: &str| {
        let body = json!({"email": victim_email, "password": password});
        api.post(0, "/v1/auth/login", body, "").await
    };
    expect(
        &login(ORIGINAL_PASSWORD).await,
        401,
        "AUTH_INVALID_CREDENTIALS",
    );
    expect_pair(&login(CHANGED).await, 200);
}

/// Identity rotates, the reply never arrives: the api answers 503 without a
/// second attempt, and the client's retry is the replay it really is.
async fn lost_refresh_reply(case: &Case, api: &Api, proxy: &Proxy) {
    let pair = api.register(&unique_email(), ORIGINAL_PASSWORD).await;
    let family = async || -> (i64, i64) {
        sqlx::query_as(
            "SELECT count(*), count(revoked_at) FROM refresh_tokens WHERE family_id =
             (SELECT family_id FROM refresh_tokens WHERE token_hash = $1)",
        )
        .bind(digest(&pair.refresh_token))
        .fetch_one(&case.pool)
        .await
        .unwrap()
    };
    let before = proxy.refreshes();
    proxy.lose_refresh_replies(true);
    let r = api.refresh(0, &pair.refresh_token).await;
    proxy.lose_refresh_replies(false);
    expect(&r, 503, "SERVICE_UNAVAILABLE");
    assert_eq!(r.headers["retry-after"], "1");
    assert_eq!(proxy.refreshes(), before + 1, "the api retried a write");
    assert_eq!(family().await, (2, 1), "one rotation committed");
    expect(
        &api.refresh(0, &pair.refresh_token).await,
        401,
        "AUTH_REFRESH_REUSED",
    );
    assert_eq!(family().await, (2, 2), "replay revoked the family");
}

/// Identity has no client-IP quota: only the api charges one.
async fn rate_limit_only_at_api(case: &Case, dir: &Path) {
    let client = client();
    let tight = [("RATE_LIMIT_MAX", "1"), ("AUTH_RATE_LIMIT_MAX", "1")];
    let mut identity = Starter::identity(dir, &case.url, &tight);
    identity.wait_ready(&client).await;
    let limits = [("RATE_LIMIT_MAX", "10"), ("AUTH_RATE_LIMIT_MAX", "4")];
    let url = case.restricted_url().await;
    let mut api = Starter::api(dir, &url, &identity.public(""), &limits);
    api.wait_ready(&client).await;
    away_from_minute_boundary().await;
    let logout = async |url: String, authorization: &str| {
        send(
            client
                .post(url)
                .header("authorization", authorization)
                .json(&json!({"refreshToken": "unknown-token"})),
        )
        .await
    };
    for _ in 0..4 {
        expect(&logout(api.public("/v1/auth/logout"), "").await, 204, "");
    }
    expect(
        &logout(api.public("/v1/auth/logout"), "").await,
        429,
        "TOO_MANY_REQUESTS",
    );
    let workload = format!("Bearer {}", internal_token());
    for _ in 0..3 {
        let url = identity.public("/internal/v1/auth/logout");
        expect(&logout(url, &workload).await, 204, "");
    }
    expect(
        &logout(identity.public("/v1/auth/logout"), "").await,
        404,
        "NOT_FOUND",
    );
    stop_all(&mut [api, identity]);
}
