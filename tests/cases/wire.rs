use crate::support::{
    Starter, Topology,
    api::{
        ALLOWED_ORIGIN, Api, ORIGINAL_PASSWORD, Raw, Replicas, Reply, SEED_ADMIN, bearer, expect,
        send, unique_email,
    },
    client,
    cluster::Cluster,
};
use chrono::{DateTime, Utc};
use reqwest::Method;
use rust_starter_production::{
    httpx::{docs, problem::Problem},
    users::{PageMeta, User},
};
use serde_json::{Value, json};
use std::{
    process::Command,
    time::{Duration, Instant},
};
use uuid::Uuid;

pub async fn bootstrap(cluster: &Cluster) {
    let case = cluster.case().await;
    let dir = tempfile::tempdir().unwrap();
    let mut starter = Starter::spawn(dir.path(), &case.url, true);
    let client = client();
    starter.wait_ready(&client).await;
    assert!(starter.healthcheck());
    for path in ["/health/live", "/health/ready"] {
        let r = client.get(starter.public(path)).send().await.unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(r.json::<Value>().await.unwrap()["status"], "UP");
    }
    for path in [
        "/actuator/health",
        "/actuator/health/liveness",
        "/actuator/health/readiness",
    ] {
        let response = client.get(starter.management(path)).send().await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.json::<Value>().await.unwrap()["status"], "UP");
    }
    let response = client.get(starter.public("/docs")).send().await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.bytes().await.unwrap().as_ref(), docs::HTML);
    let response = client
        .get(starter.public("/docs/json"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let bytes = response.bytes().await.unwrap();
    assert_eq!(bytes.as_ref(), docs::OPENAPI);
    let json: Value = serde_json::from_slice(&bytes).unwrap();
    for (path, method) in [
        ("/health/live", "get"),
        ("/health/ready", "get"),
        ("/docs", "get"),
        ("/docs/json", "get"),
        ("/v1/auth/register", "post"),
        ("/v1/auth/login", "post"),
        ("/v1/auth/refresh", "post"),
        ("/v1/auth/logout", "post"),
        ("/v1/users/me", "get"),
        ("/v1/users/me", "patch"),
        ("/v1/users/me/password", "post"),
        ("/v1/users", "get"),
        ("/.well-known/jwks.json", "get"),
    ] {
        assert!(
            json["paths"][path][method].is_object(),
            "missing {method} {path}"
        );
    }
    for schema in [
        "RegisterRequest",
        "LoginRequest",
        "RefreshRequest",
        "ChangePasswordRequest",
        "UpdateProfileRequest",
        "TokenPair",
        "User",
        "UserPage",
        "Problem",
    ] {
        assert!(
            json["components"]["schemas"][schema].is_object(),
            "missing {schema}"
        );
    }
    assert_eq!(
        json["components"]["securitySchemes"]["bearer"]["scheme"],
        "bearer"
    );
    // Private paths authenticate before routing: 401 without a bearer, 404
    // with a valid one.
    let response = client
        .get(starter.public("/unknown%2Fpath"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 401);
    assert_eq!(response.headers()["www-authenticate"], "Bearer");
    let pair: Value = client
        .post(starter.public("/v1/auth/register"))
        .json(&serde_json::json!({"email": "wire@example.com", "password": "correct-horse-battery", "name": "Wire"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bearer = format!("Bearer {}", pair["accessToken"].as_str().unwrap());
    for (method, path, code, status) in [
        (
            reqwest::Method::GET,
            "/unknown%2Fpath?secret=1",
            "NOT_FOUND",
            404,
        ),
        (
            reqwest::Method::POST,
            "/health/live",
            "METHOD_NOT_ALLOWED",
            405,
        ),
        (reqwest::Method::GET, "/actuator/health", "NOT_FOUND", 404),
    ] {
        let response = client
            .request(method, starter.public(path))
            .header("x-request-id", "web.42")
            .header("authorization", &bearer)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), status);
        assert_eq!(
            response.headers()["content-type"],
            "application/problem+json"
        );
        assert_eq!(response.headers()["x-request-id"], "web.42");
        assert_eq!(response.headers()["x-frame-options"], "DENY");
        if status == 405 {
            assert!(
                response.headers()["allow"]
                    .to_str()
                    .unwrap()
                    .contains("GET")
            );
        }
        let body = response.json::<Value>().await.unwrap();
        if status == 404 && path.starts_with("/unknown") {
            let fixture: Value =
                serde_json::from_str(include_str!("../fixtures/wire.json")).unwrap();
            assert_eq!(body, fixture);
        }
        let p: Problem = serde_json::from_value(body).unwrap();
        assert_eq!(p.error_code, code);
        assert_eq!(p.instance, path.split('?').next().unwrap());
        assert_eq!(p.request_id, "web.42");
    }
    let response = client
        .head(starter.public("/health/live"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert!(response.bytes().await.unwrap().is_empty());
    assert_eq!(
        client
            .get(starter.management("/docs"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    starter.terminate();
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let response = client
            .get(starter.public("/health/ready"))
            .send()
            .await
            .unwrap();
        if response.status() == 503 {
            assert_eq!(response.json::<Value>().await.unwrap()["status"], "DOWN");
            break;
        }
        assert!(
            Instant::now() < deadline,
            "readiness did not flip during propagation"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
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
    starter.wait().unwrap();
    let mut starter = Starter::spawn(dir.path(), &case.url, false);
    starter.wait_ready(&client).await;
    assert_eq!(
        client
            .get(starter.public("/docs"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    starter.stop();
    cluster.drop_case(case).await;
    let result = Command::new(env!("CARGO_BIN_EXE_starter"))
        .current_dir(dir.path())
        .env_clear()
        .env("PORT", "no")
        .env("MANAGEMENT_PORT", "-1")
        .env("ADMIN_PASSWORD", "pw-1234")
        .env("INTERNAL_TOKEN", "bad-secret")
        .env("JWT_SECRET", "legacy-secret")
        .output()
        .unwrap();
    assert!(!result.status.success());
    let stderr = String::from_utf8_lossy(&result.stderr);
    for field in [
        "PORT",
        "MANAGEMENT_PORT",
        "ADMIN_PASSWORD",
        "DATABASE_URL",
        "JWT_PRIVATE_KEY_FILE",
        "INTERNAL_TOKEN",
    ] {
        assert!(stderr.contains(field), "missing {field}");
    }
    for secret in ["pw-1234", "bad-secret", "legacy-secret"] {
        assert!(!stderr.contains(secret), "secret exposed");
    }
    println!("bootstrap: listeners, docs/schema, problems, CLI and drain passed");
}

/// Public parity on two replicas: Go's users_test.go and platform_test.go.
pub async fn cases(cluster: &Cluster, topology: Topology) {
    let replicas = Replicas::start(cluster, topology).await;
    let api = &replicas.api;
    user_profile(api).await;
    deleted_user_access_token(&replicas).await;
    user_pagination(&replicas).await;
    health_routing_and_ids(api).await;
    cors_and_openapi(api).await;
    body_boundaries(api).await;
    replicas.stop(cluster).await;
    println!(
        "wire [{}]: profile, mass assignment, pagination, routing, request IDs, CORS and body bounds passed",
        topology.name()
    );
}

#[track_caller]
pub fn read_profile(r: &Reply) -> User {
    expect(r, 200, "");
    profile(&r.json())
}

/// Exactly the five public fields, with a UTC RFC 3339 `createdAt`.
#[track_caller]
fn profile(fields: &Value) -> User {
    let mut names: Vec<_> = fields.as_object().unwrap().keys().collect();
    names.sort();
    assert_eq!(names, ["createdAt", "email", "id", "name", "role"]);
    let user: User = serde_json::from_value(fields.clone()).unwrap();
    assert!(
        user.created_at.ends_with('Z') && DateTime::parse_from_rfc3339(&user.created_at).is_ok(),
        "UTC createdAt {}",
        user.created_at
    );
    user
}

#[track_caller]
fn expect_issues(r: &Reply, want: &[(&str, &str)]) {
    expect(r, 400, "VALIDATION_FAILED");
    let problem: Problem = serde_json::from_slice(&r.body).unwrap();
    let got: Vec<_> = problem
        .errors
        .iter()
        .map(|i| (i.path.as_str(), i.message.as_str()))
        .collect();
    assert_eq!(got, want);
}

async fn me(api: &Api, auth: &str) -> User {
    read_profile(
        &api.request(1, Method::GET, "/v1/users/me", None, auth)
            .await,
    )
}

async fn patch(api: &Api, auth: &str, body: Value) -> Reply {
    api.request(0, Method::PATCH, "/v1/users/me", Some(body), auth)
        .await
}

async fn user_profile(api: &Api) {
    let email = unique_email();
    let auth = bearer(&api.register(&email, ORIGINAL_PASSWORD).await);
    let original = me(api, &auth).await;
    assert_eq!(
        (&*original.email, &*original.name, &*original.role),
        (&*email, "Somchai", "user")
    );
    let updated = read_profile(
        &patch(
            api,
            &auth,
            json!({"name": "  สมชาย ใจดี  ", "role": "admin", "email": "victim@example.com",
                   "id": Uuid::new_v4()}),
        )
        .await,
    );
    let mut want = original.clone();
    want.name = "สมชาย ใจดี".into();
    assert_eq!(updated, want, "name-only update");
    assert_eq!(me(api, &auth).await, want);
    for (body, message) in [
        (json!({"name": "   "}), "must not be blank"),
        (json!({}), "must not be blank"),
        (json!({"name": null}), "must not be blank"),
        (json!({"NAME": "wrong case"}), "must not be blank"),
        (
            json!({"name": "a\u{0085}b"}),
            "must not contain control characters",
        ),
        (
            json!({"name": "😀".repeat(51)}),
            "size must be between 0 and 100",
        ),
    ] {
        expect_issues(&patch(api, &auth, body).await, &[("name", message)]);
    }
    assert_eq!(
        me(api, &auth).await,
        want,
        "invalid updates changed nothing"
    );
    let longest = "😀".repeat(50);
    let r = patch(api, &auth, json!({"name": format!("\u{2003}{longest}\t")})).await;
    assert_eq!(read_profile(&r).name, longest, "100 UTF-16 units accepted");
    expect(
        &api.request(0, Method::GET, "/v1/users", None, &auth).await,
        403,
        "AUTH_FORBIDDEN",
    );
    expect(
        &api.request(0, Method::GET, "/v1/users/me", None, "").await,
        401,
        "AUTH_TOKEN_MISSING",
    );
    expect(
        &patch(api, &auth, json!({"name": 1})).await,
        400,
        "BAD_REQUEST",
    );
}

async fn deleted_user_access_token(replicas: &Replicas) {
    let api = &replicas.api;
    let email = unique_email();
    let auth = bearer(&api.register(&email, ORIGINAL_PASSWORD).await);
    me(api, &auth).await;
    let deleted = sqlx::query("DELETE FROM users WHERE email = $1")
        .bind(&email)
        .execute(&replicas.case.pool)
        .await
        .unwrap();
    assert_eq!(deleted.rows_affected(), 1);
    for r in [
        api.request(0, Method::GET, "/v1/users/me", None, &auth)
            .await,
        patch(api, &auth, json!({"name": "Deleted"})).await,
    ] {
        expect(&r, 401, "AUTH_TOKEN_INVALID");
        assert_eq!(r.headers["www-authenticate"], "Bearer");
    }
}

async fn user_pagination(replicas: &Replicas) {
    let (api, pool) = (&replicas.api, &replicas.case.pool);
    let admin = bearer(&api.login(SEED_ADMIN, ORIGINAL_PASSWORD).await);
    // Equal timestamps exercise the id tie-breaker across a page boundary;
    // the fraction checks that microseconds survive in Go's format.
    let second = Utc::now().timestamp() + 3600;
    let tied = DateTime::from_timestamp(second, 123_400_000).unwrap();
    let mut ids = Vec::new();
    for _ in 0..3 {
        let auth = bearer(&api.register(&unique_email(), ORIGINAL_PASSWORD).await);
        let id = me(api, &auth).await.id;
        sqlx::query("UPDATE users SET created_at = $2 WHERE id = $1")
            .bind(id)
            .bind(tied)
            .execute(pool)
            .await
            .unwrap();
        ids.push(id);
    }
    ids.sort_by(|a, b| b.cmp(a));
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(pool)
        .await
        .unwrap();
    let list = async |query: &str, page: i32, limit: i32| -> Vec<User> {
        let r = api
            .request(0, Method::GET, &format!("/v1/users{query}"), None, &admin)
            .await;
        expect(&r, 200, "");
        let value = r.json();
        let meta: PageMeta = serde_json::from_value(value["meta"].clone()).unwrap();
        let limit64 = i64::from(limit);
        assert_eq!(
            meta,
            PageMeta {
                page,
                limit,
                total,
                total_pages: (total + limit64 - 1) / limit64
            },
            "{query}"
        );
        value["data"]
            .as_array()
            .expect("data array")
            .iter()
            .map(profile)
            .collect()
    };
    let first = list("?page=1&limit=2", 1, 2).await;
    let second = list("?page=2&limit=2", 2, 2).await;
    assert_eq!(
        (first[0].id, first[1].id, second[0].id),
        (ids[0], ids[1], ids[2]),
        "created_at DESC, id DESC"
    );
    let expected = format!("{}.1234Z", tied.format("%Y-%m-%dT%H:%M:%S"));
    assert_eq!(first[0].created_at, expected);
    let defaults = list("", 1, 20).await;
    assert_eq!(defaults.len() as i64, total.min(20));
    assert!(
        list("?page=1000000&limit=100", 1_000_000, 100)
            .await
            .is_empty()
    );
    for (query, field, message) in [
        ("?page=abc", "page", "has an invalid value"),
        ("?limit=1.5", "limit", "has an invalid value"),
        ("?page=0", "page", "must be greater than or equal to 1"),
        (
            "?page=1000001",
            "page",
            "must be less than or equal to 1000000",
        ),
        ("?limit=0", "limit", "must be greater than or equal to 1"),
        ("?limit=500", "limit", "must be less than or equal to 100"),
    ] {
        let r = api
            .request(0, Method::GET, &format!("/v1/users{query}"), None, &admin)
            .await;
        expect_issues(&r, &[(field, message)]);
    }
}

async fn health_routing_and_ids(api: &Api) {
    for path in ["/health/live", "/health/ready"] {
        let r = api.request(0, Method::GET, path, None, "").await;
        expect(&r, 200, "");
        assert_eq!(r.json()["status"], "UP");
        assert_eq!(r.headers["x-content-type-options"], "nosniff");
        assert_eq!(r.headers["x-frame-options"], "DENY");
        assert!(!r.headers.contains_key("x-powered-by"));
    }
    let long = "x".repeat(129);
    for (header, echoed) in [
        ("trace-abc.123", true),
        ("bad id with spaces", false),
        (long.as_str(), false),
    ] {
        let r = send(
            api.client
                .get(api.url(0, "/health/live"))
                .header("x-request-id", header),
        )
        .await;
        expect(&r, 200, "");
        let id = r.headers["x-request-id"].to_str().unwrap();
        if echoed {
            assert_eq!(id, header);
        } else {
            assert!(
                id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()),
                "generated request ID {id}"
            );
        }
    }
    let r = send(
        api.client
            .post(api.url(0, "/v1/auth/login"))
            .header("content-type", "application/json")
            .header("x-request-id", "broken-json")
            .body(r#"{"email":"#),
    )
    .await;
    expect(&r, 400, "BAD_REQUEST");
    assert_eq!(r.json()["requestId"], "broken-json");
    assert_eq!(r.headers["x-request-id"], "broken-json");
    let auth = bearer(&api.register(&unique_email(), ORIGINAL_PASSWORD).await);
    let r = api
        .request(0, Method::PUT, "/v1/users/me", None, &auth)
        .await;
    expect(&r, 405, "METHOD_NOT_ALLOWED");
    let allow = r.headers["allow"].to_str().unwrap();
    for method in ["GET", "HEAD", "PATCH"] {
        assert!(allow.contains(method), "Allow={allow}");
    }
    let r = api
        .request(0, Method::HEAD, "/v1/users/me", None, &auth)
        .await;
    expect(&r, 200, "");
    assert!(r.body.is_empty(), "HEAD returned a body");
    for path in ["/actuator/health", "/actuator/prometheus"] {
        expect(
            &api.request(0, Method::GET, path, None, "").await,
            401,
            "AUTH_TOKEN_MISSING",
        );
        expect(
            &api.request(0, Method::GET, path, None, &auth).await,
            404,
            "NOT_FOUND",
        );
    }
}

#[track_caller]
pub fn expect_cors(r: &Reply) {
    assert_eq!(r.headers["access-control-allow-origin"], ALLOWED_ORIGIN);
    let exposed = r.headers["access-control-expose-headers"].to_str().unwrap();
    assert!(exposed.contains("X-Request-Id") && exposed.contains("Retry-After"));
    assert!(r.headers.get_all("vary").iter().any(|v| v == "Origin"));
}

async fn cors_and_openapi(api: &Api) {
    let get = |origin: &str| {
        send(
            api.client
                .get(api.url(0, "/health/live"))
                .header("origin", origin),
        )
    };
    let r = get(ALLOWED_ORIGIN).await;
    expect(&r, 200, "");
    expect_cors(&r);
    let r = get("https://evil.example.com").await;
    expect(&r, 403, "");
    assert!(!r.headers.contains_key("access-control-allow-origin"));
    assert_eq!(r.body, b"Invalid CORS request");
    assert_eq!(r.headers["x-content-type-options"], "nosniff");
    assert!(r.headers.contains_key("x-request-id"));
    let r = send(
        api.client
            .request(Method::OPTIONS, api.url(0, "/v1/users/me"))
            .header("origin", ALLOWED_ORIGIN)
            .header("access-control-request-method", "PATCH")
            .header("access-control-request-headers", "Authorization, X-Custom"),
    )
    .await;
    expect(&r, 200, "");
    expect_cors(&r);
    assert_eq!(
        r.headers["access-control-allow-methods"],
        "GET, POST, PUT, PATCH, DELETE, OPTIONS"
    );
    assert_eq!(
        r.headers["access-control-allow-headers"],
        "Authorization, X-Custom"
    );
    // The served document is these bytes (bootstrap); check its records.
    let document: Value = serde_json::from_slice(docs::OPENAPI).unwrap();
    assert_eq!(
        document["paths"]["/v1/auth/register"]["post"]["requestBody"]["content"]["application/json"]
            ["schema"]["$ref"],
        "#/components/schemas/RegisterRequest"
    );
    assert_eq!(
        document["components"]["schemas"]["RegisterRequest"]["required"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    assert!(document["paths"]["/v1/users/me"]["get"]["parameters"].is_null());
}

/// Go's TestPlatformBodyBoundaries on the wire: N-1, N and N+1 bytes, with a
/// declared length and chunked.
async fn body_boundaries(api: &Api) {
    const LIMIT: usize = 102_400;
    let json = r#"{"refreshToken":"unknown-token"}"#;
    let base = api.url(0, "");
    for chunked in [false, true] {
        for size in [LIMIT - 1, LIMIT, LIMIT + 1] {
            let body = format!("{json}{}", " ".repeat(size - json.len()));
            let framing = if chunked {
                "Transfer-Encoding: chunked".to_string()
            } else {
                format!("Content-Length: {size}")
            };
            let head = format!(
                "POST /v1/auth/logout HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n\
                 Origin: {ALLOWED_ORIGIN}\r\n{framing}\r\nConnection: close\r\n\r\n"
            );
            // An oversized request is sent only as far as the server reads
            // it: no body after a declared length, no end chunk after the
            // excess byte. Unread bytes would turn the server's close into a
            // reset that can swallow the 413.
            let rest = match (chunked, size > LIMIT) {
                (false, false) => body.into_bytes(),
                (false, true) => Vec::new(),
                (true, false) => format!("{size:x}\r\n{body}\r\n0\r\n\r\n").into_bytes(),
                (true, true) => format!("{size:x}\r\n{body}").into_bytes(),
            };
            let r = Raw::open(&base, head.as_bytes()).await.finish(&rest).await;
            expect_cors(&r);
            if size > LIMIT {
                expect(&r, 413, "CONTENT_TOO_LARGE");
                assert_eq!(r.detail, "Request body is larger than 102400 bytes");
            } else {
                expect(&r, 204, "");
            }
        }
    }
}
