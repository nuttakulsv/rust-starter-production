use crate::support::{Starter, client, cluster::Cluster};
use rust_starter_production::httpx::{docs, problem::Problem};
use serde_json::Value;
use std::{
    process::Command,
    time::{Duration, Instant},
};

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
