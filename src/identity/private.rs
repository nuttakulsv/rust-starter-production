//! Identity's private routes for api workloads, as Go's
//! internal/identity/privatehttp.go.
use super::{
    Failure, Sessions,
    routes::{self, ChangePasswordRequest},
};
use crate::{
    httpx::{json::JsonBody, problem::Problem, request_id::RequestId},
    token::{Claims, Keys, bearer::verify_header},
};
use axum::{
    Extension, Router,
    extract::{Request, State},
    http::header,
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::post,
};
use percent_encoding::percent_decode_str;
use std::sync::Arc;

/// The four auth commands under `/internal/v1`, and the password change,
/// which verifies the user's own access token from `X-User-Authorization`
/// and takes the subject and version from it, never from the body.
pub fn routes(sessions: Sessions, keys: Keys) -> Router {
    routes::auth_routes("/internal/v1")
        .route(
            "/internal/v1/users/me/password",
            post(change_password).route_layer(middleware::from_fn_with_state(keys, user_bearer)),
        )
        .with_state(sessions)
}

async fn user_bearer(State(keys): State<Keys>, mut request: Request, next: Next) -> Response {
    match verify_header(request.headers(), "x-user-authorization", &keys).await {
        Ok(claims) => {
            request.extensions_mut().insert(claims);
            next.run(request).await
        }
        Err(response) => response,
    }
}

async fn change_password(
    State(sessions): State<Sessions>,
    Extension(RequestId(id)): Extension<RequestId>,
    claims: Claims,
    JsonBody(body): JsonBody<ChangePasswordRequest>,
) -> Result<Response, Box<Problem>> {
    routes::change_password_for(&sessions, &id, claims, String::new(), body).await
}

fn private_path(path: &str) -> bool {
    path == "/internal" || path.starts_with("/internal/")
}

/// Lexical `.`/`..` resolution, as Go's path.Clean for a rooted path.
fn clean(path: &str) -> String {
    let mut parts = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => (),
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    format!("/{}", parts.join("/"))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
        && std::hint::black_box(a.iter().zip(b).fold(0, |acc, (x, y)| acc | (x ^ y))) == 0
}

/// `Authorization: Bearer <INTERNAL_TOKEN>` on every private path, in its
/// decoded and cleaned spellings too, before anything reads the body. Health
/// and JWKS stay open. `expected` is the whole header value.
pub async fn authenticate_workload(
    State(expected): State<Arc<[u8]>>,
    request: Request,
    next: Next,
) -> Response {
    let path = percent_decode_str(request.uri().path()).decode_utf8_lossy();
    if private_path(&path) || private_path(&clean(&path)) {
        let mut values = request.headers().get_all(header::AUTHORIZATION).iter();
        let first = values.next();
        if values.next().is_some()
            || !first.is_some_and(|value| constant_time_eq(value.as_bytes(), &expected))
        {
            return Failure::TokenInvalid.into_response();
        }
    }
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        httpx::{
            body::{self, BodyLimit},
            router::finish,
        },
        identity::{Metrics, Service},
        token::{Issuer, Verifier},
    };
    use axum::{
        body::{Body, Bytes},
        http::{Request, StatusCode},
    };
    use chrono::{TimeDelta, Utc};
    use ed25519_dalek::SigningKey;
    use hyper::body::Frame;
    use std::{
        pin::Pin,
        task::{Context, Poll},
        time::Duration,
    };
    use tower::ServiceExt;

    const TOKEN: &str = "test-internal-workload-token-1234567890";

    /// Fails the test if anything reads it.
    struct Unreadable;

    impl hyper::body::Body for Unreadable {
        type Data = Bytes;
        type Error = std::io::Error;
        fn poll_frame(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, std::io::Error>>> {
            panic!("an unauthenticated request body was read");
        }
    }

    fn key() -> SigningKey {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).unwrap();
        SigningKey::from_bytes(&seed)
    }

    async fn router(issuer: &Issuer) -> Router {
        // A lazy pool to nowhere: a request reaching the service fails with 500.
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://localhost:1/none")
            .unwrap();
        let keys = Keys::Local(Arc::new(Verifier::new([issuer.verifying_key()])));
        let service = Service::new(
            pool,
            Issuer::new(key(), Duration::from_secs(60)),
            Duration::from_secs(60),
            1,
            Metrics::default(),
        )
        .await
        .unwrap();
        let expected: Arc<[u8]> = format!("Bearer {TOKEN}").into_bytes().into();
        finish(
            routes(Sessions::Local(Arc::new(service)), keys)
                .route("/health/live", axum::routing::get(|| async { "ok" }))
                .layer(axum::middleware::from_fn_with_state(
                    BodyLimit(100),
                    body::limit,
                ))
                .layer(axum::middleware::from_fn_with_state(
                    expected,
                    authenticate_workload,
                )),
        )
    }

    async fn send(router: &Router, path: &str, headers: &[(&str, &str)], body: Body) -> Response {
        let mut request = Request::post(path).header("content-type", "application/json");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        router
            .clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap()
    }

    async fn code(response: Response) -> String {
        let bytes = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        serde_json::from_slice::<Problem>(&bytes)
            .unwrap()
            .error_code
    }

    #[tokio::test]
    async fn workload_token_and_user_credential_precede_the_body() {
        let issuer = Issuer::new(key(), Duration::from_secs(3600));
        let router = router(&issuer).await;
        let workload = format!("Bearer {TOKEN}");
        let wrong = format!("Bearer {TOKEN}x");
        for path in [
            "/internal/v1/auth/register",
            "/internal/v1/auth/login",
            "/internal/v1/auth/refresh",
            "/internal/v1/auth/logout",
            "/internal/v1/users/me/password",
            "/internal/unknown",
            "/internal",
            "/extra/../internal/v1/auth/logout",
            "/%69nternal/v1/auth/logout",
            "//internal/v1/auth/logout",
        ] {
            for authorization in [
                &[][..],
                &["Bearer wrong"],
                &[wrong.as_str()],
                &[TOKEN],
                &[workload.as_str(), "Bearer wrong"],
            ] {
                // Authentication also precedes the declared-size rejection.
                let mut headers = vec![("content-length", "1000")];
                headers.extend(authorization.iter().map(|value| ("authorization", *value)));
                let response = send(&router, path, &headers, Body::new(Unreadable)).await;
                assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{path}");
                assert_eq!(response.headers()["www-authenticate"], "Bearer");
                assert_eq!(code(response).await, "AUTH_TOKEN_INVALID");
            }
        }
        // Open routes need no token.
        let response = router
            .clone()
            .oneshot(Request::get("/health/live").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        // The user's own credential, before the body too.
        let claims = Claims {
            subject: uuid::Uuid::new_v4(),
            role: "user".into(),
            version: 3,
        };
        let sign = |issuer: &Issuer, at| format!("Bearer {}", issuer.issue(&claims, at).unwrap());
        let other = Issuer::new(key(), Duration::from_secs(3600));
        for (user, want) in [
            (String::new(), "AUTH_TOKEN_MISSING"),
            ("Bearer invalid".into(), "AUTH_TOKEN_INVALID"),
            (sign(&other, Utc::now()), "AUTH_TOKEN_INVALID"),
            (
                sign(&issuer, Utc::now() - TimeDelta::hours(2)),
                "AUTH_TOKEN_EXPIRED",
            ),
        ] {
            let headers = [
                ("authorization", workload.as_str()),
                ("x-user-authorization", user.as_str()),
            ];
            let response = send(
                &router,
                "/internal/v1/users/me/password",
                &headers,
                Body::new(Unreadable),
            )
            .await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(code(response).await, want);
        }

        // Authenticated: limits, then the service (500 from the pool to nowhere).
        let headers = [
            ("authorization", workload.as_str()),
            ("content-length", "1000"),
        ];
        let response = send(&router, "/internal/v1/auth/logout", &headers, Body::empty()).await;
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let response = router
            .clone()
            .oneshot(
                Request::post("/internal/v1/auth/logout")
                    .header("content-type", "application/json")
                    .header("authorization", &workload)
                    .body(Body::from(r#"{"refreshToken":"refresh"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }
}
