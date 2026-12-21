//! Bearer authentication before routing, as in Go's internal/token/bearer.go.
use super::{Claims, Keys, VerifyError};
use crate::httpx::problem::Problem;
use axum::{
    extract::{FromRequestParts, Request, State},
    http::{HeaderMap, StatusCode, header, request::Parts},
    middleware::Next,
    response::{IntoResponse, Response},
};
use percent_encoding::percent_decode_str;
use sqlx::PgPool;
use std::time::Duration;

#[derive(Clone)]
pub struct Bearer {
    pub keys: Keys,
    pub pool: PgPool,
}

/// Public paths ignore Authorization entirely, so a browser can refresh with
/// an expired bearer still attached.
fn public_path(path: &str) -> bool {
    ["/v1/auth", "/health", "/docs", "/swagger-ui"]
        .iter()
        .any(|prefix| {
            path.strip_prefix(prefix)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        })
        || path == "/error"
        || path == "/.well-known/jwks.json"
}

fn reject(code: &str, detail: &str) -> Response {
    (
        [(header::WWW_AUTHENTICATE, "Bearer")],
        Problem::new(StatusCode::UNAUTHORIZED, code, detail),
    )
        .into_response()
}

fn invalid() -> Response {
    reject("AUTH_TOKEN_INVALID", "Invalid access token")
}

/// Extracts `Bearer <token68>` from exactly one header value.
fn credential<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, Response> {
    let mut values = headers.get_all(name).iter();
    let first = values.next().map_or(&[][..], |v| v.as_bytes());
    if !first
        .get(..6)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"bearer"))
    {
        return Err(reject("AUTH_TOKEN_MISSING", "Missing bearer token"));
    }
    let token = first[6..].strip_prefix(b" ").unwrap_or_default();
    let body = token
        .iter()
        .take_while(|b| b.is_ascii_alphanumeric() || b"._~+/-".contains(b))
        .count();
    if body == 0 || !token[body..].iter().all(|b| *b == b'=') || values.next().is_some() {
        return Err(invalid());
    }
    Ok(std::str::from_utf8(token).expect("ASCII token"))
}

/// Verifies a bearer header's signature and claims. The caller must still
/// compare the version with the user's current one.
pub async fn verify_header(
    headers: &HeaderMap,
    name: &str,
    keys: &Keys,
) -> Result<Claims, Response> {
    let raw = credential(headers, name)?;
    keys.verify(raw).await.map_err(|error| match error {
        VerifyError::Expired => reject("AUTH_TOKEN_EXPIRED", "Access token expired"),
        VerifyError::Invalid => invalid(),
        VerifyError::Unavailable => super::unavailable(),
    })
}

pub async fn authenticate(
    State(bearer): State<Bearer>,
    mut request: Request,
    next: Next,
) -> Response {
    if public_path(&percent_decode_str(request.uri().path()).decode_utf8_lossy()) {
        return next.run(request).await;
    }
    let claims = match verify_header(request.headers(), "authorization", &bearer.keys).await {
        Ok(claims) => claims,
        Err(response) => return response,
    };
    let version = tokio::time::timeout(
        Duration::from_secs(5),
        sqlx::query_scalar::<_, i32>("SELECT token_version FROM users WHERE id = $1")
            .bind(claims.subject)
            .fetch_optional(&bearer.pool),
    )
    .await;
    match version {
        Ok(Ok(Some(version))) if version == claims.version => {
            request.extensions_mut().insert(claims);
            next.run(request).await
        }
        Ok(Ok(_)) => invalid(),
        _ => Problem::internal().into_response(),
    }
}

/// Restricts a route to administrators; use as a route layer behind `authenticate`.
pub async fn require_admin(request: Request, next: Next) -> Response {
    if request
        .extensions()
        .get::<Claims>()
        .is_some_and(|c| c.role == "admin")
    {
        return next.run(request).await;
    }
    Problem::new(StatusCode::FORBIDDEN, "AUTH_FORBIDDEN", "Insufficient role").into_response()
}

impl<S: Send + Sync> FromRequestParts<S> for Claims {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<Claims>()
            .cloned()
            .ok_or_else(|| reject("AUTH_TOKEN_MISSING", "Missing bearer token"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{httpx::router::finish, token::Verifier};
    use axum::{Router, body::Body, http::Request, middleware, routing::get};
    use std::sync::Arc;
    use tower::ServiceExt;

    async fn send(router: &Router, path: &str, authorization: &[&str]) -> Response {
        let mut request = Request::get(path);
        for value in authorization {
            request = request.header("authorization", *value);
        }
        router
            .clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn headers_public_paths_and_roles() {
        let keys = Keys::Local(Arc::new(Verifier::new([])));
        // Lazy: a request that reached the version query would fail with 500.
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://localhost:1/none")
            .unwrap();
        let router = finish(
            Router::new()
                .route("/{*path}", get(|| async { "ok" }))
                .route(
                    "/admin",
                    get(|| async { "ok" }).route_layer(middleware::from_fn(require_admin)),
                )
                .layer(middleware::from_fn_with_state(
                    Bearer { keys, pool },
                    authenticate,
                )),
        );
        for path in [
            "/v1/auth/register",
            "/v1/%61uth/login",
            "/health/live",
            "/docs",
            "/docs/json",
            "/.well-known/jwks.json",
        ] {
            assert_eq!(
                send(&router, path, &["Bearer broken"]).await.status(),
                200,
                "{path}"
            );
        }
        for (values, code) in [
            (&[][..], "AUTH_TOKEN_MISSING"),
            (&[""], "AUTH_TOKEN_MISSING"),
            (&["Basic Zm9v"], "AUTH_TOKEN_MISSING"),
            (&["Bearer"], "AUTH_TOKEN_INVALID"),
            (&["Bearer two words"], "AUTH_TOKEN_INVALID"),
            (&["bearer junk"], "AUTH_TOKEN_INVALID"),
            (&["BearerXYZ"], "AUTH_TOKEN_INVALID"),
            (&["Bearer a==b"], "AUTH_TOKEN_INVALID"),
            (&["Bearer a.b.c", "Bearer a.b.c"], "AUTH_TOKEN_INVALID"),
        ] {
            for path in ["/v1/users/me", "/v1/authx", "/unknown", "/admin"] {
                let response = send(&router, path, values).await;
                assert_eq!(response.status(), 401, "{values:?} {path}");
                assert_eq!(response.headers()[header::WWW_AUTHENTICATE], "Bearer");
                let body = axum::body::to_bytes(response.into_body(), 1024)
                    .await
                    .unwrap();
                let problem: Problem = serde_json::from_slice(&body).unwrap();
                assert_eq!(problem.error_code, code);
                assert_eq!(problem.instance, path);
            }
        }
    }

    #[tokio::test]
    async fn admin_role() {
        let router = Router::new()
            .route("/v1/users", get(|| async { "ok" }))
            .route_layer(middleware::from_fn(require_admin));
        for (role, status) in [("user", 403), ("admin", 200)] {
            let mut request = Request::get("/v1/users").body(Body::empty()).unwrap();
            request.extensions_mut().insert(Claims {
                subject: uuid::Uuid::new_v4(),
                role: role.into(),
                version: 0,
            });
            let response = router.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), status);
            if status == 403 {
                let problem = response.extensions().get::<Problem>().unwrap();
                assert_eq!(
                    (&*problem.error_code, &*problem.detail),
                    ("AUTH_FORBIDDEN", "Insufficient role")
                );
            }
        }
    }
}
