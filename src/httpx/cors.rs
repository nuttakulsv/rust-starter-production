//! CORS from CORS_ORIGINS with the same answers as Go's cors.go. It runs
//! before the body, rate and bearer checks so that their rejections stay
//! readable by an allowed browser origin.
use super::router::Verbatim;
use axum::{
    extract::{Request, State},
    http::{HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use std::sync::Arc;

const METHODS: [&str; 6] = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

/// One configured origin: `*` matches any run of characters, and a `:[*]`
/// suffix (Spring's pattern syntax) also allows any port.
struct Pattern {
    glob: String,
    any_port: bool,
}

#[derive(Clone)]
pub struct Cors(Arc<[Pattern]>);

impl Cors {
    pub fn new(origins: &[String]) -> Self {
        Self(
            origins
                .iter()
                .map(|origin| origin.trim_end_matches('/'))
                .filter(|origin| !origin.is_empty())
                .map(|origin| {
                    let port = origin.strip_suffix(":[*]");
                    Pattern {
                        glob: port.unwrap_or(origin).to_ascii_lowercase(),
                        any_port: port.is_some(),
                    }
                })
                .collect(),
        )
    }

    fn allows(&self, origin: &str) -> bool {
        let origin = origin.to_ascii_lowercase();
        let without_port = origin
            .rsplit_once(':')
            .filter(|(_, port)| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()))
            .map(|(host, _)| host);
        self.0.iter().any(|p| {
            glob(&p.glob, &origin) || p.any_port && without_port.is_some_and(|o| glob(&p.glob, o))
        })
    }
}

/// Glob match where `*` stands for any run of characters, as Go's pattern
/// `.*` does.
fn glob(pattern: &str, text: &str) -> bool {
    let mut parts = pattern.split('*');
    let Some(mut rest) = text.strip_prefix(parts.next().unwrap_or_default()) else {
        return false;
    };
    let parts: Vec<_> = parts.collect();
    let Some((last, middle)) = parts.split_last() else {
        return rest.is_empty();
    };
    for part in middle {
        let Some(at) = rest.find(part) else {
            return false;
        };
        rest = &rest[at + part.len()..];
    }
    rest.ends_with(last)
}

/// The edge serves plain HTTP behind ingress, so the request's own origin is
/// `http://` plus its Host.
fn same_origin(request: &Request, origin: &[u8]) -> bool {
    let host = request
        .headers()
        .get(header::HOST)
        .map(HeaderValue::as_bytes)
        .or_else(|| request.uri().authority().map(|a| a.as_str().as_bytes()))
        .unwrap_or_default();
    let host = host.strip_suffix(b":80").unwrap_or(host);
    let origin = origin.strip_suffix(b":80").unwrap_or(origin);
    origin.len() == 7 + host.len()
        && origin[..7].eq_ignore_ascii_case(b"http://")
        && origin[7..].eq_ignore_ascii_case(host)
}

fn forbidden() -> Response {
    let mut response = (
        StatusCode::FORBIDDEN,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        "Invalid CORS request",
    )
        .into_response();
    response.extensions_mut().insert(Verbatim);
    response
}

pub async fn cors(State(cors): State<Cors>, request: Request, next: Next) -> Response {
    if cors.0.is_empty() {
        return next.run(request).await;
    }
    let origin = request.headers().get(header::ORIGIN).cloned();
    let mut response = match origin {
        Some(origin) if !origin.is_empty() && !same_origin(&request, origin.as_bytes()) => {
            let requested = request
                .headers()
                .get(header::ACCESS_CONTROL_REQUEST_METHOD)
                .map_or(&[][..], HeaderValue::as_bytes);
            let preflight = request.method() == Method::OPTIONS && !requested.is_empty();
            let method = if preflight {
                requested
            } else {
                request.method().as_str().as_bytes()
            };
            let allowed = origin.to_str().is_ok_and(|o| cors.allows(o))
                && METHODS.iter().any(|m| m.as_bytes() == method);
            if !allowed {
                forbidden()
            } else {
                let mut response = if preflight {
                    let mut response = StatusCode::OK.into_response();
                    let headers = response.headers_mut();
                    headers.insert(
                        header::ACCESS_CONTROL_ALLOW_METHODS,
                        HeaderValue::from_static("GET, POST, PUT, PATCH, DELETE, OPTIONS"),
                    );
                    let requested: Vec<_> = request
                        .headers()
                        .get_all(header::ACCESS_CONTROL_REQUEST_HEADERS)
                        .iter()
                        .map(HeaderValue::as_bytes)
                        .collect();
                    if !requested.is_empty() {
                        headers.insert(
                            header::ACCESS_CONTROL_ALLOW_HEADERS,
                            HeaderValue::from_bytes(&requested.join(&b", "[..]))
                                .expect("joined header values"),
                        );
                    }
                    response
                } else {
                    next.run(request).await
                };
                let headers = response.headers_mut();
                headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
                headers.insert(
                    header::ACCESS_CONTROL_EXPOSE_HEADERS,
                    HeaderValue::from_static("X-Request-Id, Retry-After"),
                );
                response
            }
        }
        _ => next.run(request).await,
    };
    for value in [
        "Origin",
        "Access-Control-Request-Method",
        "Access-Control-Request-Headers",
    ] {
        response
            .headers_mut()
            .append(header::VARY, HeaderValue::from_static(value));
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::httpx::router::finish;
    use axum::{Router, body::Body, middleware, routing::any};
    use tower::ServiceExt;

    fn router(origins: &[&str]) -> Router {
        let origins: Vec<String> = origins.iter().map(|o| o.to_string()).collect();
        finish(
            Router::new()
                .route("/{*path}", any(|| async { StatusCode::NO_CONTENT }))
                .layer(middleware::from_fn_with_state(Cors::new(&origins), cors)),
        )
    }

    #[test]
    fn globs() {
        for (pattern, text, matches) in [
            ("https://*.example.com", "https://a.example.com", true),
            ("https://*.example.com", "https://a.b.example.com", true),
            ("https://*.example.com", "https://.example.com", true),
            ("https://*.example.com", "https://example.com", false),
            ("https://*.example.com", "https://a.example.com.evil", false),
            ("*", "null", true),
            ("a*b*c", "abbc", true),
            ("a*b*c", "acb", false),
            ("ab*ba", "aba", false),
        ] {
            assert_eq!(glob(pattern, text), matches, "{pattern} {text}");
        }
    }

    #[tokio::test]
    async fn origins_and_preflight() {
        let allowed_router = router(&[
            "https://app.example.com/",
            "https://*.other.example",
            "http://localhost:[*]",
        ]);
        for (origin, method, requested, status, allowed) in [
            ("https://app.example.com", "GET", "", 204, true),
            ("HTTPS://APP.example.com", "GET", "", 204, true),
            ("https://team.other.example", "PATCH", "", 204, true),
            ("https://team.other.example.evil", "GET", "", 403, false),
            ("https://other.example", "GET", "", 403, false),
            ("http://localhost:3000", "GET", "", 204, true),
            ("http://localhost", "GET", "", 204, true),
            ("http://localhost:x", "GET", "", 403, false),
            ("https://app.example.com:8443", "GET", "", 403, false),
            ("https://app.example.com", "OPTIONS", "PATCH", 200, true),
            ("https://app.example.com", "OPTIONS", "TRACE", 403, false),
            ("https://evil.example.com", "OPTIONS", "PATCH", 403, false),
            ("", "GET", "", 204, false),
            ("http://origin.example", "POST", "", 204, false),
            ("http://origin.example:80", "POST", "", 204, false),
        ] {
            let mut request = Request::builder()
                .method(method)
                .uri("http://origin.example/v1/users/me")
                .header("access-control-request-headers", "Authorization")
                .header("access-control-request-headers", "X-Anything")
                .header("x-request-id", "cors.test");
            if !origin.is_empty() {
                request = request.header("origin", origin);
            }
            if !requested.is_empty() {
                request = request.header("access-control-request-method", requested);
            }
            let response = allowed_router
                .clone()
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap();
            let headers = response.headers();
            assert_eq!(response.status(), status, "{origin} {method} {requested}");
            let vary: Vec<_> = headers.get_all("vary").iter().collect();
            assert_eq!(
                vary,
                [
                    "Origin",
                    "Access-Control-Request-Method",
                    "Access-Control-Request-Headers"
                ]
            );
            assert_eq!(headers["x-request-id"], "cors.test");
            assert_eq!(headers["x-content-type-options"], "nosniff");
            if allowed {
                assert_eq!(headers["access-control-allow-origin"], origin);
                assert_eq!(
                    headers["access-control-expose-headers"],
                    "X-Request-Id, Retry-After"
                );
            } else {
                assert!(!headers.contains_key("access-control-allow-origin"));
            }
            if status == 200 {
                assert_eq!(
                    headers["access-control-allow-methods"],
                    "GET, POST, PUT, PATCH, DELETE, OPTIONS"
                );
                assert_eq!(
                    headers["access-control-allow-headers"],
                    "Authorization, X-Anything"
                );
            }
            if status == 403 {
                assert_eq!(headers["content-type"], "text/plain; charset=utf-8");
                let body = axum::body::to_bytes(response.into_body(), 64)
                    .await
                    .unwrap();
                assert_eq!(body, "Invalid CORS request");
            }
        }
        // No configured origins: no CORS headers at all.
        let response = router(&[])
            .oneshot(
                Request::get("/v1/users/me")
                    .header("origin", "https://app.example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), 204);
        assert!(!response.headers().contains_key("vary"));
    }
}
