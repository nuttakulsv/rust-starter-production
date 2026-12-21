use super::{
    problem::Problem,
    request_id::{RequestId, request_id},
};
use crate::observe::Pending;
use axum::{
    Router,
    body::{Body, HttpBody},
    extract::{DefaultBodyLimit, Request},
    http::{HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use tower::ServiceBuilder;
use tower_http::catch_panic::CatchPanicLayer;

/// Marks an error response whose body the edge keeps as it is: health's own
/// JSON and CORS's plain-text refusal.
#[derive(Clone)]
pub struct Verbatim;

/// Request IDs, problem rendering and security headers around the complete
/// router, including its default fallback (the edge turns that bare 404 into
/// a problem). Everything a layer inside rejects gets the same treatment.
pub fn finish(router: Router) -> Router {
    router.layer(DefaultBodyLimit::disable()).layer(
        ServiceBuilder::new()
            .layer(middleware::from_fn(edge))
            .layer(CatchPanicLayer::custom(|_| {
                tracing::error!("Unhandled request panic");
                Problem::internal().into_response()
            })),
    )
}

async fn edge(mut request: Request, next: Next) -> Response {
    let fallback = request_id(request.headers());
    let path = request.uri().path().to_owned();
    let head = request.method() == Method::HEAD;
    let pending = Pending::default();
    request.extensions_mut().insert(fallback.clone());
    request.extensions_mut().insert(pending.clone());
    let mut response = next.run(request).await;
    // A traced request may be known by its trace id instead.
    let record = pending.take();
    let id = record
        .as_ref()
        .map_or(fallback, |record| RequestId(record.request_id.clone()));
    let status = response.status();
    let problem = response.extensions_mut().remove::<Problem>().or_else(|| {
        // Map framework rejections (including Path/Query and the default 405)
        // at the complete router.
        let verbatim = response.extensions().get::<Verbatim>().is_some();
        if verbatim || !(status.is_client_error() || status.is_server_error()) {
            return None;
        }
        Some(match status {
            StatusCode::UNPROCESSABLE_ENTITY | StatusCode::BAD_REQUEST => Problem::bad_request(),
            StatusCode::INTERNAL_SERVER_ERROR => Problem::internal(),
            _ => Problem::new(status, "", ""),
        })
    });
    if let Some(mut problem) = problem {
        if problem.status == 422 {
            problem = Problem::bad_request();
        }
        problem.instance = path;
        problem.request_id = id.0.clone();
        let headers = std::mem::take(response.headers_mut());
        response = problem.render();
        for (name, value) in &headers {
            if *name != header::CONTENT_TYPE && *name != header::CONTENT_LENGTH {
                response.headers_mut().append(name, value.clone());
            }
        }
    }
    let RequestId(id) = id;
    let headers = response.headers_mut();
    headers.insert(
        "x-request-id",
        HeaderValue::from_str(&id).expect("safe request ID"),
    );
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    headers.remove("x-powered-by");
    if head {
        *response.body_mut() = Body::empty();
    }
    if let Some(record) = record {
        let bytes = response.body().size_hint().exact().unwrap_or(0);
        record.finish(response.status(), bytes);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::httpx::json::JsonBody;
    use axum::{
        Json,
        body::to_bytes,
        extract::Path,
        routing::{get, post},
    };
    use serde::Deserialize;
    use tower::ServiceExt;

    #[derive(Deserialize)]
    struct Input {
        name: Option<String>,
    }

    async fn decode(JsonBody(input): JsonBody<Input>) -> Json<Option<String>> {
        Json(input.name)
    }
    async fn native(Json(input): Json<Input>) -> Json<Option<String>> {
        Json(input.name)
    }
    async fn number(Path(n): Path<u32>) -> String {
        n.to_string()
    }
    async fn panic_route() {
        panic!("private-panic-value");
    }

    #[tokio::test]
    async fn whole_router_problems() {
        let router = finish(
            Router::new()
                .route("/known", get(|| async { "ok" }).post(decode))
                .route("/native", post(native))
                .route("/number/{n}", get(number))
                .route("/panic", get(panic_route)),
        );
        for (method, path, content_type, body, status, code) in [
            ("GET", "/missing%2Fpath?secret=x", "", "", 404, "NOT_FOUND"),
            ("PUT", "/known", "", "", 405, "METHOD_NOT_ALLOWED"),
            ("GET", "/panic", "", "", 500, "INTERNAL_SERVER_ERROR"),
            ("GET", "/number/no", "", "", 400, "BAD_REQUEST"),
            ("POST", "/known", "", "{}", 415, "UNSUPPORTED_MEDIA_TYPE"),
            ("POST", "/known", "", "", 400, "BAD_REQUEST"),
            (
                "POST",
                "/known",
                "text/plain",
                "{}",
                415,
                "UNSUPPORTED_MEDIA_TYPE",
            ),
            (
                "POST",
                "/known",
                "application/json",
                "null",
                400,
                "BAD_REQUEST",
            ),
            (
                "POST",
                "/known",
                "application/json",
                "[]",
                400,
                "BAD_REQUEST",
            ),
            (
                "POST",
                "/known",
                "application/json",
                "{",
                400,
                "BAD_REQUEST",
            ),
            (
                "POST",
                "/known",
                "application/json",
                "{\"name\":123}",
                400,
                "BAD_REQUEST",
            ),
            (
                "POST",
                "/known",
                "application/json",
                "{\"name\":true}",
                400,
                "BAD_REQUEST",
            ),
            (
                "POST",
                "/known",
                "application/json",
                "{\"name\":{}}",
                400,
                "BAD_REQUEST",
            ),
            (
                "POST",
                "/known",
                "application/json",
                "{} {}",
                400,
                "BAD_REQUEST",
            ),
            (
                "POST",
                "/native",
                "application/json",
                "{\"name\":123}",
                400,
                "BAD_REQUEST",
            ),
            ("POST", "/native", "", "{}", 415, "UNSUPPORTED_MEDIA_TYPE"),
        ] {
            let mut request = Request::builder()
                .method(method)
                .uri(path)
                .header("x-request-id", "web.42");
            if !content_type.is_empty() {
                request = request.header(header::CONTENT_TYPE, content_type);
            }
            let response = router
                .clone()
                .oneshot(request.body(Body::from(body)).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status().as_u16(), status, "{method} {path} {body}");
            assert_eq!(
                response.headers()[header::CONTENT_TYPE],
                "application/problem+json"
            );
            assert_eq!(response.headers()["x-request-id"], "web.42");
            assert_eq!(response.headers()["x-frame-options"], "DENY");
            assert_eq!(response.headers()["x-content-type-options"], "nosniff");
            if status == 405 {
                assert!(
                    response.headers()[header::ALLOW]
                        .to_str()
                        .unwrap()
                        .contains("GET")
                );
            }
            let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            let p: Problem = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(p.status, status);
            assert_eq!(p.error_code, code);
            assert_eq!(p.kind, "about:blank");
            assert_eq!(p.request_id, "web.42");
            assert_eq!(p.instance, path.split('?').next().unwrap());
            assert!(!String::from_utf8_lossy(&bytes).contains("private-panic-value"));
        }
        for body in ["{}", "{\"name\":null}", "{\"NAME\":9,\"extra\":true}"] {
            let response = router
                .clone()
                .oneshot(
                    Request::post("/known")
                        .header("content-type", "application/vnd.api+json")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(to_bytes(response.into_body(), 64).await.unwrap(), "null");
        }
    }
}
