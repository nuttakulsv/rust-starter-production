use super::{
    problem::Problem,
    request_id::{RequestId, request_id},
};
use axum::{
    Router,
    body::Body,
    extract::{DefaultBodyLimit, Request, State},
    http::{HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use hyper::body::{Body as HttpBody, Frame, SizeHint};
use opentelemetry::Context;
use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::time::Sleep;
use tower::ServiceBuilder;
use tower_http::catch_panic::CatchPanicLayer;

#[derive(Clone, Copy)]
pub struct BodyLimit(pub usize);

#[derive(Clone)]
pub struct HealthResponse;

struct BoundedBody {
    body: http_body_util::Limited<Body>,
    deadline: Pin<Box<Sleep>>,
}

impl BoundedBody {
    fn new(body: Body, limit: usize) -> Self {
        Self {
            body: http_body_util::Limited::new(body, limit),
            deadline: Box::pin(tokio::time::sleep(Duration::from_secs(15))),
        }
    }
}

impl HttpBody for BoundedBody {
    type Data = axum::body::Bytes;
    type Error = axum::BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.deadline.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Some(Err(Box::new(io::Error::new(
                io::ErrorKind::TimedOut,
                "request body deadline exceeded",
            )))));
        }
        Pin::new(&mut self.body).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

/// Layers applied to `router` before this call also cover its default
/// fallback; the edge turns that bare 404 into a problem.
pub fn finish(router: Router, limit: usize) -> Router {
    router.layer(DefaultBodyLimit::disable()).layer(
        ServiceBuilder::new()
            .layer(middleware::from_fn_with_state(BodyLimit(limit), edge))
            .layer(CatchPanicLayer::custom(|_| {
                tracing::error!("Unhandled request panic");
                Problem::internal().into_response()
            })),
    )
}

async fn edge(State(limit): State<BodyLimit>, mut request: Request, next: Next) -> Response {
    let id = request_id(request.headers(), request.extensions().get::<Context>());
    let path = request.uri().path().to_owned();
    let head = request.method() == Method::HEAD;
    request.extensions_mut().insert(id.clone());
    request.extensions_mut().insert(limit);
    let too_large = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .is_some_and(|n| n > limit.0 as u64);
    let mut response = if too_large {
        Problem::too_large(limit.0).into_response()
    } else {
        next.run(request.map(|body| Body::new(BoundedBody::new(body, limit.0))))
            .await
    };
    let status = response.status();
    let problem = response.extensions_mut().remove::<Problem>().or_else(|| {
        // Health has a distinct JSON representation. Map framework rejections
        // (including Path/Query and the default 405) at the complete router.
        let health = status == StatusCode::SERVICE_UNAVAILABLE
            && response.extensions().get::<HealthResponse>().is_some();
        if health || !(status.is_client_error() || status.is_server_error()) {
            return None;
        }
        Some(match status {
            StatusCode::UNPROCESSABLE_ENTITY | StatusCode::BAD_REQUEST => Problem::bad_request(),
            StatusCode::PAYLOAD_TOO_LARGE => Problem::too_large(limit.0),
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
            64,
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
        for size in [63, 64, 65] {
            let body = format!("{{}}{}", " ".repeat(size - 2));
            for declared in [false, true] {
                let mut request =
                    Request::post("/known").header("content-type", "application/json");
                if declared {
                    request = request.header("content-length", size);
                }
                let response = router
                    .clone()
                    .oneshot(request.body(Body::from(body.clone())).unwrap())
                    .await
                    .unwrap();
                assert_eq!(
                    response.status().as_u16(),
                    if size <= 64 { 200 } else { 413 }
                );
            }
        }
    }
}
