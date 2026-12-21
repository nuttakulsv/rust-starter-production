//! Request body bounds, as Go's body.go: a declared length over the limit is
//! refused before reading; otherwise the stream is cut at the limit.
use super::problem::Problem;
use axum::{
    body::Body,
    extract::{Request, State},
    http::header,
    middleware::Next,
    response::{IntoResponse, Response},
};
use hyper::body::{Body as HttpBody, Frame, SizeHint};
use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::Sleep;

/// The configured limit, also read by `JsonBody` for its 413 detail.
#[derive(Clone, Copy)]
pub struct BodyLimit(pub usize);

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
        cx: &mut Context<'_>,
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

pub async fn limit(State(limit): State<BodyLimit>, mut request: Request, next: Next) -> Response {
    let declared = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok());
    if declared.is_some_and(|n| n > limit.0 as u64) {
        return Problem::too_large(limit.0).into_response();
    }
    request.extensions_mut().insert(limit);
    next.run(request.map(|body| Body::new(BoundedBody::new(body, limit.0))))
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::httpx::{json::JsonBody, router::finish};
    use axum::{Router, middleware, routing::post};
    use serde::Deserialize;
    use tower::ServiceExt;

    #[derive(Deserialize)]
    struct Input {
        name: String,
    }

    #[tokio::test]
    async fn declared_and_streamed_boundaries() {
        let router = finish(
            Router::new()
                .route(
                    "/",
                    post(|JsonBody(input): JsonBody<Input>| async move { input.name }),
                )
                .layer(middleware::from_fn_with_state(BodyLimit(64), limit)),
        );
        let json = r#"{"name":"ok"}"#;
        for size in [63, 64, 65] {
            let body = format!("{json}{}", " ".repeat(size - json.len()));
            for declared in [false, true] {
                let mut request = Request::post("/").header("content-type", "application/json");
                // Without a declared length the limit applies while reading.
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
                    if size <= 64 { 200 } else { 413 },
                    "size {size} declared {declared}"
                );
                if size > 64 {
                    let bytes = axum::body::to_bytes(response.into_body(), 4096)
                        .await
                        .unwrap();
                    let problem: Problem = serde_json::from_slice(&bytes).unwrap();
                    assert_eq!(problem.error_code, "CONTENT_TOO_LARGE");
                    assert_eq!(problem.detail, "Request body is larger than 64 bytes");
                }
            }
        }
    }
}
