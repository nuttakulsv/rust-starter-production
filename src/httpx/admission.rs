//! Bounds concurrent business requests without a queue, as Go's admission.go.
//! It is the outermost business layer: past MAX_IN_FLIGHT a request is
//! refused before it costs a span, a log line or any later check.
use super::problem::Problem;
use axum::{
    extract::{Request, State},
    http::{StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use percent_encoding::percent_decode_str;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use tokio::sync::Semaphore;

/// One per serving process: MAX_IN_FLIGHT permits and no waiter queue.
pub struct Admission {
    permits: Semaphore,
    capacity: usize,
    rejected: AtomicU64,
}

impl Admission {
    pub fn new(capacity: usize) -> Self {
        Self {
            permits: Semaphore::new(capacity),
            capacity,
            rejected: AtomicU64::new(0),
        }
    }

    pub fn in_flight(&self) -> usize {
        self.capacity - self.permits.available_permits()
    }

    pub fn rejections(&self) -> u64 {
        self.rejected.load(Ordering::Relaxed)
    }
}

/// Operational routes stay available when every permit is held.
fn exempt(path: &str) -> bool {
    path.starts_with("/health/")
        || path == "/.well-known/jwks.json"
        || path == "/docs"
        || path.starts_with("/docs/")
        || path.starts_with("/swagger-ui/")
}

/// The permit lives in this future, so it returns when the handler finishes,
/// panics or is dropped because the client went away.
pub async fn admit(
    State(admission): State<Arc<Admission>>,
    request: Request,
    next: Next,
) -> Response {
    if exempt(&percent_decode_str(request.uri().path()).decode_utf8_lossy()) {
        return next.run(request).await;
    }
    let Ok(_permit) = admission.permits.try_acquire() else {
        admission.rejected.fetch_add(1, Ordering::Relaxed);
        return (
            [(header::RETRY_AFTER, "1")],
            Problem::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "",
                "Too many requests, try again later",
            ),
        )
            .into_response();
    };
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::httpx::router::finish;
    use axum::{Router, body::Body, middleware, routing::get};
    use tower::ServiceExt;

    async fn entered_within(held: &mut tokio::sync::mpsc::Receiver<()>) {
        tokio::time::timeout(std::time::Duration::from_secs(5), held.recv())
            .await
            .expect("an admitted request reaches the handler")
            .unwrap();
    }

    async fn boom() {
        panic!("test panic");
    }

    #[tokio::test]
    async fn capacity_exemptions_and_panic_recovery() {
        let (entered, mut held) = tokio::sync::mpsc::channel(1);
        let release = Arc::new(tokio::sync::Notify::new());
        let wait = release.clone();
        let admission = Arc::new(Admission::new(1));
        let router = finish(
            Router::new()
                .route(
                    "/v1/held",
                    get(move || {
                        let (entered, wait) = (entered.clone(), wait.clone());
                        async move {
                            entered.send(()).await.unwrap();
                            wait.notified().await;
                            StatusCode::NO_CONTENT
                        }
                    }),
                )
                .route("/v1/panic", get(boom))
                .route("/health/live", get(|| async { "ok" }))
                .route("/.well-known/jwks.json", get(|| async { "ok" }))
                .layer(middleware::from_fn_with_state(admission.clone(), admit)),
        );
        let send = |path: &str| {
            router
                .clone()
                .oneshot(Request::get(path).body(Body::empty()).unwrap())
        };
        let response = send("/v1/panic").await.unwrap();
        assert_eq!(response.status(), 500, "panic returns its permit");
        for _ in 0..2 {
            let first = tokio::spawn(send("/v1/held"));
            entered_within(&mut held).await;
            let response = send("/v1/held").await.unwrap();
            assert_eq!(response.status(), 503);
            assert_eq!(response.headers()["retry-after"], "1");
            assert_eq!(response.headers()["x-content-type-options"], "nosniff");
            let body = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap();
            let problem: Problem = serde_json::from_slice(&body).unwrap();
            assert_eq!(problem.error_code, "SERVICE_UNAVAILABLE");
            assert_eq!(problem.instance, "/v1/held");
            for path in ["/health/live", "/.well-known/jwks.json"] {
                assert_eq!(send(path).await.unwrap().status(), 200, "{path}");
            }
            // A dropped request future (a client that went away) frees its permit.
            first.abort();
            assert!(first.await.unwrap_err().is_cancelled());
        }
        let first = tokio::spawn(send("/v1/held"));
        entered_within(&mut held).await;
        release.notify_one();
        assert_eq!(first.await.unwrap().unwrap().status(), 204);
        let next = tokio::spawn(send("/v1/held"));
        entered_within(&mut held).await;
        assert_eq!(admission.in_flight(), 1);
        release.notify_one();
        assert_eq!(next.await.unwrap().unwrap().status(), 204);
        assert_eq!((admission.in_flight(), admission.rejections()), (0, 2));
    }
}
