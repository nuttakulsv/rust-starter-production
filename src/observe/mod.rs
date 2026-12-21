//! Per-request logs, traces and metrics, as Go's internal/observe.
pub mod metrics;
pub mod traces;

use crate::httpx::request_id::{self, RequestId};
use axum::{
    extract::{MatchedPath, Request, State},
    http::{Method, StatusCode},
    middleware::Next,
    response::Response,
};
use opentelemetry::{
    Context, KeyValue,
    context::FutureExt,
    trace::{SpanKind, Status, TraceContextExt, Tracer},
};
use opentelemetry_sdk::trace::SdkTracer;
use std::{
    sync::{Arc, Mutex},
    time::Instant,
};
use tracing::{Instrument, Level, Subscriber};
use tracing_subscriber::{filter::Targets, fmt::MakeWriter, layer::SubscriberExt};

pub use metrics::Metrics;

/// One target's instruments; `tracer` is `None` when tracing is disabled.
pub struct Observe {
    pub metrics: Metrics,
    pub tracer: Option<SdkTracer>,
    pub target: &'static str,
}

const UNMATCHED: &str = "unmatched";

/// JSON lines, event fields at the top level. Access lines have their own
/// level: LOGGING_LEVEL_HTTP=WARN silences them.
pub fn logger<W>(level: Level, http: Option<Level>, writer: W) -> impl Subscriber + Send + Sync
where
    W: for<'w> MakeWriter<'w> + Send + Sync + 'static,
{
    let levels = Targets::new()
        .with_default(level)
        .with_target("access", http.unwrap_or(level));
    let format = tracing_subscriber::fmt::layer()
        .json()
        .flatten_event(true)
        .with_target(false)
        .with_span_list(false)
        .with_writer(writer);
    tracing_subscriber::registry().with(format).with(levels)
}

/// Set by the edge on every request. `instrument` fills it once a request is
/// past admission; the edge finishes it with the status and size the client
/// actually gets (after problem rendering), including a recovered panic's.
#[derive(Clone, Default)]
pub struct Pending(Arc<Mutex<Option<Record>>>);

impl Pending {
    pub fn take(&self) -> Option<Record> {
        self.0.lock().expect("pending record").take()
    }
}

pub struct Record {
    observe: Arc<Observe>,
    cx: Context,
    start: Instant,
    method: &'static str,
    route: String,
    pub request_id: String,
}

/// Bounded label values: unknown methods are one value.
fn method_label(method: &Method) -> &'static str {
    match *method {
        Method::GET => "GET",
        Method::HEAD => "HEAD",
        Method::POST => "POST",
        Method::PUT => "PUT",
        Method::PATCH => "PATCH",
        Method::DELETE => "DELETE",
        Method::OPTIONS => "OPTIONS",
        Method::CONNECT => "CONNECT",
        Method::TRACE => "TRACE",
        _ => "OTHER",
    }
}

fn health(route: &str) -> bool {
    matches!(
        route,
        "/health/live"
            | "/health/ready"
            | "/actuator/health"
            | "/actuator/health/liveness"
            | "/actuator/health/readiness"
    )
}

/// Inside admission: a request refused for capacity costs no span, log line
/// or histogram sample. The route label is the matched pattern, never the
/// raw path.
pub async fn instrument(
    State(observe): State<Arc<Observe>>,
    mut request: Request,
    next: Next,
) -> Response {
    let start = Instant::now();
    let method = method_label(request.method());
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or(UNMATCHED, MatchedPath::as_str)
        .to_owned();
    let parent = request_id::parent(request.headers());
    let cx = match &observe.tracer {
        Some(tracer) => {
            let span = tracer
                .span_builder(route.clone())
                .with_kind(SpanKind::Server)
                .with_attributes([
                    KeyValue::new("http.request.method", method),
                    KeyValue::new("http.route", route.clone()),
                ])
                .start_with_context(tracer, &parent);
            parent.with_span(span)
        }
        None => parent,
    };
    let trace = cx.span().span_context().clone();
    // Without a safe X-Request-Id the request is known by its trace, sampled
    // or not.
    if trace.is_valid() && request_id::given(request.headers()).is_none() {
        let id = RequestId(trace.trace_id().to_string());
        request.extensions_mut().insert(id);
    }
    let request_id = request
        .extensions()
        .get::<RequestId>()
        .map(|id| id.0.clone())
        .unwrap_or_default();
    // Service logs inside the request carry the same correlation fields.
    // ERROR, so the span exists whatever LOG_LEVEL lets through.
    let log_span = tracing::error_span!(
        "request",
        requestId = %request_id,
        traceId = %trace.trace_id(),
        spanId = %trace.span_id(),
        target = observe.target,
    );
    if let Some(pending) = request.extensions().get::<Pending>() {
        *pending.0.lock().expect("pending record") = Some(Record {
            observe: observe.clone(),
            cx: cx.clone(),
            start,
            method,
            route,
            request_id,
        });
    }
    // The current OpenTelemetry context is what the identity client injects.
    next.run(request)
        .with_context(cx)
        .instrument(log_span)
        .await
}

impl Record {
    /// One histogram sample, the span's outcome, and one access log line for
    /// anything but health. Bodies, queries, cookies and credentials never
    /// reach it.
    pub fn finish(self, status: StatusCode, bytes: u64) {
        let elapsed = self.start.elapsed();
        self.observe
            .metrics
            .requests
            .with_label_values(&[self.method, self.route.as_str(), status.as_str()])
            .observe(elapsed.as_secs_f64());
        let span = self.cx.span();
        span.set_attribute(KeyValue::new(
            "http.response.status_code",
            i64::from(status.as_u16()),
        ));
        if status.is_server_error() {
            span.set_status(Status::error(""));
        }
        span.end();
        if health(&self.route) {
            return;
        }
        let trace = span.span_context();
        tracing::info!(
            target: "access",
            requestId = %self.request_id,
            traceId = %trace.trace_id(),
            spanId = %trace.span_id(),
            target = self.observe.target,
            method = self.method,
            route = %self.route,
            status = status.as_u16(),
            duration_ms = elapsed.as_secs_f64() * 1000.0,
            bytes,
            "HTTP request"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::httpx::{
        admission::{self, Admission},
        router::finish,
    };
    use axum::{
        Router,
        body::Body,
        middleware,
        routing::{get, post},
    };
    use opentelemetry::trace::TracerProvider;
    use opentelemetry_sdk::trace::SdkTracerProvider;
    use serde_json::Value;
    use tower::ServiceExt;

    #[derive(Clone, Default)]
    struct Buffer(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Buffer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Buffer {
        fn take(&self) -> String {
            String::from_utf8(std::mem::take(&mut *self.0.lock().unwrap())).unwrap()
        }
    }

    async fn warn_and_create() -> (StatusCode, &'static str) {
        tracing::warn!(user_id = "user-1", "test service warning");
        (StatusCode::CREATED, "12345")
    }

    async fn boom() {
        panic!("private-panic-value");
    }

    fn is_hex(value: &Value, len: usize) -> bool {
        value.as_str().is_some_and(|s| {
            s.len() == len
                && s.bytes().all(|b| b.is_ascii_hexdigit())
                && s.bytes().any(|b| b != b'0')
        })
    }

    #[tokio::test]
    async fn access_log_traces_and_bounded_routes() {
        let provider = SdkTracerProvider::builder().build();
        let observe = Arc::new(Observe {
            metrics: Metrics::default(),
            tracer: Some(provider.tracer("test")),
            target: "identity",
        });
        let routes = Router::new()
            .route("/internal/v1/users/{id}/password", post(warn_and_create))
            .route("/health/live", get(|| async { "ok" }))
            .route("/panic", get(boom))
            .layer(middleware::from_fn_with_state(observe.clone(), instrument));
        let router = finish(routes.clone());
        // With a single registered dispatcher, tracing caches a callsite's
        // interest from the default of whichever thread registers it first:
        // a parallel test going through `instrument` without a subscriber
        // would switch these callsites off for good. A second, silent one
        // makes it consult every registered dispatcher.
        let _second = tracing::Dispatch::new(tracing_subscriber::registry());
        let output = Buffer::default();
        let writer = output.clone();
        let _logs =
            tracing::subscriber::set_default(logger(Level::INFO, None, move || writer.clone()));
        let send = |router: &Router, method: &str, path: &str, headers: &[(&str, &str)]| {
            let mut request = axum::http::Request::builder().method(method).uri(path);
            for (name, value) in headers {
                request = request.header(*name, *value);
            }
            router
                .clone()
                .oneshot(request.body(Body::from("body-secret")).unwrap())
        };
        let response = send(
            &router,
            "POST",
            "/internal/v1/users/raw-id/password?secret=query-secret",
            &[
                ("authorization", "Bearer authorization-secret"),
                ("x-user-authorization", "Bearer user-authorization-secret"),
                ("cookie", "cookie-secret"),
                ("x-request-id", "unsafe id"),
            ],
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let id = response.headers()["x-request-id"]
            .to_str()
            .unwrap()
            .to_owned();
        assert!(
            is_hex(&Value::from(id.clone()), 32),
            "trace id as request id"
        );
        let text = output.take();
        let lines: Vec<Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(lines.len(), 2, "{text}");
        let (warning, access) = (&lines[0]["span"], &lines[1]);
        assert_eq!(lines[0]["user_id"], "user-1");
        for fields in [warning, access] {
            assert_eq!(fields["requestId"], id.as_str());
            assert_eq!(fields["traceId"], id.as_str());
            assert_eq!(fields["target"], "identity");
            assert!(is_hex(&fields["spanId"], 16));
        }
        assert_eq!(access["message"], "HTTP request");
        assert_eq!(access["route"], "/internal/v1/users/{id}/password");
        assert_eq!(access["method"], "POST");
        assert_eq!(access["status"], 201);
        assert_eq!(access["bytes"], 5);
        assert!(access["duration_ms"].as_f64().unwrap() >= 0.);
        for secret in [
            "raw-id",
            "query-secret",
            "authorization-secret",
            "cookie-secret",
            "body-secret",
            "unsafe id",
        ] {
            assert!(!text.contains(secret), "log exposed {secret}");
        }

        send(&router, "GET", "/health/live", &[]).await.unwrap();
        assert_eq!(output.take(), "", "health is not access-logged");
        let parent = "4bf92f3577b34da6a3ce929d0e0e4736";
        let traceparent = format!("00-{parent}-00f067aa0ba902b7-01");
        let unknown = "/secret-user-path";
        let response = send(
            &router,
            "CUSTOMMETHOD",
            unknown,
            &[("traceparent", &traceparent), ("x-request-id", "caller-id")],
        )
        .await
        .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(response.headers()["x-request-id"], "caller-id");
        let text = output.take();
        assert!(text.contains(&format!(r#""traceId":"{parent}""#)), "{text}");
        assert!(text.contains(r#""route":"unmatched""#) && !text.contains(unknown));
        // A recovered panic is still one 500 in the log and the histogram.
        let response = send(&router, "GET", "/panic", &[]).await.unwrap();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let text = output.take();
        assert!(text.contains(r#""status":500"#) && !text.contains("private-panic-value"));
        // A request refused by admission costs no log line or sample.
        let full = finish(routes.layer(middleware::from_fn_with_state(
            Arc::new(Admission::new(0)),
            admission::admit,
        )));
        let response = send(&full, "POST", "/internal/v1/users/x/password", &[])
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(output.take(), "");

        let metrics = observe.metrics.render();
        for series in [
            r#"http_server_requests_seconds_count{method="POST",route="/internal/v1/users/{id}/password",status="201"} 1"#,
            r#"http_server_requests_seconds_count{method="OTHER",route="unmatched",status="404"} 1"#,
            r#"http_server_requests_seconds_count{method="GET",route="/panic",status="500"} 1"#,
            "auth_login_failures_total 0",
            "auth_refresh_reuse_total 0",
        ] {
            assert!(metrics.contains(&format!("{series}\n")), "missing {series}");
        }
        assert!(!metrics.contains(unknown) && !metrics.contains("raw-id"));
        assert!(!metrics.contains(r#"status="503""#));

        drop(_logs);
        let quiet = Buffer::default();
        let writer = quiet.clone();
        let _logs =
            tracing::subscriber::set_default(logger(Level::INFO, Some(Level::WARN), move || {
                writer.clone()
            }));
        send(&router, "GET", unknown, &[]).await.unwrap();
        assert_eq!(quiet.take(), "", "WARN silences access logs");
    }
}
