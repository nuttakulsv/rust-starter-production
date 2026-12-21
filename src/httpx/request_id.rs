use axum::http::HeaderMap;
use opentelemetry::propagation::TextMapPropagator;
use opentelemetry::{Context, propagation::Extractor, trace::TraceContextExt};
use opentelemetry_sdk::propagation::TraceContextPropagator;
use uuid::Uuid;

#[derive(Clone, Debug)]
pub struct RequestId(pub String);

pub fn safe_request_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
}

struct Headers<'a>(&'a HeaderMap);

impl Extractor for Headers<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key)?.to_str().ok()
    }

    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(|key| key.as_str()).collect()
    }
}

/// The caller's X-Request-Id, when it is safe to echo and log.
pub fn given(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("x-request-id")
        .and_then(|h| h.to_str().ok())
        .filter(|id| safe_request_id(id))
}

/// The W3C trace context a request continues, if it sent a valid one.
pub fn parent(headers: &HeaderMap) -> Context {
    TraceContextPropagator::new().extract(&Headers(headers))
}

/// The caller's id, else the trace id it continues, else a new one. Once
/// the server span exists, `observe::instrument` replaces a fallback with
/// that span's trace id.
pub fn request_id(headers: &HeaderMap) -> RequestId {
    if let Some(id) = given(headers) {
        return RequestId(id.into());
    }
    let parent = parent(headers);
    let span = parent.span();
    if span.span_context().is_valid() {
        return RequestId(span.span_context().trace_id().to_string());
    }
    RequestId(Uuid::new_v4().simple().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn first_header_and_trace_fallback() {
        let trace = "0af7651916cd43dd8448eb211c80319c";
        let mut headers = HeaderMap::new();
        headers.insert(
            "traceparent",
            HeaderValue::from_str(&format!("00-{trace}-b7ad6b7169203331-01")).unwrap(),
        );
        headers.append("x-request-id", HeaderValue::from_static("web.42:_-"));
        headers.append("x-request-id", HeaderValue::from_static("second"));
        assert_eq!(request_id(&headers).0, "web.42:_-");
        headers.insert("x-request-id", HeaderValue::from_static("invalid space"));
        assert_eq!(request_id(&headers).0, trace);
        headers.insert(
            "traceparent",
            HeaderValue::from_static("00-00000000000000000000000000000000-b7ad6b7169203331-01"),
        );
        let generated = request_id(&headers).0;
        assert_eq!(generated.len(), 32);
        assert!(
            generated
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        assert!(safe_request_id(&"x".repeat(128)));
        assert!(!safe_request_id(&"x".repeat(129)));
        assert!(!safe_request_id("💣"));
    }
}
