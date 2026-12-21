//! The api target's sessions: identity's private routes over HTTP, as Go's
//! internal/identity/client.go.
use super::{ChangePasswordInput, Failure, LoginInput, RegisterInput, TokenPair};
use crate::{httpx::problem::Problem, token::cache::read_limited};
use opentelemetry::{Context, propagation::TextMapPropagator};
use opentelemetry_sdk::propagation::TraceContextPropagator;
use reqwest::{
    StatusCode,
    header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue},
};
use serde_json::{Value, json};
use std::{collections::HashMap, time::Duration};

const SESSION_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RESPONSE: usize = 64 << 10;

/// The client shared by session calls and the JWKS cache. HTTP/1 only (the
/// crate is built without HTTP/2), no redirects and no retries: a write whose
/// reply was lost may have committed, and replaying a refresh would look
/// like token reuse. Hyper still resends a request it never wrote to a
/// pooled connection that had closed; identity cannot have seen that one.
pub fn http_client() -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(2))
        .timeout(SESSION_TIMEOUT)
        .pool_idle_timeout(Duration::from_secs(45))
        .pool_max_idle_per_host(32)
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .build()
}

pub struct Remote {
    base: String,
    client: reqwest::Client,
    authorization: HeaderValue,
}

impl Remote {
    /// `base` is identity's origin without a trailing slash.
    pub fn new(base: &str, client: reqwest::Client, internal_token: &str) -> Option<Self> {
        let mut authorization = HeaderValue::from_str(&format!("Bearer {internal_token}")).ok()?;
        authorization.set_sensitive(true);
        Some(Self {
            base: base.into(),
            client,
            authorization,
        })
    }

    pub async fn register(&self, input: RegisterInput, id: &str) -> Result<TokenPair, Failure> {
        let body = json!({"email": input.email, "password": input.password, "name": input.name});
        let reply = self.post(
            "/internal/v1/auth/register",
            body,
            StatusCode::CREATED,
            "",
            id,
        );
        pair(&reply.await?)
    }

    pub async fn login(&self, input: LoginInput, id: &str) -> Result<TokenPair, Failure> {
        let body = json!({"email": input.email, "password": input.password});
        pair(
            &self
                .post("/internal/v1/auth/login", body, StatusCode::OK, "", id)
                .await?,
        )
    }

    pub async fn refresh(&self, raw: &str, id: &str) -> Result<TokenPair, Failure> {
        let body = json!({"refreshToken": raw});
        pair(
            &self
                .post("/internal/v1/auth/refresh", body, StatusCode::OK, "", id)
                .await?,
        )
    }

    pub async fn logout(&self, raw: &str, id: &str) -> Result<(), Failure> {
        let body = json!({"refreshToken": raw});
        let path = "/internal/v1/auth/logout";
        self.post(path, body, StatusCode::NO_CONTENT, "", id)
            .await?;
        Ok(())
    }

    /// Forwards the caller's own access token; identity verifies it and
    /// takes the subject from it.
    pub async fn change_password(
        &self,
        input: ChangePasswordInput,
        id: &str,
    ) -> Result<TokenPair, Failure> {
        let body =
            json!({"currentPassword": input.current_password, "newPassword": input.new_password});
        let path = "/internal/v1/users/me/password";
        let user = &input.user_authorization;
        pair(&self.post(path, body, StatusCode::OK, user, id).await?)
    }

    async fn post(
        &self,
        path: &str,
        body: Value,
        expected: StatusCode,
        user_authorization: &str,
        request_id: &str,
    ) -> Result<Vec<u8>, Failure> {
        let mut request = self
            .client
            .post(format!("{}{path}", self.base))
            .header(AUTHORIZATION, self.authorization.clone())
            .header(CONTENT_TYPE, "application/json")
            .body(body.to_string());
        if !request_id.is_empty() {
            request = request.header("x-request-id", request_id);
        }
        if !user_authorization.is_empty() {
            request = request.header("x-user-authorization", user_authorization);
        }
        // The request's server span, so one sign-in is one trace across both
        // processes.
        let mut trace = HashMap::new();
        TraceContextPropagator::new().inject_context(&Context::current(), &mut trace);
        for (name, value) in trace {
            request = request.header(name, value);
        }
        let response = request.send().await.map_err(|_| Failure::Unavailable)?;
        let status = response.status();
        let body = read_limited(response, MAX_RESPONSE)
            .await
            .ok_or(Failure::Unavailable)?;
        if status != expected {
            return Err(remote_failure(status, &body));
        }
        Ok(body)
    }

    /// Identity's readiness, for the api target's own.
    pub async fn ready(&self) -> bool {
        self.client
            .get(format!("{}/health/ready", self.base))
            .send()
            .await
            .is_ok_and(|response| response.status() == StatusCode::OK)
    }
}

fn pair(body: &[u8]) -> Result<TokenPair, Failure> {
    serde_json::from_slice::<TokenPair>(body)
        .ok()
        .filter(|pair| {
            pair.token_type == "Bearer"
                && !pair.access_token.is_empty()
                && !pair.refresh_token.is_empty()
                && pair.expires_in > 0
        })
        .ok_or(Failure::Unavailable)
}

/// Identity's 4xx problems, its 500 and its capacity 503 reach the client as
/// they would from `all`; the api renders them with its own path and request
/// ID. Anything else (unreachable, a proxy's 502, a redirect, an unreadable
/// body) is identity being unavailable.
fn remote_failure(status: StatusCode, body: &[u8]) -> Failure {
    let Ok(problem) = serde_json::from_slice::<Problem>(body) else {
        return Failure::Unavailable;
    };
    let passes = problem.status == status.as_u16()
        && (status.is_client_error()
            || status == StatusCode::INTERNAL_SERVER_ERROR
                && problem.error_code == "INTERNAL_SERVER_ERROR"
            || status == StatusCode::SERVICE_UNAVAILABLE
                && problem.error_code == "SERVICE_UNAVAILABLE");
    if !passes {
        return Failure::Unavailable;
    }
    let mut passed = Problem::new(status, &problem.error_code, &problem.detail);
    passed.errors = problem.errors;
    Failure::Remote(Box::new(passed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::httpx::router::finish;
    use axum::{
        Router,
        body::Body,
        http::{HeaderMap, Request},
        response::{IntoResponse, Response},
    };
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    };
    use tower::ServiceExt;

    /// A stand-in identity that records what it was sent and answers with
    /// whatever the test sets.
    #[derive(Default)]
    struct Stub {
        calls: AtomicUsize,
        seen: Mutex<Vec<(String, HeaderMap, String)>>,
        answer: Mutex<Option<(u16, String)>>,
    }

    async fn answer(
        axum::extract::State(stub): axum::extract::State<Arc<Stub>>,
        request: Request<Body>,
    ) -> Response {
        stub.calls.fetch_add(1, Ordering::SeqCst);
        let (parts, body) = request.into_parts();
        let body = axum::body::to_bytes(body, 4096).await.unwrap();
        stub.seen.lock().unwrap().push((
            parts.uri.path().into(),
            parts.headers,
            String::from_utf8(body.to_vec()).unwrap(),
        ));
        let (status, body) = stub.answer.lock().unwrap().clone().unwrap();
        if status == 0 {
            // Unwinding the connection task drops it without an answer.
            std::panic::resume_unwind(Box::new("lost reply"));
        }
        (
            StatusCode::from_u16(status).unwrap(),
            [(CONTENT_TYPE, "application/json")],
            body,
        )
            .into_response()
    }

    async fn start() -> (Arc<Stub>, Remote) {
        let stub = Arc::new(Stub::default());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let router = Router::new().fallback(answer).with_state(stub.clone());
        tokio::spawn(async move { axum::serve(listener, router).await });
        let remote = Remote::new(&base, http_client().unwrap(), "internal-token").unwrap();
        (stub, remote)
    }

    const PAIR: &str =
        r#"{"tokenType":"Bearer","accessToken":"access","expiresIn":900,"refreshToken":"refresh"}"#;

    #[tokio::test]
    async fn requests_replies_and_failures() {
        let (stub, remote) = start().await;
        let set = |status: u16, body: &str| {
            *stub.answer.lock().unwrap() = Some((status, body.into()));
        };
        set(200, PAIR);
        let input = ChangePasswordInput {
            claims: crate::token::Claims {
                subject: uuid::Uuid::new_v4(),
                role: "user".into(),
                version: 1,
            },
            current_password: "current".into(),
            new_password: "new-password".into(),
            user_authorization: "Bearer user-token".into(),
        };
        let got = remote.change_password(input, "request-123").await.unwrap();
        assert_eq!(got.access_token, "access");
        set(204, "");
        remote.logout("refresh", "").await.unwrap();
        {
            let seen = stub.seen.lock().unwrap();
            let (path, headers, body) = &seen[0];
            assert_eq!(path, "/internal/v1/users/me/password");
            assert_eq!(headers["authorization"], "Bearer internal-token");
            assert_eq!(headers["x-user-authorization"], "Bearer user-token");
            assert_eq!(headers["x-request-id"], "request-123");
            assert_eq!(headers["content-type"], "application/json");
            // Only the passwords: identity takes the subject from the token.
            assert_eq!(
                body,
                r#"{"currentPassword":"current","newPassword":"new-password"}"#
            );
            let (path, headers, _) = &seen[1];
            assert_eq!(path, "/internal/v1/auth/logout");
            assert!(!headers.contains_key("x-user-authorization"));
            assert!(!headers.contains_key("x-request-id"));
        }

        // Identity's problems pass through and render as `all` would.
        for (status, failure) in [
            (409, Failure::EmailTaken),
            (403, Failure::CurrentPassword),
            (401, Failure::RefreshReused),
            (401, Failure::TokenInvalid),
            (503, Failure::HashCapacity),
            (500, Failure::Internal),
        ] {
            let mut problem = failure.problem();
            problem.instance = "/internal/v1/auth/refresh".into();
            problem.request_id = "identity-side".into();
            set(status, &serde_json::to_string(&problem).unwrap());
            let remote_failure = remote.refresh("refresh", "").await.unwrap_err();
            let render = |failure: Failure| async move {
                let response =
                    finish(Router::new().fallback(move || async move { failure.into_response() }))
                        .oneshot(
                            Request::post("/v1/auth/refresh")
                                .header("x-request-id", "same")
                                .body(Body::empty())
                                .unwrap(),
                        )
                        .await
                        .unwrap();
                let (parts, body) = response.into_parts();
                let body = axum::body::to_bytes(body, 4096).await.unwrap();
                (parts.status, parts.headers, body)
            };
            assert_eq!(render(remote_failure).await, render(failure).await);
        }

        // Unavailable: out-of-contract answers, a lost reply, an unreachable
        // identity. Writes are sent once.
        for (status, body) in [
            (502, "private secret"),
            (200, "{}"),
            (307, ""),
            (418, "not a problem"),
            (0, ""),
        ] {
            set(status, body);
            let before = stub.calls.load(Ordering::SeqCst);
            assert_eq!(
                remote.refresh("rotation", "").await,
                Err(Failure::Unavailable),
                "{status}"
            );
            assert_eq!(stub.calls.load(Ordering::SeqCst), before + 1, "retried");
        }
        let response = Failure::Unavailable.into_response();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()["retry-after"], "1");
        let closed = Remote::new("http://127.0.0.1:1", http_client().unwrap(), "t").unwrap();
        assert_eq!(closed.logout("x", "").await, Err(Failure::Unavailable));
        assert!(!closed.ready().await);
    }
}
