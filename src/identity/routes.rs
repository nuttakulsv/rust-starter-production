//! Public session routes and the password change route.
use super::{ChangePasswordInput, LoginInput, RegisterInput, Sessions};
use crate::{
    httpx::{
        json::JsonBody,
        problem::Problem,
        request_id::RequestId,
        validate::{Validation, normalize_email},
    },
    token::Claims,
};
use axum::{
    Extension, Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use serde::Deserialize;

/// The password route relies on the bearer layer in front of the router.
pub fn routes(sessions: Sessions) -> Router {
    auth_routes("/v1")
        .route("/v1/users/me/password", post(change_password))
        .with_state(sessions)
}

/// Register, login, refresh and logout under `prefix`; identity serves the
/// same handlers privately.
pub(super) fn auth_routes(prefix: &str) -> Router<Sessions> {
    Router::new()
        .route(&format!("{prefix}/auth/register"), post(register))
        .route(&format!("{prefix}/auth/login"), post(login))
        .route(&format!("{prefix}/auth/refresh"), post(refresh))
        .route(&format!("{prefix}/auth/logout"), post(logout))
}

#[derive(Deserialize)]
struct RegisterRequest {
    email: Option<String>,
    password: Option<String>,
    name: Option<String>,
}

#[derive(Deserialize)]
struct LoginRequest {
    email: Option<String>,
    password: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RefreshRequest {
    refresh_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ChangePasswordRequest {
    current_password: Option<String>,
    new_password: Option<String>,
}

fn email(v: &mut Validation, email: &mut Option<String>) {
    if let Some(value) = email {
        *value = normalize_email(value);
    }
    v.not_blank("email", email.as_deref());
    v.email("email", email.as_deref());
}

fn password(v: &mut Validation, path: &str, password: Option<&str>, min: usize) {
    v.not_null(path, password);
    v.size(path, password, min, 256);
}

impl RegisterRequest {
    fn validate(&mut self) -> Validation {
        let mut v = Validation::default();
        email(&mut v, &mut self.email);
        v.size("email", self.email.as_deref(), 0, 254);
        password(&mut v, "password", self.password.as_deref(), 8);
        v.name(&mut self.name);
        v
    }
}

impl LoginRequest {
    fn validate(&mut self) -> Validation {
        let mut v = Validation::default();
        email(&mut v, &mut self.email);
        password(&mut v, "password", self.password.as_deref(), 1);
        v
    }
}

impl RefreshRequest {
    fn validate(&self) -> Validation {
        let mut v = Validation::default();
        v.not_blank("refreshToken", self.refresh_token.as_deref());
        v.size("refreshToken", self.refresh_token.as_deref(), 0, 512);
        v
    }
}

impl ChangePasswordRequest {
    fn validate(&self) -> Validation {
        let mut v = Validation::default();
        password(
            &mut v,
            "currentPassword",
            self.current_password.as_deref(),
            1,
        );
        password(&mut v, "newPassword", self.new_password.as_deref(), 8);
        v
    }
}

fn reply<T: serde::Serialize>(status: StatusCode, result: Result<T, super::Failure>) -> Response {
    match result {
        Ok(body) => (status, Json(body)).into_response(),
        Err(failure) => failure.into_response(),
    }
}

async fn register(
    State(sessions): State<Sessions>,
    Extension(RequestId(id)): Extension<RequestId>,
    JsonBody(mut body): JsonBody<RegisterRequest>,
) -> Result<Response, Box<Problem>> {
    body.validate().finish()?;
    let input = RegisterInput {
        email: body.email.unwrap_or_default(),
        password: body.password.unwrap_or_default(),
        name: body.name.unwrap_or_default(),
    };
    Ok(reply(
        StatusCode::CREATED,
        sessions.register(input, &id).await,
    ))
}

async fn login(
    State(sessions): State<Sessions>,
    Extension(RequestId(id)): Extension<RequestId>,
    JsonBody(mut body): JsonBody<LoginRequest>,
) -> Result<Response, Box<Problem>> {
    body.validate().finish()?;
    let input = LoginInput {
        email: body.email.unwrap_or_default(),
        password: body.password.unwrap_or_default(),
    };
    Ok(reply(StatusCode::OK, sessions.login(input, &id).await))
}

async fn refresh(
    State(sessions): State<Sessions>,
    Extension(RequestId(id)): Extension<RequestId>,
    JsonBody(body): JsonBody<RefreshRequest>,
) -> Result<Response, Box<Problem>> {
    body.validate().finish()?;
    let raw = body.refresh_token.unwrap_or_default();
    Ok(reply(StatusCode::OK, sessions.refresh(&raw, &id).await))
}

async fn logout(
    State(sessions): State<Sessions>,
    Extension(RequestId(id)): Extension<RequestId>,
    JsonBody(body): JsonBody<RefreshRequest>,
) -> Result<Response, Box<Problem>> {
    body.validate().finish()?;
    let raw = body.refresh_token.unwrap_or_default();
    Ok(match sessions.logout(&raw, &id).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(failure) => failure.into_response(),
    })
}

async fn change_password(
    State(sessions): State<Sessions>,
    Extension(RequestId(id)): Extension<RequestId>,
    claims: Claims,
    headers: HeaderMap,
    JsonBody(body): JsonBody<ChangePasswordRequest>,
) -> Result<Response, Box<Problem>> {
    // The bearer layer has accepted exactly this one header.
    let authorization = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    change_password_for(&sessions, &id, claims, authorization, body).await
}

pub(super) async fn change_password_for(
    sessions: &Sessions,
    request_id: &str,
    claims: Claims,
    user_authorization: String,
    body: ChangePasswordRequest,
) -> Result<Response, Box<Problem>> {
    body.validate().finish()?;
    let input = ChangePasswordInput {
        claims,
        current_password: body.current_password.unwrap_or_default(),
        new_password: body.new_password.unwrap_or_default(),
        user_authorization,
    };
    Ok(reply(
        StatusCode::OK,
        sessions.change_password(input, request_id).await,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::httpx::problem::FieldIssue;

    fn some(value: &str) -> Option<String> {
        Some(value.into())
    }

    fn issues(v: Validation) -> Vec<(String, String)> {
        v.issues()
            .into_iter()
            .map(|FieldIssue { path, message }| (path, message))
            .collect()
    }

    #[test]
    fn register_validation_and_normalisation() {
        let mut body = RegisterRequest {
            email: some("\u{001c} İ@ตัวอย่าง.ไทย\u{2003}"),
            password: some("        "),
            name: some("\tสมชาย  ใจดี\u{2003}"),
        };
        assert!(issues(body.validate()).is_empty());
        assert_eq!(body.email.as_deref(), Some("i\u{0307}@ตัวอย่าง.ไทย"));
        assert_eq!(body.password.as_deref(), Some("        "));
        assert_eq!(body.name.as_deref(), Some("สมชาย  ใจดี"));
        let pairs = |list: &[(&str, &str)]| {
            list.iter()
                .map(|(p, m)| (p.to_string(), m.to_string()))
                .collect::<Vec<_>>()
        };
        for (mut body, want) in [
            (
                RegisterRequest {
                    email: None,
                    password: None,
                    name: None,
                },
                pairs(&[
                    ("email", "must not be blank"),
                    ("name", "must not be blank"),
                    ("password", "must not be null"),
                ]),
            ),
            (
                RegisterRequest {
                    email: some(""),
                    password: some(""),
                    name: some(""),
                },
                pairs(&[
                    ("email", "must not be blank"),
                    ("name", "must not be blank"),
                    ("password", "size must be between 8 and 256"),
                ]),
            ),
            (
                RegisterRequest {
                    email: some("user@example.com"),
                    password: some("😀😀😀"),
                    name: Some("😀".repeat(51)),
                },
                pairs(&[
                    ("name", "size must be between 0 and 100"),
                    ("password", "size must be between 8 and 256"),
                ]),
            ),
            (
                RegisterRequest {
                    email: some("user@example.com"),
                    password: some("12345678"),
                    name: some("a\0b"),
                },
                pairs(&[("name", "must not contain control characters")]),
            ),
        ] {
            assert_eq!(issues(body.validate()), want);
        }
        let refresh = RefreshRequest {
            refresh_token: some(" arbitrary-token "),
        };
        assert!(issues(refresh.validate()).is_empty());
        let refresh = RefreshRequest {
            refresh_token: some("\t  "),
        };
        assert_eq!(
            issues(refresh.validate()),
            pairs(&[("refreshToken", "must not be blank")])
        );
        let change = ChangePasswordRequest {
            current_password: some(""),
            new_password: None,
        };
        assert_eq!(
            issues(change.validate()),
            pairs(&[
                ("currentPassword", "size must be between 1 and 256"),
                ("newPassword", "must not be null"),
            ])
        );
    }

    #[tokio::test]
    async fn validation_precedes_business_calls_and_capacity_is_503() {
        use crate::{
            httpx::router::finish,
            identity::{Metrics, Service},
            token::Issuer,
        };
        use axum::{body::Body, http::Request};
        use std::{sync::Arc, time::Duration};
        use tower::ServiceExt;

        // A lazy pool to nowhere: any SQL would fail with 500, not 400 or 503.
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://localhost:1/none")
            .unwrap();
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).unwrap();
        let issuer = Issuer::new(
            ed25519_dalek::SigningKey::from_bytes(&seed),
            Duration::from_secs(900),
        );
        let service = Service::new(pool, issuer, Duration::from_secs(60), 1, Metrics::default())
            .await
            .unwrap();
        // Occupy the only active slot and both waiter tickets.
        service.passwords.active.try_acquire().unwrap().forget();
        service
            .passwords
            .waiting
            .try_acquire_many(2)
            .unwrap()
            .forget();
        let router = finish(routes(Sessions::Local(Arc::new(service))));
        for (body, status, code) in [
            ("{}", 400, "VALIDATION_FAILED"),
            (
                r#"{"email":null,"name":null,"password":null}"#,
                400,
                "VALIDATION_FAILED",
            ),
            (
                r#"{"EMAIL":"user@example.com","name":"Name","password":"password"}"#,
                400,
                "VALIDATION_FAILED",
            ),
            (
                r#"{"email":"user@example.com","name":"Name","password":"password"}"#,
                503,
                "SERVICE_UNAVAILABLE",
            ),
            (r#"{"email":"#, 400, "BAD_REQUEST"),
        ] {
            let response = router
                .clone()
                .oneshot(
                    Request::post("/v1/auth/register")
                        .header("content-type", "application/json")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), status, "{body}");
            if status == 503 {
                assert_eq!(response.headers()["retry-after"], "1");
            }
            let bytes = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap();
            let problem: Problem = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(problem.error_code, code);
        }
    }
}
