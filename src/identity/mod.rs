//! Credentials and refresh-session transactions.
pub mod client;
pub mod password;
pub mod private;
pub mod routes;
mod seed;
pub mod service;
mod store;

use crate::{httpx::problem::Problem, token::Claims};
use axum::{
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

pub use service::Service;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenPair {
    pub token_type: String,
    pub access_token: String,
    pub expires_in: u64,
    pub refresh_token: String,
}

pub struct RegisterInput {
    pub email: String,
    pub password: String,
    pub name: String,
}

pub struct LoginInput {
    pub email: String,
    pub password: String,
}

pub struct ChangePasswordInput {
    pub claims: Claims,
    pub current_password: String,
    pub new_password: String,
    /// The caller's `Authorization` header, which the api target forwards
    /// for identity to verify itself. Empty in identity.
    pub user_authorization: String,
}

/// Business and capacity failures with their HTTP contract.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    EmailTaken,
    Credentials,
    CurrentPassword,
    RefreshInvalid,
    RefreshExpired,
    RefreshReused,
    HashCapacity,
    TokenInvalid,
    Internal,
    /// Identity unreachable, timed out, or answering out of contract.
    Unavailable,
    /// Identity's own problem answer, passed through by the api target.
    Remote(Box<Problem>),
}

impl Failure {
    fn problem(&self) -> Problem {
        let (status, code, detail) = match self {
            Self::Remote(problem) => return (**problem).clone(),
            Self::EmailTaken => (
                StatusCode::CONFLICT,
                "AUTH_EMAIL_TAKEN",
                "Email is already registered",
            ),
            Self::Credentials => (
                StatusCode::UNAUTHORIZED,
                "AUTH_INVALID_CREDENTIALS",
                "Invalid email or password",
            ),
            Self::CurrentPassword => (
                StatusCode::FORBIDDEN,
                "AUTH_INVALID_CREDENTIALS",
                "Current password is incorrect",
            ),
            Self::RefreshInvalid => (
                StatusCode::UNAUTHORIZED,
                "AUTH_REFRESH_INVALID",
                "Unknown refresh token",
            ),
            Self::RefreshExpired => (
                StatusCode::UNAUTHORIZED,
                "AUTH_REFRESH_EXPIRED",
                "Refresh token expired",
            ),
            Self::RefreshReused => (
                StatusCode::UNAUTHORIZED,
                "AUTH_REFRESH_REUSED",
                "Refresh token was already used. All sessions from this sign-in have been revoked.",
            ),
            Self::HashCapacity => (
                StatusCode::SERVICE_UNAVAILABLE,
                "SERVICE_UNAVAILABLE",
                "Too many requests, try again later",
            ),
            Self::TokenInvalid => (
                StatusCode::UNAUTHORIZED,
                "AUTH_TOKEN_INVALID",
                "Invalid access token",
            ),
            Self::Internal => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL_SERVER_ERROR",
                "Something went wrong on our side.",
            ),
            Self::Unavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "SERVICE_UNAVAILABLE",
                "Identity service unavailable",
            ),
        };
        Problem::new(status, code, detail)
    }
}

// Database errors can include credential data in constraint diagnostics, so
// only the fact of the failure is kept.
impl From<sqlx::Error> for Failure {
    fn from(_: sqlx::Error) -> Self {
        Self::Internal
    }
}

impl From<tokio::time::error::Elapsed> for Failure {
    fn from(_: tokio::time::error::Elapsed) -> Self {
        Self::Internal
    }
}

// Headers follow the problem, as Go's writeFailure, so a remote answer
// gets the same ones as the local failure it stands for.
impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        if self == Self::Internal {
            tracing::error!("Identity operation failed");
        }
        let problem = self.problem();
        let retry = problem.status == 503;
        let challenge = matches!(
            problem.error_code.as_str(),
            "AUTH_TOKEN_INVALID" | "AUTH_TOKEN_EXPIRED" | "AUTH_TOKEN_MISSING"
        );
        let mut response = problem.into_response();
        if retry {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        }
        if challenge {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        response
    }
}

type Hook = Arc<dyn Fn() + Send + Sync>;

/// Counter callbacks; Prometheus is attached later.
#[derive(Clone)]
pub struct Metrics {
    /// Rejected credentials (unknown account or wrong password).
    pub login_failure: Hook,
    /// Refresh token reuse, counted only after the revocation commits.
    pub refresh_reuse: Hook,
}

impl Default for Metrics {
    fn default() -> Self {
        Self {
            login_failure: Arc::new(|| ()),
            refresh_reuse: Arc::new(|| ()),
        }
    }
}

/// The public routes' session backend: the service in this process (`all`,
/// `identity`) or identity's private routes (`api`). `request_id` is
/// forwarded to identity.
#[derive(Clone)]
pub enum Sessions {
    Local(Arc<Service>),
    Remote(Arc<client::Remote>),
}

impl Sessions {
    pub async fn register(
        &self,
        input: RegisterInput,
        request_id: &str,
    ) -> Result<TokenPair, Failure> {
        match self {
            Self::Local(service) => service.register(input).await,
            Self::Remote(remote) => remote.register(input, request_id).await,
        }
    }
    pub async fn login(&self, input: LoginInput, request_id: &str) -> Result<TokenPair, Failure> {
        match self {
            Self::Local(service) => service.login(input).await,
            Self::Remote(remote) => remote.login(input, request_id).await,
        }
    }
    pub async fn refresh(&self, raw: &str, request_id: &str) -> Result<TokenPair, Failure> {
        match self {
            Self::Local(service) => service.refresh(raw).await,
            Self::Remote(remote) => remote.refresh(raw, request_id).await,
        }
    }
    pub async fn logout(&self, raw: &str, request_id: &str) -> Result<(), Failure> {
        match self {
            Self::Local(service) => service.logout(raw).await,
            Self::Remote(remote) => remote.logout(raw, request_id).await,
        }
    }
    pub async fn change_password(
        &self,
        input: ChangePasswordInput,
        request_id: &str,
    ) -> Result<TokenPair, Failure> {
        match self {
            Self::Local(service) => service.change_password(input).await,
            Self::Remote(remote) => remote.change_password(input, request_id).await,
        }
    }
}
