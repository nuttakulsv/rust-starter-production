//! Credentials and refresh-session transactions.
pub mod password;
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
}

/// Business and capacity failures with their HTTP contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
}

impl Failure {
    pub fn problem(self) -> (StatusCode, &'static str, &'static str) {
        match self {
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
        }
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

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let (status, code, detail) = self.problem();
        let mut response = Problem::new(status, code, detail).into_response();
        match self {
            Self::Internal => tracing::error!("Identity operation failed"),
            Self::HashCapacity => {
                response
                    .headers_mut()
                    .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
            }
            Self::TokenInvalid => {
                response
                    .headers_mut()
                    .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
            }
            _ => (),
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

/// The public routes' session backend. A split deployment adds a remote variant.
#[derive(Clone)]
pub enum Sessions {
    Local(Arc<Service>),
}

impl Sessions {
    pub async fn register(&self, input: RegisterInput) -> Result<TokenPair, Failure> {
        match self {
            Self::Local(service) => service.register(input).await,
        }
    }
    pub async fn login(&self, input: LoginInput) -> Result<TokenPair, Failure> {
        match self {
            Self::Local(service) => service.login(input).await,
        }
    }
    pub async fn refresh(&self, raw: &str) -> Result<TokenPair, Failure> {
        match self {
            Self::Local(service) => service.refresh(raw).await,
        }
    }
    pub async fn logout(&self, raw: &str) -> Result<(), Failure> {
        match self {
            Self::Local(service) => service.logout(raw).await,
        }
    }
    pub async fn change_password(&self, input: ChangePasswordInput) -> Result<TokenPair, Failure> {
        match self {
            Self::Local(service) => service.change_password(input).await,
        }
    }
}
