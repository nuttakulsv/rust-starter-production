use crate::identity::client::Remote;
use axum::{
    Json,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use sqlx::PgPool;
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

#[derive(Clone)]
pub struct Health {
    pool: PgPool,
    draining: Arc<AtomicBool>,
    /// The api target is ready only while identity is.
    pub identity: Option<Arc<Remote>>,
}

impl Health {
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            draining: Arc::new(AtomicBool::new(false)),
            identity: None,
        }
    }

    pub fn drain(&self) {
        self.draining.store(true, Ordering::Release);
    }

    pub async fn ready(&self) -> bool {
        !self.draining.load(Ordering::Acquire)
            && tokio::time::timeout(Duration::from_secs(1), async {
                let database = async {
                    let mut conn = self.pool.acquire().await?;
                    sqlx::query("SELECT 1").execute(&mut *conn).await
                };
                database.await.is_ok()
                    && match &self.identity {
                        Some(identity) => identity.ready().await,
                        None => true,
                    }
            })
            .await
            .unwrap_or(false)
            && !self.draining.load(Ordering::Acquire)
    }
}

fn response(up: bool) -> Response {
    let mut response = (
        if up {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        },
        Json(serde_json::json!({"status": if up {"UP"} else {"DOWN"}})),
    )
        .into_response();
    response
        .extensions_mut()
        .insert(crate::httpx::router::Verbatim);
    response
}

pub async fn live() -> impl IntoResponse {
    response(true)
}
pub async fn ready(State(health): State<Health>) -> impl IntoResponse {
    response(health.ready().await)
}
