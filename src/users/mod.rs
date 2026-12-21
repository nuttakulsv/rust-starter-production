//! Profile and administrator directory routes, behind the bearer layer.
pub mod store;

pub use store::{PageMeta, User, UserPage};

use crate::{
    httpx::{json::JsonBody, problem::Problem, validate::Validation},
    token::{Claims, bearer::require_admin},
};
use axum::{
    Json, Router,
    extract::{RawQuery, State},
    http::StatusCode,
    middleware,
    response::{IntoResponse, Response},
    routing::get,
};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use std::{future::Future, time::Duration};

const BUDGET: Duration = Duration::from_secs(5);

pub fn routes(pool: PgPool) -> Router {
    Router::new()
        .route("/v1/users/me", get(me).patch(update_me))
        .route(
            "/v1/users",
            get(list).route_layer(middleware::from_fn(require_admin)),
        )
        .with_state(pool)
}

/// Unknown fields such as `role` or `id` are ignored, never assigned.
#[derive(Deserialize)]
struct UpdateProfileRequest {
    name: Option<String>,
}

async fn reply<T: Serialize>(query: impl Future<Output = sqlx::Result<Option<T>>>) -> Response {
    match tokio::time::timeout(BUDGET, query).await {
        Ok(Ok(Some(body))) => Json(body).into_response(),
        // A deletion between the bearer check and the query leaves no row.
        Ok(Ok(None)) => Problem::new(StatusCode::NOT_FOUND, "NOT_FOUND", "User no longer exists")
            .into_response(),
        _ => {
            tracing::error!("User operation failed");
            Problem::internal().into_response()
        }
    }
}

async fn me(State(pool): State<PgPool>, claims: Claims) -> Response {
    reply(store::find(&pool, claims.subject)).await
}

async fn update_me(
    State(pool): State<PgPool>,
    claims: Claims,
    JsonBody(mut body): JsonBody<UpdateProfileRequest>,
) -> Result<Response, Box<Problem>> {
    let mut v = Validation::default();
    v.name(&mut body.name);
    v.finish()?;
    let name = body.name.unwrap_or_default();
    Ok(reply(store::rename(&pool, claims.subject, &name)).await)
}

/// The first `page` and `limit` values count, as Go's `url.Values.Get`.
fn pagination(query: Option<&str>) -> (i32, i32, Validation) {
    let pairs: Vec<_> = form_urlencoded::parse(query.unwrap_or_default().as_bytes()).collect();
    let first = |name: &str| pairs.iter().find(|(k, _)| k == name).map(|(_, v)| &**v);
    let mut v = Validation::default();
    let page = v.query_range("page", first("page"), 1, 1, 1_000_000);
    let limit = v.query_range("limit", first("limit"), 20, 1, 100);
    (page, limit, v)
}

async fn list(
    State(pool): State<PgPool>,
    RawQuery(query): RawQuery,
) -> Result<Response, Box<Problem>> {
    let (page, limit, v) = pagination(query.as_deref());
    v.finish()?;
    Ok(reply(async { store::list(&pool, page, limit).await.map(Some) }).await)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pagination_defaults_bounds_and_malformed_values() {
        for (query, page, limit, issues) in [
            ("", 1, 20, vec![]),
            ("page=1000000&limit=100", 1_000_000, 100, vec![]),
            ("page=1&limit=1&page=9", 1, 1, vec![]),
            ("page=%2B3", 3, 20, vec![]),
            (
                "page=0&limit=101",
                0,
                101,
                vec![
                    ("limit", "must be less than or equal to 100"),
                    ("page", "must be greater than or equal to 1"),
                ],
            ),
            (
                "page=1000001&limit=-1",
                1_000_001,
                -1,
                vec![
                    ("limit", "must be greater than or equal to 1"),
                    ("page", "must be less than or equal to 1000000"),
                ],
            ),
            (
                "page=abc&limit=1.5",
                1,
                20,
                vec![
                    ("limit", "has an invalid value"),
                    ("page", "has an invalid value"),
                ],
            ),
            (
                "page=2147483648",
                1,
                20,
                vec![("page", "has an invalid value")],
            ),
            ("page=+3", 1, 20, vec![("page", "has an invalid value")]),
            ("limit=", 1, 20, vec![("limit", "has an invalid value")]),
            ("limit", 1, 20, vec![("limit", "has an invalid value")]),
        ] {
            let (p, l, v) = pagination(Some(query));
            let got: Vec<_> = v
                .issues()
                .into_iter()
                .map(|i| (i.path, i.message))
                .collect();
            let want: Vec<_> = issues
                .iter()
                .map(|(p, m)| (p.to_string(), m.to_string()))
                .collect();
            assert_eq!((p, l, got), (page, limit, want), "{query}");
        }
    }
}
