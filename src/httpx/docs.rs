use axum::{Router, http::header, routing::get};

pub const OPENAPI: &[u8] = include_bytes!("../../assets/openapi.json");
pub const HTML: &[u8] = include_bytes!("../../assets/docs.html");

pub fn routes<S: Clone + Send + Sync + 'static>() -> Router<S> {
    Router::new()
        .route(
            "/docs",
            get(|| async { ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], HTML) }),
        )
        .route(
            "/docs/json",
            get(|| async { ([(header::CONTENT_TYPE, "application/json")], OPENAPI) }),
        )
}
