use super::{problem::Problem, router::BodyLimit};
use axum::{
    Json,
    extract::{FromRequest, Request},
    http::{StatusCode, header},
};
use hyper::body::Body;
use serde::de::DeserializeOwned;
use serde_json::Value;

pub struct JsonBody<T>(pub T);

impl<S: Send + Sync, T: DeserializeOwned> FromRequest<S> for JsonBody<T> {
    type Rejection = Problem;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        let limit = request
            .extensions()
            .get::<BodyLimit>()
            .map_or(102400, |l| l.0);
        if request
            .headers()
            .get(header::CONTENT_TYPE)
            .is_none_or(|v| v.is_empty())
        {
            return Err(if request.body().size_hint().exact() == Some(0) {
                Problem::bad_request()
            } else {
                Problem::new(StatusCode::UNSUPPORTED_MEDIA_TYPE, "", "")
            });
        }
        // Axum handles MIME syntax and reads the complete, bounded body.
        let Json(value) = Json::<Value>::from_request(request, state)
            .await
            .map_err(|error| match error.status() {
                StatusCode::PAYLOAD_TOO_LARGE => Problem::too_large(limit),
                StatusCode::UNSUPPORTED_MEDIA_TYPE => {
                    Problem::new(StatusCode::UNSUPPORTED_MEDIA_TYPE, "", "")
                }
                _ => Problem::bad_request(),
            })?;
        // Object-only binding avoids accepting a sequence as a serde struct.
        if !value.is_object() {
            return Err(Problem::bad_request());
        }
        serde_json::from_value(value)
            .map(Self)
            .map_err(|_| Problem::bad_request())
    }
}
