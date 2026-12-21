pub mod config;
pub mod dev_key;
pub mod health;
pub mod serve;

use crate::{
    httpx::{
        self, admission,
        body::{self, BodyLimit},
        cors::{self, Cors},
        limiter::{self, Limiter},
    },
    identity::{self, client::Remote},
    postgres,
    token::{self, Keys, bearer::Bearer, cache::RemoteKeys},
    users,
};
use axum::{Router, middleware, routing::get};
use config::{AppEnv, Config, Target, TrustProxy};
use health::Health;
use sqlx::PgPool;
use std::{
    future::Future,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{net::TcpListener, sync::Semaphore};

pub fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(config::worker_count())
        .enable_all()
        .build()
}

pub fn init_logging(config: &Config) {
    let _ = tracing_subscriber::fmt()
        .json()
        .with_writer(std::io::stderr)
        .with_max_level(config.log_level)
        .try_init();
    // Panic payloads can include credentials.
    std::panic::set_hook(Box::new(|_| tracing::error!("Unhandled panic")));
}

/// The session backend and the bearer check: local in a process that owns
/// the signing key (`all`, `identity`), remote in `api`.
pub struct Auth {
    pub sessions: identity::Sessions,
    pub bearer: Bearer,
}

async fn local_identity(config: &Config, pool: PgPool) -> Result<Auth, RunError> {
    let key = token::load_private_key(&config.jwt_private_key_file).map_err(RunError::Identity)?;
    let issuer = token::Issuer::new(key, config.access_token_ttl);
    let mut keys = vec![issuer.verifying_key()];
    if !config.jwt_public_keys_file.is_empty() {
        keys.extend(
            token::load_public_keys(&config.jwt_public_keys_file).map_err(RunError::Identity)?,
        );
    }
    let service = identity::Service::new(
        pool.clone(),
        issuer,
        config.refresh_token_ttl,
        config.hash_concurrency as usize,
        identity::Metrics::default(),
    )
    .await
    .map_err(|_| RunError::Identity("password hashing failed"))?;
    service
        .seed_admin(&config.admin_email, &config.admin_password)
        .await
        .map_err(|_| RunError::Identity("admin seed failed"))?;
    Ok(Auth {
        sessions: identity::Sessions::Local(Arc::new(service)),
        bearer: Bearer {
            keys: Keys::Local(Arc::new(token::Verifier::new(keys))),
            pool,
        },
    })
}

/// The api target: no key, sessions and public keys from identity over one
/// shared client. Nothing is fetched until a request needs it.
fn remote_identity(config: &Config, pool: PgPool) -> Result<(Auth, Arc<Remote>), RunError> {
    let client = identity::client::http_client()
        .map_err(|_| RunError::Identity("could not build the identity client"))?;
    let base = config
        .identity_url
        .as_ref()
        .ok_or(RunError::Identity("IDENTITY_URL is required"))?
        .as_str()
        .trim_end_matches('/');
    let remote = Remote::new(base, client.clone(), &config.internal_token).ok_or(
        RunError::Identity("INTERNAL_TOKEN is not a valid header value"),
    )?;
    let remote = Arc::new(remote);
    let auth = Auth {
        sessions: identity::Sessions::Remote(remote.clone()),
        bearer: Bearer {
            keys: Keys::Remote(Arc::new(RemoteKeys::new(base, client))),
            pool,
        },
    };
    Ok((auth, remote))
}

pub fn routers(config: &Config, health: Health, auth: Option<Auth>) -> (Router, Router) {
    let mut public = Router::new()
        .route("/health/live", get(health::live))
        .route("/health/ready", get(health::ready))
        .with_state(health.clone());
    if config.swagger_enabled && config.target != Target::Identity {
        public = public.merge(httpx::docs::routes());
    }
    if let Some(Auth { sessions, bearer }) = auth {
        public = public.route(
            "/.well-known/jwks.json",
            get(token::jwks).with_state(bearer.keys.clone()),
        );
        if config.target == Target::Identity {
            public = public.merge(identity::private::routes(sessions, bearer.keys));
        } else {
            // Authenticates before routing: an unknown private path without a
            // bearer is 401, with a valid one 404.
            public = public
                .merge(identity::routes::routes(sessions))
                .merge(users::routes(bearer.pool.clone()))
                .layer(middleware::from_fn_with_state(
                    bearer,
                    token::bearer::authenticate,
                ));
        }
    }
    // Inner to outer, as Go's run.go: bearer, rate limit, body limit, CORS
    // (identity: the workload token instead), admission; the edge in
    // `finish` wraps them all.
    if config.target != Target::Identity {
        let trusted = if config.trust_proxy == TrustProxy::Native {
            config.trusted_proxies.clone()
        } else {
            Vec::new()
        };
        let limiter = Arc::new(Limiter::new(
            config.rate_limit_max,
            config.auth_rate_limit_max,
            trusted,
        ));
        limiter.spawn_sweeper();
        public = public.layer(middleware::from_fn_with_state(limiter, limiter::limit));
    }
    public = public.layer(middleware::from_fn_with_state(
        BodyLimit(config.body_limit),
        body::limit,
    ));
    if config.target == Target::Identity {
        let expected = format!("Bearer {}", config.internal_token).into_bytes();
        public = public.layer(middleware::from_fn_with_state(
            Arc::<[u8]>::from(expected),
            identity::private::authenticate_workload,
        ));
    } else {
        public = public.layer(middleware::from_fn_with_state(
            Cors::new(&config.cors_origins),
            cors::cors,
        ));
    }
    // Outermost business layer: past MAX_IN_FLIGHT a request is refused before
    // request logging and tracing (to be added inside it) cost anything.
    public = public.layer(middleware::from_fn_with_state(
        Arc::new(Semaphore::new(config.max_in_flight as usize)),
        admission::admit,
    ));
    let management = Router::new()
        .route("/actuator/health", get(health::ready))
        .route("/actuator/health/liveness", get(health::live))
        .route("/actuator/health/readiness", get(health::ready));
    (
        httpx::router::finish(public),
        httpx::router::finish(management.with_state(health)),
    )
}

pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("install termination signal handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => (),
            _ = term.recv() => (),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RunError {
    #[error("{0}")]
    Database(&'static str),
    #[error("database migration failed: {0}")]
    Migration(#[from] postgres::migrate::MigrationError),
    #[error("database schema check failed")]
    Schema,
    #[error("identity startup failed: {0}")]
    Identity(&'static str),
    #[error("listener failed: {0}")]
    Listener(#[from] std::io::Error),
}

pub async fn run(config: Config, shutdown: impl Future<Output = ()>) -> Result<(), RunError> {
    let pool = postgres::open(&config.database)
        .await
        .map_err(RunError::Database)?;
    if config.target == Target::Api {
        postgres::migrate::check_api_schema(&pool)
            .await
            .map_err(|_| RunError::Schema)?;
    } else {
        postgres::migrate(&pool).await?;
    }
    let mut health = Health::new(pool.clone());
    let auth = if config.target == Target::Api {
        let (auth, remote) = remote_identity(&config, pool.clone())?;
        health.identity = Some(remote);
        auth
    } else {
        local_identity(&config, pool.clone()).await?
    };
    let public = TcpListener::bind(SocketAddr::new(config.bind_address, config.port)).await?;
    let management_address = if config.app_env == AppEnv::Dev {
        IpAddr::from([127, 0, 0, 1])
    } else {
        IpAddr::from([0, 0, 0, 0])
    };
    let management =
        TcpListener::bind(SocketAddr::new(management_address, config.management_port)).await?;
    tracing::info!(public = %public.local_addr()?, management = %management.local_addr()?, target = ?config.target, "Listening");
    let (main, admin) = routers(&config, health.clone(), Some(auth));
    let result = serve::serve(
        public,
        management,
        main,
        admin,
        health,
        config.shutdown_propagation_delay,
        shutdown,
    )
    .await;
    let _ = tokio::time::timeout(Duration::from_secs(2), pool.close()).await;
    result.map_err(Into::into)
}

pub fn healthcheck(port: u16) -> bool {
    reqwest::blocking::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .and_then(|client| {
            client
                .get(format!("http://127.0.0.1:{port}/actuator/health/readiness"))
                .send()
        })
        .is_ok_and(|response| response.status() == 200)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::{Body, to_bytes},
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;

    #[tokio::test]
    async fn production_routers_include_health_docs_and_problem_fallbacks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key.pem");
        dev_key::ensure_key(&path).unwrap();
        let mut config = Config::from_sources(
            |key| match key {
                "DATABASE_URL" => Some("postgres://localhost/starter".into()),
                "JWT_PRIVATE_KEY_FILE" => Some(path.to_string_lossy().into_owned()),
                _ => None,
            },
            std::iter::empty::<&str>(),
        )
        .unwrap();
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy_with(config.database.connect_options().unwrap());
        let health = Health::new(pool.clone());
        health.drain();
        let (public, management) = routers(&config, health.clone(), None);
        for (router, path, expected) in [
            (&public, "/health/live", 200),
            (&public, "/health/ready", 503),
            (&public, "/docs", 200),
            (&public, "/docs/json", 200),
            (&public, "/actuator/health", 404),
            (&management, "/actuator/health", 503),
            (&management, "/actuator/health/liveness", 200),
            (&management, "/actuator/health/readiness", 503),
            (&management, "/docs", 404),
        ] {
            let response = router
                .clone()
                .oneshot(Request::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status().as_u16(), expected);
            assert!(response.headers().contains_key("x-request-id"));
            if expected == 503 {
                assert_eq!(response.headers()["content-type"], "application/json");
                let body = to_bytes(response.into_body(), 1024).await.unwrap();
                assert_eq!(body, r#"{"status":"DOWN"}"#);
            } else if expected == 404 {
                assert_eq!(
                    response.headers()["content-type"],
                    "application/problem+json"
                );
            }
        }
        let response = public
            .oneshot(Request::post("/health/live").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert!(
            response.headers()["allow"]
                .to_str()
                .unwrap()
                .contains("GET")
        );
        config.swagger_enabled = false;
        let (public, _) = routers(&config, health, None);
        let response = public
            .oneshot(Request::get("/docs").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        pool.close().await;
    }
}
