//! An HTTP proxy between an api and its identity, as the reverse proxy in
//! Go's split_test.go: it counts JWKS fetches and refresh calls, can lose
//! refresh replies, and can switch to another identity.
use axum::body::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, header, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{net::TcpListener, task::JoinHandle};

type Error = Box<dyn std::error::Error + Send + Sync>;

struct State {
    upstream: Mutex<String>,
    client: reqwest::Client,
    jwks_fetches: AtomicUsize,
    refreshes: AtomicUsize,
    lose_refresh_replies: AtomicBool,
}

pub struct Proxy {
    pub base: String,
    state: Arc<State>,
    accept: JoinHandle<()>,
}

impl Proxy {
    pub async fn start(upstream: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let state = Arc::new(State {
            upstream: Mutex::new(upstream.into()),
            client: super::client(),
            jwks_fetches: AtomicUsize::new(0),
            refreshes: AtomicUsize::new(0),
            lose_refresh_replies: AtomicBool::new(false),
        });
        let shared = state.clone();
        let accept = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let state = shared.clone();
                tokio::spawn(async move {
                    let service = service_fn(move |request| forward(state.clone(), request));
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        Self {
            base,
            state,
            accept,
        }
    }

    pub fn set_upstream(&self, base: &str) {
        *self.state.upstream.lock().unwrap() = base.into();
    }
    pub fn jwks_fetches(&self) -> usize {
        self.state.jwks_fetches.load(Ordering::SeqCst)
    }
    pub fn refreshes(&self) -> usize {
        self.state.refreshes.load(Ordering::SeqCst)
    }
    /// Identity still handles the refresh; the api gets no reply.
    pub fn lose_refresh_replies(&self, lose: bool) {
        self.state
            .lose_refresh_replies
            .store(lose, Ordering::SeqCst);
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.accept.abort();
    }
}

fn hop_by_hop(name: &header::HeaderName) -> bool {
    [
        header::HOST,
        header::CONNECTION,
        header::CONTENT_LENGTH,
        header::TRANSFER_ENCODING,
    ]
    .contains(name)
}

/// An error makes hyper close the connection without a response, which is
/// what an unreachable identity or a lost reply looks like to the api.
async fn forward(
    state: Arc<State>,
    request: hyper::Request<Incoming>,
) -> Result<hyper::Response<Full<Bytes>>, Error> {
    let path = request.uri().path().to_owned();
    if path == "/.well-known/jwks.json" {
        state.jwks_fetches.fetch_add(1, Ordering::SeqCst);
        // Make simultaneous cold misses overlap even on fast machines.
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (parts, body) = request.into_parts();
    let body = body.collect().await?.to_bytes();
    let upstream = state.upstream.lock().unwrap().clone();
    let mut forwarded = state
        .client
        .request(parts.method, format!("{upstream}{}", parts.uri))
        .body(body);
    for (name, value) in &parts.headers {
        if !hop_by_hop(name) {
            forwarded = forwarded.header(name, value);
        }
    }
    let reply = forwarded.send().await?;
    let status = reply.status();
    let headers = reply.headers().clone();
    let body = reply.bytes().await?;
    if path == "/internal/v1/auth/refresh" {
        state.refreshes.fetch_add(1, Ordering::SeqCst);
        if state.lose_refresh_replies.load(Ordering::SeqCst) {
            return Err("refresh reply lost".into());
        }
    }
    let mut response = hyper::Response::new(Full::new(body));
    *response.status_mut() = status;
    for (name, value) in &headers {
        if !hop_by_hop(name) {
            response.headers_mut().append(name, value.clone());
        }
    }
    Ok(response)
}
