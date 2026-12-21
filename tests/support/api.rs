//! Public API helpers mirroring Go's test/e2e/harness_test.go.
use super::{
    Starter, Topology, client,
    cluster::{Case, Cluster},
    stop_all,
};
use ed25519_dalek::SigningKey;
use reqwest::{
    Method,
    header::{HeaderMap, HeaderName, HeaderValue},
};
use rust_starter_production::{identity::TokenPair, token};
use serde_json::{Value, json};
use std::{future::Future, time::Duration};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use uuid::Uuid;

pub const ORIGINAL_PASSWORD: &str = "correct-horse-battery";
pub const SEED_ADMIN: &str = "seed-admin@example.com";
pub const ALLOWED_ORIGIN: &str = "https://app.example.com";

pub struct Reply {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
    pub pair: Option<TokenPair>,
    pub code: String,
    pub detail: String,
}

impl Reply {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).expect("JSON body")
    }
}

/// Sends a prepared request and reads the whole reply.
pub async fn send(request: reqwest::RequestBuilder) -> Reply {
    let response = request.send().await.expect("HTTP request");
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let body = response.bytes().await.expect("HTTP body").to_vec();
    reply(status, headers, body)
}

fn reply(status: u16, headers: HeaderMap, body: Vec<u8>) -> Reply {
    let json = headers
        .get("content-type")
        .is_some_and(|v| v.to_str().unwrap_or_default().contains("json"));
    let value: Value = if json && !body.is_empty() {
        serde_json::from_slice(&body).expect("JSON body")
    } else {
        Value::Null
    };
    Reply {
        status,
        headers,
        pair: serde_json::from_value(value.clone()).ok(),
        code: value["errorCode"].as_str().unwrap_or_default().into(),
        detail: value["detail"].as_str().unwrap_or_default().into(),
        body,
    }
}

/// A hand-written HTTP/1.1 exchange, for what reqwest will not send: a
/// chunked body, a partial body, a declared length with no body.
pub struct Raw(TcpStream);

impl Raw {
    /// Opens a connection to `base` (`http://host:port`) and writes `bytes`.
    pub async fn open(base: &str, bytes: &[u8]) -> Self {
        let mut stream = TcpStream::connect(base.strip_prefix("http://").unwrap())
            .await
            .expect("connect");
        stream.write_all(bytes).await.expect("write request");
        Self(stream)
    }

    /// Writes `rest` and reads until the server closes the connection; the
    /// request must carry `Connection: close`.
    pub async fn finish(mut self, rest: &[u8]) -> Reply {
        // A server that has already answered may have closed its side.
        let _ = self.0.write_all(rest).await;
        let mut bytes = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(15), self.0.read_to_end(&mut bytes))
            .await
            .expect("reply deadline");
        let end = bytes
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("reply head");
        let head = std::str::from_utf8(&bytes[..end]).unwrap();
        let mut lines = head.split("\r\n");
        let status = lines.next().unwrap().split(' ').nth(1).unwrap();
        let mut headers = HeaderMap::new();
        for line in lines {
            let (name, value) = line.split_once(':').unwrap();
            headers.append(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value.trim()).unwrap(),
            );
        }
        reply(status.parse().unwrap(), headers, bytes[end + 4..].to_vec())
    }
}

#[derive(Clone)]
pub struct Api {
    bases: Vec<String>,
    pub client: reqwest::Client,
}

impl Api {
    pub fn new(bases: Vec<String>) -> Self {
        Self {
            bases,
            client: client(),
        }
    }

    pub fn url(&self, replica: usize, path: &str) -> String {
        format!("{}{path}", self.bases[replica % self.bases.len()])
    }

    pub async fn request(
        &self,
        replica: usize,
        method: Method,
        path: &str,
        body: Option<Value>,
        authorization: &str,
    ) -> Reply {
        let mut request = self.client.request(method, self.url(replica, path));
        if let Some(body) = body {
            request = request.json(&body);
        }
        if !authorization.is_empty() {
            request = request.header("authorization", authorization);
        }
        send(request).await
    }

    pub async fn post(&self, replica: usize, path: &str, body: Value, auth: &str) -> Reply {
        self.request(replica, Method::POST, path, Some(body), auth)
            .await
    }

    pub async fn register(&self, email: &str, password: &str) -> TokenPair {
        let body = json!({"email": email, "password": password, "name": "Somchai"});
        expect_pair(&self.post(0, "/v1/auth/register", body, "").await, 201)
    }

    pub async fn login(&self, email: &str, password: &str) -> TokenPair {
        let body = json!({"email": email, "password": password});
        expect_pair(&self.post(1, "/v1/auth/login", body, "").await, 200)
    }

    pub async fn refresh(&self, replica: usize, raw: &str) -> Reply {
        self.post(
            replica,
            "/v1/auth/refresh",
            json!({"refreshToken": raw}),
            "",
        )
        .await
    }

    pub async fn logout(&self, replica: usize, raw: &str) -> Reply {
        self.post(replica, "/v1/auth/logout", json!({"refreshToken": raw}), "")
            .await
    }

    pub async fn change_password(&self, pair: &TokenPair, current: &str, next: &str) -> Reply {
        let body = json!({"currentPassword": current, "newPassword": next});
        self.post(0, "/v1/users/me/password", body, &bearer(pair))
            .await
    }

    /// An empty password-change body reaches validation only with a valid bearer.
    pub async fn check_bearer(&self, authorization: &str) -> Reply {
        self.post(1, "/v1/users/me/password", json!({}), authorization)
            .await
    }

    pub async fn expect_bearer(&self, authorization: &str, code: &str) {
        let r = self.check_bearer(authorization).await;
        if code.is_empty() {
            expect(&r, 400, "VALIDATION_FAILED");
        } else {
            expect(&r, 401, code);
            assert_eq!(r.headers["www-authenticate"], "Bearer", "bearer challenge");
        }
    }
}

#[track_caller]
pub fn expect(r: &Reply, status: u16, code: &str) {
    assert!(
        r.status == status && r.code == code,
        "got {} {:?}, want {status} {code:?}: {}",
        r.status,
        r.code,
        String::from_utf8_lossy(&r.body)
    );
    if !code.is_empty() {
        let content_type = r.headers["content-type"].to_str().unwrap();
        assert!(
            content_type.starts_with("application/problem+json"),
            "problem content type"
        );
    }
}

#[track_caller]
pub fn expect_pair(r: &Reply, status: u16) -> TokenPair {
    expect(r, status, "");
    let pair = r.pair.clone().expect("token pair");
    assert!(
        pair.token_type == "Bearer"
            && pair.expires_in == 900
            && !pair.access_token.is_empty()
            && !pair.refresh_token.is_empty(),
        "invalid token pair"
    );
    pair
}

pub fn bearer(pair: &TokenPair) -> String {
    format!("Bearer {}", pair.access_token)
}

pub fn unique_email() -> String {
    format!("{}@example.com", Uuid::new_v4())
}

/// Starts `n` calls together and returns their replies in order. The caller
/// runs on the harness's `block_on` thread, not a Tokio worker, so the release
/// reaches every task through the shared queue; a barrier would let its last
/// arrival run first while the others wait in its worker's local slot.
pub async fn at_once<F, Fut>(n: usize, call: F) -> Vec<Reply>
where
    F: Fn(usize) -> Fut,
    Fut: Future<Output = Reply> + Send + 'static,
{
    let (go, ready) = tokio::sync::watch::channel(false);
    let tasks: Vec<_> = (0..n)
        .map(|i| {
            let mut ready = ready.clone();
            let call = call(i);
            tokio::spawn(async move {
                let _ = ready.wait_for(|go| *go).await;
                call.await
            })
        })
        .collect();
    // Let every task park on the signal first.
    tokio::time::sleep(Duration::from_millis(5)).await;
    go.send_replace(true);
    let mut replies = Vec::new();
    for task in tasks {
        replies.push(task.await.expect("request task"));
    }
    replies
}

/// Waits without blocking a worker; Tokio timers have millisecond resolution.
pub async fn spin(duration: Duration) {
    let until = std::time::Instant::now() + duration;
    while std::time::Instant::now() < until {
        tokio::task::yield_now().await;
    }
}

/// Two public processes with independent pools over one fresh database, so
/// the same assertions also cover cross-process session races. In `split`
/// each is an `api` with its own `identity`, as Go's harness.
pub struct Replicas {
    pub api: Api,
    pub case: Case,
    directory: TempDir,
    starters: Vec<Starter>,
}

impl Replicas {
    pub async fn start(cluster: &Cluster, topology: Topology) -> Self {
        let case = cluster.case().await;
        let directory = tempfile::tempdir().unwrap();
        let dir = directory.path();
        let client = client();
        // Both start, migrate and seed the admin at the same time.
        let owner = |_| match topology {
            Topology::All => Starter::spawn(dir, &case.url, false),
            Topology::Split => Starter::identity(dir, &case.url, &[]),
        };
        let mut starters: Vec<_> = (0..2).map(owner).collect();
        for starter in &mut starters {
            starter.wait_ready(&client).await;
        }
        if topology == Topology::Split {
            let url = case.restricted_url().await;
            let mut apis: Vec<_> = starters
                .iter()
                .map(|identity| Starter::api(dir, &url, &identity.public(""), &[]))
                .collect();
            for api in &mut apis {
                api.wait_ready(&client).await;
            }
            starters.extend(apis);
        }
        let api = Api {
            bases: starters[starters.len() - 2..]
                .iter()
                .map(|s| s.public(""))
                .collect(),
            client,
        };
        Self {
            api,
            case,
            directory,
            starters,
        }
    }

    /// The replicas' signing key.
    pub fn key(&self) -> SigningKey {
        let path = self.directory.path().join("key.pem");
        token::load_private_key(path.to_str().unwrap()).unwrap()
    }

    pub async fn stop(mut self, cluster: &Cluster) {
        stop_all(&mut self.starters);
        cluster.drop_case(self.case).await;
    }
}
