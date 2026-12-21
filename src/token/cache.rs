//! The api target's copy of identity's public keys, as Go's
//! internal/token/cache.go: fresh for 5 minutes, usable for 15, and one
//! fetch at a time however many requests miss together.
use super::{Claims, Verifier, VerifyError, public_keys};
use chrono::{DateTime, Utc};
use jwt_compact::UntrustedToken;
use serde_json::Value;
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{sync::watch, task::JoinHandle};

const FRESH: Duration = Duration::from_secs(5 * 60);
const MAX_AGE: Duration = Duration::from_secs(15 * 60);
const UNKNOWN_KEY_INTERVAL: Duration = Duration::from_secs(30);
const FAILED_FETCH_INTERVAL: Duration = Duration::from_secs(1);
const FETCH_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_BYTES: usize = 64 << 10;
const MAX_KEYS: usize = 64;

pub struct RemoteKeys {
    url: String,
    client: reqwest::Client,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    keys: Option<(Arc<Verifier>, Instant)>,
    last_unknown: Option<Instant>,
    last_failure: Option<Instant>,
    /// Closed when the fetch in progress has published its outcome.
    flight: Option<watch::Receiver<()>>,
    /// The latest fetch, for shutdown.
    task: Option<JoinHandle<()>>,
}

fn since(now: Instant, then: Instant) -> Duration {
    now.saturating_duration_since(then)
}

impl State {
    fn needs_refresh(&self, kid: Option<&str>, now: Instant) -> bool {
        if self
            .last_failure
            .is_some_and(|t| since(now, t) < FAILED_FETCH_INTERVAL)
        {
            return false;
        }
        let Some((verifier, fetched)) = &self.keys else {
            return true;
        };
        let age = since(now, *fetched);
        if age >= MAX_AGE {
            return true;
        }
        if kid.is_some_and(|kid| !verifier.knows(kid)) {
            return self
                .last_unknown
                .is_none_or(|t| since(now, t) >= UNKNOWN_KEY_INTERVAL);
        }
        age >= FRESH
    }

    fn usable(&self, now: Instant) -> Option<Arc<Verifier>> {
        self.keys
            .as_ref()
            .filter(|(_, fetched)| since(now, *fetched) < MAX_AGE)
            .map(|(verifier, _)| verifier.clone())
    }
}

/// Reads at most `limit` bytes of a response body as they arrive.
pub async fn read_limited(mut response: reqwest::Response, limit: usize) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if body.len() + chunk.len() > limit {
            return None;
        }
        body.extend_from_slice(&chunk);
    }
    Some(body)
}

/// A published set must name, type and restrict every key; the thumbprint
/// check and the rejection of private material are `public_keys`'.
fn parse(bytes: &[u8]) -> Option<Verifier> {
    let set: Value = serde_json::from_slice(bytes).ok()?;
    let keys = set["keys"].as_array()?;
    if keys.is_empty()
        || keys.len() > MAX_KEYS
        || keys.iter().any(|key| {
            key["kid"].as_str().is_none_or(str::is_empty)
                || key["alg"] != "EdDSA"
                || key["use"] != "sig"
        })
    {
        return None;
    }
    public_keys(bytes).ok().map(Verifier::new)
}

impl RemoteKeys {
    pub fn new(identity: &str, client: reqwest::Client) -> Self {
        Self {
            url: format!("{identity}/.well-known/jwks.json"),
            client,
            state: Mutex::default(),
        }
    }

    pub async fn verify(
        self: &Arc<Self>,
        raw: &str,
        now: DateTime<Utc>,
    ) -> Result<Claims, VerifyError> {
        // Malformed tokens never cause a fetch.
        let kid = UntrustedToken::new(raw)
            .ok()
            .filter(|token| token.algorithm() == "EdDSA")
            .and_then(|token| token.header().key_id.clone())
            .ok_or(VerifyError::Invalid)?;
        self.keys(Some(&kid), Instant::now())
            .await
            .ok_or(VerifyError::Unavailable)?
            .verify(raw, now)
    }

    /// The current set for republishing, refreshed when stale.
    pub async fn verifier(self: &Arc<Self>) -> Option<Arc<Verifier>> {
        self.keys(None, Instant::now()).await
    }

    async fn keys(self: &Arc<Self>, kid: Option<&str>, now: Instant) -> Option<Arc<Verifier>> {
        let mut flight = {
            let mut state = self.state.lock().expect("jwks cache");
            if !state.needs_refresh(kid, now) {
                return state.usable(now);
            }
            match &state.flight {
                Some(flight) => flight.clone(),
                None => {
                    let (done, flight) = watch::channel(());
                    state.flight = Some(flight.clone());
                    let unknown = kid
                        .is_some_and(|kid| state.keys.as_ref().is_some_and(|(v, _)| !v.knows(kid)));
                    // Spawned, so the request that started it can go away
                    // while others still wait for the result.
                    let cache = self.clone();
                    let kid = kid.map(str::to_owned);
                    state.task = Some(tokio::spawn(async move {
                        let started = Instant::now();
                        let fetched = cache.fetch().await;
                        let finished = now + started.elapsed();
                        let mut state = cache.state.lock().expect("jwks cache");
                        if unknown {
                            state.last_unknown = Some(finished);
                        }
                        match fetched {
                            Some(verifier) => {
                                // A fetch that still lacks the wanted key counts
                                // as this window's unknown-key refresh.
                                if kid.as_deref().is_some_and(|kid| !verifier.knows(kid)) {
                                    state.last_unknown = Some(finished);
                                }
                                state.keys = Some((Arc::new(verifier), finished));
                                state.last_failure = None;
                            }
                            None => state.last_failure = Some(finished),
                        }
                        state.flight = None;
                        // Dropping `done` wakes every waiter.
                        drop(done);
                    }));
                    flight
                }
            }
        };
        let _ = flight.changed().await;
        self.state.lock().expect("jwks cache").usable(now)
    }

    /// Ends a fetch still in flight; at shutdown nothing waits for it.
    pub async fn stop(&self) {
        let task = self.state.lock().expect("jwks cache").task.take();
        if let Some(task) = task {
            task.abort();
            let _ = task.await;
        }
    }

    async fn fetch(&self) -> Option<Verifier> {
        let response = self
            .client
            .get(&self.url)
            .timeout(FETCH_TIMEOUT)
            .send()
            .await
            .ok()?;
        if response.status() != 200 {
            return None;
        }
        parse(&read_limited(response, MAX_BYTES).await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token::{Issuer, key_id};
    use axum::{Router, extract::State, routing::get};
    use ed25519_dalek::SigningKey;
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn key() -> SigningKey {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).unwrap();
        SigningKey::from_bytes(&seed)
    }

    fn jwks(keys: &[&SigningKey]) -> Value {
        Verifier::new(keys.iter().map(|k| k.verifying_key())).jwks
    }

    /// A JWKS endpoint that counts fetches and answers slowly, so that
    /// concurrent misses overlap.
    struct Upstream {
        body: Mutex<Option<Value>>,
        fetches: AtomicUsize,
    }

    async fn serve(State(upstream): State<Arc<Upstream>>) -> axum::response::Response {
        use axum::response::IntoResponse;
        upstream.fetches.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(100)).await;
        match upstream.body.lock().unwrap().clone() {
            Some(body) => axum::Json(body).into_response(),
            None => axum::http::StatusCode::BAD_GATEWAY.into_response(),
        }
    }

    async fn start(body: Option<Value>) -> (Arc<Upstream>, Arc<RemoteKeys>) {
        let upstream = Arc::new(Upstream {
            body: Mutex::new(body),
            fetches: AtomicUsize::new(0),
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let router = Router::new()
            .route("/.well-known/jwks.json", get(serve))
            .with_state(upstream.clone());
        tokio::spawn(async move { axum::serve(listener, router).await });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        (upstream, Arc::new(RemoteKeys::new(&base, client)))
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn single_flight_staleness_unknown_kids_and_outage() {
        let (old, new) = (key(), key());
        let (upstream, cache) = start(Some(jwks(&[&old]))).await;
        let fetches = || upstream.fetches.load(Ordering::SeqCst);
        let old_kid = key_id(&old.verifying_key());
        let new_kid = key_id(&new.verifying_key());
        let t0 = Instant::now();

        // Many concurrent cold misses share one fetch; the first waiter
        // giving up does not cancel it.
        let first = tokio::spawn({
            let cache = cache.clone();
            let kid = old_kid.clone();
            async move { cache.keys(Some(&kid), t0).await }
        });
        tokio::time::sleep(Duration::from_millis(10)).await;
        first.abort();
        let waiters: Vec<_> = (0..50)
            .map(|_| {
                let (cache, kid) = (cache.clone(), old_kid.clone());
                tokio::spawn(async move { cache.keys(Some(&kid), t0).await.is_some() })
            })
            .collect();
        for waiter in waiters {
            assert!(waiter.await.unwrap());
        }
        assert_eq!(fetches(), 1);

        // An unknown kid refetches once, then waits out the interval.
        *upstream.body.lock().unwrap() = Some(jwks(&[&old, &new]));
        let at = |offset: u64| t0 + Duration::from_secs(offset);
        assert!(
            cache
                .keys(Some(&new_kid), at(1))
                .await
                .unwrap()
                .knows(&new_kid)
        );
        assert_eq!(fetches(), 2);
        assert!(cache.keys(Some("missing"), at(2)).await.is_some());
        assert_eq!(fetches(), 2, "unknown kids refetch once per interval");
        assert!(cache.keys(Some("missing"), at(40)).await.is_some());
        assert!(cache.keys(Some("other"), at(41)).await.is_some());
        assert_eq!(fetches(), 3, "unknown kids refetch once per interval");
        assert!(cache.keys(None, at(4 * 60)).await.is_some());
        assert_eq!(fetches(), 3, "fresh for five minutes");

        // Identity down: stale keys keep working until the hard limit.
        *upstream.body.lock().unwrap() = None;
        assert!(cache.keys(None, at(6 * 60)).await.is_some());
        assert_eq!(fetches(), 4);
        assert!(cache.keys(None, at(6 * 60)).await.is_some());
        assert_eq!(fetches(), 4, "failures back off");
        assert!(cache.keys(None, at(16 * 60)).await.is_none());
        assert_eq!(fetches(), 5);

        // Recovery replaces the set and drops absent keys.
        *upstream.body.lock().unwrap() = Some(jwks(&[&new]));
        let keys = cache.keys(None, at(17 * 60)).await.unwrap();
        assert!(keys.knows(&new_kid) && !keys.knows(&old_kid));

        // Tokens go through the same path; garbage never fetches.
        let issuer = Issuer::new(new.clone(), Duration::from_secs(60));
        let claims = Claims {
            subject: uuid::Uuid::new_v4(),
            role: "user".into(),
            version: 0,
        };
        let raw = issuer.issue(&claims, Utc::now()).unwrap();
        let before = fetches();
        assert_eq!(
            cache.verify("garbage", Utc::now()).await,
            Err(VerifyError::Invalid)
        );
        assert_eq!(fetches(), before);
        // Real time is minutes behind the last simulated fetch, so the set
        // is fresh.
        assert_eq!(cache.verify(&raw, Utc::now()).await, Ok(claims));
    }

    #[test]
    fn untrusted_sets() {
        let key = key();
        let good = jwks(&[&key]);
        assert!(parse(good.to_string().as_bytes()).is_some());
        for (field, value) in [
            ("kid", json!("")),
            ("alg", json!("HS256")),
            ("use", json!("enc")),
            ("d", json!("private")),
            ("kid", json!("not-the-thumbprint")),
        ] {
            let mut set = good.clone();
            set["keys"][0][field] = value;
            assert!(parse(set.to_string().as_bytes()).is_none(), "{field}");
        }
        let mut missing = good.clone();
        missing["keys"][0].as_object_mut().unwrap().remove("alg");
        let many = json!({"keys": vec![good["keys"][0].clone(); 65]});
        for set in [missing, many, json!({"keys": []}), json!({})] {
            assert!(parse(set.to_string().as_bytes()).is_none());
        }
    }
}
