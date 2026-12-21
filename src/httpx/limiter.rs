//! Per-IP fixed-window quotas, as Go's ratelimit.go: a general budget per
//! epoch minute and a lower one for credential routes.
use super::problem::Problem;
use axum::{
    extract::{Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use ipnet::IpNet;
use percent_encoding::percent_decode_str;
use std::{
    collections::HashMap,
    hash::{BuildHasher, RandomState},
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::task::JoinHandle;

const SHARDS: usize = 64;
/// Client keys per shard and minute: 262,144 in all.
const SHARD_CAPACITY: usize = 4096;
/// Extra /24 and /48 keys per shard once it is full of client keys.
const COARSE_CAPACITY: usize = 1024;

/// A masked network with its prefix length, so a /24 never collides with a
/// /32 of the same addresses. `None` is the shared overflow bucket, the last
/// resort once the coarse keys fill up too (an attacker holding tens of
/// thousands of /48s): new clients share one budget rather than being turned
/// away.
type Key = Option<IpNet>;

#[derive(Clone, Copy, Default)]
struct Counts {
    general: u32,
    auth: u32,
}

#[derive(Default)]
struct Shard {
    minute: u64,
    counts: HashMap<Key, Counts>,
}

impl Shard {
    fn advance(&mut self, minute: u64) {
        if self.minute < minute {
            self.minute = minute;
            self.counts = HashMap::new();
        }
    }
}

pub struct Limiter {
    shards: [Mutex<Shard>; SHARDS],
    /// Fine and coarse keys per shard; tests shrink them.
    capacity: [usize; 2],
    rejected: AtomicU64,
    seed: RandomState,
    max: u32,
    auth_max: u32,
    trusted: Vec<IpNet>,
}

fn prefix(ip: IpAddr, v4: u8, v6: u8) -> IpNet {
    let length = if ip.is_ipv6() { v6 } else { v4 };
    IpNet::new(ip, length).expect("valid prefix length").trunc()
}

/// IPv4 per address, IPv6 per /64, the block one subscriber is usually
/// given; per address, one host could rotate through billions of keys.
fn rate_key(ip: IpAddr) -> Key {
    Some(prefix(ip, 32, 64))
}

/// A new client whose shard is full counts under its /24 or /48: a flood of
/// fresh addresses from one network collapses into a few keys and cannot use
/// up every other newcomer's budget.
fn coarse_key(ip: IpAddr) -> Key {
    Some(prefix(ip, 24, 48))
}

fn is_auth_route(path: &str) -> bool {
    path.starts_with("/v1/auth/") || path == "/v1/users/me/password"
}

fn epoch_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

impl Limiter {
    /// `trusted` proxies may set X-Forwarded-For; empty unless TRUST_PROXY=native.
    pub fn new(max: u32, auth_max: u32, trusted: Vec<IpNet>) -> Self {
        Self {
            shards: std::array::from_fn(|_| Mutex::default()),
            capacity: [SHARD_CAPACITY, COARSE_CAPACITY],
            rejected: AtomicU64::new(0),
            seed: RandomState::new(),
            max,
            auth_max,
            trusted,
        }
    }

    fn trusted(&self, ip: IpAddr) -> bool {
        self.trusted.iter().any(|net| net.contains(&ip))
    }

    /// Starts from the socket peer and walks X-Forwarded-For from the right
    /// only while the current hop is a trusted proxy.
    fn client_ip(&self, peer: Option<IpAddr>, headers: &HeaderMap) -> Option<IpAddr> {
        let mut ip = peer?.to_canonical();
        let hops: Vec<&str> = headers
            .get_all("x-forwarded-for")
            .iter()
            .flat_map(|v| v.to_str().unwrap_or("?").split(','))
            .collect();
        for hop in hops.iter().rev() {
            if !self.trusted(ip) {
                break;
            }
            match hop.trim().parse::<IpAddr>() {
                Ok(next) => ip = next.to_canonical(),
                Err(_) => break,
            }
        }
        Some(ip)
    }

    /// The client's own key, else its /24 or /48, else the overflow bucket.
    fn hit(&self, ip: Option<IpAddr>, auth: bool, minute: u64) -> bool {
        let [fine, coarse] = self.capacity;
        if let Some(ip) = ip {
            if let Some(allowed) = self.count(rate_key(ip), fine, auth, minute) {
                return allowed;
            }
            if let Some(allowed) = self.count(coarse_key(ip), fine + coarse, auth, minute) {
                return allowed;
            }
        }
        self.count(None, usize::MAX, auth, minute)
            .expect("the overflow bucket is never full")
    }

    /// Charges `key` in its own shard, general budget first, both counters in
    /// one critical section; `None` if the key is new and the shard already
    /// holds `capacity` keys this minute.
    fn count(&self, key: Key, capacity: usize, auth: bool, minute: u64) -> Option<bool> {
        let index = self.seed.hash_one(key) as usize % SHARDS;
        let mut shard = self.shards[index].lock().expect("rate shard");
        shard.advance(minute);
        if !shard.counts.contains_key(&key) && shard.counts.len() >= capacity {
            return None;
        }
        let counts = shard.counts.entry(key).or_default();
        if counts.general >= self.max {
            return Some(false);
        }
        counts.general += 1;
        if auth {
            if counts.auth >= self.auth_max {
                return Some(false);
            }
            counts.auth += 1;
        }
        Some(true)
    }

    /// Requests refused with 429 since start.
    pub fn rejections(&self) -> u64 {
        self.rejected.load(Ordering::Relaxed)
    }

    /// Drops the counts of shards no request has touched since an older minute.
    pub fn sweep(&self) {
        let minute = epoch_seconds() / 60;
        for shard in &self.shards {
            shard.lock().expect("rate shard").advance(minute);
        }
    }

    /// Sweeps once a minute until the caller aborts it at shutdown.
    pub fn spawn_sweeper(self: &Arc<Self>) -> JoinHandle<()> {
        let limiter = self.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(60));
            tick.tick().await;
            loop {
                tick.tick().await;
                limiter.sweep();
            }
        })
    }
}

/// Classifies on the percent-decoded path, so an encoded spelling such as
/// `/v1/%61uth/login` is still charged to the auth budget.
pub async fn limit(State(limiter): State<Arc<Limiter>>, request: Request, next: Next) -> Response {
    let path = percent_decode_str(request.uri().path()).decode_utf8_lossy();
    if path.starts_with("/health/") {
        return next.run(request).await;
    }
    let auth = is_auth_route(&path);
    let now = epoch_seconds();
    let peer = request.extensions().get::<SocketAddr>().map(SocketAddr::ip);
    if limiter.hit(limiter.client_ip(peer, request.headers()), auth, now / 60) {
        return next.run(request).await;
    }
    limiter.rejected.fetch_add(1, Ordering::Relaxed);
    (
        [(header::RETRY_AFTER, (60 - now % 60).to_string())],
        Problem::new(
            StatusCode::TOO_MANY_REQUESTS,
            "",
            "Too many requests, try again later",
        ),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::httpx::router::finish;
    use axum::{Router, body::Body, middleware, routing::any};
    use tower::ServiceExt;

    fn ip(s: &str) -> Option<IpAddr> {
        Some(s.parse().unwrap())
    }

    #[tokio::test]
    async fn auth_quota_decodes_paths_and_includes_password_change() {
        let limiter = Arc::new(Limiter::new(10, 2, Vec::new()));
        let router = finish(
            Router::new()
                .route("/{*path}", any(|| async { StatusCode::NO_CONTENT }))
                .layer(middleware::from_fn_with_state(limiter, limit)),
        );
        for (path, status) in [
            ("/v1/%61uth/login", 204),
            ("/v1/users/me/password", 204),
            ("/v1/auth/register", 429),
            ("/v1/%61%75%74%68/refresh", 429),
            ("/v1/users/me", 204),
            ("/health/live", 204),
        ] {
            let response = router
                .clone()
                .oneshot(Request::post(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), status, "{path}");
            if status == 429 {
                let retry: u64 = response.headers()["retry-after"]
                    .to_str()
                    .unwrap()
                    .parse()
                    .unwrap();
                assert!((1..=60).contains(&retry));
                let body = axum::body::to_bytes(response.into_body(), 4096)
                    .await
                    .unwrap();
                let problem: Problem = serde_json::from_slice(&body).unwrap();
                assert_eq!(problem.error_code, "TOO_MANY_REQUESTS");
                assert_eq!(problem.instance, path);
            }
        }
    }

    #[test]
    fn window_and_trusted_hops() {
        let limiter = Limiter::new(2, 1, vec!["10.0.0.0/8".parse().unwrap()]);
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            "203.0.113.1, 192.0.2.1, 10.0.0.2".parse().unwrap(),
        );
        let peer = "10.0.0.1".parse().ok();
        assert_eq!(limiter.client_ip(peer, &headers), ip("192.0.2.1"));
        // An untrusted peer's header is ignored; a mapped address is unmapped.
        let outside = "::ffff:198.51.100.7".parse().ok();
        assert_eq!(limiter.client_ip(outside, &headers), ip("198.51.100.7"));
        // A malformed hop stops the walk at the last trusted address.
        headers.insert(
            "x-forwarded-for",
            "203.0.113.1, junk, 10.0.0.2".parse().unwrap(),
        );
        assert_eq!(limiter.client_ip(peer, &headers), ip("10.0.0.2"));
        headers.remove("x-forwarded-for");
        assert_eq!(limiter.client_ip(peer, &headers), ip("10.0.0.1"));
        let client = ip("192.0.2.1");
        for (auth, minute, allowed) in [
            (true, 1, true),
            (true, 1, false),
            (false, 1, false),
            (true, 2, true),
            (false, 2, true),
            (false, 2, false),
        ] {
            assert_eq!(limiter.hit(client, auth, minute), allowed);
        }
    }

    #[test]
    fn ipv6_per_64_and_coarse_keys_then_overflow_when_full() {
        let limiter = Limiter::new(2, 2, Vec::new());
        // Rotating the low 64 bits must not buy a fresh budget.
        assert!(limiter.hit(ip("2001:db8::1"), false, 1));
        assert!(limiter.hit(ip("2001:db8::2"), false, 1));
        assert!(!limiter.hit(ip("2001:db8::ffff:1"), false, 1));
        assert!(limiter.hit(ip("2001:db8:0:1::1"), false, 1), "another /64");
        // Once the shards are full, a newcomer is counted under its /24 or
        // /48: one network's flood of fresh addresses shares one budget,
        // other networks keep theirs.
        let mut limiter = Limiter::new(2, 2, Vec::new());
        limiter.capacity = [0, 64];
        for (address, allowed) in [
            ("198.51.100.1", true),
            ("198.51.100.2", true),
            ("198.51.100.3", false),
            ("203.0.113.9", true),
            ("2001:db8:1:2::1", true),
            ("2001:db8:1:3::1", true),
            ("2001:db8:1:4::1", false),
            ("2001:db8:2::1", true),
        ] {
            assert_eq!(limiter.hit(ip(address), false, 1), allowed, "{address}");
        }
        // With the coarse keys full as well, newcomers share the overflow
        // budget instead of being refused outright.
        let mut limiter = Limiter::new(2, 2, Vec::new());
        limiter.capacity = [0, 0];
        for (address, allowed) in [
            ("198.51.100.1", true),
            ("203.0.113.9", true),
            ("192.0.2.1", false),
        ] {
            assert_eq!(limiter.hit(ip(address), false, 1), allowed, "{address}");
        }
        // The next minute starts empty, and a sweep empties shards left on
        // an old minute.
        assert!(limiter.hit(ip("192.0.2.1"), false, 2));
        limiter.sweep();
        assert!(
            limiter
                .shards
                .iter()
                .all(|shard| shard.lock().unwrap().counts.is_empty())
        );
    }

    #[test]
    fn parallel_hits_admit_exactly_the_limit() {
        let limiter = Arc::new(Limiter::new(40, 40, Vec::new()));
        let start = Arc::new(std::sync::Barrier::new(100));
        let admitted = (0..100)
            .map(|_| {
                let (limiter, start) = (limiter.clone(), start.clone());
                std::thread::spawn(move || {
                    start.wait();
                    limiter.hit(ip("192.0.2.1"), false, 7)
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|t| t.join().unwrap())
            .filter(|admitted| *admitted)
            .count();
        assert_eq!(admitted, 40);
    }
}
