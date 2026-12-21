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
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const SHARDS: usize = 64;
const SHARD_CAPACITY: usize = 4096;

/// `None` is the shard's shared overflow bucket: once a shard holds
/// `SHARD_CAPACITY` keys in a minute, a flood of fresh addresses competes for
/// that one budget instead of locking anyone out or growing the map.
type Key = Option<IpAddr>;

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
    seed: RandomState,
    max: u32,
    auth_max: u32,
    trusted: Vec<IpNet>,
}

/// IPv6 is counted per /64, the block one subscriber is usually given; per
/// address, one host could rotate through billions of keys.
fn rate_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) & !u128::from(u64::MAX)).into()),
        v4 => v4,
    }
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
    fn client_ip(&self, peer: Option<IpAddr>, headers: &HeaderMap) -> Key {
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

    /// Charges the general budget first, then the auth one; both counters
    /// change in one critical section.
    fn hit(&self, ip: Key, auth: bool, minute: u64) -> bool {
        let mut key = ip.map(rate_key);
        let index = self.seed.hash_one(key) as usize % SHARDS;
        let mut shard = self.shards[index].lock().expect("rate shard");
        shard.advance(minute);
        if !shard.counts.contains_key(&key) && shard.counts.len() >= SHARD_CAPACITY {
            key = None;
        }
        let counts = shard.counts.entry(key).or_default();
        if counts.general >= self.max {
            return false;
        }
        counts.general += 1;
        if auth {
            if counts.auth >= self.auth_max {
                return false;
            }
            counts.auth += 1;
        }
        true
    }

    /// Drops the counts of shards no request has touched since an older minute.
    pub fn sweep(&self) {
        let minute = epoch_seconds() / 60;
        for shard in &self.shards {
            shard.lock().expect("rate shard").advance(minute);
        }
    }

    /// Sweeps once a minute until the limiter is dropped with its router.
    pub fn spawn_sweeper(self: &Arc<Self>) {
        let limiter = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(60));
            tick.tick().await;
            loop {
                tick.tick().await;
                let Some(limiter) = limiter.upgrade() else {
                    return;
                };
                limiter.sweep();
            }
        });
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

    fn ip(s: &str) -> Key {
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
    fn ipv6_per_64_and_overflow_instead_of_rejection() {
        let limiter = Limiter::new(2, 2, Vec::new());
        // Rotating the low 64 bits must not buy a fresh budget.
        assert!(limiter.hit(ip("2001:db8::1"), false, 1));
        assert!(limiter.hit(ip("2001:db8::2"), false, 1));
        assert!(!limiter.hit(ip("2001:db8::ffff:1"), false, 1));
        assert!(limiter.hit(ip("2001:db8:0:1::1"), false, 1));
        // Fill one shard; a new client then shares its overflow budget.
        let index = |key: Key| limiter.seed.hash_one(key) as usize % SHARDS;
        let mut filled = 0;
        let mut fresh = (0u32..).map(|i| Some(IpAddr::from((0xc600_0000 | i).to_be_bytes())));
        {
            let mut shard = limiter.shards[0].lock().unwrap();
            shard.advance(1);
            for i in 0u32.. {
                let key = Some(IpAddr::from((0x0a00_0000 | i).to_be_bytes()));
                if index(key) == 0 && !shard.counts.contains_key(&key) {
                    shard.counts.insert(key, Counts::default());
                    filled += 1;
                    if filled == SHARD_CAPACITY {
                        break;
                    }
                }
            }
        }
        let newcomer = fresh.find(|key| index(*key) == 0).unwrap();
        let another = fresh.find(|key| index(*key) == 0).unwrap();
        assert!(limiter.hit(newcomer, false, 1), "admitted via overflow");
        {
            let shard = limiter.shards[0].lock().unwrap();
            assert!(!shard.counts.contains_key(&newcomer));
            assert_eq!(shard.counts[&None].general, 1);
        }
        assert!(limiter.hit(another, false, 1));
        // The overflow budget is shared, and exhausted for every newcomer.
        assert!(!limiter.hit(newcomer, false, 1));
        // Established keys keep their own budget.
        let established = *limiter.shards[0]
            .lock()
            .unwrap()
            .counts
            .keys()
            .find(|k| k.is_some())
            .unwrap();
        assert!(limiter.hit(established, false, 1));
        // The next minute starts empty.
        assert!(limiter.hit(newcomer, false, 2));
        assert!(!limiter.shards[0].lock().unwrap().counts.contains_key(&None));
        // A sweep empties shards left on an old minute.
        limiter.sweep();
        assert!(limiter.shards[0].lock().unwrap().counts.is_empty());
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
