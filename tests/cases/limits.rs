//! Rate limits and admission on a real listener: Go's TestProductionSettings,
//! TestParallelRateLimit and the admission capacity test.
use crate::{
    support::{
        Starter, Topology,
        api::{ALLOWED_ORIGIN, Api, Raw, Reply, at_once, expect, send},
        cluster::{Case, Cluster},
        public_process, stop_all,
    },
    wire::expect_cors,
};
use rust_starter_production::httpx::problem::Problem;
use serde_json::json;
use std::{
    path::Path,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub async fn cases(cluster: &Cluster, topology: Topology) {
    let case = cluster.case().await;
    let dir = tempfile::tempdir().unwrap();
    let at = Fixture {
        topology,
        case: &case,
        dir: dir.path(),
    };
    production_settings(&at).await;
    parallel_rate_limit(&at).await;
    admission(&at).await;
    cluster.drop_case(case).await;
    println!(
        "limits [{}]: auth quota on decoded paths, exactly 40 of 100 parallel requests, admission capacity and recovery passed",
        topology.name()
    );
}

struct Fixture<'a> {
    topology: Topology,
    case: &'a Case,
    dir: &'a Path,
}

/// A fresh public process with `env`, so each test has its own counters.
async fn start(at: &Fixture<'_>, env: &[(&str, &str)]) -> (Vec<Starter>, Api) {
    let starters = public_process(at.topology, at.case, at.dir, env).await;
    let api = Api::new(vec![starters.last().unwrap().public("")]);
    (starters, api)
}

/// The window is the epoch minute: keep a burst inside one.
pub async fn away_from_minute_boundary() {
    let into = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis()
        % 60_000;
    if into > 50_000 {
        tokio::time::sleep(Duration::from_millis((60_100 - into) as u64)).await;
    }
}

async fn production_settings(at: &Fixture<'_>) {
    let (mut starters, api) = start(at, &[("AUTH_RATE_LIMIT_MAX", "2")]).await;
    away_from_minute_boundary().await;
    let login = async |path: &str| {
        send(
            api.client
                .post(api.url(0, path))
                .header("origin", ALLOWED_ORIGIN)
                .json(&json!({"email": "nobody@example.com", "password": "whatever"})),
        )
        .await
    };
    for _ in 0..2 {
        expect(
            &login("/v1/auth/login").await,
            401,
            "AUTH_INVALID_CREDENTIALS",
        );
    }
    // An encoded spelling of an auth route is still charged to its budget.
    let r = login("/v1/%61uth/login").await;
    expect(&r, 429, "TOO_MANY_REQUESTS");
    expect_cors(&r);
    let retry: u64 = r.headers["retry-after"].to_str().unwrap().parse().unwrap();
    assert!((1..=60).contains(&retry), "Retry-After={retry}");
    assert_eq!(r.json()["instance"], "/v1/%61uth/login");
    for (path, status) in [("/health/live", 200), ("/docs/json", 404), ("/docs", 404)] {
        let r = send(api.client.get(api.url(0, path))).await;
        assert_eq!(r.status, status, "{path}");
    }
    stop_all(&mut starters);
}

async fn parallel_rate_limit(at: &Fixture<'_>) {
    let (mut starters, api) = start(at, &[("RATE_LIMIT_MAX", "40")]).await;
    away_from_minute_boundary().await;
    let replies = at_once(100, |_| send(api.client.get(api.url(0, "/v1/users/me")))).await;
    let (mut admitted, mut limited) = (0, 0);
    for r in &replies {
        if r.status == 401 {
            expect(r, 401, "AUTH_TOKEN_MISSING");
            admitted += 1;
        } else {
            expect(r, 429, "TOO_MANY_REQUESTS");
            limited += 1;
        }
    }
    assert_eq!((admitted, limited), (40, 60));
    stop_all(&mut starters);
}

const BODY: &str = r#"{"refreshToken":"unknown-token"}"#;

/// Starts a logout whose body stops halfway, so its handler holds a permit.
async fn hold(base: &str) -> Raw {
    let head = format!(
        "POST /v1/auth/logout HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{}",
        BODY.len(),
        &BODY[..10]
    );
    Raw::open(base, head.as_bytes()).await
}

async fn probe(api: &Api) -> Reply {
    send(
        api.client
            .get(api.url(0, "/v1/users/me"))
            .header("x-request-id", "admission.probe"),
    )
    .await
}

/// Waits until exactly `n` requests hold a permit, as the server reports it.
/// Probing instead would race: a probe holding a permit for a moment can make
/// the last held request arrive to a full gate and be refused.
async fn in_flight(api: &Api, metrics: &str, n: usize) {
    let want = format!("\nhttp_admission_in_flight {n}\n");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let scrape = send(api.client.get(metrics)).await.body;
        let scrape = String::from_utf8_lossy(&scrape);
        if scrape.contains(&want) {
            return;
        }
        if Instant::now() >= deadline {
            let gauges: Vec<_> = scrape
                .lines()
                .filter(|l| l.starts_with("http_admission"))
                .collect();
            panic!("expected {n} requests holding a permit: {gauges:?}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Opens MAX held requests one at a time, each admitted before the next.
async fn fill(api: &Api, metrics: &str, max: usize) -> Vec<Raw> {
    let base = api.url(0, "");
    let mut held = Vec::new();
    for n in 1..=max {
        held.push(hold(&base).await);
        in_flight(api, metrics, n).await;
    }
    held
}

async fn admission(at: &Fixture<'_>) {
    const MAX: usize = 4;
    let (mut starters, api) = start(at, &[("MAX_IN_FLIGHT", "4")]).await;
    let metrics = starters.last().unwrap().management("/actuator/prometheus");
    let mut held = fill(&api, &metrics, MAX).await;
    let r = probe(&api).await;
    expect(&r, 503, "SERVICE_UNAVAILABLE");
    assert_eq!(r.detail, "Too many requests, try again later");
    assert_eq!(r.headers["retry-after"], "1");
    assert_eq!(r.headers["x-request-id"], "admission.probe");
    assert_eq!(r.headers["x-content-type-options"], "nosniff");
    assert_eq!(r.headers["x-frame-options"], "DENY");
    let problem: Problem = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(
        (&*problem.kind, &*problem.title, problem.status),
        ("about:blank", "Service Unavailable", 503)
    );
    assert_eq!(
        (&*problem.instance, &*problem.request_id),
        ("/v1/users/me", "admission.probe")
    );
    for path in ["/health/ready", "/health/live", "/.well-known/jwks.json"] {
        let r = send(api.client.get(api.url(0, path))).await;
        assert_eq!(r.status, 200, "{path} at capacity");
    }
    // Two finish normally; the other two clients disconnect mid-body, and
    // every permit comes back.
    for raw in held.drain(..2) {
        expect(&raw.finish(&BODY.as_bytes()[10..]).await, 204, "");
    }
    held.clear();
    in_flight(&api, &metrics, 0).await;
    // A fresh set of MAX is admitted together again.
    let held = fill(&api, &metrics, MAX).await;
    expect(&probe(&api).await, 503, "SERVICE_UNAVAILABLE");
    for raw in held {
        expect(&raw.finish(&BODY.as_bytes()[10..]).await, 204, "");
    }
    in_flight(&api, &metrics, 0).await;
    expect(&probe(&api).await, 401, "AUTH_TOKEN_MISSING");
    stop_all(&mut starters);
}
