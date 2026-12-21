//! Go's test/e2e/observability_test.go: metric names and labels, the auth
//! counters, bounded routes, trace continuation and request ids, OTLP
//! receipt, and access logs without secrets. In split, one sign-in through
//! api and identity must be one trace.
use crate::support::{
    Starter, Topology,
    api::{Api, ORIGINAL_PASSWORD, Reply, bearer, expect, expect_pair, send, unique_email},
    client,
    cluster::Cluster,
    internal_token,
};
use axum::{
    Router,
    body::Bytes,
    http::{HeaderMap, header::CONTENT_TYPE},
    routing::post,
};
use reqwest::Method;
use serde_json::{Value, json};
use std::{
    fs::File,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

/// Accepts OTLP/HTTP protobuf posts and counts them, without decoding.
struct Collector {
    url: String,
    posts: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Collector {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let posts = Arc::new(AtomicUsize::new(0));
        let counter = posts.clone();
        let app = Router::new().route(
            "/v1/traces",
            post(move |headers: HeaderMap, body: Bytes| async move {
                if headers[CONTENT_TYPE] == "application/x-protobuf" && !body.is_empty() {
                    counter.fetch_add(1, Ordering::SeqCst);
                }
                ([(CONTENT_TYPE, "application/x-protobuf")], "")
            }),
        );
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self { url, posts, task }
    }
}

struct Process {
    starter: Starter,
    log: PathBuf,
    collector: Collector,
}

async fn spawn(dir: &Path, url: &str, target: &str, env: &[(&str, &str)], log: &str) -> Process {
    let collector = Collector::start().await;
    let log = dir.join(log);
    let mut all = vec![
        ("OTEL_EXPORTER_OTLP_ENDPOINT", collector.url.as_str()),
        ("INTERNAL_TOKEN", internal_token()),
    ];
    all.extend_from_slice(env);
    let stderr = Stdio::from(File::create(&log).unwrap());
    let mut starter = Starter::spawn_target(dir, url, target, false, &all, stderr);
    starter.wait_ready(&client()).await;
    Process {
        starter,
        log,
        collector,
    }
}

/// The access lines a process has written so far.
fn access(log: &Path) -> Vec<Value> {
    std::fs::read_to_string(log)
        .unwrap()
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|line| line["message"] == "HTTP request")
        .collect()
}

#[track_caller]
fn line_for(log: &Path, route: &str, request_id: &str) -> Value {
    access(log)
        .into_iter()
        .find(|line| line["route"] == route && line["requestId"] == request_id)
        .unwrap_or_else(|| panic!("no access line for {route} {request_id}"))
}

async fn scrape(process: &Process) -> String {
    let r = send(client().get(process.starter.management("/actuator/prometheus"))).await;
    expect(&r, 200, "");
    String::from_utf8(r.body).unwrap()
}

#[track_caller]
fn require_series(scrape: &str, series: &[&str]) {
    for want in series {
        assert!(
            scrape.lines().any(|line| line == *want),
            "missing Prometheus series {want}"
        );
    }
}

fn request_id(r: &Reply) -> String {
    r.headers["x-request-id"].to_str().unwrap().to_owned()
}

pub async fn cases(cluster: &Cluster, topology: Topology) {
    let case = cluster.case().await;
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let mut processes = Vec::new();
    if topology == Topology::Split {
        let identity = spawn(dir, &case.url, "identity", &[], "identity.log").await;
        let base = identity.starter.public("");
        processes.push(identity);
        let url = case.restricted_url().await;
        processes.push(spawn(dir, &url, "api", &[("IDENTITY_URL", &base)], "api.log").await);
    } else {
        processes.push(spawn(dir, &case.url, "all", &[], "all.log").await);
    }
    let (owner, public) = (&processes[0], &processes[processes.len() - 1]);
    let api = Api::new(vec![public.starter.public("")]);

    let zeroes = ["auth_login_failures_total 0", "auth_refresh_reuse_total 0"];
    require_series(&scrape(public).await, &zeroes);
    require_series(&scrape(owner).await, &zeroes);

    let email = unique_email();
    let pair = api.register(&email, ORIGINAL_PASSWORD).await;
    let wrong = json!({"email": email, "password": "wrong-password"});
    expect(
        &api.post(0, "/v1/auth/login", wrong, "").await,
        401,
        "AUTH_INVALID_CREDENTIALS",
    );
    expect_pair(&api.refresh(0, &pair.refresh_token).await, 200);
    expect(
        &api.refresh(0, &pair.refresh_token).await,
        401,
        "AUTH_REFRESH_REUSED",
    );
    let unknown = "/v1/secret-path-for-metric-check";
    let get = async |path: &str, auth: &str| api.request(0, Method::GET, path, None, auth).await;
    expect(&get(unknown, "").await, 401, "AUTH_TOKEN_MISSING");
    expect(
        &get("/actuator/prometheus", "").await,
        401,
        "AUTH_TOKEN_MISSING",
    );
    expect(
        &get("/actuator/prometheus", &bearer(&pair)).await,
        404,
        "NOT_FOUND",
    );
    for path in ["/actuator/health/liveness", "/actuator/health/readiness"] {
        expect(
            &send(client().get(public.starter.management(path))).await,
            200,
            "",
        );
    }
    let me = get("/v1/users/me", &bearer(&pair)).await;
    expect(&me, 200, "");
    let account = me.json()["id"].as_str().unwrap().to_owned();
    let changed = api
        .change_password(&pair, ORIGINAL_PASSWORD, "another-password")
        .await;
    let changed = expect_pair(&changed, 200);

    let (public_metrics, owner_metrics) = (scrape(public).await, scrape(owner).await);
    require_series(
        &owner_metrics,
        &[
            "auth_login_failures_total 1",
            "auth_refresh_reuse_total 1",
            "argon2_gate_active 0",
            "argon2_gate_waiting 0",
            "argon2_gate_rejections_total 0",
            "http_admission_in_flight 0",
            "http_admission_rejections_total 0",
        ],
    );
    require_series(
        &public_metrics,
        &[
            r#"http_server_requests_seconds_count{method="POST",route="/v1/auth/login",status="401"} 1"#,
            r#"http_server_requests_seconds_count{method="POST",route="/v1/users/me/password",status="200"} 1"#,
            "http_rate_limit_rejections_total 0",
        ],
    );
    for name in [
        "sqlx_pool_connections_total",
        "sqlx_pool_connections_idle",
        "sqlx_pool_connections_max",
        #[cfg(target_os = "linux")]
        "process_resident_memory_bytes",
    ] {
        assert!(
            public_metrics.contains(&format!("\n{name} ")),
            "missing {name}"
        );
    }
    assert!(
        !public_metrics.contains(unknown) && public_metrics.contains(r#"route="unmatched""#),
        "unmatched route labels are not bounded"
    );
    if topology == Topology::Split {
        require_series(&public_metrics, &zeroes);
        require_series(
            &owner_metrics,
            &[
                r#"http_server_requests_seconds_count{method="POST",route="/internal/v1/users/me/password",status="200"} 1"#,
            ],
        );
    }
    for metrics in [&public_metrics, &owner_metrics] {
        for secret in [
            account.as_str(),
            pair.access_token.as_str(),
            internal_token(),
        ] {
            assert!(
                !metrics.contains(secret),
                "metrics expose an id or credential"
            );
        }
    }

    // A request without ids is known by its new trace; a caller's trace is
    // continued, and its safe X-Request-Id wins over the trace id.
    let logout = |headers: &[(&str, &str)]| {
        let mut request = api
            .client
            .post(api.url(0, "/v1/auth/logout"))
            .json(&json!({"refreshToken": "unknown-token"}));
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        send(request)
    };
    let fresh = logout(&[]).await;
    expect(&fresh, 204, "");
    let fresh = request_id(&fresh);
    assert!(fresh.len() == 32 && fresh.bytes().all(|b| b.is_ascii_hexdigit()));
    let incoming = "4bf92f3577b34da6a3ce929d0e0e4736";
    let traceparent = format!("00-{incoming}-00f067aa0ba902b7-01");
    let continued = logout(&[("traceparent", &traceparent)]).await;
    expect(&continued, 204, "");
    assert_eq!(
        request_id(&continued),
        incoming,
        "X-Request-Id is the trace id"
    );
    let caller = logout(&[("traceparent", &traceparent), ("x-request-id", "caller-id")]).await;
    expect(&caller, 204, "");
    assert_eq!(request_id(&caller), "caller-id");
    let signin = api
        .post(
            0,
            "/v1/auth/login",
            json!({"email": email, "password": "another-password"}),
            "",
        )
        .await;
    expect_pair(&signin, 200);
    let signin = request_id(&signin);

    let target = if topology == Topology::Split {
        "api"
    } else {
        "all"
    };
    for (id, trace) in [
        (fresh.as_str(), fresh.as_str()),
        (incoming, incoming),
        ("caller-id", incoming),
    ] {
        let line = line_for(&public.log, "/v1/auth/logout", id);
        assert_eq!(line["traceId"], trace);
        assert_eq!(line["target"], target);
        assert_eq!(
            (&line["method"], &line["status"]),
            (&json!("POST"), &json!(204))
        );
    }
    assert_eq!(
        line_for(&public.log, "/v1/auth/login", &signin)["traceId"],
        signin.as_str()
    );
    if topology == Topology::Split {
        // identity continues the api's trace; the api forwards its request id.
        for (route, id) in [
            ("/internal/v1/auth/logout", fresh.as_str()),
            ("/internal/v1/auth/logout", incoming),
            ("/internal/v1/auth/login", signin.as_str()),
        ] {
            let private = line_for(&owner.log, route, id);
            assert_eq!(private["traceId"], id, "{route} is one trace");
            assert_eq!(private["target"], "identity");
        }
    }

    // Each flushes its spans on the way out.
    for process in processes.iter_mut().rev() {
        process.starter.terminate();
    }
    for process in &mut processes {
        process.starter.wait().unwrap();
    }
    for process in &processes {
        assert!(
            process.collector.posts.load(Ordering::SeqCst) > 0,
            "no OTLP export reached the collector"
        );
        process.collector.task.abort();
        let log = std::fs::read_to_string(&process.log).unwrap();
        for secret in [
            ORIGINAL_PASSWORD,
            "wrong-password",
            "another-password",
            "unknown-token",
            pair.refresh_token.as_str(),
            pair.access_token.as_str(),
            changed.refresh_token.as_str(),
            internal_token(),
        ] {
            assert!(!log.contains(secret), "logs expose a credential");
        }
    }
    cluster.drop_case(case).await;
    println!(
        "observability ({}): metrics and bounded labels, auth counters, trace continuation, request ids, OTLP export and secret-free logs passed",
        topology.name()
    );
}
