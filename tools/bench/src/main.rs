//! Drives a running server with a fixed number of virtual users (closed model)
//! and, optionally, at a fixed arrival rate (open model). A port of the Go
//! starter's bench/main.go: the same flags and the same report.
//!
//!     cargo run --release --bin bench -- -base http://127.0.0.1:8080 -duration 20s -c 64 -overload 2
//!
//! The server needs generous rate limits (bench/run.sh sets them).
#![forbid(unsafe_code)]

use reqwest::Client;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap},
    process::exit,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Semaphore;

const PASSWORD: &str = "correct-horse-battery";
const SCENARIOS: [&str; 4] = ["live", "me", "refresh", "login"];
const USAGE: &str = "usage: bench [-base http://127.0.0.1:8080] [-duration 20s] [-warmup 5s] [-c 64] \
[-rounds 3] [-scenarios live,me,refresh,login] [-overload 0] [-max-in-flight 2048]";

struct Flags {
    base: String,
    duration: Duration,
    duration_text: String,
    warmup: Duration,
    c: usize,
    rounds: usize,
    scenarios: Vec<&'static str>,
    overload: f64,
    max_in_flight: usize,
}

fn usage(problem: &str) -> ! {
    eprintln!("{problem}\n{USAGE}");
    exit(2)
}

fn valid<T>(parsed: Option<T>, name: &str, value: &str) -> T {
    parsed.unwrap_or_else(|| usage(&format!("invalid value {value:?} for -{name}")))
}

/// Go-style durations as the flags take them: 500ms, 20s, 1.5m, 1h.
fn duration(text: &str) -> Option<Duration> {
    let split = text.find(|c: char| !(c.is_ascii_digit() || c == '.'))?;
    let (number, unit) = text.split_at(split);
    let seconds = match unit {
        "ms" => 0.001,
        "s" => 1.,
        "m" => 60.,
        "h" => 3600.,
        _ => return None,
    };
    Duration::try_from_secs_f64(number.parse::<f64>().ok()? * seconds).ok()
}

/// `-name value` or `-name=value`, with one or two dashes, as Go's flag package.
fn flags() -> Flags {
    let mut f = Flags {
        base: "http://127.0.0.1:8080".into(),
        duration: Duration::from_secs(20),
        duration_text: "20s".into(),
        warmup: Duration::from_secs(5),
        c: 64,
        rounds: 3,
        scenarios: SCENARIOS.to_vec(),
        overload: 0.,
        max_in_flight: 2048,
    };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let Some(flag) = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-')) else {
            usage(&format!("unexpected argument {arg:?}"));
        };
        if matches!(flag, "h" | "help") {
            println!("{USAGE}");
            exit(0);
        }
        let (name, value) = match flag.split_once('=') {
            Some((name, value)) => (name.to_owned(), value.to_owned()),
            None => match args.next() {
                Some(value) => (flag.to_owned(), value),
                None => usage(&format!("-{flag} needs a value")),
            },
        };
        let positive = |v: &str| v.parse::<usize>().ok().filter(|n| *n > 0);
        match name.as_str() {
            "base" => f.base = value.trim_end_matches('/').into(),
            "duration" => {
                f.duration = valid(duration(&value).filter(|d| !d.is_zero()), &name, &value);
                f.duration_text = value;
            }
            "warmup" => f.warmup = valid(duration(&value), &name, &value),
            "c" => f.c = valid(positive(&value), &name, &value),
            "rounds" => f.rounds = valid(positive(&value), &name, &value),
            "scenarios" => {
                f.scenarios = value
                    .split(',')
                    .map(|s| match SCENARIOS.iter().find(|known| **known == s) {
                        Some(known) => *known,
                        None => usage(&format!("unknown scenario {s:?}")),
                    })
                    .collect()
            }
            "overload" => {
                let parsed = value.parse::<f64>().ok().filter(|x| *x >= 0.);
                f.overload = valid(parsed, &name, &value);
            }
            "max-in-flight" => {
                let parsed = positive(&value).filter(|n| *n <= 1_000_000);
                f.max_in_flight = valid(parsed, &name, &value);
            }
            _ => usage(&format!("unknown flag -{name}")),
        }
    }
    f
}

#[derive(Default)]
struct Outcome {
    elapsed: Duration,
    ok: Vec<Duration>,            // 2xx latencies
    rejected: Vec<Duration>,      // 429 and 503 latencies
    status: BTreeMap<u16, usize>, // 0 = transport error
    missed: usize,                // open model: arrivals dropped because -max-in-flight was reached
}

impl Outcome {
    fn record(&mut self, status: u16, latency: Duration) {
        *self.status.entry(status).or_default() += 1;
        match status {
            200..=299 => self.ok.push(latency),
            429 | 503 => self.rejected.push(latency),
            _ => (),
        }
    }

    fn merge(&mut self, other: Outcome) {
        self.ok.extend(other.ok);
        self.rejected.extend(other.rejected);
        for (code, count) in other.status {
            *self.status.entry(code).or_default() += count;
        }
        self.missed += other.missed;
    }

    fn rate(&self) -> f64 {
        self.ok.len() as f64 / self.elapsed.as_secs_f64()
    }
}

fn latencies(sample: &mut [Duration]) -> String {
    if sample.is_empty() {
        return "none".into();
    }
    sample.sort_unstable();
    let ms = |q: f64| sample[(q * (sample.len() - 1) as f64) as usize].as_micros() as f64 / 1000.;
    format!(
        "p50 {:.2} ms, p95 {:.2} ms, p99 {:.2} ms",
        ms(0.50),
        ms(0.95),
        ms(0.99)
    )
}

fn statuses(counts: &BTreeMap<u16, usize>) -> String {
    let parts: Vec<_> = counts.iter().map(|(c, n)| format!("{c}×{n}")).collect();
    parts.join(" ")
}

fn field(body: Option<&Value>, name: &str) -> Option<String> {
    body?.get(name)?.as_str().map(Into::into)
}

#[derive(Clone)]
struct Bench {
    client: Client,
    base: Arc<str>,
    access: Arc<str>,
    logins: Arc<[Value]>,
    /// One refresh chain per virtual user, which only that user touches.
    chains: Arc<[tokio::sync::Mutex<String>]>,
}

impl Bench {
    /// Returns the status, 0 for a transport error.
    async fn get(&self, path: &str, bearer: Option<&str>) -> u16 {
        let mut request = self.client.get(format!("{}{path}", self.base));
        if let Some(token) = bearer {
            request = request.bearer_auth(token);
        }
        match request.send().await {
            Ok(response) => {
                let status = response.status().as_u16();
                let _ = response.bytes().await; // keep the connection reusable
                status
            }
            Err(_) => 0,
        }
    }

    /// Returns the status, 0 for a transport error, and a 2xx reply's JSON.
    async fn post(&self, path: &str, body: &Value) -> (u16, Option<Value>) {
        let request = self.client.post(format!("{}{path}", self.base)).json(body);
        match request.send().await {
            Ok(response) => {
                let status = response.status().as_u16();
                let bytes = response.bytes().await.ok().filter(|_| status < 300);
                (status, bytes.and_then(|b| serde_json::from_slice(&b).ok()))
            }
            Err(_) => (0, None),
        }
    }

    async fn run(&self, scenario: &str, vu: usize) -> u16 {
        match scenario {
            "live" => self.get("/health/live", None).await,
            "me" => self.get("/v1/users/me", Some(&self.access)).await,
            "refresh" => {
                let mut chain = self.chains[vu].lock().await;
                let body = json!({ "refreshToken": chain.as_str() });
                let (status, reply) = self.post("/v1/auth/refresh", &body).await;
                match (status, field(reply.as_ref(), "refreshToken")) {
                    (200, Some(next)) => *chain = next,
                    (503, _) => (),
                    // The chain broke (timeout, replay): start a new sign-in.
                    _ => {
                        let (_, reply) = self.post("/v1/auth/login", &self.logins[vu]).await;
                        if let Some(next) = field(reply.as_ref(), "refreshToken") {
                            *chain = next;
                        }
                    }
                }
                status
            }
            "login" => {
                let login = &self.logins[vu % self.logins.len()];
                self.post("/v1/auth/login", login).await.0
            }
            _ => unreachable!("scenario names are checked with the flags"),
        }
    }

    /// `c` virtual users back to back for `d`.
    async fn closed(&self, c: usize, d: Duration, scenario: &'static str) -> Outcome {
        let start = Instant::now();
        let deadline = start + d;
        let users: Vec<_> = (0..c)
            .map(|vu| {
                let bench = self.clone();
                tokio::spawn(async move {
                    let mut part = Outcome::default();
                    while Instant::now() < deadline {
                        let t = Instant::now();
                        let status = bench.run(scenario, vu).await;
                        part.record(status, t.elapsed());
                    }
                    part
                })
            })
            .collect();
        let mut total = Outcome::default();
        for user in users {
            total.merge(user.await.expect("virtual user"));
        }
        total.elapsed = start.elapsed();
        total
    }

    /// Starts one request every 1/rate seconds, whether or not earlier ones have answered.
    async fn open(
        &self,
        rate: usize,
        max_in_flight: usize,
        d: Duration,
        scenario: &'static str,
    ) -> Outcome {
        let total = Arc::new(Mutex::new(Outcome::default()));
        let slots = Arc::new(Semaphore::new(max_in_flight));
        let start = Instant::now();
        let mut missed = 0;
        for i in 0.. {
            let at = start + Duration::from_secs_f64(i as f64 / rate as f64);
            if at - start >= d {
                break;
            }
            tokio::time::sleep_until(at.into()).await;
            let Ok(slot) = slots.clone().try_acquire_owned() else {
                missed += 1;
                continue;
            };
            let (bench, total) = (self.clone(), total.clone());
            tokio::spawn(async move {
                let t = Instant::now();
                let status = bench.run(scenario, i).await;
                total.lock().unwrap().record(status, t.elapsed());
                drop(slot);
            });
        }
        // Every slot back means every request has answered.
        let _all = slots.acquire_many(max_in_flight as u32).await;
        let mut total = std::mem::take(&mut *total.lock().unwrap());
        total.missed = missed;
        total.elapsed = start.elapsed();
        total
    }
}

#[tokio::main]
async fn main() {
    let f = flags();
    let client = Client::builder()
        .timeout(Duration::from_secs(10))
        .pool_max_idle_per_host(f.max_in_flight)
        .pool_idle_timeout(Duration::from_secs(60))
        .no_proxy()
        .build()
        .expect("HTTP client");
    let mut bench = Bench {
        client,
        base: f.base.as_str().into(),
        access: "".into(),
        logins: Arc::new([]),
        chains: Arc::new([]),
    };

    // One user per virtual user: refreshes of one user serialise on that user's lock,
    // which is the point of the lock but not what a crowd of different users looks like.
    let run = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let (mut logins, mut chains, mut access) = (Vec::new(), Vec::new(), String::new());
    for vu in 0..f.c {
        // sequential: registration is Argon2-bound
        let email = format!("bench-{run:x}-{vu}@example.com");
        let body = json!({ "email": email, "password": PASSWORD, "name": "Bench" });
        let (status, session) = bench.post("/v1/auth/register", &body).await;
        let Some(session) = session else {
            eprintln!("register: status {status}");
            exit(1);
        };
        access = field(Some(&session), "accessToken").unwrap_or_default();
        let chain = field(Some(&session), "refreshToken").unwrap_or_default();
        chains.push(tokio::sync::Mutex::new(chain));
        logins.push(json!({ "email": email, "password": PASSWORD }));
    }
    bench.access = access.into();
    bench.logins = logins.into();
    bench.chains = chains.into();

    println!(
        "{}, {} virtual users, {} × {} rounds\n",
        f.base, f.c, f.rounds, f.duration_text
    );
    println!("| scenario | ok req/s (median, min–max) | latency of ok responses | statuses |");
    println!("|---|---|---|---|");
    let mut medians = HashMap::new();
    for &name in &f.scenarios {
        bench.closed(f.c, f.warmup, name).await;
        let mut all = Outcome::default();
        let mut rates = Vec::new();
        for _ in 0..f.rounds {
            let round = bench.closed(f.c, f.duration, name).await;
            rates.push(round.rate());
            all.merge(round);
        }
        rates.sort_by(f64::total_cmp);
        let median = rates[rates.len() / 2];
        medians.insert(name, median);
        println!(
            "| {name} | {median:.0} ({:.0}–{:.0}) | {} | {} |",
            rates[0],
            rates[rates.len() - 1],
            latencies(&mut all.ok),
            statuses(&all.status)
        );
    }

    if f.overload > 0.
        && let Some(&me) = medians.get("me")
        && me > 0.
    {
        let rate = ((f.overload * me) as usize).max(1);
        // Open the connections first: a burst of new connections overflows the listen
        // backlog (128 on macOS) and SYN retransmits would dominate the latencies.
        bench
            .closed(f.max_in_flight, Duration::from_secs(2), "live")
            .await;
        let mut r = bench.open(rate, f.max_in_flight, f.duration, "me").await;
        println!(
            "\nOverload: /v1/users/me offered {rate} req/s ({:.1}× its measured rate) for {}\n",
            f.overload, f.duration_text
        );
        println!(
            "- served: {:.0} ok/s, {}\n- rejected (429/503): {}\n- statuses: {}\n- arrivals the client dropped (more than {} outstanding): {}",
            r.rate(),
            latencies(&mut r.ok),
            latencies(&mut r.rejected),
            statuses(&r.status),
            f.max_in_flight,
            r.missed
        );
    }
}
