//! One private Prometheus registry per target, as Go's observe/metrics.go.
//! Process metrics are absent: prometheus's `process` feature needs procfs,
//! which is not in the lock.
use super::Observe;
use crate::{
    httpx::{admission::Admission, limiter::Limiter},
    identity,
};
use axum::{extract::State, http::header, response::IntoResponse};
use prometheus::{
    HistogramOpts, HistogramVec, IntCounter, PullingGauge, Registry, TEXT_FORMAT, TextEncoder,
    core::{Collector, Desc},
    proto::{Counter, Metric, MetricFamily, MetricType},
};
use sqlx::PgPool;
use std::sync::Arc;

pub struct Metrics {
    registry: Registry,
    pub requests: HistogramVec,
    login_failures: IntCounter,
    refresh_reuse: IntCounter,
}

/// A counter its owner keeps, read at scrape time: Go's CounterFunc.
struct CounterFn {
    desc: Desc,
    read: Box<dyn Fn() -> u64 + Send + Sync>,
}

impl Collector for CounterFn {
    fn desc(&self) -> Vec<&Desc> {
        vec![&self.desc]
    }

    fn collect(&self) -> Vec<MetricFamily> {
        let mut counter = Counter::default();
        counter.set_value((self.read)() as f64);
        let mut metric = Metric::default();
        metric.set_counter(counter);
        let mut family = MetricFamily::default();
        family.set_name(self.desc.fq_name.clone());
        family.set_help(self.desc.help.clone());
        family.set_field_type(MetricType::COUNTER);
        family.set_metric(vec![metric]);
        vec![family]
    }
}

impl Default for Metrics {
    /// The request histogram and both auth counters, registered at zero so
    /// every target scrapes them; identity owns the increments.
    fn default() -> Self {
        let requests = HistogramVec::new(
            HistogramOpts::new(
                "http_server_requests_seconds",
                "Duration of completed HTTP requests.",
            ),
            &["method", "route", "status"],
        )
        .expect("valid histogram");
        let login_failures = IntCounter::new(
            "auth_login_failures_total",
            "Logins rejected for invalid credentials.",
        )
        .expect("valid counter");
        let refresh_reuse = IntCounter::new(
            "auth_refresh_reuse_total",
            "Refresh replays with committed family revocation.",
        )
        .expect("valid counter");
        let registry = Registry::new();
        for collector in [
            Box::new(requests.clone()) as Box<dyn Collector>,
            Box::new(login_failures.clone()),
            Box::new(refresh_reuse.clone()),
        ] {
            registry.register(collector).expect("unique metric");
        }
        // CPU, resident memory, open file descriptors and start time; the
        // crate reads them from /proc, so they exist only on Linux.
        #[cfg(target_os = "linux")]
        registry
            .register(Box::new(
                prometheus::process_collector::ProcessCollector::for_self(),
            ))
            .expect("unique metric");
        Self {
            registry,
            requests,
            login_failures,
            refresh_reuse,
        }
    }
}

impl Metrics {
    /// The counters, for the identity service in this process only.
    pub fn identity_hooks(&self) -> identity::Metrics {
        let (failures, reuse) = (self.login_failures.clone(), self.refresh_reuse.clone());
        identity::Metrics {
            login_failure: Arc::new(move || failures.inc()),
            refresh_reuse: Arc::new(move || reuse.inc()),
        }
    }

    fn gauge(&self, name: &str, help: &str, read: impl Fn() -> f64 + Send + Sync + 'static) {
        let gauge = PullingGauge::new(name, help, Box::new(read)).expect("valid gauge");
        self.registry
            .register(Box::new(gauge))
            .expect("unique metric");
    }

    fn counter(&self, name: &str, help: &str, read: impl Fn() -> u64 + Send + Sync + 'static) {
        let desc = Desc::new(name.into(), help.into(), Vec::new(), Default::default())
            .expect("valid counter");
        let read = Box::new(read);
        self.registry
            .register(Box::new(CounterFn { desc, read }))
            .expect("unique metric");
    }

    pub fn pool(&self, pool: &PgPool) {
        let (size, idle) = (pool.clone(), pool.clone());
        self.gauge(
            "sqlx_pool_connections_total",
            "Open pool connections.",
            move || f64::from(size.size()),
        );
        self.gauge(
            "sqlx_pool_connections_idle",
            "Idle pool connections.",
            move || idle.num_idle() as f64,
        );
        let max = f64::from(pool.options().get_max_connections());
        self.gauge(
            "sqlx_pool_connections_max",
            "Maximum pool connections.",
            move || max,
        );
    }

    pub fn admission(&self, admission: &Arc<Admission>) {
        let (gauge, counter) = (admission.clone(), admission.clone());
        self.gauge(
            "http_admission_in_flight",
            "Requests holding an admission permit.",
            move || gauge.in_flight() as f64,
        );
        self.counter(
            "http_admission_rejections_total",
            "Requests rejected by the admission gate.",
            move || counter.rejections(),
        );
    }

    pub fn limiter(&self, limiter: &Arc<Limiter>) {
        let limiter = limiter.clone();
        self.counter(
            "http_rate_limit_rejections_total",
            "Requests rejected by the rate limiter.",
            move || limiter.rejections(),
        );
    }

    pub fn hash_gate(&self, service: &Arc<identity::Service>) {
        let (active, waiting, rejected) = (service.clone(), service.clone(), service.clone());
        self.gauge(
            "argon2_gate_active",
            "Active Argon2 operations.",
            move || active.passwords.load().0 as f64,
        );
        self.gauge(
            "argon2_gate_waiting",
            "Queued Argon2 operations.",
            move || waiting.passwords.load().1 as f64,
        );
        self.counter(
            "argon2_gate_rejections_total",
            "Password operations rejected for lack of capacity.",
            move || rejected.passwords.rejected(),
        );
    }

    pub fn render(&self) -> String {
        TextEncoder::new()
            .encode_to_string(&self.registry.gather())
            .expect("text exposition")
    }
}

/// `/actuator/prometheus`, on the management listener only.
pub async fn scrape(State(observe): State<Arc<Observe>>) -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, TEXT_FORMAT)],
        observe.metrics.render(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_registries_and_pulled_values() {
        let (first, second) = (Metrics::default(), Metrics::default());
        let hooks = first.identity_hooks();
        (hooks.login_failure)();
        (hooks.refresh_reuse)();
        for name in ["auth_login_failures_total", "auth_refresh_reuse_total"] {
            assert!(first.render().contains(&format!("\n{name} 1\n")), "{name}");
            assert!(second.render().contains(&format!("\n{name} 0\n")), "{name}");
        }
        let admission = Arc::new(Admission::new(3));
        first.admission(&admission);
        first.limiter(&Arc::new(Limiter::new(1, 1, Vec::new())));
        let text = first.render();
        for sample in [
            "# TYPE http_admission_rejections_total counter\n",
            "\nhttp_admission_in_flight 0\n",
            "\nhttp_admission_rejections_total 0\n",
            "\nhttp_rate_limit_rejections_total 0\n",
        ] {
            assert!(text.contains(sample), "{sample}");
        }
    }
}
