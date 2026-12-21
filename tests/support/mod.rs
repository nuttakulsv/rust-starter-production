pub mod api;
pub mod cluster;
pub mod proxy;

use cluster::Case;
use std::{
    io,
    net::TcpListener,
    path::Path,
    process::{Child, Command, Stdio},
    sync::OnceLock,
    time::{Duration, Instant},
};

/// `all`: every public process owns the key and the schema. `split`: each
/// public process is an `api` with the restricted role, in front of an
/// `identity` of its own; all of them share the case database.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Topology {
    All,
    Split,
}

impl Topology {
    pub fn name(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Split => "split",
        }
    }
}

/// One INTERNAL_TOKEN per test run.
pub fn internal_token() -> &'static str {
    static TOKEN: OnceLock<String> = OnceLock::new();
    TOKEN.get_or_init(|| rust_starter_production::app::dev_key::internal_token().unwrap())
}

/// One public process, ready: an `all` replica, or an `api` after the
/// `identity` it calls. The public one is last.
pub async fn public_process(
    topology: Topology,
    case: &Case,
    directory: &Path,
    env: &[(&str, &str)],
) -> Vec<Starter> {
    let client = client();
    let mut starters = match topology {
        Topology::All => vec![Starter::spawn_with(directory, &case.url, false, env)],
        Topology::Split => {
            let mut identity = Starter::identity(directory, &case.url, &[]);
            identity.wait_ready(&client).await;
            let api = Starter::api(
                directory,
                &case.restricted_url().await,
                &identity.public(""),
                env,
            );
            vec![identity, api]
        }
    };
    starters.last_mut().unwrap().wait_ready(&client).await;
    starters
}

/// Stops them together: each drain waits out the propagation delay.
pub fn stop_all(starters: &mut [Starter]) {
    for starter in starters.iter_mut() {
        starter.terminate();
    }
    for starter in starters.iter_mut() {
        starter.wait().unwrap();
    }
}

pub fn free_ports() -> (u16, u16) {
    let a = TcpListener::bind("127.0.0.1:0").unwrap();
    let b = TcpListener::bind("127.0.0.1:0").unwrap();
    (
        a.local_addr().unwrap().port(),
        b.local_addr().unwrap().port(),
    )
}

pub struct Starter {
    child: Child,
    pub port: u16,
    pub management_port: u16,
}

impl Starter {
    pub fn spawn(directory: &std::path::Path, url: &str, swagger: bool) -> Self {
        Self::spawn_with(directory, url, swagger, &[])
    }

    /// `env` overrides the test defaults below.
    pub fn spawn_with(directory: &Path, url: &str, swagger: bool, env: &[(&str, &str)]) -> Self {
        Self::spawn_target(directory, url, "all", swagger, env, Stdio::inherit())
    }

    /// Migrates, seeds the admin and signs with `directory`'s key.
    pub fn identity(directory: &Path, url: &str, env: &[(&str, &str)]) -> Self {
        let mut all = vec![("INTERNAL_TOKEN", internal_token())];
        all.extend_from_slice(env);
        Self::spawn_target(directory, url, "identity", false, &all, Stdio::inherit())
    }

    /// `url` should be the restricted role's.
    pub fn api(directory: &Path, url: &str, identity: &str, env: &[(&str, &str)]) -> Self {
        let mut all = vec![
            ("INTERNAL_TOKEN", internal_token()),
            ("IDENTITY_URL", identity),
        ];
        all.extend_from_slice(env);
        Self::spawn_target(directory, url, "api", false, &all, Stdio::inherit())
    }

    /// `env` overrides the test defaults below; `stderr` takes the logs.
    pub fn spawn_target(
        directory: &Path,
        url: &str,
        target: &str,
        swagger: bool,
        env: &[(&str, &str)],
        stderr: Stdio,
    ) -> Self {
        let (port, management_port) = free_ports();
        let key = directory.join("key.pem");
        rust_starter_production::app::dev_key::ensure_key(&key).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_starter"))
            .current_dir(directory)
            .env_clear()
            .env("APP_ENV", "dev")
            .env("TARGET", "api")
            .env("BIND_ADDRESS", "127.0.0.1")
            .env("PORT", port.to_string())
            .env("MANAGEMENT_PORT", management_port.to_string())
            .env("DATABASE_URL", url)
            .env("JWT_PRIVATE_KEY_FILE", key)
            .env("SWAGGER_ENABLED", swagger.to_string())
            .env("SHUTDOWN_PROPAGATION_DELAY", "2s")
            // Races and parallel registrations need room beyond the defaults.
            .env("HASH_CONCURRENCY", "12")
            .env("DATABASE_POOL_MAX", "12")
            .env("MAX_IN_FLIGHT", "128")
            .env("RATE_LIMIT_MAX", "1000000")
            .env("AUTH_RATE_LIMIT_MAX", "1000000")
            .env("ADMIN_EMAIL", api::SEED_ADMIN)
            .env("ADMIN_PASSWORD", api::ORIGINAL_PASSWORD)
            .env("CORS_ORIGINS", api::ALLOWED_ORIGIN)
            .envs(env.iter().copied())
            .args(["--target", target])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(stderr)
            .spawn()
            .unwrap();
        Self {
            child,
            port,
            management_port,
        }
    }

    pub fn public(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }
    pub fn management(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.management_port)
    }

    pub async fn wait_ready(&mut self, client: &reqwest::Client) {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            assert!(self.child.try_wait().unwrap().is_none(), "starter exited");
            if client
                .get(self.management("/actuator/health/readiness"))
                .send()
                .await
                .is_ok_and(|r| r.status() == 200)
            {
                return;
            }
            assert!(Instant::now() < deadline, "starter readiness deadline");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    pub fn healthcheck(&self) -> bool {
        Command::new(env!("CARGO_BIN_EXE_starter"))
            .env_clear()
            .env("MANAGEMENT_PORT", self.management_port.to_string())
            .arg("--healthcheck")
            .status()
            .unwrap()
            .success()
    }

    pub fn terminate(&mut self) {
        let status = Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());
    }

    pub fn wait(&mut self) -> io::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(38);
        loop {
            if let Some(status) = self.child.try_wait()? {
                return if status.success() {
                    Ok(())
                } else {
                    Err(io::Error::other("starter exited unsuccessfully"))
                };
            }
            if Instant::now() >= deadline {
                self.child.kill()?;
                self.child.wait()?;
                return Err(io::Error::other("starter shutdown deadline exceeded"));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    pub fn stop(&mut self) {
        self.terminate();
        self.wait().unwrap();
    }
}
impl Drop for Starter {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

pub fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}
