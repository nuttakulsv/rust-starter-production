//! Owns a foreground PostgreSQL process for development and test callers.
#![forbid(unsafe_code)]

mod supervisor;

use std::{
    env, fs,
    io::{self, BufRead, BufReader},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
};

pub const VERSION: &str = "17.12.0";
const SUPERVISOR_FLAG: &str = "--localpg-supervisor";

pub fn cache_dir() -> io::Result<PathBuf> {
    if let Some(path) = env::var_os("EMBEDDED_POSTGRES_DIR").filter(|p| !p.is_empty()) {
        return Ok(path.into());
    }
    let cache = if let Some(path) = env::var_os("XDG_CACHE_HOME").filter(|p| !p.is_empty()) {
        PathBuf::from(path)
    } else {
        let home =
            PathBuf::from(env::var_os("HOME").ok_or_else(|| io::Error::other("HOME is unset"))?);
        if cfg!(target_os = "macos") {
            home.join("Library/Caches")
        } else {
            home.join(".cache")
        }
    };
    Ok(cache.join("rust-starter-production/postgres"))
}

fn distribution() -> io::Result<PathBuf> {
    let root = cache_dir()?;
    let path = root.join(VERSION);
    let exists = || {
        ["bin/initdb", "bin/pg_ctl", "bin/postgres", "lib", "share"]
            .iter()
            .all(|p| path.join(p).exists())
    };
    if !exists() {
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../bootstrap-pg.sh");
        let status = Command::new("sh")
            .arg(script)
            .arg(&root)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .status()?;
        if !status.success() || !exists() {
            return Err(io::Error::other(format!(
                "PostgreSQL {VERSION} distribution missing at {}",
                path.display()
            )));
        }
    }
    let version = Command::new(path.join("bin/postgres"))
        .arg("--version")
        .stdin(Stdio::null())
        .output()?;
    if !version.status.success()
        || !String::from_utf8_lossy(&version.stdout)
            .split_whitespace()
            .any(|v| v == "17.12")
    {
        return Err(io::Error::other(format!(
            "incompatible PostgreSQL binaries at {}",
            path.display()
        )));
    }
    fs::canonicalize(path)
}

/// Call this before parsing dev/test arguments. The supervisor is the same
/// executable with a private argument, so no separately installed helper is needed.
pub fn dispatch_supervisor() -> Option<io::Result<()>> {
    let mut args = env::args_os().skip(1);
    if args.next().as_deref() != Some(std::ffi::OsStr::new(SUPERVISOR_FLAG)) {
        return None;
    }
    Some((|| {
        let root = args
            .next()
            .ok_or_else(|| io::Error::other("missing cluster directory"))?;
        let binaries = args
            .next()
            .ok_or_else(|| io::Error::other("missing PostgreSQL distribution"))?;
        supervisor::run(Path::new(&root), Path::new(&binaries))
    })())
}

pub struct Postgres {
    supervisor: Option<Child>,
    port: u16,
    password: String,
}

impl Postgres {
    pub fn start(dir: impl AsRef<Path>) -> io::Result<Self> {
        let dir = dir.as_ref();
        private_dir(dir)?;
        let dir = fs::canonicalize(dir)?;
        let binaries = distribution()?;
        let mut command = Command::new(env::current_exe()?);
        command
            .arg(SUPERVISOR_FLAG)
            .arg(&dir)
            .arg(binaries)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            // Terminal INT/TERM reaches the dev parent; EOF drives child cleanup.
            command.process_group(0);
        }
        let child = command.spawn()?;
        let mut server = Self {
            supervisor: Some(child),
            port: 0,
            password: String::new(),
        };
        let mut line = String::new();
        let stdout = server.supervisor.as_mut().unwrap().stdout.take().unwrap();
        BufReader::new(stdout).read_line(&mut line)?;
        server.port = line.trim().parse().map_err(|_| {
            io::Error::other(format!(
                "PostgreSQL startup failed; see {}",
                dir.join("postgres.log").display()
            ))
        })?;
        server.password = fs::read_to_string(dir.join("password"))?.trim().into();
        Ok(server)
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn url(&self, database: &str) -> String {
        format!(
            "postgresql://postgres:{}@127.0.0.1:{}/{database}?sslmode=disable",
            self.password, self.port
        )
    }

    pub fn stop(&mut self) -> io::Result<()> {
        let Some(mut child) = self.supervisor.take() else {
            return Ok(());
        };
        drop(child.stdin.take());
        let status = child.wait()?;
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::other("PostgreSQL supervisor failed"))
        }
    }
}

impl Drop for Postgres {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn private_dir(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

fn private_file(path: &Path, create_new: bool) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(true)
        .create_new(create_new);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}
