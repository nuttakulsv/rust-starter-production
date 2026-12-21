use super::{private_dir, private_file};
use std::{
    fs,
    io::{self, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

fn password(root: &Path, data_exists: bool) -> io::Result<()> {
    let path = root.join("password");
    if path.exists() {
        let value = fs::read_to_string(&path)?;
        if value.trim().len() != 64 || !value.trim().bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(io::Error::other("invalid cluster password file"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        }
        return Ok(());
    }
    if data_exists {
        return Err(io::Error::other(
            "existing cluster password file is missing",
        ));
    }
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| io::Error::other("OS random source failed"))?;
    let value: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    let mut file = tempfile::NamedTempFile::new_in(root)?;
    file.write_all(value.as_bytes())?;
    file.as_file().sync_all()?;
    file.persist_noclobber(&path).map_err(|error| error.error)?;
    Ok(())
}

fn log_command(binary: &Path, root: &Path) -> io::Result<Command> {
    let mut options = fs::OpenOptions::new();
    options.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let log = options.open(root.join("postgres.log"))?;
    let mut command = Command::new(binary);
    // Each command appends; no process inherits the control pipe.
    command
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log);
    Ok(command)
}

fn wait_bounded(child: &mut Child, timeout: Duration) -> io::Result<bool> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status.success());
        }
        if Instant::now() >= deadline {
            child.kill()?;
            child.wait()?;
            return Ok(false);
        }
        thread::sleep(Duration::from_millis(50));
    }
}

struct OwnedPostmaster {
    child: Child,
    bin: PathBuf,
    data: PathBuf,
    root: PathBuf,
}
impl OwnedPostmaster {
    fn stop(&mut self) -> io::Result<()> {
        if self.child.try_wait()?.is_some() {
            return Ok(());
        }
        for (mode, seconds) in [("fast", "10"), ("immediate", "5")] {
            let control = log_command(&self.bin.join("pg_ctl"), &self.root).and_then(|mut ctl| {
                ctl.arg("-D")
                    .arg(&self.data)
                    .args(["-m", mode, "-w", "-t", seconds, "stop"])
                    .spawn()
            });
            if let Ok(mut ctl) = control {
                let _ = wait_bounded(&mut ctl, Duration::from_secs(12));
            }
            if self.child.try_wait()?.is_some() {
                return Ok(());
            }
        }
        // Only the process we spawned is eligible for the final forced stop.
        self.child.kill()?;
        self.child.wait()?;
        Ok(())
    }
}
impl Drop for OwnedPostmaster {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn ready(data: &Path, pid: u32, port: u16) -> bool {
    let Ok(text) = fs::read_to_string(data.join("postmaster.pid")) else {
        return false;
    };
    let lines: Vec<_> = text.lines().collect();
    lines.first().and_then(|s| s.parse::<u32>().ok()) == Some(pid)
        && lines.get(3).and_then(|s| s.parse::<u16>().ok()) == Some(port)
        && lines.get(7).is_some_and(|s| s.trim() == "ready")
}

/// `distribution` is the PostgreSQL install root; its programs live in `bin/`.
pub fn run(root: &Path, distribution: &Path) -> io::Result<()> {
    let bin = &distribution.join("bin");
    let lock = private_file(&root.join(".cluster.lock"), false)?;
    fs4::FileExt::try_lock(&lock)
        .map_err(|_| io::Error::other(format!("cluster is already owned at {}", root.display())))?;
    let (closed, control) = mpsc::channel();
    thread::spawn(move || {
        let _ = io::copy(&mut io::stdin().lock(), &mut io::sink());
        let _ = closed.send(());
    });
    let data = root.join("data");
    private_dir(&data)?;
    let nonempty = fs::read_dir(&data)?.next().is_some();
    if nonempty && !fs::read_to_string(data.join("PG_VERSION")).is_ok_and(|s| s.trim() == "17") {
        return Err(io::Error::other(format!(
            "incompatible PostgreSQL data at {}",
            data.display()
        )));
    }
    password(root, nonempty)?;
    if !nonempty {
        let mut command = log_command(&bin.join("initdb"), root)?;
        let mut init = command
            .arg("-D")
            .arg(&data)
            .arg("--pwfile")
            .arg(root.join("password"))
            .args([
                "--username=postgres",
                "--auth=scram-sha-256",
                "--encoding=UTF8",
                "--locale=C",
            ])
            .spawn()?;
        if !wait_bounded(&mut init, Duration::from_secs(30))? {
            return Err(io::Error::other(format!(
                "initdb failed at {}",
                data.display()
            )));
        }
    }
    let deadline = Instant::now() + Duration::from_secs(25);
    while Instant::now() < deadline {
        if control.try_recv().is_ok() {
            return Ok(());
        }
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        drop(listener);
        let child = log_command(&bin.join("postgres"), root)?
            .arg("-D")
            .arg(&data)
            .arg("-p")
            .arg(port.to_string())
            .args([
                "-h",
                "127.0.0.1",
                "-c",
                "unix_socket_directories=",
                "-c",
                "password_encryption=scram-sha-256",
                // Commits do not wait for fsync: a slow disk (CI runners have
                // multi-second spikes) cannot stall a request, and an OS crash
                // loses at most the last fraction of a second, never consistency.
                "-c",
                "synchronous_commit=off",
            ])
            .spawn()?;
        let mut owned = OwnedPostmaster {
            child,
            bin: bin.into(),
            data: data.clone(),
            root: root.into(),
        };
        while Instant::now() < deadline {
            if owned.child.try_wait()?.is_some() {
                break;
            }
            if ready(&data, owned.child.id(), port) {
                // Broken stdout (parent died) also unwinds through the guard.
                writeln!(io::stdout().lock(), "{port}")?;
                loop {
                    if control.recv_timeout(Duration::from_millis(100)).is_ok() {
                        return owned.stop();
                    }
                    if owned.child.try_wait()?.is_some() {
                        return Err(io::Error::other("PostgreSQL exited unexpectedly"));
                    }
                }
            }
            if control.recv_timeout(Duration::from_millis(100)).is_ok() {
                return owned.stop();
            }
        }
        owned.stop()?;
    }
    Err(io::Error::other(format!(
        "PostgreSQL did not start at {}",
        data.display()
    )))
}
