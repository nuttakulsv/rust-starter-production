use rust_starter_production::{
    app::{self, config::Config},
    postgres,
};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    process::ExitCode,
    time::Duration,
};
use tokio::sync::watch;

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let split = match std::env::args().skip(1).collect::<Vec<_>>().as_slice() {
        [] => false,
        [flag] if flag == "--split" || flag == "-split" => true,
        [flag, dir] if flag == "--db-only" || flag == "-db-only" => return db_only(Path::new(dir)),
        _ => return Err("usage: cargo run --bin dev [-- --split | --db-only DIR]".into()),
    };
    let root = Path::new(".data");
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(root)?;
    let mut server = localpg::Postgres::start(root.join("postgres"))?;
    let key = root.join("dev-key.pem");
    app::dev_key::ensure_key(&key)?;
    let mut overrides = HashMap::from([
        ("APP_ENV".into(), "dev".into()),
        ("DATABASE_URL".into(), server.url("postgres")),
        ("DATABASE_USERNAME".into(), String::new()),
        ("DATABASE_PASSWORD".into(), String::new()),
        (
            "JWT_PRIVATE_KEY_FILE".into(),
            key.to_string_lossy().into_owned(),
        ),
    ]);
    let runtime = app::runtime()?;
    let result = if split {
        run_split(&runtime, &mut overrides)
    } else {
        Config::load_with_overrides(["--target=all".into()], &overrides)
            .map_err(Into::into)
            .and_then(|config| {
                app::init_logging(&config);
                Ok(runtime.block_on(app::run(config, app::shutdown_signal()))?)
            })
    };
    runtime.shutdown_timeout(Duration::from_secs(2));
    let stop = server.stop();
    result?;
    stop?;
    Ok(())
}

/// Only PostgreSQL, with its data in `dir`: prints its URL and waits for INT or
/// TERM (bench/run.sh), as Go's `cmd/dev -db-only`.
fn db_only(dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let runtime = app::runtime()?;
    let mut server = localpg::Postgres::start(dir)?;
    println!("{}", server.url("postgres"));
    runtime.block_on(app::shutdown_signal());
    Ok(server.stop()?)
}

/// identity on 8090 (management 8091) and api on 8080 (8081) against the same
/// cluster, as Go's `cmd/dev -split`, with a fresh INTERNAL_TOKEN each run.
fn run_split(
    runtime: &tokio::runtime::Runtime,
    overrides: &mut HashMap<String, String>,
) -> Result<(), Box<dyn std::error::Error>> {
    overrides.insert("INTERNAL_TOKEN".into(), app::dev_key::internal_token()?);
    overrides.insert("PORT".into(), "8090".into());
    overrides.insert("MANAGEMENT_PORT".into(), "8091".into());
    let identity = Config::load_with_overrides(["--target=identity".into()], overrides)?;
    let host = match identity.bind_address {
        IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    let identity_url = format!("http://{}", SocketAddr::new(host, identity.port));
    overrides.insert("IDENTITY_URL".into(), identity_url);
    overrides.insert("PORT".into(), "8080".into());
    overrides.insert("MANAGEMENT_PORT".into(), "8081".into());
    let api = Config::load_with_overrides(["--target=api".into()], overrides)?;
    app::init_logging(&identity);
    runtime.block_on(async {
        // api only checks the schema, so it must exist before either starts.
        let pool = postgres::open(&identity.database).await?;
        let migrated = postgres::migrate(&pool).await;
        pool.close().await;
        migrated?;
        // Ctrl-C, or either target stopping, stops both.
        let (stop, stopped) = watch::channel(false);
        let signal = stop.clone();
        tokio::spawn(async move {
            app::shutdown_signal().await;
            signal.send_replace(true);
        });
        let target = |config| {
            let (stop, mut stopped) = (stop.clone(), stopped.clone());
            async move {
                let until = async move {
                    let _ = stopped.wait_for(|stop| *stop).await;
                };
                let result = app::run(config, until).await;
                stop.send_replace(true);
                result
            }
        };
        let (identity, api) = tokio::join!(target(identity), target(api));
        identity?;
        api?;
        Ok(())
    })
}

fn main() -> ExitCode {
    let result = match localpg::dispatch_supervisor() {
        Some(result) => result.map_err(Into::into),
        None => run(),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
