use rust_starter_production::app::{self, config::Config};
use std::{collections::HashMap, path::Path, process::ExitCode, time::Duration};

fn run() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args().len() != 1 {
        return Err("usage: cargo run --bin dev".into());
    }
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
    let overrides = HashMap::from([
        ("APP_ENV".into(), "dev".into()),
        ("DATABASE_URL".into(), server.url("postgres")),
        ("DATABASE_USERNAME".into(), String::new()),
        ("DATABASE_PASSWORD".into(), String::new()),
        (
            "JWT_PRIVATE_KEY_FILE".into(),
            key.to_string_lossy().into_owned(),
        ),
    ]);
    let config = Config::load_with_overrides(["--target=all".into()], &overrides)?;
    app::init_logging(&config);
    let runtime = app::runtime()?;
    let result = runtime.block_on(app::run(config, app::shutdown_signal()));
    runtime.shutdown_timeout(Duration::from_secs(2));
    let stop = server.stop();
    result?;
    stop?;
    Ok(())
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
