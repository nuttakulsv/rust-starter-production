use rust_starter_production::app::{self, config::Config};
use std::{process::ExitCode, time::Duration};

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args == ["--healthcheck"] {
        return if app::config::healthcheck_port().is_some_and(app::healthcheck) {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    let config = match Config::load(args) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::FAILURE;
        }
    };
    app::init_logging(&config);
    let runtime = match app::runtime() {
        Ok(runtime) => runtime,
        Err(_) => {
            eprintln!("could not create runtime");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(app::run(config, app::shutdown_signal()));
    runtime.shutdown_timeout(Duration::from_secs(2));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
