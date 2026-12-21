#[path = "cases/postgres.rs"]
mod postgres;
mod support;
#[path = "cases/wire.rs"]
mod wire;

use std::{io::Write, process::ExitCode, time::Duration};

fn main() -> ExitCode {
    if let Some(result) = localpg::dispatch_supervisor() {
        return match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e}");
                ExitCode::FAILURE
            }
        };
    }
    let mut args = std::env::args().skip(1);
    let mut group = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--group" => {
                group = args.next();
                assert!(
                    matches!(group.as_deref(), Some("bootstrap" | "postgres")),
                    "unknown group"
                );
            }
            "--group=bootstrap" => group = Some("bootstrap".into()),
            "--group=postgres" => group = Some("postgres".into()),
            "--topology" => assert_eq!(args.next().as_deref(), Some("all")),
            "--parent-death-child" => {
                let pg = localpg::Postgres::start(args.next().expect("cluster directory")).unwrap();
                let runtime = rust_starter_production::app::runtime().unwrap();
                runtime.block_on(async {
                    support::cluster::pool(&pg.url("postgres"))
                        .await
                        .close()
                        .await;
                });
                println!("{}", pg.port());
                std::io::stdout().flush().unwrap();
                loop {
                    std::thread::park();
                }
            }
            "--list" => {
                println!("bootstrap\npostgres");
                return ExitCode::SUCCESS;
            }
            _ => panic!("unknown harness argument"),
        }
    }
    let runtime = rust_starter_production::app::runtime().unwrap();
    runtime.block_on(async {
        let mut cluster = support::cluster::Cluster::start().await;
        if group.as_deref().is_none_or(|g| g == "bootstrap") {
            wire::bootstrap(&cluster).await;
        }
        if group.as_deref().is_none_or(|g| g == "postgres") {
            postgres::cases(&mut cluster).await;
        }
        cluster.stop().await;
    });
    runtime.shutdown_timeout(Duration::from_secs(2));
    if group.as_deref().is_none_or(|g| g == "postgres") {
        postgres::parent_death();
    }
    ExitCode::SUCCESS
}
